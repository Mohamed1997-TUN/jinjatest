
#!/usr/bin/env python3

import base64
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import paramiko


API_USERNAME = "ansible_api"
TRUSTED_HOST = "192.168.101.132"
TRUSTED_MASK = "255.255.255.255"
VDOM = "root"
ACCESS_PROFILE = "super_admin"  # Lab only


def read_prompt(channel, timeout=30):
    output = ""
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if channel.recv_ready():
            data = channel.recv(65536)

            if not data:
                raise RuntimeError("SSH channel closed")

            output += data.decode("utf-8", errors="replace")
            lines = output.splitlines()

            if lines and re.search(r"[#$>]\s*$", lines[-1]):
                return output
        else:
            time.sleep(0.1)

    raise TimeoutError("FortiGate CLI prompt timeout")


def execute_command(channel, command):
    channel.send(command + "\n")
    output = read_prompt(channel)

    if re.search(
        r"(?i)(command parse error|command fail|permission denied|return code -\d+)",
        output,
    ):
        raise RuntimeError("FortiGate CLI command failed")

    return output


def awx_request(url, username, password, method="GET", payload=None):
    credentials = base64.b64encode(
        f"{username}:{password}".encode()
    ).decode()

    headers = {
        "Authorization": f"Basic {credentials}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    data = json.dumps(payload).encode() if payload is not None else None

    request = urllib.request.Request(
        url,
        data=data,
        headers=headers,
        method=method,
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read().decode()
            return response.status, json.loads(body) if body else {}

    except urllib.error.HTTPError as exc:
        raise RuntimeError(
            f"AWX API returned HTTP {exc.code}"
        ) from None

    except Exception:
        raise RuntimeError("AWX API request failed") from None


def find_existing_credential(
    awx_url,
    username,
    password,
    credential_name,
):
    url = (
        f"{awx_url}/api/v2/credentials/?"
        + urllib.parse.urlencode({"name": credential_name})
    )

    _, response = awx_request(url, username, password)

    matches = [
        item
        for item in response.get("results", [])
        if item.get("name") == credential_name
    ]

    if len(matches) > 1:
        raise RuntimeError(
            "Multiple matching AWX credentials found; manual review required"
        )

    return matches[0] if matches else None


def ensure_template_credential(
    awx_url,
    username,
    password,
    template_id,
    credential_id,
):
    association_url = (
        f"{awx_url}/api/v2/job_templates/{template_id}/credentials/"
    )

    _, response = awx_request(
        association_url,
        username,
        password,
    )

    existing_ids = {
        item.get("id")
        for item in response.get("results", [])
    }

    if credential_id not in existing_ids:
        awx_request(
            association_url,
            username,
            password,
            method="POST",
            payload={"id": credential_id},
        )

    # Verify association after creation or reuse.
    _, verification = awx_request(
        association_url,
        username,
        password,
    )

    verified_ids = {
        item.get("id")
        for item in verification.get("results", [])
    }

    if credential_id not in verified_ids:
        raise RuntimeError(
            f"Credential association verification failed for template {template_id}"
        )


def connect_fortigate(host, username, password):
    client = paramiko.SSHClient()

    # Lab-only policy. Replace with managed known_hosts in production.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    client.connect(
        hostname=host,
        port=22,
        username=username,
        password=password,
        timeout=10,
        banner_timeout=15,
        auth_timeout=15,
        look_for_keys=False,
        allow_agent=False,
    )

    channel = client.invoke_shell(
        term="vt100",
        width=200,
        height=1000,
    )

    channel.settimeout(1)
    read_prompt(channel)

    return client, channel


def verify_fortigate(channel, expected_serial):
    status = execute_command(channel, "get system status")

    serial_match = re.search(
        r"(?im)^\s*Serial-Number:\s*(.+)$",
        status,
    )

    if not serial_match:
        raise RuntimeError("Could not verify FortiGate serial")

    actual_serial = serial_match.group(1).strip()

    if actual_serial != expected_serial:
        raise RuntimeError("FortiGate serial mismatch")

    api_users = execute_command(
        channel,
        "show system api-user",
    )

    user_exists = bool(
        re.search(
            r'(?im)^\s*edit\s+["\']?ansible_api["\']?\s*$',
            api_users,
        )
    )

    return actual_serial, user_exists


def create_fortigate_api_user(channel):
    commands = [
        "config system api-user",
        f'edit "{API_USERNAME}"',
        f'set accprofile "{ACCESS_PROFILE}"',
        f'set vdom "{VDOM}"',
        "config trusthost",
        "edit 1",
        f"set ipv4-trusthost {TRUSTED_HOST} {TRUSTED_MASK}",
        "next",
        "end",
        "next",
        "end",
    ]

    for command in commands:
        execute_command(channel, command)


def generate_api_token(channel):
    # This command must never be retried automatically.
    output = execute_command(
        channel,
        f"execute api-user generate-key {API_USERNAME}",
    )

    match = re.search(
        r"(?im)^\s*(?:New\s+)?API\s+key\s*:\s*(\S+)\s*$",
        output,
    )

    if not match:
        raise RuntimeError(
            "Token response could not be safely parsed. "
            "Do not regenerate the token blindly."
        )

    token = match.group(1).strip()

    if len(token) < 20:
        raise RuntimeError("Generated token failed format validation")

    return token


def store_token_in_awx(
    awx_url,
    username,
    password,
    credential_name,
    credential_type_id,
    organization_id,
    expected_serial,
    token,
):
    payload = {
        "name": credential_name,
        "description": (
            f"FortiGate REST API token for {expected_serial}"
        ),
        "organization": organization_id,
        "credential_type": credential_type_id,
        "inputs": {
            "fortigate_api_token": token,
        },
    }

    status, created = awx_request(
        f"{awx_url}/api/v2/credentials/",
        username,
        password,
        method="POST",
        payload=payload,
    )

    if status not in (200, 201) or not created.get("id"):
        raise RuntimeError(
            "AWX credential creation was not confirmed. "
            "Do not regenerate the FortiGate token."
        )

    credential_id = created["id"]

    _, verified = awx_request(
        f"{awx_url}/api/v2/credentials/{credential_id}/",
        username,
        password,
    )

    if verified.get("name") != credential_name:
        raise RuntimeError("AWX credential verification failed")

    return credential_id


def main():
    client = None
    channel = None

    try:
        config = json.load(sys.stdin)

        host = config["host"]
        ssh_username = config["ssh_username"]
        ssh_password = config["ssh_password"]
        expected_serial = config["expected_serial"]

        awx_url = config["awx_url"].rstrip("/")
        awx_username = config["awx_username"]
        awx_password = config["awx_password"]

        credential_type_id = int(config["credential_type_id"])
        organization_id = int(config["organization_id"])
        credential_name = config["credential_name"]

        template_ids = [
            int(value)
            for value in config["job_template_ids"]
        ]

        required = [
            host,
            ssh_username,
            ssh_password,
            expected_serial,
            awx_url,
            awx_username,
            awx_password,
            credential_name,
        ]

        if not all(required):
            raise ValueError("Missing required configuration")

        if not template_ids:
            raise ValueError("No downstream job templates configured")

        if len(set(template_ids)) != len(template_ids):
            raise ValueError("Duplicate job template IDs configured")

        # ----------------------------------------------------
        # STEP 1: CHECK EXISTING AWX CREDENTIAL
        # ----------------------------------------------------

        existing = find_existing_credential(
            awx_url,
            awx_username,
            awx_password,
            credential_name,
        )

        # ----------------------------------------------------
        # STEP 2: VERIFY FORTIGATE IDENTITY
        # ----------------------------------------------------

        client, channel = connect_fortigate(
            host,
            ssh_username,
            ssh_password,
        )

        actual_serial, api_user_exists = verify_fortigate(
            channel,
            expected_serial,
        )

        if existing:
            # Existing credential means reuse, never regenerate.
            if not api_user_exists:
                raise RuntimeError(
                    "AWX credential exists but FortiGate API user "
                    "is missing; manual recovery required"
                )

            credential_id = existing["id"]
            provisioning_action = "REUSED"

        else:
            # Never generate a second token for an existing API user.
            if api_user_exists:
                raise RuntimeError(
                    "FortiGate API user exists but AWX credential is missing. "
                    "Manual token recovery required; no token was generated."
                )

            # ------------------------------------------------
            # STEP 3: CREATE API ADMINISTRATOR
            # ------------------------------------------------

            create_fortigate_api_user(channel)

            # ------------------------------------------------
            # STEP 4: GENERATE TOKEN ONCE
            # ------------------------------------------------

            token = generate_api_token(channel)

            # ------------------------------------------------
            # STEP 5: STORE TOKEN IN AWX
            # ------------------------------------------------

            credential_id = store_token_in_awx(
                awx_url,
                awx_username,
                awx_password,
                credential_name,
                credential_type_id,
                organization_id,
                expected_serial,
                token,
            )

            # Remove local reference as soon as practical.
            token = None
            provisioning_action = "CREATED"

        # ----------------------------------------------------
        # STEP 6: ASSOCIATE CREDENTIAL WITH DOWNSTREAM JOBS
        # ----------------------------------------------------

        associated_templates = []

        for template_id in template_ids:
            ensure_template_credential(
                awx_url,
                awx_username,
                awx_password,
                template_id,
                credential_id,
            )

            associated_templates.append(template_id)

        # ----------------------------------------------------
        # STEP 7: SANITIZED RESULT
        # ----------------------------------------------------

        print("RESULT: SUCCESS")
        print(f"Provisioning action: {provisioning_action}")
        print("FortiGate SSH authentication: successful")
        print("FortiGate serial verification: successful")
        print("FortiGate API administrator: verified")
        print(f"FortiGate serial: {actual_serial}")
        print(f"Trusted host: {TRUSTED_HOST}/32")
        print("API token: stored in AWX (value hidden)")
        print(f"AWX credential ID: {credential_id}")
        print(f"AWX credential name: {credential_name}")
        print(
            "Credential associations verified for templates: "
            + ", ".join(str(value) for value in associated_templates)
        )

    except Exception as exc:
        print(
            f"RESULT: FAILED ({type(exc).__name__}: {exc})"
        )
        sys.exit(1)

    finally:
        if channel:
            channel.close()

        if client:
            client.close()


if __name__ == "__main__":
    main()
