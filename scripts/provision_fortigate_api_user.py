#!/usr/bin/env python3

import base64
import json
import os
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
        url, data=data, headers=headers, method=method
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            body = response.read().decode()
            return response.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        # Never expose the response body; it may contain sensitive data.
        raise RuntimeError(f"AWX API returned HTTP {exc.code}") from None
    except Exception:
        raise RuntimeError("AWX API request failed") from None


def main():
    client = paramiko.SSHClient()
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

        required = [
            host, ssh_username, ssh_password, expected_serial,
            awx_url, awx_username, awx_password, credential_name,
        ]
        if not all(required):
            raise ValueError("Missing required configuration")

        # Check AWX first. Never generate a new token if the credential exists.
        list_url = (
            f"{awx_url}/api/v2/credentials/?"
            + urllib.parse.urlencode({"name": credential_name})
        )
        _, existing = awx_request(
            list_url, awx_username, awx_password
        )

        if any(
            item.get("name") == credential_name
            for item in existing.get("results", [])
        ):
            raise RuntimeError(
                "Matching AWX credential already exists; no changes made"
            )

        # Lab-only host-key policy. Use managed known_hosts in production.
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        client.connect(
            hostname=host,
            port=22,
            username=ssh_username,
            password=ssh_password,
            timeout=10,
            banner_timeout=15,
            auth_timeout=15,
            look_for_keys=False,
            allow_agent=False,
        )

        channel = client.invoke_shell(term="vt100", width=200, height=1000)
        channel.settimeout(1)
        read_prompt(channel)

        status = execute_command(channel, "get system status")

        serial_match = re.search(
            r"(?im)^\s*Serial-Number:\s*(.+)$", status
        )
        if not serial_match:
            raise RuntimeError("Could not verify FortiGate serial")

        actual_serial = serial_match.group(1).strip()
        if actual_serial != expected_serial:
            raise RuntimeError("FortiGate serial mismatch; no changes made")

        # Check the API user again immediately before configuration.
        api_users = execute_command(channel, "show system api-user")

        if re.search(
            r'(?im)^\s*edit\s+["\']?ansible_api["\']?\s*$',
            api_users,
        ):
            raise RuntimeError(
                "FortiGate API user already exists; no changes made"
            )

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

        # One-time token generation. Never retry this command automatically.
        token_output = execute_command(
            channel, f"execute api-user generate-key {API_USERNAME}"
        )

        token_match = re.search(
            r"(?im)^\s*(?:New\s+)?API\s+key\s*:\s*(\S+)\s*$",
            token_output,
        )

        if not token_match:
            raise RuntimeError(
                "Token generation response could not be safely parsed. "
                "Do not rerun token generation blindly; inspect the "
                "FortiGate API user and recover manually."
            )

        token = token_match.group(1).strip()

        if len(token) < 20:
            raise RuntimeError("Generated token did not pass format validation")

        payload = {
            "name": credential_name,
            "description": f"FortiGate REST API token for {expected_serial}",
            "organization": organization_id,
            "credential_type": credential_type_id,
            "inputs": {
                "fortigate_api_token": token
            },
        }

        # Store token in AWX. Do not print the request or response body.
        status_code, created = awx_request(
            f"{awx_url}/api/v2/credentials/",
            awx_username,
            awx_password,
            method="POST",
            payload=payload,
        )

        if status_code not in (200, 201) or not created.get("id"):
            raise RuntimeError(
                "AWX credential creation was not confirmed. "
                "The FortiGate token may already have been generated; "
                "do not regenerate it automatically."
            )

        # Verify existence by ID/name only; do not retrieve or display secrets.
        verify_url = (
            f"{awx_url}/api/v2/credentials/{created['id']}/"
        )
        _, verified = awx_request(
            verify_url, awx_username, awx_password
        )

        if verified.get("name") != credential_name:
            raise RuntimeError("AWX credential verification failed")

        print("RESULT: SUCCESS")
        print("FortiGate SSH authentication: successful")
        print("FortiGate serial verification: successful")
        print("FortiGate API administrator: created")
        print(f"Trusted host: {TRUSTED_HOST}/32")
        print("API token: stored in AWX (value hidden)")
        print(f"AWX credential ID: {created['id']}")
        print(f"AWX credential name: {credential_name}")

    except Exception as exc:
        # Exception messages are deliberately sanitized.
        print(f"RESULT: FAILED ({type(exc).__name__}: {exc})")
        sys.exit(1)

    finally:
        if channel:
            channel.close()
        client.close()


if __name__ == "__main__":
    main()