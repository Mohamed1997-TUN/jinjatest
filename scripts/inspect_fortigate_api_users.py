
#!/usr/bin/env python3

import json
import re
import sys
import time

import paramiko


def read_prompt(channel, timeout=30):
    received = ""
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        if channel.recv_ready():
            data = channel.recv(65536)

            if not data:
                raise RuntimeError("SSH channel closed")

            received += data.decode("utf-8", errors="replace")

            lines = received.splitlines()
            if lines and re.search(r"[#$>]\s*$", lines[-1]):
                return received
        else:
            time.sleep(0.1)

    raise TimeoutError("CLI prompt timeout")


def execute_command(channel, command):
    channel.send(command + "\n")
    return read_prompt(channel)


def main():
    client = paramiko.SSHClient()
    channel = None

    try:
        config = json.load(sys.stdin)

        host = config["host"]
        username = config["username"]
        password = config["password"]
        expected_serial = config["expected_serial"]

        if not all([host, username, password, expected_serial]):
            raise ValueError("Missing connection information")

        # Lab only: replace with managed known_hosts in production.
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

        status = execute_command(channel, "get system status")

        serial_match = re.search(
            r"(?im)^\s*Serial-Number:\s*(.+)$", status
        )
        version_match = re.search(
            r"(?im)^\s*Version:\s*(.+)$", status
        )

        if not serial_match or not version_match:
            raise RuntimeError("Could not read FortiGate identity")

        actual_serial = serial_match.group(1).strip()
        version = version_match.group(1).strip()

        if actual_serial != expected_serial:
            raise RuntimeError("FortiGate serial mismatch")

        api_output = execute_command(
            channel, "show system api-user"
        )

        if re.search(
            r"(?i)(command parse error|command fail|permission denied)",
            api_output,
        ):
            raise RuntimeError("API administrator inspection failed")

        exists = bool(re.search(
            r'(?im)^\s*edit\s+["\']?ansible_api["\']?\s*$',
            api_output,
        ))

        print("RESULT: SUCCESS")
        print("SSH authentication: successful")
        print("FortiGate identity: verified")
        print(f"FortiGate version: {version}")
        print(f"FortiGate serial: {actual_serial}")
        print(f"API administrator ansible_api exists: {exists}")

    except Exception as exc:
        print(f"RESULT: FAILED ({type(exc).__name__})")
        sys.exit(1)

    finally:
        if channel:
            channel.close()
        client.close()


if __name__ == "__main__":
    main()
