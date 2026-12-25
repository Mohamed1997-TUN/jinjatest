
import os
import re
import sys
import time
import socket
import paramiko


def main():
    host = os.environ["FGT_HOST"]
    username = os.environ["FGT_USERNAME"]
    password = os.environ["FGT_PASSWORD"]

    client = paramiko.SSHClient()

    # Temporary lab setting. Use managed known_hosts in production.
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        print(f"Connecting to FortiGate: {host}:22")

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

        print("PASS: SSH authentication successful")

        channel = client.invoke_shell(
            term="vt100",
            width=200,
            height=1000,
        )
        channel.settimeout(1)

        def read_prompt(timeout=20):
            received = ""
            deadline = time.monotonic() + timeout

            while time.monotonic() < deadline:
                if channel.recv_ready():
                    data = channel.recv(65536)

                    if not data:
                        raise RuntimeError("SSH channel closed")

                    received += data.decode(
                        "utf-8", errors="replace"
                    )

                    lines = received.splitlines()

                    if lines and re.search(
                        r"[#$>]\s*$", lines[-1]
                    ):
                        return received
                else:
                    time.sleep(0.1)

            raise TimeoutError("FortiGate CLI prompt timeout")

        read_prompt()

        channel.send("get system status\n")
        output = read_prompt()

        version = re.search(
            r"(?im)^\s*Version:\s*(.+)$", output
        )
        serial = re.search(
            r"(?im)^\s*Serial-Number:\s*(.+)$", output
        )

        if not version or not serial:
            raise RuntimeError(
                "FortiGate identity could not be confirmed"
            )

        print("PASS: CLI command successful")
        print(f"Version: {version.group(1).strip()}")
        print(f"Serial: {serial.group(1).strip()}")
        print("RESULT: SUCCESS")

        channel.close()

    except Exception as exc:
        print(f"RESULT: FAILED ({type(exc).__name__})")
        sys.exit(1)

    finally:
        client.close()


if __name__ == "__main__":
    main()
