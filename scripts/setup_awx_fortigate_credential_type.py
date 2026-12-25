
import os
import sys
import requests
from requests.auth import HTTPBasicAuth

AWX_URL = os.environ["AWX_URL"].rstrip("/")
AWX_USERNAME = os.environ["AWX_USERNAME"]
AWX_PASSWORD = os.environ["AWX_PASSWORD"]

CREDENTIAL_TYPE_NAME = "FortiGate API Token"

session = requests.Session()
session.auth = HTTPBasicAuth(AWX_USERNAME, AWX_PASSWORD)
session.headers.update({
    "Accept": "application/json",
    "Content-Type": "application/json",
})

definition = {
    "name": CREDENTIAL_TYPE_NAME,
    "description": (
        "Reusable FortiGate REST API token for "
        "approved network automation."
    ),
    "kind": "cloud",
    "inputs": {
        "fields": [
            {
                "id": "fortigate_api_token",
                "label": "FortiGate API Token",
                "type": "string",
                "secret": True,
            }
        ],
        "required": ["fortigate_api_token"],
    },
    "injectors": {
        "env": {
            "FGT_API_TOKEN": "{{ fortigate_api_token }}"
        }
    },
}


def main():
    endpoint = f"{AWX_URL}/api/v2/credential_types/"

    try:
        response = session.get(
            endpoint,
            params={"search": CREDENTIAL_TYPE_NAME},
            timeout=15,
        )
        response.raise_for_status()

        results = response.json().get("results", [])

        existing = [
            item for item in results
            if item.get("name") == CREDENTIAL_TYPE_NAME
        ]

        if existing:
            credential_type = existing[0]
            print("Credential type already exists.")
            print("ID:", credential_type["id"])

            detail = session.get(
                credential_type["url"],
                timeout=15,
            )
            detail.raise_for_status()

            current = detail.json()

            if (
                current.get("inputs") != definition["inputs"]
                or current.get("injectors") != definition["injectors"]
                or current.get("kind") != definition["kind"]
            ):
                print(
                    "ERROR: Existing credential type has a "
                    "different definition."
                )
                print(
                    "No automatic modification was made. "
                    "Review it before changing anything."
                )
                sys.exit(2)

            print("Existing definition matches.")
            return

        response = session.post(
            endpoint,
            json=definition,
            timeout=20,
        )

        if response.status_code != 201:
            print("Credential type creation failed.")
            print("HTTP status:", response.status_code)
            print("Response:", response.text[:1000])
            sys.exit(1)

        created = response.json()

        print("SUCCESS: Credential type created.")
        print("Name:", created.get("name"))
        print("ID:", created.get("id"))
        print("Kind:", created.get("kind"))

    except requests.RequestException as exc:
        print("AWX API error:", type(exc).__name__)
        sys.exit(1)

    finally:
        session.close()


if __name__ == "__main__":
    main()
