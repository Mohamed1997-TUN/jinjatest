
import os
import requests
from requests.auth import HTTPBasicAuth

base = os.environ["AWX_URL"].rstrip("/")
template_id = 18

session = requests.Session()
session.auth = HTTPBasicAuth(
    os.environ["AWX_USERNAME"],
    os.environ["AWX_PASSWORD"]
)
session.headers.update({"Accept": "application/json"})

try:
    url = f"{base}/api/v2/job_templates/{template_id}/"

    response = session.get(url, timeout=15)
    response.raise_for_status()
    template = response.json()

    print("=== JOB TEMPLATE ===")
    print("ID:", template.get("id"))
    print("Name:", template.get("name"))
    print("Organization:", template.get("summary_fields", {}).get(
        "organization", {}
    ).get("name"))

    print("\n=== EXISTING CREDENTIAL ASSOCIATIONS ===")

    response = session.get(
        f"{url}credentials/",
        params={"page_size": 100},
        timeout=15,
    )
    response.raise_for_status()

    for credential in response.json().get("results", []):
        print({
            "id": credential.get("id"),
            "name": credential.get("name"),
            "kind": credential.get("kind"),
            "credential_type": credential.get(
                "summary_fields", {}
            ).get("credential_type", {}).get("name"),
        })

finally:
    session.close()
