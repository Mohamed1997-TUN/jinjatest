
import os
import requests
from requests.auth import HTTPBasicAuth

base = os.environ["AWX_URL"].rstrip("/")

session = requests.Session()
session.auth = HTTPBasicAuth(
    os.environ["AWX_USERNAME"],
    os.environ["AWX_PASSWORD"]
)
session.headers.update({"Accept": "application/json"})


def show_resources(endpoint, fields):
    print(f"\n=== {endpoint} ===")

    response = session.get(
        f"{base}/api/v2/{endpoint}/",
        params={"page_size": 100},
        timeout=15,
    )
    response.raise_for_status()

    for item in response.json().get("results", []):
        print({field: item.get(field) for field in fields})


try:
    show_resources(
        "organizations",
        ["id", "name"]
    )

    show_resources(
        "credential_types",
        ["id", "name", "kind"]
    )

    show_resources(
        "job_templates",
        ["id", "name", "organization", "credentials"]
    )

finally:
    session.close()
