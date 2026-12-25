
import os
import requests
from requests.auth import HTTPBasicAuth

base_url = os.environ["AWX_URL"].rstrip("/")
session = requests.Session()
session.auth = HTTPBasicAuth(
    os.environ["AWX_USERNAME"],
    os.environ["AWX_PASSWORD"]
)

try:
    for endpoint in [
        "/api/v2/users/3/",
        "/api/v2/users/3/roles/",
    ]:
        print(f"\n=== {endpoint} ===")

        response = session.get(
            base_url + endpoint,
            timeout=10
        )

        print("HTTP:", response.status_code)

        if response.status_code == 200:
            data = response.json()

            if endpoint.endswith("/3/"):
                print("Username:", data.get("username"))
                print("Superuser:", data.get("is_superuser"))
                print("Auditor:", data.get("is_system_auditor"))
                print("Related:", data.get("related"))
                print("Summary fields:", data.get("summary_fields"))
            else:
                print("Role count:", data.get("count"))

                for role in data.get("results", []):
                    print({
                        "id": role.get("id"),
                        "name": role.get("name"),
                        "description": role.get("description"),
                    })
        else:
            print("Unable to retrieve this resource.")

finally:
    session.close()
