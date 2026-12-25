
import os
import requests
from requests.auth import HTTPBasicAuth

base_url = os.environ["AWX_URL"].rstrip("/")
username = os.environ["AWX_USERNAME"]
password = os.environ["AWX_PASSWORD"]

session = requests.Session()
session.auth = HTTPBasicAuth(username, password)
session.headers.update({"Accept": "application/json"})

try:
    print("=== AWX IDENTITY ===")

    response = session.get(
        f"{base_url}/api/v2/me/",
        timeout=10,
    )
    print("HTTP status:", response.status_code)

    if response.status_code == 200:
        data = response.json()
        print("Total results:", data.get("count"))

        for item in data.get("results", [])[:5]:
            print({
                "id": item.get("id"),
                "username": item.get("username"),
                "type": item.get("type"),
                "url": item.get("url"),
            })

    print("\n=== AWX WRITE CAPABILITIES ===")

    for endpoint in [
        "/api/v2/credential_types/",
        "/api/v2/credentials/",
    ]:
        response = session.options(
            f"{base_url}{endpoint}",
            timeout=10,
        )

        print("\nEndpoint:", endpoint)
        print("HTTP status:", response.status_code)
        print("Allowed methods:", response.headers.get("Allow", "Not advertised"))

except requests.RequestException as exc:
    print("AWX connection error:", type(exc).__name__)

finally:
    session.close()
    password = None
