
import json
import getpass
import urllib.request
import urllib.error

token = getpass.getpass("Enter AGENT_REGISTRATION_TOKEN: ")

payload = {
    "application_id": "tracemind-demo",
    "service_name": "demo-api",
    "environment": "development",
    "authorized": True
}

request = urllib.request.Request(
    "http://127.0.0.1:8000/agents/register",
    data=json.dumps(payload).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    },
    method="POST"
)

try:
    with urllib.request.urlopen(request, timeout=15) as response:
        result = json.loads(response.read().decode("utf-8"))
        print("\nRegistration successful!")
        print(json.dumps(result, indent=2))
except urllib.error.HTTPError as error:
    print("Registration failed:", error.code)
    print(error.read().decode("utf-8"))
except Exception as error:
    print("Request failed:", str(error))
