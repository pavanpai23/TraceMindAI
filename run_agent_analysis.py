
import json
import getpass
import urllib.request
import urllib.error
from pathlib import Path
import yaml

config_path = Path(__file__).parent / "agent" / "config.yaml"
config = yaml.safe_load(config_path.read_text(encoding="utf-8"))
agent_id = config["agent_id"]
token = getpass.getpass("Enter your Agent API token: ").strip()

request = urllib.request.Request(
    f"http://127.0.0.1:8000/agents/{agent_id}/analyses",
    data=json.dumps({}).encode("utf-8"),
    headers={
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}"
    },
    method="POST"
)

try:
    with urllib.request.urlopen(request, timeout=30) as response:
        result = json.loads(response.read().decode("utf-8"))
        print("Analysis request accepted!")
        print(json.dumps(result, indent=2))
except urllib.error.HTTPError as error:
    print("Request failed:", error.code)
    print(error.read().decode("utf-8"))
except Exception as error:
    print("Error:", str(error))
