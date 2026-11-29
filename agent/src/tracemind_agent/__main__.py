import argparse
import getpass
import hmac
import logging
import sys
from pathlib import Path

from .config import ConfigurationError, load_config
from .credentials import (
    CredentialNotFoundError,
    load_token,
    remove_token,
    store_token,
)
from .runner import run_agent


def main(argv=None):
    parser = argparse.ArgumentParser(prog="tracemind-agent")
    parser.add_argument(
        "--config",
        default="config.yaml",
        help="Path to the local YAML configuration (default: config.yaml).",
    )
    parser.add_argument(
        "command",
        choices=("set-token", "remove-token", "credential-status", "run"),
    )
    args = parser.parse_args(argv)
    try:
        config = load_config(Path(args.config))
        if args.command == "run":
            logging.basicConfig(
                level=logging.INFO,
                format="%(asctime)s %(levelname)s %(name)s: %(message)s",
            )
            try:
                run_agent(config)
            except KeyboardInterrupt:
                print("Agent stopped.")
            return 0
        if args.command == "set-token":
            token = getpass.getpass("Paste the API token (input hidden): ")
            confirmation = getpass.getpass("Confirm the API token: ")
            if not hmac.compare_digest(token, confirmation):
                parser.error("The entered tokens do not match.")
            store_token(config.agent_id, token)
            print("API token saved to the operating-system credential store.")
        elif args.command == "remove-token":
            if remove_token(config.agent_id):
                print("Stored API token removed.")
            else:
                print("No stored API token was found.")
        else:
            try:
                load_token(config.agent_id)
            except CredentialNotFoundError:
                print("No API token is stored for this agent.")
                return 1
            print("An API token is available in the operating-system credential store.")
    except (ConfigurationError, ValueError, RuntimeError) as error:
        print(f"Agent setup failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
