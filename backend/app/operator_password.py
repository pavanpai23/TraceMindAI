import getpass

from .operator_auth import hash_operator_password


def main():
    password = getpass.getpass("New operator password (minimum 14 characters): ")
    confirmation = getpass.getpass("Confirm operator password: ")
    if password != confirmation:
        raise SystemExit("Passwords do not match.")
    try:
        password_hash = hash_operator_password(password)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print("Set OPERATOR_PASSWORD_HASH to this value in the backend environment:")
    print(password_hash)


if __name__ == "__main__":
    main()
