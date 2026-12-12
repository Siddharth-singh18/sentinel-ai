"""Provision a workspace administrator from the deployment host."""

import argparse
import getpass
import sys

from fastapi import HTTPException
from pydantic import ValidationError

from .main import Registration, create_workspace
from .store import database


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--email", required=True)
    parser.add_argument("--organization", required=True)
    parser.add_argument("--password-stdin", action="store_true")
    args = parser.parse_args()
    if args.password_stdin:
        password = sys.stdin.readline(130).rstrip("\r\n")
    else:
        if not sys.stdin.isatty():
            parser.error("Use an interactive terminal or --password-stdin")
        password = getpass.getpass("Administrator password: ")
        if password != getpass.getpass("Confirm administrator password: "):
            parser.error("Passwords do not match")
    try:
        registration = Registration(email=args.email, organization=args.organization, password=password)
        with database(True) as db:
            user = create_workspace(db, registration, "organization.provisioned")
    except ValidationError as exc:
        parser.error("; ".join(item["msg"] for item in exc.errors(include_input=False)))
    except HTTPException as exc:
        parser.error(exc.detail)
    print(f"Workspace administrator created for {user['email']}")


if __name__ == "__main__":
    main()
