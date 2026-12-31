"""Who is asking, and who is approving.

Agents send a signed token. The gateway holds only the public key, so it can check
tokens but not create them. Approvers log in with their own name and password.
The admin commands stand in for a company identity provider during development.
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import time
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ISSUER = "mcp-gateway-dev"
AUDIENCE = "mcp-gateway"
NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
PRIVATE_KEY, PUBLIC_KEY, APPROVERS = "private.pem", "public.pem", "approvers.json"


def secrets_dir() -> Path:
    return Path(os.environ.get("SECRETS_DIR", "secrets"))


def check_name(name: str) -> str:
    if not NAME.fullmatch(name):
        raise ValueError("Names may use letters, digits, '.', '_' and '-' only")
    return name


def create_keys(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if (folder / PRIVATE_KEY).exists():
        raise ValueError(f"Keys already exist in {folder}")
    key = ec.generate_private_key(ec.SECP256R1())
    private = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (folder / PRIVATE_KEY).write_bytes(private)
    (folder / PRIVATE_KEY).chmod(0o600)
    (folder / PUBLIC_KEY).write_bytes(public)


def issue_token(folder: Path, name: str, hours: float = 8) -> str:
    now = int(time.time())
    claims = {
        "sub": check_name(name), "iss": ISSUER, "aud": AUDIENCE,
        "iat": now, "exp": now + int(hours * 3600),
    }
    return jwt.encode(claims, (folder / PRIVATE_KEY).read_bytes(), algorithm="ES256")


def verify_token(token: str, public_key: bytes) -> str | None:
    """Return the caller's name, or None if the token cannot be trusted."""
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["ES256"],  # fixed here, never taken from the token
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "iss", "aud", "exp"]},
        )
    except jwt.InvalidTokenError:
        return None
    name = claims["sub"]
    return name if isinstance(name, str) and NAME.fullmatch(name) else None


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def read_approvers(folder: Path) -> dict:
    try:
        return json.loads((folder / APPROVERS).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}


def add_approver(folder: Path, name: str, password: str) -> None:
    if len(password) < 8:
        raise ValueError("Use a password of at least 8 characters")
    folder.mkdir(parents=True, exist_ok=True)
    approvers = read_approvers(folder)
    salt = secrets.token_bytes(16)
    approvers[check_name(name)] = {
        "salt": base64.b64encode(salt).decode(),
        "hash": base64.b64encode(hash_password(password, salt)).decode(),
    }
    (folder / APPROVERS).write_text(json.dumps(approvers, indent=2), encoding="utf-8")


def check_password(folder: Path, name: str, password: str) -> bool:
    entry = read_approvers(folder).get(name)
    # Hash even for an unknown name, so timing does not reveal which names exist.
    salt = base64.b64decode(entry["salt"]) if entry else bytes(16)
    expected = base64.b64decode(entry["hash"]) if entry else bytes(64)
    return secrets.compare_digest(hash_password(password, salt), expected)


def main() -> None:
    parser = argparse.ArgumentParser(prog="gateway-admin")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="create the signing keys")
    token = commands.add_parser("token", help="print a token for an agent")
    token.add_argument("name")
    token.add_argument("--hours", type=float, default=8)
    approver = commands.add_parser("add-approver", help="add or update an approver")
    approver.add_argument("name")
    args = parser.parse_args()

    folder = secrets_dir()
    try:
        if args.command == "init":
            create_keys(folder)
            print(f"Keys created in {folder}")
        elif args.command == "token":
            print(issue_token(folder, args.name, args.hours))
        else:
            add_approver(folder, args.name, getpass.getpass("New password: "))
            print(f"Approver {args.name} saved")
    except (ValueError, FileNotFoundError) as exc:
        raise SystemExit(f"Error: {exc}") from exc
