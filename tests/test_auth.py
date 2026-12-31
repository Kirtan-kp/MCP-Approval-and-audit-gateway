import time

import jwt
import pytest

from mcp_gateway import auth


@pytest.fixture
def folder(tmp_path):
    auth.create_keys(tmp_path)
    return tmp_path


def public(folder):
    return (folder / auth.PUBLIC_KEY).read_bytes()


def forged(folder, key=None, **changes):
    claims = {
        "sub": "a", "iss": auth.ISSUER, "aud": auth.AUDIENCE,
        "exp": int(time.time()) + 60,
    } | changes
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode(claims, key or (folder / auth.PRIVATE_KEY).read_bytes(), algorithm="ES256")


def test_a_good_token_gives_the_name(folder):
    assert auth.verify_token(auth.issue_token(folder, "shop-agent"), public(folder)) == "shop-agent"


@pytest.mark.parametrize(
    "changes",
    [{"exp": 1}, {"exp": None}, {"iss": "other"}, {"aud": "other"}, {"sub": None}, {"sub": "a b"}],
)
def test_bad_claims_are_rejected(folder, changes):
    assert auth.verify_token(forged(folder, **changes), public(folder)) is None


def test_unsigned_and_wrongly_signed_tokens_are_rejected(folder, tmp_path):
    other = tmp_path / "other"
    auth.create_keys(other)
    unsigned = jwt.encode({"sub": "a"}, None, algorithm="none")
    for token in (unsigned, auth.issue_token(other, "a"), "rubbish", ""):
        assert auth.verify_token(token, public(folder)) is None


def test_passwords_are_checked_and_not_stored(folder):
    auth.add_approver(folder, "meera", "correct horse")
    assert auth.check_password(folder, "meera", "correct horse")
    assert not auth.check_password(folder, "meera", "wrong horse")
    assert not auth.check_password(folder, "nobody", "correct horse")
    assert "correct horse" not in (folder / auth.APPROVERS).read_text()
