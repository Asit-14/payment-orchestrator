"""
Security primitives: password hashing (bcrypt, used directly — not
through passlib) and JWT access/refresh token creation + verification.

Design decisions:
  - bcrypt for password hashing (industry standard, adaptive cost,
    built-in salt). Never store plaintext or use MD5/SHA for passwords.
  - We call the `bcrypt` library directly rather than going through
    passlib's CryptContext. passlib 1.7.4 (the latest release at the
    time of writing) runs an internal self-test on import that's
    incompatible with bcrypt>=4.1's changed internals and raises
    `ValueError: password cannot be longer than 72 bytes` on EVERY
    hash call, not just long passwords — this is a real, confirmed
    failure (not a hypothetical), caught by an actual integration
    test against a running server, not just a unit test. Calling
    bcrypt directly avoids that broken compatibility shim entirely
    and removes a dependency.
  - bcrypt has a hard 72-byte input limit by design; we enforce that
    ourselves with a clear validation error instead of letting it
    fail deep inside the hashing call with a confusing traceback.
  - Two token types (access + refresh) with different expiries:
    short-lived access tokens limit damage if leaked; longer-lived
    refresh tokens let users stay logged in without re-entering
    credentials, but can be revoked server-side via the token
    blocklist (see infra/redis/token_blocklist.py).
  - "type" claim ("access" vs "refresh") prevents a refresh token
    from being used directly as an access token if intercepted.
"""
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum

import bcrypt
from jose import JWTError, jwt

from app.config import settings
from app.core.exceptions import InvalidTokenError

BCRYPT_MAX_PASSWORD_BYTES = 72
BCRYPT_ROUNDS = 12  # cost factor — higher = slower to hash AND to brute-force


class TokenType(str, Enum):
    ACCESS = "access"
    REFRESH = "refresh"


def hash_password(plain_password: str) -> str:
    password_bytes = plain_password.encode("utf-8")
    if len(password_bytes) > BCRYPT_MAX_PASSWORD_BYTES:
        # bcrypt silently truncates beyond 72 bytes rather than erroring
        # in some implementations, which would let two DIFFERENT long
        # passwords sharing the same first-72-bytes prefix hash
        # identically — a real security footgun. Pydantic's max_length=128
        # on RegisterRequest.password also bounds this, but we guard
        # here too since hash_password() could be called from elsewhere.
        raise ValueError(
            f"Password must be {BCRYPT_MAX_PASSWORD_BYTES} bytes or fewer when UTF-8 encoded"
        )
    salt = bcrypt.gensalt(rounds=BCRYPT_ROUNDS)
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except ValueError:
        # Malformed/corrupt stored hash — treat as "does not match"
        # rather than raising, so a bad row in the DB can't crash login.
        return False


def _create_token(subject: str, token_type: TokenType, expires_delta: timedelta) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "type": token_type.value,
        "iat": now,
        "exp": now + expires_delta,
        "jti": str(uuid.uuid4()),  # unique token id, used for revocation
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def create_access_token(user_id: uuid.UUID) -> str:
    return _create_token(
        subject=str(user_id),
        token_type=TokenType.ACCESS,
        expires_delta=timedelta(minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES),
    )


def create_refresh_token(user_id: uuid.UUID) -> str:
    return _create_token(
        subject=str(user_id),
        token_type=TokenType.REFRESH,
        expires_delta=timedelta(days=settings.JWT_REFRESH_TOKEN_EXPIRE_DAYS),
    )


def decode_token(token: str, expected_type: TokenType) -> dict:
    """
    Decode and validate a JWT. Raises InvalidTokenError (domain
    exception, not jose's raw JWTError) on any failure: expired,
    malformed, wrong signature, or wrong token type used in the
    wrong place (e.g. refresh token sent as access token).
    """
    try:
        payload = jwt.decode(
            token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
    except JWTError as exc:
        raise InvalidTokenError("Token is invalid or expired") from exc

    if payload.get("type") != expected_type.value:
        raise InvalidTokenError(f"Expected a {expected_type.value} token")

    return payload


def get_token_remaining_ttl(payload: dict) -> int:
    """
    Calculate remaining seconds until a token expires.
    Used to set the Redis blocklist TTL so revoked tokens
    self-clean once they would have expired naturally.
    """
    exp = payload.get("exp")
    if exp is None:
        return 0
    now = datetime.now(timezone.utc).timestamp()
    remaining = int(exp - now)
    return max(remaining, 0)