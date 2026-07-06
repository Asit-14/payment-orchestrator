import logging
import uuid
from decimal import Decimal
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.exceptions import (InactiveUserError,InvalidCredentialsError,InvalidTokenError,UserAlreadyExistsError,UserNotFoundError)
from app.core.security import (TokenType,create_access_token,create_refresh_token,decode_token,get_token_remaining_ttl,hash_password,verify_password)
from app.models.user_model import User
from app.repositories.user_repo import UserRepository
from app.schema.user_auth import TokenResponse

logger = logging.getLogger("app.services.auth")


class AuthService:
    def __init__(self, session: AsyncSession| None = None):
        self.session = session
        self.user_repo = UserRepository(session)

    async def register(
        self, *, name: str, email: str, password: str) -> tuple[User, TokenResponse]:
        # Check for existing user first
        existing = await self.user_repo.get_by_email(email)
        if existing is not None:
            logger.warning("register_duplicate_email | email=%s", email)
            raise UserAlreadyExistsError(f"User with email '{email}' already exists")

        # Create user + wallet in one atomic transaction
        user = await self.user_repo.create(
            name=name, email=email, password_hash=hash_password(password))
        await self.wallet_repo.create(user_id=user.id, initial_balance=Decimal("0"))

        try:
            await self.session.commit()
        except IntegrityError as exc:
            # Race condition: another request registered the same email
            # between our SELECT and this COMMIT.
            await self.session.rollback()
            logger.warning("register_race_condition | email=%s | error=%s",email,str(exc))
            raise UserAlreadyExistsError(f"User with email '{email}' already exists") from exc

        await self.session.refresh(user)
        tokens = self._issue_tokens(user.id)

        logger.info("user_registered | user_id=%s | email=%s", user.id, email)
        return user, tokens


    #  Login
    async def login(
        self, *, email: str, password: str) -> tuple[User, TokenResponse]:
        user = await self.user_repo.get_by_email(email)
        if user is None or not verify_password(password, user.password_hash):
            # Same error for "no user" and "wrong password"
            logger.warning("login_failed | email=%s", email)
            raise InvalidCredentialsError("Incorrect email or password")
        if not user.is_active:
            logger.warning("login_inactive | email=%s", email)
            raise InactiveUserError("This account has been deactivated")

        tokens = self._issue_tokens(user.id)
        logger.info("user_logged_in | user_id=%s", user.id)
        return user, tokens


    #  Refresh
    async def refresh_access_token(self, refresh_token: str) -> TokenResponse:
        payload = decode_token(refresh_token, expected_type=TokenType.REFRESH)

        # Check if token has been revoked
        if self.token_blocklist is not None:
            jti = payload.get("jti")
            if jti and await self.token_blocklist.is_revoked(jti):
                raise InvalidTokenError("Token has been revoked")

        try:
            user_id = uuid.UUID(payload["sub"])
        except (KeyError, ValueError) as exc:
            logger.warning("refresh_malformed_token")
            raise InvalidTokenError("Token payload is malformed") from exc

        user = await self.user_repo.get_by_id(user_id)
        if user is None:
            logger.warning("refresh_user_not_found | user_id=%s", user_id)
            raise UserNotFoundError("User associated with this token no longer exists")
        if not user.is_active:
            logger.warning("refresh_inactive | user_id=%s", user_id)
            raise InactiveUserError("This account has been deactivated")

        logger.info("token_refreshed | user_id=%s", user_id)
        return self._issue_tokens(user.id)


    #  Logout
    async def logout(self, refresh_token: str) -> None:

        if self.token_blocklist is None:
            raise RuntimeError("logout() requires token_blocklist")
        payload = decode_token(refresh_token, expected_type=TokenType.REFRESH)
        jti = payload.get("jti")
        if not jti:
            raise InvalidTokenError("Token has no jti claim")
        ttl = get_token_remaining_ttl(payload)
        if ttl > 0:
            await self.token_blocklist.revoke(jti, ttl_seconds=ttl)

        logger.info("user_logged_out | jti=%s", jti)

    #  Helpers
    @staticmethod
    def _issue_tokens(user_id: uuid.UUID) -> TokenResponse:
        return TokenResponse(
            access_token=create_access_token(user_id),
            refresh_token=create_refresh_token(user_id),
        )