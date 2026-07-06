from __future__ import annotations
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.infra.redis.token_blocklist import TokenBlocklist
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    UserResponse,
)
from app.schemas.response import success_response
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post(
    "/register",
    summary="Register a new user and create their wallet",
)
async def register(
    payload: RegisterRequest,
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    user, tokens = await service.register(
        name=payload.name, email=payload.email, password=payload.password
    )
    return success_response(
        data={
            "user": UserResponse.model_validate(user).model_dump(mode="json"),
            "tokens": tokens.model_dump(mode="json"),
        },
        message="User registered successfully",
    )


@router.post(
    "/login",
    summary="Authenticate and receive access + refresh tokens",
)
async def login(
    payload: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    service = AuthService(db)
    _, tokens = await service.login(
        email=payload.email, password=payload.password
    )
    return success_response(
        data=tokens.model_dump(mode="json"),
        message="Login successful",
    )


@router.post(
    "/refresh",
    summary="Exchange a valid refresh token for a new token pair",
)
async def refresh(
    payload: RefreshRequest,
    db: AsyncSession = Depends(get_db),
):
    redis_client = await get_redis()
    service = AuthService(db, token_blocklist=TokenBlocklist(redis_client))
    tokens = await service.refresh_access_token(payload.refresh_token)
    return success_response(
        data=tokens.model_dump(mode="json"),
        message="Token refreshed successfully",
    )


@router.post(
    "/logout",
    summary="Revoke the provided refresh token (user logout)",
)
async def logout(
    payload: LogoutRequest,
    db: AsyncSession = Depends(get_db),
):
    redis_client = await get_redis()
    service = AuthService(db, token_blocklist=TokenBlocklist(redis_client))
    await service.logout(payload.refresh_token)
    return success_response(
        message="Logged out successfully",
    )