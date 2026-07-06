"""
Centralized exception handlers.

Every exception that escapes an endpoint is caught here and wrapped in the
standard { header, response } envelope so the client never sees a raw
traceback or inconsistent shape.
"""
import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError, OperationalError

from app.core.exceptions import AppError
from app.schemas.response import error_response

logger = logging.getLogger("app.errors")


def register_exception_handlers(app: FastAPI) -> None:
    # ---- Application errors (AppError subclasses) ----
    @app.exception_handler(AppError)
    async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        logger.warning(
            "app_error | %s | %s | path=%s",
            exc.error_code,
            exc.message,
            request.url.path,
        )
        return error_response(code=exc.status_code, message=exc.message)

    # ---- Pydantic / FastAPI validation errors → 400 ----
    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # Build a user-friendly summary from the validation errors
        messages: list[str] = []
        for err in exc.errors():
            field = " → ".join(str(loc) for loc in err.get("loc", []) if loc != "body")
            msg = err.get("msg", "Invalid value")
            messages.append(f"{field}: {msg}" if field else msg)

        detail = "; ".join(messages) if messages else "Request validation failed"

        logger.warning(
            "validation_error | path=%s | detail=%s",
            request.url.path,
            detail,
        )
        return error_response(code=400, message=detail)

    # ---- FastAPI built-in HTTPException (e.g. OAuth2 auto_error) ----
    @app.exception_handler(HTTPException)
    async def http_exception_handler(
        request: Request, exc: HTTPException
    ) -> JSONResponse:
        # Map to the closest allowed code: 400 for 4xx, 500 for 5xx
        if 400 <= exc.status_code < 500:
            code = 400
        else:
            code = 500

        message = exc.detail if isinstance(exc.detail, str) else "Request failed"
        logger.warning(
            "http_exception | status=%s | path=%s | detail=%s",
            exc.status_code,
            request.url.path,
            message,
        )
        return error_response(code=code, message=message)

    # ---- SQLAlchemy IntegrityError (duplicate key, FK violation) → 400 ----
    @app.exception_handler(IntegrityError)
    async def integrity_error_handler(
        request: Request, exc: IntegrityError
    ) -> JSONResponse:
        logger.error(
            "db_integrity_error | path=%s",
            request.url.path,
            exc_info=exc,
        )
        return error_response(
            code=400,
            message="The request conflicts with existing data.",
        )

    # ---- SQLAlchemy OperationalError (connection lost, timeout) → 500 ----
    @app.exception_handler(OperationalError)
    async def operational_error_handler(
        request: Request, exc: OperationalError
    ) -> JSONResponse:
        logger.error(
            "db_operational_error | path=%s",
            request.url.path,
            exc_info=exc,
        )
        return error_response(
            code=500,
            message="A database error occurred. Please try again later.",
        )

    # ---- Catch-all for anything unexpected → 500 ----
    @app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.exception(
            "unhandled_exception | path=%s | type=%s",
            request.url.path,
            type(exc).__name__,
        )
        return error_response(
            code=500,
            message="An unexpected error occurred. Please try again later.",
        )