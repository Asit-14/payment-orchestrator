"""
Custom exception hierarchy.

Services raise these instead of generic Exception or HTTPException
directly — keeps business logic decoupled from HTTP concerns. The
FastAPI exception handlers (core/exception_handlers.py) translate
these into proper HTTP responses with correct status codes.
"""


class AppError(Exception):
    """Base class for all application-raised errors."""

    status_code: int = 500
    error_code: str = "internal_error"

    def __init__(self, message: str | None = None):
        self.message = message or self.__class__.__doc__ or "An error occurred"
        super().__init__(self.message)


# ---- Auth errors ----

class InvalidCredentialsError(AppError):
    """Email or password is incorrect."""

    status_code = 401
    error_code = "invalid_credentials"


class UserAlreadyExistsError(AppError):
    """A user with this email is already registered."""

    status_code = 409
    error_code = "user_already_exists"


class UserNotFoundError(AppError):
    """No user found with the given identifier."""

    status_code = 404
    error_code = "user_not_found"


class InvalidTokenError(AppError):
    """JWT token is invalid, malformed, or expired."""

    status_code = 401
    error_code = "invalid_token"


class InactiveUserError(AppError):
    """User account has been deactivated."""

    status_code = 403
    error_code = "inactive_user"


# ---- Wallet errors ----

class WalletNotFoundError(AppError):
    """No wallet found for this user."""

    status_code = 404
    error_code = "wallet_not_found"


class InsufficientBalanceError(AppError):
    """Wallet balance is insufficient for this operation."""

    status_code = 422
    error_code = "insufficient_balance"


class WalletAlreadyExistsError(AppError):
    """Wallet already exists for this user."""

    status_code = 409
    error_code = "wallet_already_exists"


# ---- Payment / concurrency errors ----

class SameAccountTransferError(AppError):
    """Cannot transfer money to the same account."""

    status_code = 422
    error_code = "same_account_transfer"


class InvalidAmountError(AppError):
    """Transfer amount must be a positive value."""

    status_code = 422
    error_code = "invalid_amount"


class LockAcquisitionError(AppError):
    """Could not acquire a lock on this resource — try again shortly."""

    status_code = 409
    error_code = "lock_acquisition_failed"


class DuplicateRequestInProgressError(AppError):
    """A request with this idempotency key is already being processed."""

    status_code = 409
    error_code = "duplicate_request_in_progress"


class TransactionNotFoundError(AppError):
    """No transaction found with the given identifier."""

    status_code = 404
    error_code = "transaction_not_found"


class LedgerImbalanceError(AppError):
    """Internal bug: ledger debit and credit totals do not match."""

    status_code = 500
    error_code = "ledger_imbalance"


# ---- Refund errors ----

class TransactionNotRefundableError(AppError):
    """Only successful transactions can be refunded, and only once."""

    status_code = 422
    error_code = "transaction_not_refundable"


class NotTransactionPartyError(AppError):
    """Only the original sender can request a refund for this transaction."""

    status_code = 403
    error_code = "not_transaction_party"


# ---- Rate limiting ----

class RateLimitExceededError(AppError):
    """Too many requests — slow down and try again shortly."""

    status_code = 429
    error_code = "rate_limit_exceeded"