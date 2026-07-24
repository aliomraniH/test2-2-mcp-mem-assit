"""Public exceptions for the relay_ledger package."""


class LedgerError(Exception):
    """Base class for all relay_ledger errors."""


class AuthenticationError(LedgerError):
    """Raised when headers, timestamp skew, or signature verification fail."""


class ValidationError(LedgerError):
    """Raised when the request body or event schema is invalid."""


class IdempotencyConflict(LedgerError):
    """Raised when an event identity is reused with different semantic content."""
