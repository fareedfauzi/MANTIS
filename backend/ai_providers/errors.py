"""Unified exception hierarchy for MANTIS AI providers."""


class AIError(Exception):
    """Base exception for AI provider subsystem."""

    error_code: str = "ai_error"

    def __init__(self, message: str, *, error_code: str = "", status_code: int = 0, retry_after: float = 0.0):
        super().__init__(message)
        if error_code:
            self.error_code = error_code
        self.status_code = int(status_code or 0)
        self.retry_after = float(retry_after or 0.0)


class AIUnavailable(AIError):
    """Raised when AI is disabled, unconfigured, or unsupported in the current environment."""

    error_code = "ai_unavailable"


class AIProviderError(AIError):
    """Raised when an AI provider call fails or returns unusable output."""

    error_code = "provider_error"


class AIAuthError(AIProviderError):
    """Raised on authentication / authorization failure (HTTP 401/403 or invalid/expired OAuth)."""

    error_code = "auth_error"


class AIConnectionError(AIProviderError):
    """Raised when the provider endpoint cannot be reached (DNS, refused, TLS, network)."""

    error_code = "connection_error"


class AIRateLimitError(AIProviderError):
    """Raised on provider rate limit / quota exhaustion (HTTP 429)."""

    error_code = "rate_limit"


class AITimeoutError(TimeoutError, AIProviderError):
    """Raised when a provider request exceeds the configured timeout.

    Inherits from built-in TimeoutError for full backwards compatibility with callers
    catching TimeoutError.
    """

    error_code = "timeout"

    def __init__(self, message: str, *, status_code: int = 0):
        TimeoutError.__init__(self, message)
        self.status_code = int(status_code or 0)
        self.retry_after = 0.0


class AICancelledError(AIProviderError):
    """Raised when an in-flight inference request is cancelled."""

    error_code = "cancelled"


class AISecurityError(AIProviderError):
    """Raised when a request violates deployment security policy (SSRF, RBAC, TLS, path safety)."""

    error_code = "security_error"
