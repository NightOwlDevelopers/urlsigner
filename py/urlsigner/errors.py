class UrlSignerError(Exception):
    """Base exception for all URL Signer errors."""
    def __init__(self, message: str, details: dict = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        return self.message

class SignerExecutionError(UrlSignerError):
    """Raised when URL signing or CLI parsing execution fails."""
    pass

class SignatureValidationError(UrlSignerError):
    """Base validation error for URL verification failures."""
    pass

class SignatureMissingError(SignatureValidationError):
    """Raised when signature query parameter is missing."""
    pass

class ExpiredURLError(SignatureValidationError):
    """Raised when the URL's expiration timestamp has passed."""
    pass

class SignatureMismatchError(SignatureValidationError):
    """Raised when the provided signature does not match the expected signature."""
    pass

class ConfigurationError(UrlSignerError):
    """Raised when invalid options or configs are provided."""
    pass
