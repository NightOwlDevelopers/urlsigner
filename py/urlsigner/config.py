import json
import os
from typing import Dict, Any, List
from urlsigner.errors import ConfigurationError

VERSION = "urlsigner 1.3.0"
DESCRIPTION = "URL HMAC Signer and Validator CLI"

class SignerConfig:
    def __init__(
        self,
        algorithm: str = "sha256",
        query_sort_mode: str = "preserve",
        ignored_params: List[str] = None,
        safe_chars: str = "",
        timezone_offset: float = 0.0
    ):
        self.algorithm = algorithm
        self.query_sort_mode = query_sort_mode
        self.ignored_params = ignored_params or []
        self.safe_chars = safe_chars
        self.timezone_offset = timezone_offset
        self.validate()

    def validate(self) -> None:
        """Validate configuration settings."""
        if not isinstance(self.algorithm, str) or self.algorithm.lower() not in ("sha256", "sha512", "sha1"):
            raise ConfigurationError(f"Unsupported signature algorithm: {self.algorithm}")
        if not isinstance(self.query_sort_mode, str) or self.query_sort_mode not in ("preserve", "alphabetical", "length"):
            raise ConfigurationError(f"Unsupported query sort mode: {self.query_sort_mode}")
        if not isinstance(self.ignored_params, list):
            raise ConfigurationError("ignored_params must be a list of strings")
        if not isinstance(self.safe_chars, str):
            raise ConfigurationError("safe_chars must be a string")
        if not isinstance(self.timezone_offset, (int, float)) or self.timezone_offset < -12.0 or self.timezone_offset > 14.0:
            raise ConfigurationError(f"Invalid timezone offset: {self.timezone_offset}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "query_sort_mode": self.query_sort_mode,
            "ignored_params": self.ignored_params,
            "safe_chars": self.safe_chars,
            "timezone_offset": self.timezone_offset
        }

    @classmethod
    def from_json(cls, json_str: str) -> 'SignerConfig':
        try:
            data = json.loads(json_str)
            return cls(
                algorithm=data.get("algorithm", "sha256"),
                query_sort_mode=data.get("query_sort_mode", "preserve"),
                ignored_params=data.get("ignored_params", []),
                safe_chars=data.get("safe_chars", ""),
                timezone_offset=float(data.get("timezone_offset", 0.0))
            )
        except Exception as e:
            raise ConfigurationError(f"Failed to parse config from JSON: {e}")

    @classmethod
    def from_env(cls) -> 'SignerConfig':
        """Load configuration from environment variables."""
        algorithm = os.getenv("URLSIGNER_ALGORITHM", "sha256")
        query_sort_mode = os.getenv("URLSIGNER_SORT_MODE", "preserve")
        ignored = os.getenv("URLSIGNER_IGNORED_PARAMS", "")
        ignored_list = [p.strip() for p in ignored.split(",") if p.strip()] if ignored else []
        safe_chars = os.getenv("URLSIGNER_SAFE_CHARS", "")
        try:
            tz_offset = float(os.getenv("URLSIGNER_TIMEZONE_OFFSET", "0.0"))
        except ValueError:
            tz_offset = 0.0
            
        return cls(
            algorithm=algorithm,
            query_sort_mode=query_sort_mode,
            ignored_params=ignored_list,
            safe_chars=safe_chars,
            timezone_offset=tz_offset
        )
