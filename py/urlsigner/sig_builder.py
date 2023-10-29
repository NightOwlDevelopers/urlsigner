import hmac
import hashlib
from urlsigner.errors import ConfigurationError

SUPPORTED_ALGORITHMS = frozenset({"sha256", "sha512", "sha1"})

def get_hash_algorithm(algo_name: str):
    """Retrieve hash constructor by name."""
    algo_name = algo_name.lower().strip()
    if algo_name == "sha256":
        return hashlib.sha256
    elif algo_name == "sha512":
        return hashlib.sha512
    elif algo_name == "sha1":
        return hashlib.sha1
    else:
        raise ConfigurationError(f"Unsupported algorithm: {algo_name}")

def generate_signature(query_string: str, secret: str, algorithm: str = "sha256") -> str:
    """Generate signature using HMAC and the specified hash algorithm."""
    hash_func = get_hash_algorithm(algorithm)
    key = secret.encode('utf-8')
    msg = query_string.encode('utf-8')
    sig = hmac.new(key, msg, hash_func).hexdigest()
    return sig

def verify_signature(query_string: str, secret: str, provided_sig: str, algorithm: str = "sha256") -> bool:
    """Constant-time comparison of a provided signature against the expected value."""
    expected = generate_signature(query_string, secret, algorithm=algorithm)
    return hmac.compare_digest(provided_sig, expected)

def signature_length(algorithm: str = "sha256") -> int:
    """Return the hex-digest length for the given algorithm (number of hex characters)."""
    hash_func = get_hash_algorithm(algorithm)
    return hash_func(b"").digest_size * 2

def is_supported_algorithm(algo_name: str) -> bool:
    """Return True if the algorithm name is one of the supported HMAC hash algorithms."""
    return algo_name.lower().strip() in SUPPORTED_ALGORITHMS
