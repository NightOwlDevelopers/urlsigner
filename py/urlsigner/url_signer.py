from urllib.parse import urlparse, urlunparse
from urlsigner.errors import SignerExecutionError
from urlsigner.sig_builder import generate_signature
from urlsigner.url_encoder import custom_urlencode
from urlsigner.query_parser import parse_query, filter_and_sort_params
from urlsigner.path_matcher import PathMatcher
from typing import List

def sign_url(url: str, secret: str, expires: float) -> str:
    """Wrapper to support legacy simple signature call."""
    return sign_url_with_options(url, secret, expires)

def sign_url_with_options(
    url: str,
    secret: str,
    expires: float,
    algorithm: str = "sha256",
    query_sort_mode: str = "preserve",
    ignored_params: List[str] = None,
    safe_chars: str = "",
    allowed_paths: List[str] = None,
    regex_paths: List[str] = None
) -> str:
    """Sign URL query parameters with HMAC using customizable settings."""
    try:
        expires_int = int(expires)
    except Exception as e:
        raise SignerExecutionError(f"Invalid expires timestamp: {e}")
        
    parsed = urlparse(url)
    
    # Validate path matching rules if patterns are defined
    if allowed_paths or regex_paths:
        matcher = PathMatcher(allowed_patterns=allowed_paths, regex_patterns=regex_paths)
        if not matcher.is_allowed(parsed.path):
            raise SignerExecutionError(f"URL path {parsed.path!r} is not allowed by path matching rules")

    # Replaces custom parse_qsl logic with query_parser's parse_query (Family G empty-segment filtering)
    params = parse_query(parsed.query, keep_blank=True)
    
    # Remove existing signature or expires parameters
    params = [(k, v) for k, v in params if k != 'signature' and k != 'expires']
    
    # Append expires parameter
    params.append(('expires', str(expires_int)))\
    
    # Filter and sort
    prepared_params = filter_and_sort_params(params, ignored_params=ignored_params, sort_mode=query_sort_mode)
    
    # Generate canonical query string
    raw_query = custom_urlencode(prepared_params, safe_chars=safe_chars)
    
    # Generate signature
    sig = generate_signature(raw_query, secret, algorithm=algorithm)
    
    # Add signature parameter to final query params
    params.append(('signature', sig))
    
    # Encode and reconstruct URL
    final_query = custom_urlencode(params, safe_chars=safe_chars)
    new_parts = list(parsed)
    new_parts[4] = final_query
    return urlunparse(new_parts)
