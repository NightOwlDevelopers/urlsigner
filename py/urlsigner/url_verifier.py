import hmac
from urllib.parse import urlparse
from urlsigner.errors import (
    SignerExecutionError,
    SignatureValidationError,
    SignatureMissingError,
    ExpiredURLError,
    SignatureMismatchError
)
from urlsigner.sig_builder import generate_signature
from urlsigner.url_encoder import custom_urlencode
from urlsigner.query_parser import parse_query, filter_and_sort_params
from urlsigner.time_helper import get_current_time, parse_expires_timestamp
from urlsigner.path_matcher import PathMatcher, CIDRMatcher
from typing import List

def verify_url(url: str, secret: str, current_time: float = None) -> bool:
    """Wrapper to support legacy simple verification call."""
    try:
        return verify_url_with_options(url, secret, current_time=current_time)
    except SignatureValidationError:
        return False

def verify_url_with_options(
    url: str,
    secret: str,
    current_time: float = None,
    algorithm: str = "sha256",
    query_sort_mode: str = "preserve",
    ignored_params: List[str] = None,
    safe_chars: str = "",
    allowed_paths: List[str] = None,
    regex_paths: List[str] = None,
    timezone_offset: float = 0.0,
    allowed_ips: List[str] = None,
    client_ip: str = None
) -> bool:
    """Verify a signed URL against HMAC signature, expiration, paths, and IP constraints."""
    if current_time is None:
        current_time = get_current_time(offset_hours=timezone_offset)
        
    parsed = urlparse(url)
    
    # 1. Validate IP constraints if configured
    if allowed_ips:
        if not client_ip:
            raise SignerExecutionError("Client IP must be provided when IP constraints are configured")
        cidr_matcher = CIDRMatcher(allowed_ips)
        if not cidr_matcher.matches(client_ip):
            raise SignatureValidationError(f"Client IP {client_ip} is not authorized")

    # 2. Validate path rules if configured
    if allowed_paths or regex_paths:
        matcher = PathMatcher(allowed_patterns=allowed_paths, regex_patterns=regex_paths)
        if not matcher.is_allowed(parsed.path):
            raise SignerExecutionError(f"URL path {parsed.path!r} is not allowed by path matching rules")

    # 3. Replaces custom parse_qsl logic with query_parser's parse_query (Family G empty-segment filtering)
    params = parse_query(parsed.query, keep_blank=True)
    
    signature = None
    expires_str = None
    other_params = []
    
    for k, v in params:
        if k == 'signature':
            signature = v
        elif k == 'expires':
            expires_str = v
            other_params.append((k, v))
        else:
            other_params.append((k, v))
            
    if not signature:
        raise SignerExecutionError("Missing signature parameter")
    if not expires_str:
        raise SignerExecutionError("Missing expires parameter")
        
    try:
        expires = parse_expires_timestamp(expires_str)
    except ValueError as e:
        raise SignerExecutionError(f"Invalid expires value: {expires_str}") from e
        
    # 4. Filter and sort canonical parameters (ignoring signature parameter)
    prepared_params = filter_and_sort_params(other_params, ignored_params=ignored_params, sort_mode=query_sort_mode)
    
    raw_query = custom_urlencode(prepared_params, safe_chars=safe_chars)
    expected_sig = generate_signature(raw_query, secret, algorithm=algorithm)
    
    sig_match = hmac.compare_digest(signature, expected_sig)
    if not sig_match:
        raise SignatureMismatchError("HMAC signature mismatch")
        
    is_valid_time = current_time <= expires
    if not is_valid_time:
        raise ExpiredURLError(f"URL has expired: current_time={current_time}, expires={expires}")
        
    return True

def verify_diagnostics(
    url: str,
    secret: str,
    current_time: float = None,
    algorithm: str = "sha256",
    query_sort_mode: str = "preserve",
    ignored_params: List[str] = None,
    safe_chars: str = "",
    allowed_paths: List[str] = None,
    regex_paths: List[str] = None,
    timezone_offset: float = 0.0,
    allowed_ips: List[str] = None,
    client_ip: str = None
) -> dict:
    """Run verification and return a detailed diagnostic report instead of raising exceptions."""
    report = {
        "is_valid": False,
        "checks": {
            "ip_check": {"passed": True, "message": "No IP constraints configured"},
            "path_check": {"passed": True, "message": "No path constraints configured"},
            "params_present": {"passed": True, "message": "Required query parameters present"},
            "signature_match": {"passed": False, "message": "Not evaluated"},
            "time_check": {"passed": False, "message": "Not evaluated"}
        },
        "details": {}
    }
    
    if current_time is None:
        current_time = get_current_time(offset_hours=timezone_offset)
        
    parsed = urlparse(url)
    
    # 1. IP checks
    if allowed_ips:
        if not client_ip:
            report["checks"]["ip_check"] = {"passed": False, "message": "Missing client IP for validation"}
            return report
        cidr_matcher = CIDRMatcher(allowed_ips)
        if not cidr_matcher.matches(client_ip):
            report["checks"]["ip_check"] = {"passed": False, "message": f"Client IP {client_ip} not authorized"}
            return report
        report["checks"]["ip_check"] = {"passed": True, "message": f"Client IP {client_ip} authorized"}
        
    # 2. Path checks
    if allowed_paths or regex_paths:
        matcher = PathMatcher(allowed_patterns=allowed_paths, regex_patterns=regex_paths)
        if not matcher.is_allowed(parsed.path):
            report["checks"]["path_check"] = {"passed": False, "message": f"Path {parsed.path} not allowed"}
            return report
        report["checks"]["path_check"] = {"passed": True, "message": f"Path {parsed.path} allowed"}
        
    # 3. Parameters presence
    params = parse_query(parsed.query, keep_blank=True)
    signature = None
    expires_str = None
    other_params = []
    
    for k, v in params:
        if k == 'signature':
            signature = v
        elif k == 'expires':
            expires_str = v
            other_params.append((k, v))
        else:
            other_params.append((k, v))
            
    if not signature:
        report["checks"]["params_present"] = {"passed": False, "message": "Missing signature parameter"}
        return report
    if not expires_str:
        report["checks"]["params_present"] = {"passed": False, "message": "Missing expires parameter"}
        return report
        
    # 4. Signature Match
    try:
        expires = parse_expires_timestamp(expires_str)
    except ValueError:
        report["checks"]["params_present"] = {"passed": False, "message": f"Invalid expires format: {expires_str}"}
        return report
        
    prepared_params = filter_and_sort_params(other_params, ignored_params=ignored_params, sort_mode=query_sort_mode)
    raw_query = custom_urlencode(prepared_params, safe_chars=safe_chars)
    expected_sig = generate_signature(raw_query, secret, algorithm=algorithm)
    
    sig_match = hmac.compare_digest(signature, expected_sig)
    report["details"]["provided_signature"] = signature
    report["details"]["expected_signature"] = expected_sig
    
    if not sig_match:
        report["checks"]["signature_match"] = {"passed": False, "message": "HMAC signature mismatch"}
        return report
    report["checks"]["signature_match"] = {"passed": True, "message": "HMAC signature match"}
    
    # 5. Time check
    is_valid_time = current_time <= expires
    report["details"]["current_time"] = current_time
    report["details"]["expires_time"] = expires
    
    if not is_valid_time:
        report["checks"]["time_check"] = {"passed": False, "message": f"URL has expired: current_time={current_time}, expires={expires}"}
        return report
    report["checks"]["time_check"] = {"passed": True, "message": "URL is within expiration limits"}
    
    report["is_valid"] = True
    return report
