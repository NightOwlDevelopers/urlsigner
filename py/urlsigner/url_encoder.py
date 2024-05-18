from urllib.parse import quote, unquote
from typing import List, Tuple

def custom_urlencode(pairs: List[Tuple[str, str]], safe_chars: str = "") -> str:
    """Encode key-value pairs using percent encoding.
    Spaces must be encoded to %20 instead of + (as per pytest specifications).
    """
    parts = []
    for k, v in pairs:
        # Convert values to strings first
        k_str = str(k)
        v_str = str(v)
        
        # urllib.parse.quote with safe parameter preserves the safe characters
        k_quoted = quote(k_str, safe=safe_chars)
        v_quoted = quote(v_str, safe=safe_chars)
        
        # Python quote default encodes space to %20, which matches the test requirements.
        parts.append(f"{k_quoted}={v_quoted}")
    return "&".join(parts)

def custom_urldecode(query_string: str) -> List[Tuple[str, str]]:
    """Decode raw query string back to key-value pairs."""
    if not query_string:
        return []
    
    pairs = []
    # Split query by ampersands
    for item in query_string.split("&"):
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            pairs.append((unquote(k), unquote(v)))
        else:
            pairs.append((unquote(item), ""))
    return pairs
