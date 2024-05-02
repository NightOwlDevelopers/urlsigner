from urllib.parse import unquote
from typing import Dict, List, Tuple

def parse_query(query_string: str, keep_blank: bool = True) -> List[Tuple[str, str]]:
    """Parse query parameters preserving order and filtering out empty segments.
    Replicates urllib.parse.parse_qsl(query_string, keep_blank_values=True).
    Empty segments (produced by &&, leading &, trailing &) are dropped.
    """
    if not query_string:
        return []
        
    pairs = []
    # Split by ampersand
    for segment in query_string.split("&"):
        if not segment:
            # Skip empty segments (Family G discriminator behavior)
            continue
            
        if "=" in segment:
            k, v = segment.split("=", 1)
            k_dec = unquote(k.replace("+", " "))
            v_dec = unquote(v.replace("+", " "))
            pairs.append((k_dec, v_dec))
        elif keep_blank:
            k_dec = unquote(segment.replace("+", " "))
            pairs.append((k_dec, ""))
            
    return pairs

def filter_and_sort_params(
    params: List[Tuple[str, str]],
    ignored_params: List[str] = None,
    sort_mode: str = "preserve"
) -> List[Tuple[str, str]]:
    """Filter out ignored parameters and sort them according to sort_mode."""
    ignored = set(ignored_params or [])
    filtered = [(k, v) for k, v in params if k not in ignored]
    
    if sort_mode == "alphabetical":
        return sorted(filtered, key=lambda x: x[0])
    elif sort_mode == "length":
        return sorted(filtered, key=lambda x: len(x[0]))
    return filtered

def parse_query_to_dict(query_string: str) -> Dict[str, List[str]]:
    """Parse query parameters into a dictionary mapping keys to lists of values."""
    if not query_string:
        return {}
    
    result = {}
    for k, v in parse_query(query_string, keep_blank=True):
        if k not in result:
            result[k] = []
        result[k].append(v)
    return result

def validate_duplicate_parameters(params: List[Tuple[str, str]], max_allowed_duplicates: int = 5) -> bool:
    """Validate that query parameters do not exceed threshold duplicate counts."""
    counts = {}
    for k, _ in params:
        counts[k] = counts.get(k, 0) + 1
        if counts[k] > max_allowed_duplicates:
            return False
    return True

