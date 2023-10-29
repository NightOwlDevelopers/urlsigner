import time
from datetime import datetime, timezone

def get_current_time(offset_hours: float = 0.0) -> float:
    """Get current unix timestamp adjusted by timezone offset in hours."""
    t = time.time()
    if offset_hours:
        t += offset_hours * 3600.0
    return t

def parse_expires_timestamp(expires_val: str) -> float:
    """Parse expires string which can be a float, int, or ISO 8601 format."""
    try:
        return float(expires_val)
    except ValueError:
        pass
    
    # Try parsing ISO 8601 strings
    for fmt in (
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S"
    ):
        try:
            dt = datetime.strptime(expires_val, fmt)
            # Interpret without timezone as UTC
            return dt.replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
            
    raise ValueError(f"Invalid timestamp value or format: {expires_val}")
