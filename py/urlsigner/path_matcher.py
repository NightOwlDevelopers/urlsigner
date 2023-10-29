import fnmatch
import re
from typing import List
from urlsigner.errors import ConfigurationError

class PathMatcher:
    def __init__(self, allowed_patterns: List[str] = None, regex_patterns: List[str] = None):
        self.allowed_patterns = allowed_patterns or ["*"]
        self.regex_patterns = []
        
        if regex_patterns:
            for pat in regex_patterns:
                try:
                    self.regex_patterns.append(re.compile(pat))
                except re.error as e:
                    raise ConfigurationError(f"Invalid path matcher regex pattern {pat!r}: {e}")

    def is_allowed(self, path: str) -> bool:
        """Check if path matches any allowed patterns or regexes."""
        if not path:
            return False
            
        # 1. Check glob patterns
        for pattern in self.allowed_patterns:
            if fnmatch.fnmatchcase(path, pattern):
                return True
                
        # 2. Check regex patterns
        for rx in self.regex_patterns:
            if rx.match(path):
                return True
                
        return False

def ip_to_int(ip: str) -> int:
    """Convert an IPv4 string to a 32-bit integer."""
    parts = ip.split(".")
    if len(parts) != 4:
        raise ValueError("Invalid IPv4 address format")
    val = 0
    for p in parts:
        part_val = int(p)
        if part_val < 0 or part_val > 255:
            raise ValueError("IP octet out of range")
        val = (val << 8) + part_val
    return val

class CIDRMatcher:
    def __init__(self, cidrs: List[str]):
        self.rules = []
        for cidr in cidrs:
            if not cidr:
                continue
            if "/" in cidr:
                ip, mask_str = cidr.split("/", 1)
                try:
                    mask = int(mask_str)
                except ValueError as e:
                    raise ConfigurationError(f"Invalid CIDR mask: {mask_str}") from e
                if mask < 0 or mask > 32:
                    raise ConfigurationError("CIDR mask out of range")
            else:
                ip = cidr
                mask = 32
            
            try:
                ip_val = ip_to_int(ip)
            except ValueError as e:
                raise ConfigurationError(f"Invalid CIDR IP: {ip}") from e
                
            subnet_mask = (0xFFFFFFFF << (32 - mask)) & 0xFFFFFFFF
            network = ip_val & subnet_mask
            self.rules.append((network, subnet_mask))

    def matches(self, client_ip: str) -> bool:
        """Check if client IP matches any CIDR rule."""
        try:
            ip_val = ip_to_int(client_ip)
        except ValueError:
            return False
            
        for network, subnet_mask in self.rules:
            if (ip_val & subnet_mask) == network:
                return True
        return False

