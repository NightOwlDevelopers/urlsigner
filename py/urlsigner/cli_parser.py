import argparse
from urlsigner.config import VERSION, DESCRIPTION

def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="urlsigner", description=DESCRIPTION)
    parser.add_argument("--version", action="version", version=VERSION)
    
    subparsers = parser.add_subparsers(dest="command", help="Subcommands")
    
    # 1. Sign subcommand
    sign_parser = subparsers.add_parser("sign", help="Sign a URL")
    sign_parser.add_argument("--url", required=True, help="URL to sign")
    sign_parser.add_argument("--secret", required=True, help="Secret HMAC key")
    sign_parser.add_argument("--expires", required=True, help="Unix timestamp expiration (int or float)")
    
    # 2. Verify subcommand
    verify_parser = subparsers.add_parser("verify", help="Verify a signed URL")
    verify_parser.add_argument("--url", required=True, help="Signed URL to verify")
    verify_parser.add_argument("--secret", required=True, help="Secret HMAC key")
    
    # 3. Add advanced/customizable options to both subcommands
    for sub in (sign_parser, verify_parser):
        sub.add_argument(
            "--algorithm",
            default="sha256",
            choices=["sha256", "sha512", "sha1"],
            help="HMAC hash algorithm (default: sha256)"
        )
        sub.add_argument(
            "--query-sort-mode",
            default="preserve",
            choices=["preserve", "alphabetical", "length"],
            help="Order in which parameters are signed (default: preserve)"
        )
        sub.add_argument(
            "--ignored-params",
            help="Comma-separated list of parameter keys to exclude from signature calculation"
        )
        sub.add_argument(
            "--safe-chars",
            default="",
            help="URL characters to leave unescaped"
        )
        sub.add_argument(
            "--allowed-paths",
            help="Comma-separated glob patterns allowed for signing/verification"
        )
        sub.add_argument(
            "--regex-paths",
            help="Comma-separated regex patterns allowed for signing/verification"
        )
        sub.add_argument(
            "--config-file",
            help="Path to JSON file containing configuration overrides"
        )
        sub.add_argument(
            "--timezone-offset",
            type=float,
            default=0.0,
            help="Timezone offset hours for expiration checks"
        )
        sub.add_argument(
            "--client-ip",
            help="Client IPv4 address to verify against allowed IP restrictions"
        )
        sub.add_argument(
            "--allowed-ips",
            help="Comma-separated list of allowed client IP addresses or CIDR blocks"
        )
        sub.add_argument(
            "--verbose",
            action="store_true",
            help="Print verbose diagnostic details on verification failure"
        )
        
    return parser
