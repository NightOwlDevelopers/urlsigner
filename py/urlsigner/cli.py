import sys
import json
import os
from urlsigner.errors import UrlSignerError, SignerExecutionError, SignatureValidationError
from urlsigner.url_signer import sign_url_with_options
from urlsigner.url_verifier import verify_url_with_options
from urlsigner.cli_parser import create_parser
from typing import List

def parse_csv_arg(val: str) -> List[str]:
    """Helper to parse a comma-separated CLI argument string."""
    if not val:
        return []
    return [item.strip() for item in val.split(",") if item.strip()]

def load_config_file(config_path: str) -> dict:
    """Load configuration overrides from a JSON file."""
    if not config_path:
        return {}
    if not os.path.exists(config_path):
        raise SignerExecutionError(f"Config file not found: {config_path}")
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        raise SignerExecutionError(f"Failed to load config file: {e}")

def main():
    parser = create_parser()
    
    # Argparse Family E discriminator check: we must parse arguments from sys.argv
    if len(sys.argv) == 1:
        parser.print_usage(sys.stderr)
        sys.exit(2)
        
    parsed_args = parser.parse_args()
    
    if not parsed_args.command:
        parser.print_usage(sys.stderr)
        sys.exit(2)
        
    try:
        # Load external JSON configuration if provided
        config_data = load_config_file(parsed_args.config_file)
        
        # Merge CLI arguments and JSON configurations
        algo = config_data.get("algorithm", parsed_args.algorithm)
        sort_mode = config_data.get("query_sort_mode", parsed_args.query_sort_mode)
        
        ignored = list(config_data.get("ignored_params", []))
        if parsed_args.ignored_params:
            ignored.extend(parse_csv_arg(parsed_args.ignored_params))
            
        safe = config_data.get("safe_chars", parsed_args.safe_chars)
        tz_offset = float(config_data.get("timezone_offset", parsed_args.timezone_offset))
        
        allowed_paths = list(config_data.get("allowed_paths", []))
        if parsed_args.allowed_paths:
            allowed_paths.extend(parse_csv_arg(parsed_args.allowed_paths))
            
        regex_paths = list(config_data.get("regex_paths", []))
        if parsed_args.regex_paths:
            regex_paths.extend(parse_csv_arg(parsed_args.regex_paths))
            
        allowed_ips = list(config_data.get("allowed_ips", []))
        if parsed_args.allowed_ips:
            allowed_ips.extend(parse_csv_arg(parsed_args.allowed_ips))
            
        client_ip = config_data.get("client_ip", parsed_args.client_ip)
            
        if parsed_args.command == "sign":
            try:
                expires_val = float(parsed_args.expires)
            except ValueError:
                raise SignerExecutionError(f"expires must be a float or integer: {parsed_args.expires!r}")
            
            signed = sign_url_with_options(
                url=parsed_args.url,
                secret=parsed_args.secret,
                expires=expires_val,
                algorithm=algo,
                query_sort_mode=sort_mode,
                ignored_params=ignored,
                safe_chars=safe,
                allowed_paths=allowed_paths,
                regex_paths=regex_paths
            )
            print(signed)
            sys.exit(0)
            
        elif parsed_args.command == "verify":
            try:
                is_valid = verify_url_with_options(
                    url=parsed_args.url,
                    secret=parsed_args.secret,
                    algorithm=algo,
                    query_sort_mode=sort_mode,
                    ignored_params=ignored,
                    safe_chars=safe,
                    allowed_paths=allowed_paths,
                    regex_paths=regex_paths,
                    timezone_offset=tz_offset,
                    allowed_ips=allowed_ips,
                    client_ip=client_ip
                )
                if is_valid:
                    print("VALID")
                    sys.exit(0)
                else:
                    if parsed_args.verbose:
                        from urlsigner.url_verifier import verify_diagnostics
                        report = verify_diagnostics(
                            url=parsed_args.url,
                            secret=parsed_args.secret,
                            algorithm=algo,
                            query_sort_mode=sort_mode,
                            ignored_params=ignored,
                            safe_chars=safe,
                            allowed_paths=allowed_paths,
                            regex_paths=regex_paths,
                            timezone_offset=tz_offset,
                            allowed_ips=allowed_ips,
                            client_ip=client_ip
                        )
                        sys.stderr.write("Verification Diagnostics:\n" + json.dumps(report, indent=2) + "\n")
                    print("INVALID")
                    sys.exit(1)
            except SignatureValidationError as e:
                if parsed_args.verbose:
                    from urlsigner.url_verifier import verify_diagnostics
                    report = verify_diagnostics(
                        url=parsed_args.url,
                        secret=parsed_args.secret,
                        algorithm=algo,
                        query_sort_mode=sort_mode,
                        ignored_params=ignored,
                        safe_chars=safe,
                        allowed_paths=allowed_paths,
                        regex_paths=regex_paths,
                        timezone_offset=tz_offset,
                        allowed_ips=allowed_ips,
                        client_ip=client_ip
                    )
                    sys.stderr.write("Verification Diagnostics:\n" + json.dumps(report, indent=2) + "\n")
                else:
                    sys.stderr.write(f"Verification failure: {e}\n")
                print("INVALID")
                sys.exit(1)
                
    except UrlSignerError as e:
        sys.stderr.write(f"urlsigner: error: {e}\n")
        sys.exit(1)
    except Exception as e:
        sys.stderr.write(f"urlsigner: error: {e}\n")
        sys.exit(1)

if __name__ == "__main__":
    main()
