# HMAC signing flow

1. Parse query string preserving parameter order (when `preserve` sort mode).
2. Append `expires` and compute HMAC over the canonical query string.
3. Re-encode with `%20` for spaces (not `+`).

Verification recomputes the digest and compares in constant time.
