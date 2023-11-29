# urlsigner

Generate and verify HMAC-signed URLs with query parameters and expiration timestamps.

## Layout

Implementation package: `py/urlsigner/`. Integration notes: `reference/`. Example URLs:
`fixtures/`.

## Install

```bash
pip install .
```

## CLI

```bash
urlsigner sign --url 'https://cdn.example.com/a?x=1' --secret KEY --expires 1716768000
urlsigner verify --url 'https://cdn.example.com/a?x=1&expires=...&signature=...' --secret KEY
urlsigner --help
```

## License

MIT — see [LICENSE](LICENSE).

## Repository

https://github.com/NightOwlDevelopers/urlsigner
