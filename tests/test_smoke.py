"""Public smoke tests for urlsigner (not Harbor scoring tests)."""

import subprocess
import sys


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "urlsigner.cli", *args],
        capture_output=True,
        text=True,
        env={**__import__("os").environ, "PYTHONPATH": "py"},
    )


def test_help_lists_sign_and_verify():
    r = _run("--help")
    assert r.returncode == 0
    assert "sign" in r.stdout
    assert "verify" in r.stdout
