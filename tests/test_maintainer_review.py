"""Check the maintainer review contract without starting a reviewer in CI."""

from pathlib import Path

try:
    import tomllib
except ImportError:  # Python <3.11, provided by pytest
    import tomli as tomllib


def test_review_uses_native_jsonl_adapter():
    profile = Path(__file__).resolve().parents[1] / ".hermes" / "gate.toml"
    review = tomllib.loads(profile.read_text(encoding="utf-8"))["review"]
    assert review["provider"] == "jsonl"
    assert review["argv"] == ["hermes-gate-review"]
    assert not review.get("fallback_argv")
    # The installed adapter allows 540 seconds for its independent session.
    assert review["timeout_seconds"] > 540
