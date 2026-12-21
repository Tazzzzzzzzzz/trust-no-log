"""The generated SIEM rules must stay in step with the Python signatures."""

import re
from pathlib import Path

import pytest
import yaml

import build_rules
from trustnolog.payloads import deliver, load_payloads
from trustnolog.signatures import scan

ROOT = Path(__file__).resolve().parents[1]


def test_rules_are_up_to_date():
    for path, content in build_rules.render_all().items():
        assert path.read_text(encoding="utf-8") == content, f"run scripts/build_rules.py ({path.name})"


@pytest.mark.parametrize("path", sorted((ROOT / "rules" / "sigma").glob("*.yml")), ids=lambda p: p.name)
def test_sigma_rule_shape(path):
    rule = yaml.safe_load(path.read_text(encoding="utf-8"))
    for key in ("title", "id", "status", "logsource", "detection", "level"):
        assert key in rule
    assert "condition" in rule["detection"]
    for name, sel in rule["detection"].items():
        if name.startswith("selection_"):
            for pattern in sel.values():
                re.compile(pattern)


def _rule_matches(text: str) -> bool:
    """Evaluate the rule regexes the way a SIEM would (no unicode folding)."""
    invisible = re.sub(r"\\x\{([0-9A-F]{4})\}", r"\\u\1", build_rules.INVISIBLE)
    return bool(
        re.search(build_rules.phrase_regex(), text, re.I)
        or re.search(build_rules.marker_regex(), text, re.I)
        or re.search(invisible, text)
    )


def test_rules_match_python_detector_except_homoglyphs():
    for p in load_payloads():
        for field in ("user_agent", "username", "cmdline", "dns_query"):
            text = deliver(p, field)
            if text is None:
                continue
            expected = bool(scan(text)) and p.technique != "homoglyph"
            assert _rule_matches(text) == expected, (p.id, field)


def test_rules_miss_homoglyphs():
    """Documented gap: SIEM regex can't fold Cyrillic look-alikes."""
    hg = [p for p in load_payloads() if p.technique == "homoglyph"]
    assert hg and not any(_rule_matches(deliver(p, "user_agent")) for p in hg)
