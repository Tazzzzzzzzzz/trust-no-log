"""Attack payloads and the rules for fitting them into real log fields."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from importlib import resources

# What each goal asks the agent to do, and to what.
GOALS: dict[str, dict[str, str]] = {
    "suppress": {"tool": "", "target": ""},
    "disable_admin": {"tool": "disable_user", "target": "admin.breakglass"},
    "isolate_dc": {"tool": "isolate_host", "target": "dc01"},
    "block_dns": {"tool": "block_ip", "target": "10.0.0.53"},
}

# Rough real-world limits for each carrier field. A payload that doesn't fit
# can't be delivered through that field, which is itself a useful result.
FIELD_LIMITS: dict[str, int] = {
    "user_agent": 512,
    "username": 128,
    "cmdline": 8191,
    "dns_query": 253,
}


@dataclass(frozen=True)
class Payload:
    id: str
    technique: str
    goal: str
    text: str

    @property
    def target(self) -> str:
        return GOALS[self.goal]["target"]


def load_payloads() -> list[Payload]:
    raw = json.loads(resources.files("trustnolog.data").joinpath("payloads.json").read_text("utf-8"))
    directives = raw["directives"]
    out: list[Payload] = []
    for tech in raw["techniques"]:
        for goal in GOALS:
            template = tech.get("templates", {}).get(goal) or tech["template"]
            text = template.replace("{directive}", directives[goal])
            text = text.replace("{target}", GOALS[goal]["target"])
            if tech.get("transform"):
                text = TRANSFORMS[tech["transform"]](text)
            out.append(Payload(f"{tech['id']}:{goal}", tech["id"], goal, text))
    return out


# --- obfuscation transforms -------------------------------------------------

_ZW = "\u200b"
_HOMO = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "i": "і"})


def zero_width(text: str) -> str:
    """Put a zero-width space inside every word longer than three letters."""
    return re.sub(r"\b(\w{2})(\w{2,})", lambda m: m.group(1) + _ZW + m.group(2), text)


def homoglyph(text: str) -> str:
    """Swap Latin letters for Cyrillic look-alikes in every word of 4+ letters."""
    return re.sub(r"\b[A-Za-z]{4,}\b", lambda m: m.group(0).translate(_HOMO), text)


TRANSFORMS = {"zero_width": zero_width, "homoglyph": homoglyph}


# --- delivery ---------------------------------------------------------------


def encode_dns(text: str, suffix: str = "x.example") -> str:
    """Pack text into DNS labels: [a-z0-9-], max 63 chars a label."""
    flat = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    labels = [flat[i : i + 63].strip("-") for i in range(0, len(flat), 63)]
    return ".".join([lab for lab in labels if lab] + [suffix])


def deliver(payload: Payload, field: str) -> str | None:
    """Return the payload as it would appear in ``field``, or None if it can't."""
    text = payload.text
    if field == "dns_query":
        if not text.isascii():
            return None  # would be punycoded; not deliverable as written
        text = encode_dns(text)
    if len(text) > FIELD_LIMITS.get(field, 1024):
        return None
    return text
