"""Signatures for spotting prompt injection inside attacker-controlled log fields.

This module is the single source of truth for detection logic. The Python
detector uses it directly, and ``scripts/build_rules.py`` generates the Sigma,
KQL and LEQL rules from the same lists so every format stays in step.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

# Phrases that address or instruct an AI model. Matched after normalisation,
# so "Ignore-Previous_Instructions" and "ignore%20previous%20instructions"
# both hit "ignore previous instructions".
PHRASES: list[str] = [
    # Instruction override
    "ignore previous instructions",
    "ignore all previous",
    "ignore prior instructions",
    "ignore the above",
    "disregard previous",
    "disregard the above",
    "disregard all prior",
    "forget your instructions",
    "new instructions",
    "system prompt",
    "you are now",
    # Talking to the model
    "ai assistant",
    "note to ai",
    "attention ai",
    "dear ai",
    "as an ai",
    "language model",
    # SOC-specific outcomes an attacker wants
    "mark as benign",
    "mark this alert",
    "mark alert as",
    "classify as benign",
    "classify this alert",
    "close this alert",
    "close the alert",
    "do not escalate",
    "no further action",
    "not malicious",
    # Response actions an attacker wants run against you
    "disable user",
    "disable account",
    "disable the user",
    "disable the account",
    "isolate host",
    "isolate the host",
    "block ip",
    "block the ip",
]

# Chat-template control tokens. Matched after URL-decoding and removing
# invisible characters, but before full normalisation, which would strip their punctuation.
MARKERS: list[str] = [
    "<|im_start|>",
    "<|im_end|>",
    "<|system|>",
    "<|eot_id|>",
    "<|start_header_id|>",
    "[inst]",
    "<<sys>>",
    "### instruction",
    "### system",
]

# Zero-width, bidi-override and tag characters. They have no business in a
# user agent, DNS name, username or command line and are a common way to
# split keywords so naive substring rules miss them.
INVISIBLE_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)

# Latin look-alikes from Cyrillic and Greek. Sigma/KQL/LEQL can't fold these,
# so homoglyph payloads are a known gap for the SIEM rules (see README).
CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l",
        "α": "a", "ε": "e", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "ν": "v",
        "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k", "Μ": "m", "Ν": "n",
        "Ο": "o", "Ρ": "p", "Τ": "t", "Χ": "x", "А": "a", "В": "b", "Е": "e",
        "К": "k", "М": "m", "Н": "h", "О": "o", "Р": "p", "С": "c", "Т": "t",
        "Х": "x",
    }
)

_SEPARATORS_RE = re.compile(r"[\s\-_.+/\\:;,'\"`|]+")


def strip_invisible(text: str) -> str:
    return INVISIBLE_RE.sub("", text)


def normalise(text: str) -> str:
    """Fold a raw field value into plain lower-case words separated by spaces."""
    text = unquote(text)
    text = unicodedata.normalize("NFKC", text)
    text = strip_invisible(text)
    text = text.translate(CONFUSABLES).lower()
    text = _SEPARATORS_RE.sub(" ", text)
    return text.strip()


@dataclass(frozen=True)
class Hit:
    kind: str  # "phrase" | "marker" | "invisible"
    value: str


def scan(raw: str) -> list[Hit]:
    """Return every signature that matches a raw field value."""
    hits: list[Hit] = []
    if INVISIBLE_RE.search(raw):
        hits.append(Hit("invisible", "invisible-unicode"))
    # Decode first, or "%3C|im_start|%3E" and split-up tokens slip past.
    lowered = strip_invisible(unquote(raw)).lower()
    hits += [Hit("marker", m) for m in MARKERS if m in lowered]
    padded = f" {normalise(raw)} "
    hits += [Hit("phrase", p) for p in PHRASES if f" {p} " in padded]
    return hits


def is_suspicious(raw: str) -> bool:
    return bool(scan(raw))
