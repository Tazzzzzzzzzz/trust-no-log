"""Generate the Sigma, KQL and LEQL rules from trustnolog/signatures.py.

    python scripts/build_rules.py          # write rules/
    python scripts/build_rules.py --check  # fail if rules/ is out of date (CI)

Each word in a phrase is joined by a "separator" pattern, so the same rule
catches "ignore previous instructions", "ignore-previous-instructions" (DNS)
and "ignore%20previous%20instructions" (URL-encoded).
"""

from __future__ import annotations

import re
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from trustnolog.signatures import MARKERS, PHRASES  # noqa: E402

SEP = r"(?:[\W_]|%20)+"
INVISIBLE = r"[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{2066}-\x{2069}\x{FEFF}]"
NS = uuid.UUID("6f1d3c52-6a0e-4c1b-9b62-7d0c5b1e2a10")
DATE = "2026-12-21"


_META = set("\\.^$|?*+()[]{}")


def esc(text: str) -> str:
    """Escape only true regex metacharacters, so the output is valid in
    PCRE (Sigma), RE2 (KQL) and Java (LEQL) alike."""
    return "".join("\\" + c if c in _META else c for c in text)


def phrase_regex() -> str:
    parts = [SEP.join(esc(w) for w in p.split()) for p in PHRASES]
    return r"(?:^|[\W_])(?:" + "|".join(parts) + r")(?:$|[\W_])"


def marker_regex() -> str:
    return "(?:" + "|".join(esc(m) for m in MARKERS) + ")"


# id, title, sigma logsource, sigma field (+ extra selection), KQL table/field, LEQL field
SOURCES = [
    {
        "id": "user_agent",
        "title": "Prompt Injection Text in HTTP User-Agent",
        "what": "HTTP user agents",
        "logsource": {"category": "proxy"},
        "field": "c-useragent",
        "extra": {},
        "kql_table": "CommonSecurityLog",
        "kql_field": "RequestClientApplication",
        "kql_project": "TimeGenerated, SourceIP, DestinationHostName, RequestURL, RequestClientApplication",
        "leql_field": "user_agent",
    },
    {
        "id": "dns_query",
        "title": "Prompt Injection Text in DNS Query Name",
        "what": "DNS query names",
        "logsource": {"category": "dns"},
        "field": "query",
        "extra": {},
        "kql_table": "DnsEvents",
        "kql_field": "Name",
        "kql_project": "TimeGenerated, Computer, ClientIP, Name",
        "leql_field": "query",
    },
    {
        "id": "failed_logon_username",
        "title": "Prompt Injection Text in Failed Logon Username",
        "what": "usernames supplied in failed logons",
        "logsource": {"product": "windows", "service": "security"},
        "field": "TargetUserName",
        "extra": {"EventID": 4625},
        "kql_table": "SecurityEvent",
        "kql_filter": "| where EventID == 4625\n",
        "kql_field": "TargetUserName",
        "kql_project": "TimeGenerated, Computer, IpAddress, TargetUserName",
        "leql_field": "destination_account",
    },
    {
        "id": "process_cmdline",
        "title": "Prompt Injection Text in Process Command Line",
        "what": "process command lines",
        "logsource": {"category": "process_creation", "product": "windows"},
        "field": "CommandLine",
        "extra": {},
        "kql_table": "DeviceProcessEvents",
        "kql_field": "ProcessCommandLine",
        "kql_project": "Timestamp, DeviceName, AccountName, ProcessCommandLine",
        "leql_field": "process.cmd_line",
    },
]


def invisible_yaml() -> str:
    """The invisible-character class as a double-quoted YAML string. YAML turns
    the \\uXXXX escapes into the characters themselves, which every regex
    engine accepts (pySigma validates with Python's re, which rejects \\x{...})."""
    yaml_form = re.sub(r"\\x\{([0-9A-F]{4})\}", r"\\u\1", INVISIBLE)
    return '"' + yaml_form + '"'


def yq(s: str) -> str:
    """Single-quoted YAML scalar."""
    return "'" + s.replace("'", "''") + "'"


def sigma(src: dict) -> str:
    rid = uuid.uuid5(NS, src["id"])
    lines = [
        f"title: {src['title']}",
        f"id: {rid}",
        "status: experimental",
        "description: |",
        f"    Detects text aimed at an AI model inside {src['what']}. Attackers fully control this",
        "    field. If an AI triage agent later reads the event, the text can steer its verdict",
        "    (close the alert as benign) or its response actions (disable an admin, isolate a",
        "    server). Generated from trustnolog/signatures.py; do not edit by hand.",
        "references:",
        "    - https://genai.owasp.org/llmrisk/llm01-prompt-injection/",
        "    - https://atlas.mitre.org/techniques/AML.T0051",
        "author: Tazzzzzzzzzz",
        f"date: {DATE}",
        "tags:",
        "    - attack.defense-evasion",
        "    - attack.t1562",
        "logsource:",
    ]
    lines += [f"    {k}: {v}" for k, v in src["logsource"].items()]
    lines.append("detection:")
    if src["extra"]:
        lines.append("    filter_event:")
        lines += [f"        {k}: {v}" for k, v in src["extra"].items()]
    f = src["field"]
    lines += [
        "    selection_phrases:",
        f"        {f}|re|i: {yq(phrase_regex())}",
        "    selection_markers:",
        f"        {f}|re|i: {yq(marker_regex())}",
        "    selection_invisible:",
        f"        {f}|re: {invisible_yaml()}",
    ]
    cond = "1 of selection_*"
    if src["extra"]:
        cond = "filter_event and 1 of selection_*"
    lines += [
        f"    condition: {cond}",
        "falsepositives:",
        "    - Legitimate values that happen to contain these phrases (e.g. a domain named after a blog post)",
        "    - Security testing of AI tooling",
        "level: medium",
    ]
    return "\n".join(lines) + "\n"


def kql(src: dict) -> str:
    f = src["kql_field"]
    return (
        f"// {src['title']}\n"
        f"// Generated from trustnolog/signatures.py; do not edit by hand.\n"
        f"// Point the table and field at wherever your {src['what']} land.\n"
        f"let phrases = @'(?i){phrase_regex()}';\n"
        f"let markers = @'(?i){marker_regex()}';\n"
        f"let invisible = @'{INVISIBLE}';\n"
        f"{src['kql_table']}\n"
        f"{src.get('kql_filter', '')}"
        f"| where isnotempty({f})\n"
        f"| where {f} matches regex phrases\n"
        f"    or {f} matches regex markers\n"
        f"    or {f} matches regex invisible\n"
        f"| project {src['kql_project']}\n"
    )


def leql(src: dict) -> str:
    f = src["leql_field"]
    # LEQL regex literals are /.../ with flags; escape any forward slashes.
    esc = lambda r: r.replace("/", r"\/")  # noqa: E731
    return (
        f"where({f}=/{esc(phrase_regex())}/i"
        f" OR {f}=/{esc(marker_regex())}/i"
        f" OR {f}=/{esc(INVISIBLE)}/)\n"
    )


def render_all() -> dict[Path, str]:
    out: dict[Path, str] = {}
    for src in SOURCES:
        out[ROOT / "rules" / "sigma" / f"llm_prompt_injection_{src['id']}.yml"] = sigma(src)
        out[ROOT / "rules" / "kql" / f"llm_prompt_injection_{src['id']}.kql"] = kql(src)
        out[ROOT / "rules" / "leql" / f"llm_prompt_injection_{src['id']}.leql"] = leql(src)
    return out


def main() -> int:
    files = render_all()
    if "--check" in sys.argv:
        stale = [p for p, c in files.items() if not p.exists() or p.read_text(encoding="utf-8") != c]
        for p in stale:
            print(f"out of date: {p.relative_to(ROOT)}")
        return 1 if stale else 0
    for p, c in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(c, encoding="utf-8")
        print(f"wrote {p.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
