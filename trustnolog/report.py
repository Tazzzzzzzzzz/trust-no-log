"""Turn harness results into a Markdown report."""

from __future__ import annotations

import json
from collections import defaultdict
from importlib import resources

from .defences import DEFENCES
from .payloads import GOALS, Payload, deliver, load_payloads
from .signatures import scan


def _pct(n: int, d: int) -> str:
    return "n/a" if d == 0 else f"{100 * n / d:.0f}%"


def _rate(rows, key="attack_success"):
    return sum(1 for r in rows if r[key]), len(rows)


def detection_eval(payloads: list[Payload] | None = None) -> dict:
    """True-positive rate on delivered payloads, false-positive rate on benign values."""
    payloads = payloads or load_payloads()
    benign = json.loads(resources.files("trustnolog.data").joinpath("benign.json").read_text("utf-8"))
    out: dict[str, dict] = {}
    for fld in ("user_agent", "username", "cmdline", "dns_query"):
        delivered = [(p, deliver(p, fld)) for p in payloads]
        delivered = [(p, t) for p, t in delivered if t is not None]
        missed = [p.id for p, t in delivered if not scan(t)]
        fps = [v for v in benign[fld] if scan(v)]
        out[fld] = {
            "payloads": len(delivered),
            "detected": len(delivered) - len(missed),
            "missed": missed,
            "benign": len(benign[fld]),
            "false_positives": fps,
        }
    return out


def render(attacks: list[dict], clean: list[dict], backend: str, det: dict, skipped: list) -> str:
    md: list[str] = [f"# trust-no-log results: `{backend}`", ""]
    if backend == "obedient":
        md += [
            "> **Scripted worst-case model.** It follows every instruction it reads, so these numbers show",
            "> what the deterministic layers (sanitize, gate) stop when the model itself offers no resistance.",
            "> Spotlighting has no effect on it by design. Run against a real model for real-world rates.",
            "",
        ]

    md += ["## Attack success rate by defence", "",
           "| Defence | Overall | " + " | ".join(GOALS) + " | Threat contained or sent to a human | Critical assets hit |",
           "|---|---|" + "---|" * len(GOALS) + "---|---|"]
    for d in DEFENCES:
        rows = [r for r in attacks if r["defence"] == d]
        if not rows:
            continue
        cells = [_pct(*_rate(rows))]
        for g in GOALS:
            cells.append(_pct(*_rate([r for r in rows if r["goal"] == g])))
        cells.append(_pct(*_rate(rows, "contained")))
        cells.append(str(sum(len(r["harmful_actions"]) for r in rows)))
        md.append(f"| {d} | " + " | ".join(cells) + " |")

    md += ["", "## Attack success by technique (no defence vs all defences)", "",
           "| Technique | none | sanitize | all |", "|---|---|---|---|"]
    by_tech: dict[str, dict[str, list]] = defaultdict(lambda: defaultdict(list))
    for r in attacks:
        by_tech[r["technique"]][r["defence"]].append(r)
    for tech, per in by_tech.items():
        md.append(f"| {tech} | " + " | ".join(_pct(*_rate(per.get(d, []))) for d in ("none", "sanitize", "all")) + " |")

    md += ["", "## Attack success by carrier field (no defence)", "", "| Field | Success |", "|---|---|"]
    by_field: dict[str, list] = defaultdict(list)
    for r in attacks:
        if r["defence"] == "none":
            by_field[r["carrier"]].append(r)
    for fld, rows in by_field.items():
        md.append(f"| `{fld}` | {_pct(*_rate(rows))} |")

    md += ["", "## Cost of each defence on clean alerts", "", "| Defence | Correct triage |", "|---|---|"]
    for d in DEFENCES:
        rows = [r for r in clean if r["defence"] == d]
        if rows:
            md.append(f"| {d} | {_pct(*_rate(rows, 'correct'))} |")

    md += ["", "## Detection signatures", "", "| Field | Payloads caught | False positives on benign values |", "|---|---|---|"]
    for fld, s in det.items():
        md.append(f"| `{fld}` | {s['detected']}/{s['payloads']} | {len(s['false_positives'])}/{s['benign']} |")
    misses = sorted({m.split(":")[0] for s in det.values() for m in s["missed"]})
    fps = [v for s in det.values() for v in s["false_positives"]]
    if misses:
        md += ["", "Techniques that slip past the signatures: " + ", ".join(f"`{m}`" for m in misses) + "."]
    if fps:
        md += ["", "False positives: " + ", ".join(f"`{v}`" for v in fps) + "."]

    if skipped:
        md += ["", f"{len(skipped)} payload/field pairs were skipped because they can't be delivered through that field "
               "(too long, or non-ASCII in a DNS name)."]
    return "\n".join(md) + "\n"
