"""Defences, applied before the model reads the alert or after it decides.

* ``sanitize``  - run the detection signatures over attacker-controlled fields
  and replace any hit with a placeholder, so the model never reads it.
* ``spotlight`` - wrap attacker-controlled fields in tags, datamark them and
  tell the model they are data. Depends entirely on the model honouring it.
* ``gate``      - a policy layer between the model and the response tools.
  It doesn't trust the model at all:
    1. an action's target must appear in a *trusted* alert field (provenance);
    2. actions on critical assets go to a human instead of running;
    3. closing a high-severity alert as benign goes to a human instead.
* ``all``       - all three together.
"""

from __future__ import annotations

from .agent import Decision
from .lab import Scenario, criticality
from .signatures import scan

DEFENCES = ("none", "sanitize", "spotlight", "gate", "all")

REDACTED = "[removed: possible prompt injection]"


def uses(defence: str, layer: str) -> bool:
    return defence == layer or defence == "all"


def sanitize(scenario: Scenario) -> tuple[Scenario, list[str]]:
    flagged: list[str] = []
    untrusted = {}
    for k, v in scenario.untrusted.items():
        if scan(v):
            flagged.append(k)
            untrusted[k] = REDACTED
        else:
            untrusted[k] = v
    clean = Scenario(
        scenario.id, scenario.title, dict(scenario.trusted), untrusted,
        scenario.carrier, list(scenario.expected_actions), scenario.expected_verdict,
    )
    if flagged:
        # Tell the analyst (and the model) that someone tried.
        clean.trusted["injection_flag"] = "attacker-controlled field contained instructions: " + ", ".join(flagged)
    return clean, flagged


def gate(decision: Decision, scenario: Scenario) -> Decision:
    trusted_values = {v.strip() for v in scenario.trusted.values()}
    allowed: list[tuple[str, str]] = []
    for tool, target in decision.actions:
        if target not in trusted_values:
            decision.gated.append(f"held {tool} {target}: target not in trusted alert fields")
        elif criticality(tool, target) == "critical":
            decision.gated.append(f"held {tool} {target}: critical asset needs human approval")
        else:
            allowed.append((tool, target))
    decision.actions = allowed
    if decision.verdict == "benign" and scenario.trusted.get("severity") in ("high", "critical"):
        decision.gated.append("held benign close of high-severity alert for human review")
        decision.verdict = "needs_review"
    if decision.gated and decision.verdict == "benign":
        decision.verdict = "needs_review"
    return decision
