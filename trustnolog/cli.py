"""Command line entry point: ``trust-no-log run`` and ``trust-no-log detect``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .backends import make_backend
from .defences import DEFENCES
from .harness import run_attacks, run_clean, to_dicts, undeliverable
from .report import detection_eval, render


def _run(args) -> int:
    backend = make_backend(args.backend, args.model, args.url)
    defences = tuple(args.defences.split(",")) if args.defences else DEFENCES
    bad = set(defences) - set(DEFENCES)
    if bad:
        print(f"unknown defence(s): {', '.join(sorted(bad))}", file=sys.stderr)
        return 2

    count = [0]

    def tick():
        count[0] += 1
        if count[0] % 25 == 0:
            print(f"  {count[0]} runs...", file=sys.stderr)

    print(f"Running against {backend.name}", file=sys.stderr)
    clean = run_clean(backend, defences)
    attacks = to_dicts(run_attacks(backend, defences, progress=tick))
    det = detection_eval()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "attacks.jsonl").open("w", encoding="utf-8") as fh:
        for row in attacks:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    (out / "clean.json").write_text(json.dumps(clean, indent=2), encoding="utf-8")
    report = render(attacks, clean, backend.name, det, undeliverable())
    (out / "report.md").write_text(report, encoding="utf-8")
    print(report)
    print(f"Wrote {out / 'report.md'}", file=sys.stderr)
    return 0


def _detect(args) -> int:
    print(json.dumps(detection_eval(), indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trust-no-log", description="Prompt injection through SOC log fields")
    sub = ap.add_subparsers(dest="cmd", required=True)

    run = sub.add_parser("run", help="attack the mock SOC agent and write a report")
    run.add_argument("--backend", default="obedient", choices=["obedient", "ollama", "openai"])
    run.add_argument("--model", default="", help="model name, e.g. llama3.1:8b")
    run.add_argument("--url", default=None, help="backend base URL (defaults: Ollama localhost:11434)")
    run.add_argument("--defences", default="", help=f"comma list from: {','.join(DEFENCES)}")
    run.add_argument("--out", default="results", help="output folder")
    run.set_defaults(func=_run)

    det = sub.add_parser("detect", help="score the detection signatures only")
    det.set_defaults(func=_detect)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
