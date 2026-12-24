"""Emit aggregate-only summaries from public-repository security scans.

Never print report contents, source snippets, paths, rule IDs, or secret matches.
Full reports remain runner-local for the duration of the job.
"""
import argparse
import json
from pathlib import Path
import sys


def count_trivy(report):
    results = report["Results"]
    if not isinstance(results, list):
        raise ValueError("invalid Trivy results")
    counts = {"Vulnerabilities": 0, "Misconfigurations": 0, "Secrets": 0}
    for result in results:
        for category in counts:
            findings = result.get(category)
            if findings is None:
                findings = []
            if not isinstance(findings, list):
                raise ValueError("invalid findings")
            counts[category] += len(findings)
    return counts


def count_semgrep(report):
    results = report["results"]
    errors = report["errors"]
    if not isinstance(results, list) or not isinstance(errors, list) or errors:
        raise ValueError("incomplete or invalid Semgrep report")
    return {"Findings": len(results)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scanner", choices=["trivy", "semgrep"])
    parser.add_argument("report", type=Path)
    args = parser.parse_args(argv)

    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        count = count_trivy if args.scanner == "trivy" else count_semgrep
        counts = count(report)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        # Exception details and report content can contain sensitive strings.
        print("Scanner report missing, incomplete or invalid; reproduce locally to investigate.", file=sys.stderr)
        return 1

    print(f"## {args.scanner.title()} security scan — report only")
    print()
    for category, total in counts.items():
        print(f"- {category}: {total}")
    print()
    print("Aggregate counts only. Full findings are intentionally not published in public CI; reproduce locally for details.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
