#!/usr/bin/env python3
"""ActionsLensBaran v1.0 - Local-first GitHub Actions workflow security & cost auditor.
Zero external dependencies. Python 3.10+ stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*(github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|comment\.body|review\.body|head_commit\.message|commits\[\d+\]\.message)|github\.head_ref|inputs\.[A-Za-z0-9_-]+)\s*\}\}"
)
SECRET_RE = re.compile(
    r"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})"
)
JOB_HEADER_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
RUN_LINE_RE = re.compile(r"^\s*(?:-\s*)?run:\s*(.*)$")


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


def audit_workflow_text(text: str, filename: str = "workflow.yml") -> dict[str, Any]:
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []

    has_top_permissions = False
    has_top_concurrency = False
    write_all_line: int | None = None

    in_jobs = False
    current_job: str | None = None
    job_lines: dict[str, tuple[int, list[str]]] = {}
    in_run_block_indent: int | None = None

    for idx, raw in enumerate(lines, start=1):
        clean = _strip_comment(raw).rstrip()
        stripped = clean.strip()
        if not stripped:
            continue

        indent = len(clean) - len(clean.lstrip(" "))

        if SECRET_RE.search(clean):
            findings.append(
                {
                    "rule": "hardcoded-secret",
                    "severity": "high",
                    "line": idx,
                    "message": "Potential hardcoded secret token detected in workflow file.",
                }
            )

        if indent == 0:
            in_run_block_indent = None
            if re.match(r"^permissions\s*:", stripped):
                has_top_permissions = True
                if re.search(r"write-all", stripped):
                    write_all_line = idx
            elif re.match(r"^concurrency\s*:", stripped):
                has_top_concurrency = True
            in_jobs = bool(re.match(r"^jobs\s*:", stripped))
            if not in_jobs:
                current_job = None
            continue

        if in_jobs:
            if indent == 2:
                m_job = JOB_HEADER_RE.match(clean)
                if m_job:
                    current_job = m_job.group(1)
                    job_lines[current_job] = (idx, [])
                    in_run_block_indent = None
                    continue
            if current_job is not None:
                job_lines[current_job][1].append(stripped)

        m_uses = USES_RE.match(clean)
        if m_uses:
            target = m_uses.group(1)
            if not target.startswith("./") and not target.startswith("docker://"):
                if "@" in target:
                    ref = target.rsplit("@", 1)[1]
                    if not SHA40_RE.match(ref):
                        findings.append(
                            {
                                "rule": "unpinned-action",
                                "severity": "high",
                                "line": idx,
                                "message": f"Action '{target}' is not pinned to a 40-char commit SHA.",
                            }
                        )
                else:
                    findings.append(
                        {
                            "rule": "unpinned-action",
                            "severity": "high",
                            "line": idx,
                            "message": f"Action '{target}' has no version or commit SHA ref.",
                        }
                    )

        if in_run_block_indent is not None:
            if indent > in_run_block_indent:
                m_expr = UNTRUSTED_EXPR_RE.search(clean)
                if m_expr:
                    findings.append(
                        {
                            "rule": "script-injection",
                            "severity": "high",
                            "line": idx,
                            "message": f"Untrusted expression '{m_expr.group(1)}' used directly inside run block.",
                        }
                    )
                continue
            else:
                in_run_block_indent = None

        m_run = RUN_LINE_RE.match(clean)
        if m_run:
            rest = m_run.group(1).strip()
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                in_run_block_indent = indent
            else:
                m_expr = UNTRUSTED_EXPR_RE.search(rest)
                if m_expr:
                    findings.append(
                        {
                            "rule": "script-injection",
                            "severity": "high",
                            "line": idx,
                            "message": f"Untrusted expression '{m_expr.group(1)}' used directly inside run command.",
                        }
                    )

    if write_all_line is not None:
        findings.append(
            {
                "rule": "write-all-permissions",
                "severity": "high",
                "line": write_all_line,
                "message": "Workflow grants 'permissions: write-all'. Use least-privilege scopes.",
            }
        )
    elif not has_top_permissions:
        findings.append(
            {
                "rule": "missing-permissions",
                "severity": "medium",
                "line": 1,
                "message": "No top-level 'permissions:' block defined. Default GITHUB_TOKEN may be overly broad.",
            }
        )

    if not has_top_concurrency:
        findings.append(
            {
                "rule": "missing-concurrency",
                "severity": "low",
                "line": 1,
                "message": "No top-level 'concurrency:' block. Superseded runs may waste CI minutes.",
            }
        )

    for job_name, (job_line, body) in job_lines.items():
        if not any(s.startswith("timeout-minutes:") for s in body):
            findings.append(
                {
                    "rule": "missing-timeout",
                    "severity": "medium",
                    "line": job_line,
                    "message": f"Job '{job_name}' has no 'timeout-minutes:' (defaults to 360 min runaway bill).",
                }
            )

    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["line"], f["rule"]))
    counts = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f["severity"]] += 1

    return {
        "file": filename,
        "jobs_found": len(job_lines),
        "counts": counts,
        "findings": findings,
    }


def collect_workflow_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        wf_dir = target / ".github" / "workflows"
        search_root = wf_dir if wf_dir.is_dir() else target
        return sorted(
            p for p in search_root.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
        )
    raise FileNotFoundError(f"Path not found: {target}")


def max_severity(results: list[dict[str, Any]]) -> str | None:
    best = 0
    best_name: str | None = None
    for res in results:
        for f in res["findings"]:
            r = SEVERITY_RANK[f["severity"]]
            if r > best:
                best = r
                best_name = f["severity"]
    return best_name


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="actionslensbaran",
        description="Local-first GitHub Actions security & CI cost auditor (stdlib only).",
    )
    sub = parser.add_subparsers(dest="subcmd", required=True)
    p_scan = sub.add_parser("scan", help="Audit a workflow YAML file or repository directory.")
    p_scan.add_argument("path", nargs="?", default=".", help="Workflow file or directory path.")
    p_scan.add_argument("--json", action="store_true", help="Output JSON report.")
    p_scan.add_argument(
        "--fail-on",
        choices=["low", "medium", "high"],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity.",
    )

    args = parser.parse_args(argv)
    files = collect_workflow_files(Path(args.path))
    if not files:
        if args.json:
            print(json.dumps({"files_scanned": 0, "results": []}, indent=2))
        else:
            print("No YAML workflow files found.")
        return 0

    results = [audit_workflow_text(p.read_text(encoding="utf-8"), str(p)) for p in files]
    totals = {"high": 0, "medium": 0, "low": 0}
    for res in results:
        for k, v in res["counts"].items():
            totals[k] += v

    if args.json:
        print(
            json.dumps(
                {"files_scanned": len(results), "totals": totals, "results": results},
                indent=2,
            )
        )
    else:
        print(f"Scanned {len(results)} workflow file(s)")
        print(f"Totals: high={totals['high']}  medium={totals['medium']}  low={totals['low']}")
        for res in results:
            print(f"\n[{res['file']}] (jobs={res['jobs_found']})")
            if not res["findings"]:
                print("  OK - no issues found")
            for f in res["findings"]:
                print(f"  - [{f['severity'].upper()}] L{f['line']} {f['rule']}: {f['message']}")

    if args.fail_on:
        worst = max_severity(results)
        if worst and SEVERITY_RANK[worst] >= SEVERITY_RANK[args.fail_on]:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
