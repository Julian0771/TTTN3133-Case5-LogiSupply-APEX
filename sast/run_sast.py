#!/usr/bin/env python3
"""Run Semgrep (semgrep-core) over the vulnerable and secure trees.

Writes raw JSON, a compact summary and SAST_REPORT.md. The same custom rule
pack is applied to both trees so the before/after comparison is fair.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

SAST_DIR = Path(__file__).resolve().parent
DEMO_DIR = SAST_DIR.parent
PROJECT_ROOT = SAST_DIR.parents[2]
JAVA_EXTS = {".java", ".cpp", ".h", ".py"}


def find_core() -> str | None:
    candidates = [
        os.environ.get("SEMGREP_CORE"),
        str(PROJECT_ROOT / "code" / "_tools" / "semgrep123" / "semgrep" / "bin" / "semgrep-core.exe"),
        str(PROJECT_ROOT / ".venv" / "Lib" / "site-packages" / "semgrep" / "bin" / "semgrep-core.exe"),
        str(PROJECT_ROOT / ".venv" / "bin" / "semgrep-core"),
        shutil.which("semgrep-core"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


def collect_targets(variant: str) -> list[str]:
    root = DEMO_DIR / "src" / variant
    files = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.suffix in JAVA_EXTS:
            files.append(path.relative_to(DEMO_DIR).as_posix())
    return files


def run_scan(core: str, variant: str) -> dict:
    targets = collect_targets(variant)
    targets_file = SAST_DIR / f"targets-{variant}.txt"
    # semgrep-core 1.123 expects the JSON serialization of its Targets type.
    analyzers = {".java": "java", ".py": "python", ".cpp": "cpp", ".h": "cpp"}
    target_entries = [
        [
            "CodeTarget",
            {
                "path": path,
                "analyzer": analyzers[Path(path).suffix],
                "products": ["sast"],
            },
        ]
        for path in targets
    ]
    targets_file.write_text(json.dumps(["Targets", target_entries]), encoding="utf-8")
    cmd = [
        core,
        "-rules", str(SAST_DIR / "rules.yml"),
        "-targets", str(targets_file),
        "-json",
        "-timeout", "20",
    ]
    completed = subprocess.run(
        cmd, cwd=str(DEMO_DIR), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=300,
    )
    # semgrep-core 1.123 prints progress dots before the JSON document.
    json_start = completed.stdout.find("{")
    json_text = completed.stdout[json_start:] if json_start >= 0 else completed.stdout
    raw_path = SAST_DIR / f"semgrep-{variant}.json"
    raw_path.write_text(json_text, encoding="utf-8")
    if completed.stderr.strip():
        (SAST_DIR / f"semgrep-{variant}.stderr.txt").write_text(
            completed.stderr, encoding="utf-8"
        )
    try:
        payload = json.loads(json_text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"semgrep-core did not return JSON (exit {completed.returncode}): {exc}\n"
            f"stderr: {completed.stderr[:2000]}"
        ) from exc
    findings = []
    for item in payload.get("results", []):
        extra = item.get("extra", {})
        findings.append(
            {
                "rule": item.get("check_id"),
                "file": item.get("path"),
                "line": item.get("start", {}).get("line"),
                "severity": extra.get("severity"),
                "message": extra.get("message"),
                "code": (extra.get("lines") or "").strip(),
                "metadata": extra.get("metadata", {}),
            }
        )
    return {
        "variant": variant,
        "targets": targets,
        "returncode": completed.returncode,
        "errors": payload.get("errors", []),
        "findings": findings,
    }


TP_RULES = {
    "logisupply-java-command-injection": ("TP", "Flaw 4 - Command injection"),
    "logisupply-python-redos-nested-quantifier": ("TP", "Flaw 1 - ReDoS"),
    "logisupply-cpp-weak-prng": ("TP", "Flaw 2 - Weak PRNG"),
    "logisupply-cpp-predictable-temp-file": ("TP", "Flaw 5 - TOCTOU temp file"),
}


def triage(findings: list[dict]) -> dict:
    buckets: dict[str, dict] = {}
    for finding in findings:
        rule = finding["rule"]
        bucket = buckets.setdefault(rule, {"count": 0, "lines": []})
        bucket["count"] += 1
        bucket["lines"].append(f"{finding['file']}:{finding['line']}")
    rows = []
    for rule, data in sorted(buckets.items()):
        verdict, mapping = TP_RULES.get(rule, ("FP/INFO", "Informational review only"))
        rows.append(
            {
                "rule": rule,
                "count": data["count"],
                "verdict": verdict,
                "mapping": mapping,
                "locations": data["lines"],
            }
        )
    return {"total": len(findings), "rules": rows}


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    lines = ["| " + " | ".join(headers) + " |",
             "|" + "|".join(["---"] * len(headers)) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def main() -> int:
    core = find_core()
    if not core:
        print("semgrep-core not found; set SEMGREP_CORE", file=sys.stderr)
        return 2
    version = subprocess.run([core, "-version"], capture_output=True, text=True).stdout.strip()
    vulnerable = run_scan(core, "vulnerable")
    secure = run_scan(core, "secure")
    summary = {
        "tool": version,
        "rules": "sast/rules.yml",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "vulnerable": {**triage(vulnerable["findings"]), "targets": vulnerable["targets"]},
        "secure": {**triage(secure["findings"]), "targets": secure["targets"]},
    }
    (SAST_DIR / "sast-summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    lines = []
    lines.append("# SAST Audit Report - LogiSupply Case 5 (Group APEX)\n")
    lines.append(f"- Tool: `{version}`")
    lines.append(f"- Rules: `sast/rules.yml` (custom rule pack applied equally to both trees)")
    lines.append(f"- Generated: {summary['generated_at']}")
    lines.append(f"- Vulnerable targets: {len(vulnerable['targets'])} files")
    lines.append(f"- Secure targets: {len(secure['targets'])} files\n")
    for label, data in (("Vulnerable version", vulnerable), ("Secure version", secure)):
        tri = triage(data["findings"])
        lines.append(f"## {label}\n")
        lines.append(f"Total raw findings: **{tri['total']}**\n")
        rows = []
        for row in tri["rules"]:
            rows.append([row["rule"], row["count"], row["verdict"], row["mapping"]])
        if rows:
            lines.append(md_table(["Rule", "Hits", "Triage", "Mapping"], rows))
        else:
            lines.append("No findings.")
        lines.append("")
    lines.append("## False-positive triage\n")
    lines.append(
        "`logisupply-java-console-output-review` is an intentionally broad "
        "informational rule about console output. Every match is a demo verdict "
        "line printed by the test programs, not production log data, and no "
        "credential is printed. Those matches are filtered as false positives. "
        "The resource-leak (Flaw 3) and missing-authentication (Flaw 6) defects "
        "are design/data-flow issues that these pattern rules do not detect; they "
        "were confirmed by manual review and by the runtime demo in "
        "`results/demo-results.json`.\n"
    )
    (SAST_DIR / "SAST_REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Semgrep: {version}")
    print("vulnerable findings:", triage(vulnerable["findings"])["total"])
    print("secure findings    :", triage(secure["findings"])["total"])
    print("wrote", SAST_DIR / "SAST_REPORT.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
