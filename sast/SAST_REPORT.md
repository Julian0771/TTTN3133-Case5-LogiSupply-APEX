# SAST Audit Report - LogiSupply Case 5 (Group APEX)

- Tool: `semgrep-core version: 1.123.0`
- Rules: `sast/rules.yml` (custom rule pack applied equally to both trees)
- Generated: 2026-12-14T22:24:40
- Vulnerable targets: 6 files
- Secure targets: 6 files

## Vulnerable version

Total raw findings: **13**

| Rule | Hits | Triage | Mapping |
|---|---|---|---|
| logisupply-cpp-predictable-temp-file | 1 | TP | Flaw 5 - TOCTOU temp file |
| logisupply-cpp-weak-prng | 2 | TP | Flaw 2 - Weak PRNG |
| logisupply-java-command-injection | 1 | TP | Flaw 4 - Command injection |
| logisupply-java-console-output-review | 8 | FP/INFO | Informational review only |
| logisupply-python-redos-nested-quantifier | 1 | TP | Flaw 1 - ReDoS |

## Secure version

Total raw findings: **10**

| Rule | Hits | Triage | Mapping |
|---|---|---|---|
| logisupply-java-console-output-review | 10 | FP/INFO | Informational review only |

## False-positive triage

`logisupply-java-console-output-review` is an intentionally broad informational rule about console output. Every match is a demo verdict line printed by the test programs, not production log data, and no credential is printed. Those matches are filtered as false positives. The resource-leak (Flaw 3) and missing-authentication (Flaw 6) defects are design/data-flow issues that these pattern rules do not detect; they were confirmed by manual review and by the runtime demo in `results/demo-results.json`.
