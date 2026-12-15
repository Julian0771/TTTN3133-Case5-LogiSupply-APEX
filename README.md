# LogiSupply — Case Study 5 Security Demo

**TTTN3133 Secure Programming · Group Project · Group APEX · Case Study 5**

**Interactive HTML demo:** https://julian0771.github.io/TTTN3133-Case5-LogiSupply-APEX/interactive.html  
**GitHub repository:** https://github.com/Julian0771/TTTN3133-Case5-LogiSupply-APEX

This repository contains a minimal, runnable reconstruction of the six flaws in Case Study 5
(LogiSupply Global IoT Supply Chain & Warehouse Vault), together with their secure refactors, a
reproduction harness, measured evidence, and a Semgrep SAST audit.

> ⚠️ **Educational code only.** The `src/vulnerable` tree is intentionally insecure. Run it only on
> an isolated local machine. Do not deploy any vulnerable file to a network or production system.

## Group

| Matric | Name | Primary responsibility |
|---|---|---|
| A206734 | ZHU LIYU | Security architect: DFD, trust boundaries, STRIDE, Flaw 6; report integration |
| A206675 | Xiong Weijie | API and cryptography: Flaws 2 and 4; session tokens and command-injection defence |
| A207423 | LIU XIAOWEI | Systems and operations: Flaws 3 and 5; pool lifecycle and temporary-file handling |
| A206706 | AILE | SAST and quality: Flaw 1, demo harness, SAST audit and regression checks |

All members contributed 25% of the project.

## What is inside

```
src/vulnerable/             intentionally vulnerable implementations
  inventory_search.py       Flaw 1  ReDoS (CPython re, nested quantifier)
  SessionKeyGenerator.cpp   Flaw 2  rand()/srand(time(NULL)) session tokens
  InventoryDAO.java         Flaw 3  connection leak on the error path
  BarcodeService.java       Flaw 4  command injection through cmd.exe
  InventoryExport.cpp       Flaw 5  fixed temporary path / TOCTOU race
  TelemetryServer.java      Flaw 6  unauthenticated IoT telemetry endpoint
src/secure/                 the same six components after refactoring
run_demo.py                 builds both trees and runs all six experiments
results/demo-results.json   machine-readable evidence used in the report
results/demo-output.txt     console transcript
sast/rules.yml              Semgrep rule pack applied to both trees
sast/run_sast.py            runs semgrep-core and writes the SAST summary
sast/SAST_REPORT.md         human-readable audit report with false-positive triage
sast/semgrep-*.json         raw scanner output
docs/                       report, slides and speaker script (PDF)
```

## Prerequisites

- **Java:** JDK 21 or newer (`java` and `javac` on `PATH`). Tested with OpenJDK 21.0.6.
- **Python:** 3.10 or newer. The demo harness uses only the standard library. Tested with 3.12.14.
- **C++ compiler:** `g++` or `zig` 0.17.1 capable of C++17. On Windows the secure C++ files call
  `BCryptGenRandom` (link with `bcrypt`) and `CreateFileA`; on POSIX replace these with
  `getrandom()`/`urandom` and `open(..., O_CREAT | O_EXCL)`.
- **SAST (optional for the demo, required for the audit):** Semgrep OSS core 1.123.0. If you install
  it in a local virtual environment, set `SEMGREP_CORE` to the `semgrep-core` executable path.

The authoring machine used a project-local `.venv` for `semgrep` and `zig`. No global tools were
installed for the project.

## Run the demonstration

From this directory:

```bash
python run_demo.py
```

The harness compiles the Java sources into `build/vulnerable` and `build/secure`, compiles the C++
programs with `zig c++` (or `g++` when available), and runs one controlled experiment for each
flaw. Every experiment compares the vulnerable and secure build on the same input. The result is
written to `results/demo-results.json` and `results/demo-output.txt`.

Expected summary after a successful run:

| Flaw | Vulnerability | Vulnerable build | Secure build |
|---|---|---|---|
| 1 | ReDoS | 5,001-char input does not finish in 2 s | rejected with `length_exceeds_64` in 0.0 ms |
| 2 | Weak PRNG | seed recovered in 31 tries; next token predicted | 61 time seeds tried; no match; 128-bit CSPRNG token |
| 3 | Resource leak | pool drains 3/3 → 0/3; valid query fails | pool stays 3/3; valid query returns stock=321 |
| 4 | Command injection | injected `echo` runs | payload rejected; valid `12345` accepted |
| 5 | TOCTOU temp file | victim file overwritten through a hard link | victim intact; random export file created |
| 6 | Unauthenticated IoT | no-key POST 200 sets stock 0 | 401 / 422; valid key sets stock 95 |

Exact values are in `results/demo-results.json` (the report and slides are generated from that file).

## Run the SAST audit

```bash
python sast/run_sast.py
```

The script runs `semgrep-core` with `sast/rules.yml` over both source trees and writes:

- `sast/semgrep-vulnerable.json` and `sast/semgrep-secure.json` — raw output;
- `sast/sast-summary.json` — counts and triage data;
- `sast/SAST_REPORT.md` — readable summary.

Results: the vulnerable tree produced 13 raw findings, of which **5 are true positives** covering
Flaws 1, 2, 4 and 5, and 8 are informational console-output matches that were filtered as false
positives. The secure tree produced **0 security findings** (10 informational matches filtered).
Flaws 3 and 6 were confirmed by manual review and the runtime demo because they are lifecycle and
authorisation semantics that the pattern rules do not detect.

## Notes on the reconstruction

- The case study gives endpoints, mechanisms and impacts, not a full repository. This project builds
  a faithful minimal version of each mechanism rather than reproducing an unavailable production
  codebase.
- Flaw 1 uses CPython 3.12's backtracking `re` engine with the exact pattern from the case. During
  preliminary measurements the Java 21 engine optimised this simple nested pattern and did not
  reproduce the blow-up; the unrolled pattern and length cap are language-independent.
- The Flaw 3 experiment uses a bounded connection-pool simulator so that exhaustion is deterministic.
- The Flaw 4 secure demo returns validated barcode text as simulated output; it does not generate a
  barcode image, and the harness is a command-line reproduction of the API input logic, not an HTTP
  service.
- The Flaw 5 experiment uses a Windows hard link to a synthetic victim file to reproduce a similar
  overwrite impact to the POSIX symlink scenario; it is not a symbolic-link mechanism. The demo
  directory is not ACL-hardened.
- The Flaw 6 secure endpoint uses one shared demonstration API key supplied through the
  `LOGI_API_KEY` environment variable and extracts fields with regular expressions. It does not
  implement per-device identity or full JSON schema validation. A production deployment needs
  per-device credentials, a real JSON parser, TLS/mTLS, replay protection and an audit pipeline.
- The demo is confined to synthetic data on the loopback interface; no real system was tested.

## Deliverables

The project root holds the English report (`report/`), the 12-slide deck (`slides/`), the slide-by-slide
speaker script (`script/`), the live demo script (`script/`), and the interactive HTML demo (`web/`).
PDF copies of the report, slides and scripts are also included in `docs/`; the interactive demo at
`docs/interactive.html` / `docs/index.html` keeps all six demo videos in the bottom gallery and
embeds a Flaw's code-walkthrough video inside that Flaw's stage when selected (assets in
`docs/videos/` and `docs/code-videos/`; Flaw 01 demo at 0.8×, all other videos at 0.9×).
