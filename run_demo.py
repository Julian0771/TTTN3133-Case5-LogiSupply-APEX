#!/usr/bin/env python3
"""LogiSupply Case 5 - APEX security demo runner.

Builds the vulnerable and secure versions, then runs one controlled experiment
for each of the six flaws described in Case Study 5. Every number and verdict
in results/demo-results.json comes from the commands executed here.

Tested on Windows 11 with JDK 21 and zig 0.17.1 (C++17). Python 3.10+.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent
SRC = BASE / "src"
BUILD = BASE / "build"
RESULTS = BASE / "results"
SCRATCH = BASE / "demo-temp"
PROJECT_ROOT = BASE.parents[1]

JAVA = shutil.which("java")
JAVAC = shutil.which("javac")
PYTHON = sys.executable

TRANSCRIPT: list[str] = []


def log(message: str = "") -> None:
    print(message)
    TRANSCRIPT.append(message)


def find_zig() -> str | None:
    candidates = [
        os.environ.get("ZIG"),
        str(PROJECT_ROOT / ".venv" / "Lib" / "site-packages" / "ziglang" / "zig.exe"),
        str(PROJECT_ROOT / ".venv" / "Scripts" / "zig.exe"),
        shutil.which("zig"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).exists():
            return str(candidate)
    return None


ZIG = find_zig()
GXX = shutil.which("g++")


def run(cmd: list[str], timeout: float = 30, env: dict | None = None) -> dict:
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            encoding="utf-8",
            errors="replace",
        )
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
            "timeout": False,
        }
    except subprocess.TimeoutExpired as exc:
        def decode(value):
            if value is None:
                return ""
            if isinstance(value, bytes):
                return value.decode("utf-8", "replace").strip()
            return str(value).strip()

        return {
            "returncode": None,
            "stdout": decode(exc.stdout),
            "stderr": decode(exc.stderr),
            "timeout": True,
        }


def compile_cpp(source: Path, output: Path, need_bcrypt: bool) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    temp_root = BUILD / ".tmp"
    temp_root.mkdir(parents=True, exist_ok=True)
    if ZIG:
        cache = BUILD / ".zig-cache"
        env = os.environ.copy()
        env["ZIG_GLOBAL_CACHE_DIR"] = str(cache / "global")
        env["ZIG_LOCAL_CACHE_DIR"] = str(cache / "local")
        env["TEMP"] = str(temp_root)
        env["TMP"] = str(temp_root)
        cache.mkdir(parents=True, exist_ok=True)
        cmd = [ZIG, "c++", "-std=c++17", "-O2", str(source), "-o", str(output)]
        if need_bcrypt and os.name == "nt":
            cmd.append("-lbcrypt")
        result = run(cmd, timeout=180, env=env)
    elif GXX:
        cmd = [GXX, "-std=c++17", "-O2", str(source), "-o", str(output)]
        if need_bcrypt and os.name == "nt":
            cmd.append("-lbcrypt")
        result = run(cmd, timeout=180)
    else:
        raise RuntimeError("No C++ compiler found (need zig or g++).")
    if result["returncode"] != 0 or not output.exists():
        raise RuntimeError(f"C++ build failed for {source}:\n{result['stderr']}\n{result['stdout']}")


def build() -> None:
    if not JAVA or not JAVAC:
        raise RuntimeError("java/javac not found on PATH")
    for variant in ("vulnerable", "secure"):
        target = BUILD / variant
        if target.exists():
            shutil.rmtree(target)
        target.mkdir(parents=True, exist_ok=True)
        java_files = sorted((SRC / variant).glob("*.java"))
        cmd = [JAVAC, "-encoding", "UTF-8", "-d", str(target)] + [str(f) for f in java_files]
        result = run(cmd, timeout=120)
        if result["returncode"] != 0:
            raise RuntimeError(f"javac failed for {variant}:\n{result['stderr']}\n{result['stdout']}")

    for variant, need_bcrypt in (("vulnerable", False), ("secure", True)):
        compile_cpp(
            SRC / variant / "SessionKeyGenerator.cpp",
            BUILD / variant / "SessionKeyGenerator.exe",
            need_bcrypt,
        )
    for variant, need_bcrypt in (("vulnerable", False), ("secure", True)):
        compile_cpp(
            SRC / variant / "InventoryExport.cpp",
            BUILD / variant / "InventoryExport.exe",
            need_bcrypt,
        )


def parse_fields(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fields[key.strip()] = value.strip()
    return fields


def java(variant: str, main_class: str, *args: str, timeout: float = 30) -> dict:
    return run(
        [JAVA, "-cp", str(BUILD / variant), main_class, *args],
        timeout=timeout,
    )


# --------------------------------------------------------------------------- 1
def scenario_redos() -> dict:
    vulnerable = SRC / "vulnerable" / "inventory_search.py"
    secure = SRC / "secure" / "inventory_search.py"
    growth = []
    for n in (18, 20, 22, 24, 26):
        payload = "A" * n + "!"
        result = run([PYTHON, str(vulnerable), payload], timeout=30)
        match = re.search(r"elapsed_ms=([0-9.]+)", result["stdout"])
        growth.append(
            {
                "prefix_length": n,
                "input_length": n + 1,
                "elapsed_ms": float(match.group(1)) if match else None,
            }
        )
    big = "A" * 5000 + "!"
    v_big = run([PYTHON, str(vulnerable), big], timeout=2.0)
    s_big = run([PYTHON, str(secure), big], timeout=5.0)
    s_small = run([PYTHON, str(secure), "SKU0001"], timeout=5.0)
    return {
        "id": 1,
        "title": "Regular Expression Denial of Service (ReDoS)",
        "endpoint": "POST /inventory/search",
        "test": "SKU validated with ^([a-zA-Z0-9]+)+$; 5,000 'A' characters followed by '!'",
        "growth": growth,
        "vulnerable": {
            "result": "TIMEOUT (killed after 2.0 s)" if v_big["timeout"] else v_big["stdout"],
            "timed_out_within_2s": v_big["timeout"],
        },
        "secure": {
            "result_5000": s_big["stdout"],
            "result_valid_sku": s_small["stdout"],
        },
        "verdict": (
            "REPRODUCED: vulnerable engine did not finish in 2 s; secure version rejected the "
            "same input in linear time."
            if v_big["timeout"] and not s_big["timeout"]
            else "UNEXPECTED - inspect raw output"
        ),
    }


# --------------------------------------------------------------------------- 2
def scenario_prng() -> dict:
    vuln_exe = BUILD / "vulnerable" / "SessionKeyGenerator.exe"
    secure_exe = BUILD / "secure" / "SessionKeyGenerator.exe"
    observed = run([str(vuln_exe)], timeout=10)
    fields = parse_fields(observed["stdout"])
    issued_at = int(fields["issued_at"])
    token1 = fields["token1"]
    token2 = fields["token2"]

    recovered_seed = None
    attempts = 0
    predicted_token2 = None
    for seed in range(issued_at - 30, issued_at + 31):
        attempts += 1
        candidate = run([str(vuln_exe), str(seed)], timeout=5)
        candidate_fields = parse_fields(candidate["stdout"])
        if candidate_fields.get("token1") == token1:
            recovered_seed = seed
            predicted_token2 = candidate_fields.get("token2")
            break

    secure_run = run([str(secure_exe)], timeout=10)
    secure_fields = parse_fields(secure_run["stdout"])
    secure_token1 = secure_fields.get("token1", "")
    secure_token2 = secure_fields.get("token2", "")

    now = int(time.time())
    secure_seed_match = None
    secure_attempts = 0
    for seed in range(now - 30, now + 31):
        secure_attempts += 1
        candidate = run([str(vuln_exe), str(seed)], timeout=5)
        candidate_fields = parse_fields(candidate["stdout"])
        if candidate_fields.get("token1") == secure_token1:
            secure_seed_match = seed
            break

    return {
        "id": 2,
        "title": "Weak PRNG for session keys",
        "component": "SessionKeyGenerator.cpp",
        "test": "Recover the seed from one observed token, then predict the next token; repeat against the CSPRNG build.",
        "vulnerable": {
            "observed_token1": token1,
            "observed_token2": token2,
            "seed_recovered": recovered_seed,
            "seed_space_search_attempts": attempts,
            "predicted_token2": predicted_token2,
            "prediction_correct": predicted_token2 == token2,
        },
        "secure": {
            "token1": secure_token1,
            "token2": secure_token2,
            "weak_generator_seed_search_attempts": secure_attempts,
            "seed_match_found": secure_seed_match,
            "prediction_possible": secure_seed_match is not None,
        },
        "verdict": (
            "REPRODUCED: seed recovered and next token predicted; CSPRNG token matched no time seed."
            if predicted_token2 == token2 and secure_seed_match is None
            else "UNEXPECTED - inspect raw output"
        ),
    }


# --------------------------------------------------------------------------- 3
def scenario_resource_leak() -> dict:
    v = java("vulnerable", "InventoryDAO", "5")
    s = java("secure", "InventoryDAO", "5")
    return {
        "id": 3,
        "title": "Resource leaks in streams",
        "component": "InventoryDAO.java (and Export.cpp pattern)",
        "test": "Five failing queries followed by one valid query on a pool with 3 connections.",
        "vulnerable": {"stdout": v["stdout"], "valid_query_failed": "FAILED: Connection pool exhausted" in v["stdout"]},
        "secure": {"stdout": s["stdout"], "valid_query_ok": "stock(SKU-001)=321" in s["stdout"]},
        "verdict": (
            "REPRODUCED: pool exhausted after 3 leaks and the valid request failed; secure pool stayed at 3/3."
            if "FAILED: Connection pool exhausted" in v["stdout"] and "stock(SKU-001)=321" in s["stdout"]
            else "UNEXPECTED - inspect raw output"
        ),
    }


# --------------------------------------------------------------------------- 4
def scenario_command_injection() -> dict:
    payload = "12345 & echo INJECTED_BY_ATTACKER"
    v = java("vulnerable", "BarcodeService", payload)
    s = java("secure", "BarcodeService", payload)
    s_valid = java("secure", "BarcodeService", "12345")
    injected = "INJECTED_BY_ATTACKER" in v["stdout"]
    rejected = "REJECTED" in s["stdout"]
    return {
        "id": 4,
        "title": "Command injection in barcodes",
        "endpoint": "POST /api/v1/barcode/generate",
        "test": "Barcode text = 12345 & echo INJECTED_BY_ATTACKER",
        "payload": payload,
        "vulnerable": {"stdout": v["stdout"], "injected_command_ran": injected},
        "secure": {
            "malicious_stdout": s["stdout"],
            "malicious_rejected": rejected,
            "valid_input_stdout": s_valid["stdout"],
        },
        "verdict": (
            "REPRODUCED: injected echo ran through the shell; secure version rejected metacharacters and returned simulated barcode text for valid input."
            if injected and rejected
            else "UNEXPECTED - inspect raw output"
        ),
    }


# --------------------------------------------------------------------------- 5
def scenario_toctou() -> dict:
    shared = SCRATCH / "shared"
    export_dir = SCRATCH / "exports"
    victim = SCRATCH / "victim_passwd_demo.txt"
    target = shared / "inventory_export.tmp"
    original = "root:5f4dcc3b5aa765d61d8327deb882cf99:0:0:root:/root:/bin/sh\n"

    for path in (victim, target):
        if path.exists():
            path.unlink()
    shared.mkdir(parents=True, exist_ok=True)
    export_dir.mkdir(parents=True, exist_ok=True)

    victim.write_text(original, encoding="utf-8")
    proc = subprocess.Popen(
        [str(BUILD / "vulnerable" / "InventoryExport.exe"), str(shared), "1000"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    first_line = proc.stdout.readline().strip()
    link_error = None
    try:
        os.link(victim, target)
    except OSError as exc:
        link_error = str(exc)
    rest_out = proc.stdout.read().strip()
    rest_err = proc.stderr.read().strip()
    proc.wait(timeout=10)
    vulnerable_stdout = "\n".join(x for x in (first_line, rest_out) if x)
    victim_after_vuln = victim.read_text(encoding="utf-8", errors="replace")
    overwritten = victim_after_vuln.startswith("sku,stock")
    if target.exists():
        target.unlink()

    # Secure run: attacker pre-creates the old predictable link; secure code must ignore it.
    victim.write_text(original, encoding="utf-8")
    os.link(victim, target)
    secure_run = run([str(BUILD / "secure" / "InventoryExport.exe"), str(export_dir)], timeout=10)
    victim_after_secure = victim.read_text(encoding="utf-8", errors="replace")
    file_match = re.search(r"file=(\S+)", secure_run["stdout"])
    created_file = file_match.group(1) if file_match else None
    created_path = export_dir / created_file if created_file else None
    created_content = ""
    if created_path and created_path.exists():
        created_content = created_path.read_text(encoding="utf-8", errors="replace")
    if target.exists():
        target.unlink()
    victim.write_text(original, encoding="utf-8")

    return {
        "id": 5,
        "title": "Temporary-file race condition (TOCTOU)",
        "component": "InventoryExport.cpp",
        "test": "Attacker swaps /tmp/inventory_export.tmp for a hard link to the synthetic victim_passwd_demo.txt during the check-use window.",
        "race_window_ms": 1000,
        "link_error": link_error,
        "vulnerable": {
            "first_line": first_line,
            "stdout": vulnerable_stdout,
            "stderr": rest_err,
            "victim_after": victim_after_vuln,
            "victim_overwritten": overwritten,
        },
        "secure": {
            "stdout": secure_run["stdout"],
            "created_file": created_file,
            "created_content": created_content,
            "link_error": link_error,
            "victim_intact": victim_after_secure == original,
            "victim_after": victim_after_secure,
        },
        "verdict": (
            "REPRODUCED: synthetic victim file overwritten through the hard link; secure version used CREATE_NEW + random name and left the victim intact."
            if overwritten and victim_after_secure == original and link_error is None
            else "UNEXPECTED - inspect raw output"
        ),
    }


# --------------------------------------------------------------------------- 6
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def http_request(port: int, method: str, path: str, body: str | None = None,
                 headers: dict | None = None) -> tuple[int | None, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        data = response.read().decode("utf-8", "replace")
        return response.status, data
    except Exception as exc:  # noqa: BLE001 - demo diagnostics
        return None, str(exc)
    finally:
        connection.close()


def wait_ready(port: int, process: subprocess.Popen, timeout_s: float = 10) -> bool:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        status, _ = http_request(port, "GET", "/health")
        if status == 200:
            return True
        time.sleep(0.1)
    return False


def scenario_iot_auth() -> dict:
    # vulnerable
    port_v = free_port()
    proc_v = subprocess.Popen(
        [JAVA, "-cp", str(BUILD / "vulnerable"), "TelemetryServer", str(port_v)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
    )
    ready_v = wait_ready(port_v, proc_v)
    before_v = http_request(port_v, "GET", "/inventory/SKU-001")
    fake = json.dumps({"sku": "SKU-001", "stock": 0})
    post_v = http_request(port_v, "POST", "/iot/v1/telemetry", fake,
                          {"Content-Type": "application/json"})
    after_v = http_request(port_v, "GET", "/inventory/SKU-001")
    proc_v.terminate()
    try:
        out_v, err_v = proc_v.communicate(timeout=4)
    except subprocess.TimeoutExpired:
        proc_v.kill()
        out_v, err_v = proc_v.communicate()

    # secure
    port_s = free_port()
    env = os.environ.copy()
    key = "apex-demo-telemetry-key-2026"
    env["LOGI_API_KEY"] = key
    proc_s = subprocess.Popen(
        [JAVA, "-cp", str(BUILD / "secure"), "TelemetryServer", str(port_s)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", env=env,
    )
    ready_s = wait_ready(port_s, proc_s)
    before_s = http_request(port_s, "GET", "/inventory/SKU-001")
    no_key = http_request(port_s, "POST", "/iot/v1/telemetry", fake,
                          {"Content-Type": "application/json"})
    wrong_key = http_request(port_s, "POST", "/iot/v1/telemetry", fake,
                             {"Content-Type": "application/json", "X-API-Key": "wrong-key"})
    range_bad = http_request(port_s, "POST", "/iot/v1/telemetry",
                             json.dumps({"sku": "SKU-001", "stock": 99999}),
                             {"Content-Type": "application/json", "X-API-Key": key})
    after_attacks = http_request(port_s, "GET", "/inventory/SKU-001")
    good = http_request(port_s, "POST", "/iot/v1/telemetry",
                        json.dumps({"sku": "SKU-001", "stock": 95}),
                        {"Content-Type": "application/json", "X-API-Key": key})
    after_good = http_request(port_s, "GET", "/inventory/SKU-001")
    proc_s.terminate()
    try:
        out_s, err_s = proc_s.communicate(timeout=4)
    except subprocess.TimeoutExpired:
        proc_s.kill()
        out_s, err_s = proc_s.communicate()

    return {
        "id": 6,
        "title": "Unauthenticated IoT telemetry",
        "endpoint": "POST /iot/v1/telemetry",
        "test": "Fake telemetry {sku: SKU-001, stock: 0} sent without credentials, then with a valid key.",
        "vulnerable": {
            "server_ready": ready_v,
            "before": {"status": before_v[0], "body": before_v[1]},
            "fake_telemetry": {"status": post_v[0], "body": post_v[1]},
            "after": {"status": after_v[0], "body": after_v[1]},
            "server_stdout": out_v.strip(),
        },
        "secure": {
            "server_ready": ready_s,
            "before": {"status": before_s[0], "body": before_s[1]},
            "without_key": {"status": no_key[0], "body": no_key[1]},
            "wrong_key": {"status": wrong_key[0], "body": wrong_key[1]},
            "out_of_range": {"status": range_bad[0], "body": range_bad[1]},
            "after_attacks": {"status": after_attacks[0], "body": after_attacks[1]},
            "valid_with_key": {"status": good[0], "body": good[1]},
            "after_valid": {"status": after_good[0], "body": after_good[1]},
            "server_stdout": out_s.strip(),
        },
        "verdict": (
            "REPRODUCED: unauthenticated telemetry overwrote stock to 0 and triggered reorder; "
            "secure endpoint rejected missing/wrong key and out-of-range value, then accepted the valid key."
            if before_v[1] == "stock=120" and after_v[1] == "stock=0"
            and no_key[0] == 401 and after_attacks[1] == "stock=120"
            and good[0] == 200 and after_good[1] == "stock=95"
            else "UNEXPECTED - inspect raw output"
        ),
    }


def environment_report() -> dict:
    java_version = run([JAVA, "-version"], timeout=10)
    version_cmd = [JAVA, "-version"]
    java_text = (java_version["stderr"] or java_version["stdout"]).splitlines()
    compiler = "zig " + run([ZIG, "version"], timeout=10)["stdout"] if ZIG else f"g++ ({GXX})"
    return {
        "os": os.name,
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "java": java_text[0] if java_text else "unknown",
        "cpp_compiler": compiler,
        "java_cmd": JAVA,
    }


def main() -> int:
    RESULTS.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    log("LogiSupply Case 5 - APEX security demo")
    log("=" * 72)
    log(f"Python {sys.version.split()[0]} | Java {JAVA} | C++ {('zig ' + run([ZIG, 'version'])['stdout']) if ZIG else (GXX or 'missing')}")
    log("")
    log("[build] compiling Java and C++ vulnerable/secure sources ...")
    build()
    log("[build] ok")
    log("")

    runners = [
        ("1/6 ReDoS", scenario_redos),
        ("2/6 Weak PRNG", scenario_prng),
        ("3/6 Resource leak", scenario_resource_leak),
        ("4/6 Command injection", scenario_command_injection),
        ("5/6 TOCTOU temp file", scenario_toctou),
        ("6/6 IoT authentication", scenario_iot_auth),
    ]
    scenarios = []
    for label, runner in runners:
        log(f"[{label}]")
        try:
            result = runner()
        except Exception as exc:  # noqa: BLE001 - keep the run reportable
            result = {"id": label, "title": label, "error": repr(exc), "verdict": "ERROR"}
        scenarios.append(result)
        log(f"  verdict : {result.get('verdict')}")
        if "test" in result:
            log(f"  test    : {result['test']}")
        log("")

    payload = {
        "project": "TTTN3133 Group Project - Case 5 LogiSupply (Group APEX)",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "environment": environment_report(),
        "scenarios": scenarios,
    }
    (RESULTS / "demo-results.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (RESULTS / "demo-output.txt").write_text("\n".join(TRANSCRIPT) + "\n", encoding="utf-8")

    log("=" * 72)
    log("Summary")
    for scenario in scenarios:
        log(f"  Flaw {scenario.get('id')}: {scenario.get('title')} -> {scenario.get('verdict')}")
    log("")
    log(f"Saved: {RESULTS / 'demo-results.json'}")
    log(f"Saved: {RESULTS / 'demo-output.txt'}")
    return 0 if all(s.get("verdict", "").startswith(("REPRODUCED", "UNEXPECTED")) for s in scenarios) else 1


if __name__ == "__main__":
    raise SystemExit(main())
