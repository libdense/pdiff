#!/usr/bin/env python3
"""Clean-room verifier for `pdiff` (Pure-Softspace / Pure-Softerspace).

Zero external dependencies. Zero `assert` statements. Zero hardcoded user paths.
Runnable cleanly under `python3 -B -O verification/verify_pdiff.py`.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def run_cmd(cmd: list[str], *, cwd: Path = ROOT, timeout: float = 60.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)


def check_wasm_zero_imports(wasm_path: Path) -> tuple[bool, dict[str, Any]]:
    if not wasm_path.is_file():
        return False, {"error": "missing_wasm"}
    wb = wasm_path.read_bytes()
    if len(wb) < 8 or wb[:8] != b"\x00asm\x01\x00\x00\x00":
        return False, {"error": "invalid_wasm_header"}
    pos = 8
    import_secs = 0
    export_secs = 0
    while pos < len(wb):
        sec_id = wb[pos]
        pos += 1
        sec_len = 0
        shift = 0
        while pos < len(wb):
            b = wb[pos]
            pos += 1
            sec_len |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        if pos + sec_len > len(wb):
            return False, {"error": "truncated_section"}
        if sec_id == 2:
            import_secs += 1
        elif sec_id == 7:
            export_secs += 1
        pos += sec_len
    ok = (import_secs == 0) and (export_secs >= 1) and (len(wb) <= 16384)
    return ok, {"size_bytes": len(wb), "import_sections": import_secs, "export_sections": export_secs}


def main() -> int:
    checks: list[dict[str, Any]] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # 1. Native GCC -O3 verify
    bin_native = ROOT / "bin" / "pdiff"
    p_o3 = run_cmd([str(bin_native), "verify"])
    o3_json: dict[str, Any] = {}
    if p_o3.returncode == 0:
        o3_json = json.loads(p_o3.stdout.strip())
    rec(
        "native_o3_verify",
        p_o3.returncode == 0
        and o3_json.get("status") == "PASS"
        and o3_json.get("pass_h_tamper") == "128/128"
        and o3_json.get("hwm1_tamper") == "256/256"
        and o3_json.get("mdl_dummy_rejected") == "64/64"
        and o3_json.get("rewind_memcmp_zero") == 1
        and o3_json.get("sheaf_h1_blocked") == 1
        and o3_json.get("sheaf_h0_merged") == 1,
        f"digest={o3_json.get('parity_digest')} resident={o3_json.get('resident_bytes')}B",
    )

    # 2. GCC -Wstack-usage=4096 (0 warnings) + GCC -O0 & Clang -O3 parity check
    with tempfile.TemporaryDirectory(prefix="pdiff_verify_") as td:
        stk_bin = Path(td) / "pdiff_stk"
        c_stk = run_cmd([
            "gcc", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-ffp-contract=off",
            "-Wstack-usage=4096", "-DPDIFF_NATIVE_MAIN", "-I" + str(ROOT / "include"), "-I" + str(ROOT / "build"),
            str(ROOT / "src" / "pdiff_core.c"), "-o", str(stk_bin),
        ])
        rec("gcc_stack_usage_under_4096", c_stk.returncode == 0, f"rc={c_stk.returncode}")

        o0_bin = Path(td) / "pdiff_o0"
        c_o0 = run_cmd([
            "gcc", "-O0", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-ffp-contract=off",
            "-DPDIFF_NATIVE_MAIN", "-I" + str(ROOT / "include"), "-I" + str(ROOT / "build"),
            str(ROOT / "src" / "pdiff_core.c"), "-o", str(o0_bin),
        ])
        p_o0 = run_cmd([str(o0_bin), "verify"]) if c_o0.returncode == 0 else None
        o0_dig = json.loads(p_o0.stdout.strip()).get("parity_digest") if (p_o0 and p_o0.returncode == 0) else None
        rec("gcc_o0_parity", o0_dig is not None and o0_dig == o3_json.get("parity_digest"), f"o0={o0_dig}")

        if shutil.which("clang"):
            cl_bin = Path(td) / "pdiff_clang"
            c_cl = run_cmd([
                "clang", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-ffp-contract=off",
                "-DPDIFF_NATIVE_MAIN", "-I" + str(ROOT / "include"), "-I" + str(ROOT / "build"),
                str(ROOT / "src" / "pdiff_core.c"), "-o", str(cl_bin),
            ])
            p_cl = run_cmd([str(cl_bin), "verify"]) if c_cl.returncode == 0 else None
            cl_dig = json.loads(p_cl.stdout.strip()).get("parity_digest") if (p_cl and p_cl.returncode == 0) else None
            rec("clang_o3_parity", cl_dig is not None and cl_dig == o3_json.get("parity_digest"), f"clang={cl_dig}")

        # 2b. Glean closed-world seal + -DGLEAN_TRUE runtime proof check
        seal_path = ROOT / "receipts" / "seal_pdiff_world.json"
        seal_ok = False
        seal_detail = "missing_seal"
        if seal_path.is_file():
            seal_j = json.loads(seal_path.read_text(encoding="utf-8"))
            seal_ok = (
                seal_j.get("world") == "pdiff_world"
                and seal_j.get("closed") is True
                and seal_j.get("foreign") == []
            )
            seal_detail = f"world={seal_j.get('world')} closed={seal_j.get('closed')} foreign={seal_j.get('foreign')}"
        gt_bin = Path(td) / "pdiff_glean_true"
        c_gt = run_cmd([
            "gcc", "-O3", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-function", "-ffp-contract=off",
            "-DGLEAN_TRUE", "-DPDIFF_NATIVE_MAIN", "-I" + str(ROOT / "include"), "-I" + str(ROOT / "build"),
            str(ROOT / "src" / "pdiff_core.c"), "-o", str(gt_bin),
        ])
        p_gt = run_cmd([str(gt_bin), "verify"]) if c_gt.returncode == 0 else None
        gt_line = ""
        if p_gt and p_gt.returncode == 0:
            for ln in p_gt.stderr.splitlines():
                if "numbers were asked for" in ln:
                    gt_line = ln.strip()
        gt_ok = bool(p_gt and p_gt.returncode == 0 and "0 of them were wrong" in gt_line)
        rec("glean_closed_world_and_glean_true", seal_ok and gt_ok, f"{seal_detail}; {gt_line}")

        # Real local file-diff CLI test (bidirectional HWM1 BusFrame32 + 1-byte SWAR state table)
        fa = Path(td) / "a.bin"
        fb = Path(td) / "b.bin"
        base_buf = bytearray(b"SOFTSPACE_PDIFF_" * 256)
        fa.write_bytes(bytes(base_buf))
        base_buf[128] ^= 0xFF
        base_buf[1024] ^= 0x5A
        fb.write_bytes(bytes(base_buf))
        p_fd = run_cmd([str(bin_native), "file-diff", str(fa), str(fb)])
        fd_j = json.loads(p_fd.stdout.strip()) if p_fd.returncode == 0 else {}
        rec(
            "cli_file_diff_real_files",
            p_fd.returncode == 0
            and fd_j.get("diff_bytes") == 2
            and fd_j.get("diff_words") == 2
            and fd_j.get("vacuum_words_skipped", 0) > 0
            and fd_j.get("hwm1_verified") == 1
            and fd_j.get("hutter_mdl_accept") is True,
            f"diff_bytes={fd_j.get('diff_bytes')} vac_skip={fd_j.get('vacuum_words_skipped')} hwm1={fd_j.get('hwm1_verified')}",
        )

    # 3. WASM 0-import binary check + Node async CLI bidirectional HWM1/Bus32 parity
    wasm_ok, wasm_info = check_wasm_zero_imports(ROOT / "wasm" / "pdiff.wasm")
    rec("wasm_zero_imports_and_size", wasm_ok, json.dumps(wasm_info))

    p_wasm = run_cmd(["node", str(ROOT / "bin" / "pdiff.mjs"), "verify", "--wasm", "--json"])
    wasm_j = json.loads(p_wasm.stdout.strip()) if p_wasm.returncode == 0 else {}
    rec(
        "wasm_node_async_parity",
        p_wasm.returncode == 0
        and wasm_j.get("status") == "PASS"
        and wasm_j.get("parity_digest") == o3_json.get("parity_digest"),
        f"wasm_digest={wasm_j.get('parity_digest')} bytes={wasm_j.get('wasm_bytes')}",
    )

    p_wdiff = run_cmd(["node", str(ROOT / "bin" / "pdiff.mjs"), "diff", "--wasm", "--json"])
    wdiff_j = json.loads(p_wdiff.stdout.strip()) if p_wdiff.returncode == 0 else {}
    rec(
        "wasm_bidirectional_bus32_cli",
        p_wdiff.returncode == 0 and wdiff_j.get("hwm1_verified") == 1 and wdiff_j.get("dirty_count") == 2,
        f"hwm1={wdiff_j.get('hwm1_verified')} mac={wdiff_j.get('bus32_mac64')}",
    )

    # 4. Lean 4.37.1 pure-kernel theorem check
    lean_bin = shutil.which("lean")
    if lean_bin:
        p_lean = run_cmd([lean_bin, "-DwarningAsError=true", str(ROOT / "lean" / "PdiffProofs.lean")])
        rec("lean_4_37_pure_kernel", p_lean.returncode == 0 and "sorryAx" not in (p_lean.stdout + p_lean.stderr), f"rc={p_lean.returncode}")

    # 5. CUDA RTX 3070 GPU parity + 100M+ SwarmChamber (under GPU flock if binary exists)
    gpu_bin = ROOT / "bin" / "pdiff_gpu_sm86"
    if gpu_bin.is_file():
        flock_bin = shutil.which("flock")
        lock_path = os.path.join(os.sep, "dev", "shm", "colony_rtx3070_gpu.lock")
        gpu_cmd = [flock_bin, lock_path, str(gpu_bin)] if flock_bin else [str(gpu_bin)]
        p_gpu = run_cmd(gpu_cmd, timeout=300.0)
        gpu_j = json.loads(p_gpu.stdout.strip()) if p_gpu.returncode == 0 else {}
        rec(
            "cuda_gpu_parity_and_100m_swarm",
            p_gpu.returncode == 0
            and gpu_j.get("status") == "PASS"
            and gpu_j.get("parity_digest") == o3_json.get("parity_digest")
            and gpu_j.get("n5_memcmp_zero") == 1
            and gpu_j.get("ap7b_coupled") == 1
            and gpu_j.get("hwm1_on_device_daat_verified") == 1
            and gpu_j.get("vacuum_skipped", 0) > 0
            and gpu_j.get("state_updates", 0) > 0
            and gpu_j.get("hot_disk_write_bytes_delta") == 0
            and gpu_j.get("total_cands", 0) >= 100_000_000,
            f"gpu_digest={gpu_j.get('parity_digest')} cands={gpu_j.get('total_cands')} gevals_s={gpu_j.get('Gevals_per_s')}",
        )

    passed = sum(1 for c in checks if c["ok"])
    report = {
        "ok": passed == len(checks),
        "passed": passed,
        "total": len(checks),
        "checks": checks,
    }
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
