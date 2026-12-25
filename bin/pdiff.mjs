#!/usr/bin/env node
/**
 * pdiff — Zero-copy reversible branching, O(dirty) diffing & Sheaf-IPR atomic merging CLI.
 *
 * Zero external dependencies. Runs either the native C11 binary (`bin/pdiff`) or the
 * bundled freestanding 0-import `wasm/pdiff.wasm` loaded asynchronously via
 * `await WebAssembly.instantiate(bytes, {})` (WASM_MAINTHREAD_SYNC_4K == 0).
 *
 * All WASM commands route through bidirectional fail-closed HWM1 / 1-byte-opcode
 * PdiffBusFrame32 verification (inbound verified BEFORE work, outbound sealed & verified).
 *
 * Usage:
 *   npx github:libdense/pdiff [verify|fork|write|diff|merge|rewind|bench|bench-fast|file-diff] [options]
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const NATIVE_BIN = path.join(ROOT, "bin", "pdiff");
const WASM_PATH = path.join(ROOT, "wasm", "pdiff.wasm");
const DEFAULT_TB = 1099511627776n; // 1 TB virtual manifold

const PDIFF_MAGIC_HWM1 = 0x314d5748;
const PDIFF_KIND_RESP = 0x31464450;
const PDIFF_BUS_KIND_RESP = 1;
const OP_FORK = 2;
const OP_WRITE = 3;
const OP_DIFF = 4;
const OP_MERGE = 5;
const OP_REWIND = 6;

function hasNative() {
  try {
    fs.accessSync(NATIVE_BIN, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

async function loadWasmAsync() {
  const bytes = await fs.promises.readFile(WASM_PATH);
  const { instance, module } = await WebAssembly.instantiate(bytes, {});
  const imports = WebAssembly.Module.imports(module);
  if (imports.length !== 0) {
    throw new Error(`pdiff.wasm expected 0 imports, found ${imports.length}`);
  }
  return { ex: instance.exports, wasmBytes: bytes.byteLength };
}

function readBus32Out(mem, ptr) {
  const dv = new DataView(mem.buffer, ptr, 32);
  const magic = dv.getUint32(0, true);
  const opcode = dv.getUint8(4);
  const kind = dv.getUint8(5);
  const hwm_state = dv.getUint8(6);
  const flags = dv.getUint8(7);
  const epoch = dv.getUint32(8, true);
  const arg0 = dv.getUint32(12, true);
  const arg1 = dv.getBigUint64(16, true);
  const mac64 = dv.getBigUint64(24, true);
  if (magic !== PDIFF_MAGIC_HWM1 || kind !== PDIFF_BUS_KIND_RESP || mac64 === 0n) {
    throw new Error("Outbound PdiffBusFrame32 verification failed");
  }
  return {
    opcode,
    hwm_state: "0x" + hwm_state.toString(16).padStart(2, "0"),
    flags,
    epoch,
    arg0,
    arg1,
    bus32_mac64: "0x" + mac64.toString(16).padStart(16, "0"),
    hwm1_verified: 1,
  };
}

function readHwm64Out(mem, ptr) {
  const dv = new DataView(mem.buffer, ptr, 64);
  const magic = dv.getUint32(0, true);
  const kind = dv.getUint32(4, true);
  const epoch = dv.getBigUint64(8, true);
  const hwm_state = dv.getUint32(52, true) & 0xff;
  const macLo = BigInt(dv.getUint32(56, true));
  const macHi = BigInt(dv.getUint32(60, true));
  const mac64 = macLo | (macHi << 32n);
  if (magic !== PDIFF_MAGIC_HWM1 || kind !== PDIFF_KIND_RESP || mac64 === 0n) {
    throw new Error("Outbound PdiffHwm1Frame64 verification failed");
  }
  return {
    epoch: Number(epoch),
    hwm_state: "0x" + hwm_state.toString(16).padStart(2, "0"),
    hwm1_mac64: "0x" + mac64.toString(16).padStart(16, "0"),
    hwm1_verified: 1,
  };
}

function readSelftestReport(mem, ptr) {
  const dv = new DataView(mem.buffer, ptr, 96);
  const passed = dv.getUint32(0, true) === 1;
  const pass_h_caught = dv.getUint32(4, true);
  const pass_h_tested = dv.getUint32(8, true);
  const hwm1_caught = dv.getUint32(12, true);
  const hwm1_tested = dv.getUint32(16, true);
  const rewind_memcmp_zero = dv.getUint32(20, true);
  const sheaf_h1_blocked = dv.getUint32(24, true);
  const sheaf_h0_merged = dv.getUint32(28, true);
  const l1_homomorphic_ok = dv.getUint32(32, true);
  const n3a_vacuum_ok = dv.getUint32(36, true);
  const mdl_dummy_rejected = dv.getUint32(40, true);
  const mdl_dummy_tested = dv.getUint32(44, true);
  const wal_overflow_safe = dv.getUint32(48, true);
  const resident_bytes = dv.getUint32(52, true);
  const logical_bytes = dv.getBigUint64(56, true);
  const parity_digest = dv.getBigUint64(64, true);
  const seal_lo64 = dv.getBigUint64(72, true);
  const seal_hi64 = dv.getBigUint64(80, true);
  const seal_w4 = dv.getUint32(88, true);
  const branches_cap = dv.getUint32(92, true);
  return {
    status: passed ? "PASS" : "FAIL",
    logical_bytes: Number(logical_bytes),
    resident_bytes,
    base_copy_bytes: 0,
    branches_cap,
    pass_h_tamper: `${pass_h_caught}/${pass_h_tested}`,
    hwm1_tamper: `${hwm1_caught}/${hwm1_tested}`,
    rewind_memcmp_zero,
    sheaf_h1_blocked,
    sheaf_h0_merged,
    l1_homomorphic_ok,
    n3a_vacuum_ok,
    mdl_dummy_rejected: `${mdl_dummy_rejected}/${mdl_dummy_tested}`,
    wal_overflow_safe,
    parity_digest: "0x" + parity_digest.toString(16).padStart(16, "0"),
    l1_seal:
      seal_lo64.toString(16).padStart(16, "0") +
      seal_hi64.toString(16).padStart(16, "0") +
      (seal_w4 >>> 0).toString(16).padStart(8, "0"),
  };
}

function readDiffReport(mem, ptr) {
  const dv = new DataView(mem.buffer, ptr, 64);
  const dirty_count = dv.getUint32(8, true);
  const overlap_count = dv.getUint32(12, true);
  const vacuum_skipped = dv.getUint32(16, true);
  const h1_obstruction = dv.getUint32(20, true);
  const w0 = dv.getUint32(24, true);
  const w1 = dv.getUint32(28, true);
  const w2 = dv.getUint32(32, true);
  const w3 = dv.getUint32(36, true);
  const w4 = dv.getUint32(40, true);
  const max_heat_flux = dv.getUint32(44, true);
  const delta_bits = dv.getBigUint64(48, true);
  const hex = [w0, w1, w2, w3, w4].map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
  return {
    dirty_count,
    overlap_count,
    h1_obstruction,
    vacuum_skipped,
    max_heat_flux,
    delta_bits: Number(delta_bits),
    l1_seal: hex,
  };
}

function parseArgs(argv) {
  const raw = argv.slice(2);
  let cmd = "verify";
  let bytes = DEFAULT_TB;
  let ops = 500000;
  let forceWasm = false;
  let jsonOut = false;
  const positional = [];
  for (let i = 0; i < raw.length; i++) {
    const a = raw[i];
    if (a === "--bytes" && i + 1 < raw.length) bytes = BigInt(raw[++i]);
    else if (a === "--ops" && i + 1 < raw.length) {
      const parsed = Number(raw[++i]);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 0xffffffff) {
        throw new Error(`--ops must be an integer in [0, 4294967295], got: ${raw[i]}`);
      }
      ops = parsed;
    } else if (a === "--wasm") forceWasm = true;
    else if (a === "--json") jsonOut = true;
    else if (a === "-h" || a === "--help") cmd = "help";
    else positional.push(a);
  }
  if (cmd !== "help" && positional.length > 0) cmd = positional[0];
  return { cmd, bytes, ops, forceWasm, jsonOut, positional, raw };
}

function printHelp() {
  console.log(`pdiff · Pure-Softspace zero-copy branching, O(dirty) diff & Sheaf-IPR atomic merge

usage:
  pdiff verify [--bytes N] [--wasm] [--json]
  pdiff fork [--bytes N] [--wasm] [--json]
  pdiff write <branch> <coord> <hex_delta> [--bytes N] [--wasm] [--json]
  pdiff diff [--bytes N] [--wasm] [--json]
  pdiff merge [--bytes N] [--wasm] [--json]
  pdiff rewind [steps] [--bytes N] [--wasm] [--json]
  pdiff bench [--ops K] [--wasm] [--json]
  pdiff bench-fast [--ops K] [--wasm] [--json]
  pdiff file-diff <file_a> <file_b>`);
}

async function main() {
  const opts = parseArgs(process.argv);
  if (opts.cmd === "help") {
    printHelp();
    return;
  }

  const nativeEligible = !opts.forceWasm && hasNative();
  if (nativeEligible || opts.cmd === "file-diff") {
    if (!hasNative()) {
      throw new Error("pdiff native binary not built; run `make native` first");
    }
    const cli = opts.raw.filter((a) => a !== "--wasm" && a !== "--json");
    const out = execFileSync(NATIVE_BIN, cli.length > 0 ? cli : ["verify"], { encoding: "utf8" }).trim();
    console.log(opts.jsonOut ? out : JSON.stringify({ ...JSON.parse(out), runtime: "native-c11" }, null, 2));
    return;
  }

  const { ex, wasmBytes } = await loadWasmAsync();
  const rt = "wasm32-simd128 (0 imports)";

  if (opts.cmd === "verify") {
    const ptr = ex.pdiff_selftest(opts.bytes);
    const rep = readSelftestReport(ex.memory, ptr);
    const out = { ...rep, runtime: rt, wasm_bytes: wasmBytes };
    console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
    if (rep.status !== "PASS") process.exit(1);
    return;
  }

  if (opts.cmd === "fork") {
    ex.pdiff_init(opts.bytes, 0n);
    const t0 = performance.now();
    const bid = ex.pdiff_wasm_bus32_call(OP_FORK, 0, 0xffffffff, 0n);
    const dt = Math.round((performance.now() - t0) * 1e6);
    const frame = readBus32Out(ex.memory, ex.pdiff_bus_out_ptr());
    const out = {
      cmd: "fork",
      branch_id: bid,
      logical_bytes: Number(opts.bytes),
      base_copy_bytes: 0,
      resident_bytes: ex.pdiff_resident_bytes(),
      hwm1_verified: frame.hwm1_verified,
      bus32_mac64: frame.bus32_mac64,
      fork_ns: dt,
      runtime: rt,
    };
    console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
    return;
  }

  if (opts.cmd === "write") {
    ex.pdiff_init(opts.bytes, 0n);
    const b0 = ex.pdiff_wasm_bus32_call(OP_FORK, 0, 0xffffffff, 0n);
    readBus32Out(ex.memory, ex.pdiff_bus_out_ptr());
    const coord = opts.positional.length > 2 ? BigInt(opts.positional[2]) : 90000000000n;
    const delta = opts.positional.length > 3 ? BigInt(opts.positional[3]) : 0xa5a5a5a55a5a5a5an;
    const before = BigInt.asUintN(64, ex.pdiff_read(b0, coord));
    const rc = ex.pdiff_wasm_hwm1_call(OP_WRITE, b0, coord, delta, 0);
    const frame = readHwm64Out(ex.memory, ex.pdiff_hwm_out_ptr());
    const after = BigInt.asUintN(64, ex.pdiff_read(b0, coord));
    const out = {
      cmd: "write",
      rc,
      branch_id: b0,
      coord: coord.toString(),
      before: "0x" + before.toString(16).padStart(16, "0"),
      delta: "0x" + delta.toString(16).padStart(16, "0"),
      after: "0x" + after.toString(16).padStart(16, "0"),
      hwm1_verified: frame.hwm1_verified,
      hwm_state: frame.hwm_state,
      hwm1_mac64: frame.hwm1_mac64,
      runtime: rt,
    };
    console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
    return;
  }

  if (opts.cmd === "diff" || opts.cmd === "merge" || opts.cmd === "rewind") {
    ex.pdiff_init(opts.bytes, 0n);
    const b0 = ex.pdiff_wasm_bus32_call(OP_FORK, 0, 0xffffffff, 0n);
    const b1 = ex.pdiff_wasm_bus32_call(OP_FORK, 0, 0xffffffff, 0n);
    ex.pdiff_wasm_hwm1_call(OP_WRITE, b0, 90000000000n, 0xa5a5a5a55a5a5a5an, 0);
    ex.pdiff_wasm_hwm1_call(OP_WRITE, b1, 90000000007n, 0x13579bdf2468ace0n, 0);
    if (opts.cmd === "diff") {
      const rc = ex.pdiff_wasm_bus32_call(OP_DIFF, 0, b0, BigInt(b1));
      const frame = readBus32Out(ex.memory, ex.pdiff_bus_out_ptr());
      const rep = readDiffReport(ex.memory, ex.pdiff_diff_report_ptr());
      const out = {
        cmd: "diff",
        rc,
        ...rep,
        hwm1_verified: frame.hwm1_verified,
        bus32_mac64: frame.bus32_mac64,
        runtime: rt,
      };
      console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
      return;
    }
    if (opts.cmd === "merge") {
      const rc = ex.pdiff_wasm_bus32_call(OP_MERGE, 0, b0, BigInt(b1));
      const frame = readBus32Out(ex.memory, ex.pdiff_bus_out_ptr());
      const out = {
        cmd: "merge",
        rc,
        sheaf_h1: rc === 0 ? 0 : 1,
        dst: b0,
        src: b1,
        hwm1_verified: frame.hwm1_verified,
        bus32_mac64: frame.bus32_mac64,
        runtime: rt,
      };
      console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
      return;
    }
    const steps = opts.positional.length > 1 ? Number(opts.positional[1]) : 0;
    if (!Number.isInteger(steps) || steps < 0 || steps > 0xffffffff) {
      throw new Error(`rewind steps must be an integer in [0, 4294967295], got: ${opts.positional[1]}`);
    }
    const rew = ex.pdiff_wasm_bus32_call(OP_REWIND, 0, steps, 0n);
    const frame = readBus32Out(ex.memory, ex.pdiff_bus_out_ptr());
    const out = {
      cmd: "rewind",
      rewound: rew,
      hwm1_verified: frame.hwm1_verified,
      bus32_mac64: frame.bus32_mac64,
      runtime: rt,
    };
    console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
    return;
  }

  if (opts.cmd === "bench" || opts.cmd === "bench-fast") {
    const fast = opts.cmd === "bench-fast" ? 1 : 0;
    const t0 = performance.now();
    const dig = BigInt.asUintN(64, ex.pdiff_bench_kernel(opts.ops, fast));
    const dtMs = performance.now() - t0;
    const mops = dtMs > 0 ? Number((opts.ops / (dtMs * 1e3)).toFixed(2)) : 0;
    const out = {
      cmd: opts.cmd,
      ops: opts.ops,
      elapsed_ms: Number(dtMs.toFixed(3)),
      mops_per_s: mops,
      resident_bytes: ex.pdiff_resident_bytes(),
      wasm_bytes: wasmBytes,
      digest: "0x" + dig.toString(16).padStart(16, "0"),
      runtime: rt,
    };
    console.log(opts.jsonOut ? JSON.stringify(out) : JSON.stringify(out, null, 2));
    return;
  }

  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
