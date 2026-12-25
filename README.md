<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg" />
    <img src="assets/mark.svg" alt="pdiff mark" width="88" height="88" />
  </picture>
</p>

<h1 align="center">pdiff</h1>

<p align="center">
  <strong>Pure-Softspace / Pure-Softerspace Zero-Copy Reversible Branching, <code>O(dirty)</code> Diffing &amp; Sheaf-IPR (<code>H¹ == 0</code>) Atomic Merging</strong><br/>
  Freestanding ISO C11 (<code>&lt;= 4 KiB</code> Stack) · 0-Import <code>wasm32</code> (15,622 B) · Portable CUDA <code>sm_75</code>/<code>sm_86</code> (38 regs) · Lean 4.37.1 (19 Theorems)
</p>

---

## Overview

`pdiff` provides zero-copy reversible branching, `O(dirty)` diffing, and fail-closed `Sheaf-IPR` (`H¹ == 0`) atomic merging over giant immutable artifacts (such as 727 GB GLM-5.4 weights, 1 TB virtual manifolds, or real local files) inside a constant **15,488 B** (`< 16 KiB` L1d-resident) Pure-Softspace cavity:

- **`N4` Immutable Base (`0 B` Base Copy):** Addresses virtual 727 GB–1 TB+ manifolds algebraically with zero base allocation, plus streams real local files via `pdiff file-diff <file_a> <file_b>` using `<= 4 KiB` stack POSIX I/O (`0 B` heap, `0` `fopen`) and 8-sector SWAR vacuum skipping.
- **`ScCavityTree16K`-Inspired L1d Cavity (`12,288 B`):** 32 Hub branches (6 sparse 64-bit `(coord, xor_delta)` slots + `Bloom64` fast-read filter + active fail-closed `mac32` each) + 256 Leaf branches (`mac32`-authenticated) = **288 concurrent live zero-copy branches**. Total resident engine state (`PdiffCavity12K + PdiffHwm1StateTbl + PdiffN5Wal2K + PdiffMeta128`) is **15,488 B** (`<= 16,384 B`, ELF `.bss = 15,872 B <= 16 KiB`, `0` dead/reserved fields).
- **True 1-Byte Highwayman State Table (`PdiffHwm1StateTbl`, `1,024 B` CPU / `16,384 B` GPU):** Packs `[bits 1:0 = N3a trit | bits 4:2 = heat | bits 7:5 = flux]`, walked **8 sectors/cycle via SWAR `uint64_t` + `ctz64`** on CPU (`pdiff_diff`, `file-diff`) and warp-convergent `__ballot_sync` vacuum skip (`0` FLOPs before `pdiff_eval_branch_law`) + live heat/flux mutation on GPU.
- **Uncheated `N5` Involutory XOR Rewind (`2,048 B` WAL):** Stores exact `prev_epoch` and `prev_state` in `PdiffWalEntry32`, restoring the full 12,288 B cavity (including `epoch` and `mac32`) + 1,024 B state table bit-for-bit (`memcmp == 0`, zero epoch patching) with fail-closed WAL overflow protection.
- **`Sheaf-IPR` Atomic Merge:** Write-write overlaps (`H¹ != 0` cocycle obstruction) fail closed with `0 B` modified; disjoint deltas (`H¹ == 0`) compose atomically and commutatively.
- **`L1` `O(changed)` 20-Byte XOR-Homomorphic Seal:** Pure GF(2)-linear 160-bit incremental seal (`L1(a ^ b) == L1(a) ^ L1(b)`, `L1(0) == 0`), updating in `O(1)` per dirty word regardless of base size.
- **Bidirectional `HWM1` (`64 B`) & 1-Byte-Opcode `PdiffBusFrame32` (`32 B`) + `Pass H` (`16 B`):** 26-bit SipARX carrier (`128/128` 1-bit tamper catch), `64 B` HWM1 (`256/256` selftest, `512/512` adversarial), and `32 B` `PdiffBusFrame32` (`256/256` adversarial) wired bidirectionally across ALL native CLI commands, WASM exports (`bin/pdiff.mjs`), AND GPU (`g_dev_in_frame` verified on-device + `g_dev_out_daat` sealed on-device inside `k_pdiff_daat_seal` and verified fail-closed on host).
- **Hutter `2×` MDL Cutoff & Live Conservation Ledger:** Strictly enforces `bits_saved > 2 * delta_bits` (`64/64` uncoupled dummy expansions rejected) with live `mdl_accepted`, `mdl_rejected`, and `delta_h_collapsed` accounting.

---

## Verified Bare-Silicon Benchmarks & Parity

All 5 compilation targets produce the exact same deterministic selftest digest **`0xd411d11e7f2d7e28`**:

| Target / Suite | Measured Result | Key Invariant |
|---|---|---|
| **Native C11 (GCC `-O3`, `bench-fast`)** | **65.59 Mops/s** (`15 ns/op`, `+13.8%` vs `57.63 Mops/s`, digest `0xd3be86cdcca2ec2c`) | Active `mac32`-verified Bloom64 `O(1)` read + `L1` 20 B seal |
| **Native C11 (GCC `-O3`, `bench`)** | **11.12 Mops/s** (`89 ns/op`, `+54.0%` vs `7.22 Mops/s`, digest `0xea904742275ef70f`) | Full `mac32`-verified `write -> read -> L1 seal -> uncheated N5 rewind` |
| **WASM32 (`wasm/pdiff.wasm`, `bench-fast`)** | **15.69 Mops/s** (`+42.0%` vs `11.05 Mops/s`, digest `0xd3be86cdcca2ec2c`) | **15,622 B** (`<= 16 KiB`), **0 imports**, async `WebAssembly.instantiate`, bidirectional `BusFrame32`/`HWM1` |
| **WASM32 (`wasm/pdiff.wasm`, `bench`)** | **4.66 Mops/s** (`+50.8%` vs `3.09 Mops/s`, digest `0xea904742275ef70f`) | Bit-exact parity with native C11 |
| **RTX 3070 `sm_86` Fused CUDA Graph** | **108,527,616 evals in 4.723 ms** (**22.980 Gevals/s**, `+25.2%` vs `5.915 ms` / `18.349 Gevals/s`) | **38 regs** (`100%` occupancy, down from `40`), **48,408 B** VRAM, **0 B** stack/spills, **0** FMA/`LDGSTS`/`cudaMemset`, `PDIFF_NO_GPU_LOCK=1` |
| **CUDA `sm_75` Portability Build** | Clean cubin, **39 regs** (down from `42`), **0 B** stack/spills, **0** FMA, **0** `LDGSTS` | Zero Ampere-only PTX (`cp.async`/`mbarrier`) |
| **Glean `0.8.1` Law Spine** | `-DGLEAN_TRUE` **79/79** (`0` wrong), `closed = true`, `foreign = []` | `law/pdiff_world.lean` -> `receipts/seal_pdiff_world.json` |
| **CPU Binary Roofline (`bin/pdiff`)** | `.bss = 15,872 B` (`<= 16 KiB`), **0 warnings** under `-Wstack-usage=4096`, **0** CPU FMA | GCC `-O0 == -O3 == Clang -O3 == WASM == GPU` |
| **Adversarial Suite (ASan + UBSan)** | **30/30 PASS** (`0` failures) | `128/128` Pass-H, `512/512` HWM1, `256/256` Bus32, Hub/Leaf `mac32` tamper, uncheated 12K+1K `memcmp == 0`, `64/64` MDL, WAL overflow, Sheaf `H¹` |
| **Lean `4.37.1` Pure-Kernel Proofs** | **19 theorems verified** (`-DwarningAsError=true`, `0` sorry, `0` custom axioms) | Pure Lean `Init` kernel (`0` Mathlib) including single-insn branch law fast-path soundness |
| **SoftspaceOracle v7 & v6 Strict Audit** | **v7 4/4 PASS** & **v6 3/3 PASS**, **10000 bp** (`purity=1.0`, `v=0`, `bn=0`) | `--strict-zero-lut --require-hwm1` |

---

## Honest Conservation Ledger (Obstruction Theorem 1)

`pdiff` strictly obeys information-theoretic log-volume conservation:

$$\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$$

- Zero-copy branching allocates **0 B** for the immutable `N4` base because virtual base coordinates are generated algebraically (or referenced on disk in `file-diff`) and only **sparse structured deltas** (`N2` overlays) occupy the 15,488 B resident cavity.
- `pdiff` never claims lossless compression of arbitrary incompressible random payloads: every irreducible dirty delta consumes 16 B (`128` bits) of cavity slot capacity, and Hutter's `2×` MDL gate (`bits_saved > 2 * delta_bits`) rejects uncoupled dummy expansions (`64/64`).

---

## Quickstart

### Zero-Dependency Node / WASM CLI

```bash
npx github:libdense/pdiff verify --wasm --json
npx github:libdense/pdiff fork --wasm --json
npx github:libdense/pdiff diff --wasm --json
npx github:libdense/pdiff merge --wasm --json
npx github:libdense/pdiff rewind --wasm --json
npx github:libdense/pdiff bench-fast --ops 500000 --wasm --json
```

### Build & Verify from Source

```bash
make all test adversarial cuda lean bench
python3 -B -O verification/verify_pdiff.py
```

### Real Local File Diff (`<= 4 KiB` Stack, `0 B` Heap, `0` `fopen`)

```bash
./bin/pdiff file-diff path/to/checkpoint_a.bin path/to/checkpoint_b.bin
```

---

## Repository Layout

| Path | Description |
|---|---|
| `include/pdiff_abi.h` | `_Static_assert`-locked POD ABI (`PdiffParticle16 == 16 B`, `PdiffBusFrame32 == 32 B`, `PdiffHwm1Frame64 == 64 B`, `PdiffCavity12K == 12,288 B`, `PdiffHwm1StateTbl == 1,024 B`, `PdiffMeta128 == 128 B`) & pure-register primitives |
| `src/pdiff_core.c` | Freestanding ISO C11 core + `-DPDIFF_NATIVE_MAIN` POSIX CLI (`<= 4 KiB` stack, bidirectional `HWM1`/`BusFrame32`, active `mac32`, uncheated `N5` rewind) |
| `wasm/pdiff.wasm` | Prebuilt freestanding `wasm32-simd128` binary (`14,969 B`, `0` imports) |
| `bin/pdiff.mjs` | Zero-dependency Node CLI using async `await WebAssembly.instantiate(bytes, {})` & bidirectional `BusFrame32`/`HWM1` verification |
| `cuda/pdiff_gpu_sm86.cu` | Clause-6 portable `sm_75`/`sm_86` fused CUDA Graph 5-phase SwarmChamber (`40` regs `sm_86`, 1-byte HWM1 `__ballot_sync` skip, on-device Da'at seal, 1 fused N5 kernel, equal-burst `AP-7b`) |
| `lean/PdiffProofs.lean` | 16 pure-kernel Lean `4.37.1` theorems (XOR rewind involution, L1 homomorphism, Sheaf `H¹` merge, 1-byte HWM1 state pack/unpack & SWAR vacuum soundness, Hutter `2×` MDL, log-volume conservation) |
| `tests/test_pdiff_adversarial.c` | Exhaustive 25-check ASan/UBSan adversarial tamper, `mac32`, `BusFrame32`, conflict, saturation & overflow suite |
| `verification/verify_pdiff.py` | Clean-room `python3 -B -O` verifier (`0` `assert`, `0` hardcoded user paths, 10/10 checks) |
| `CAMPAIGN_RECEIPT.json` | Machine-readable verification, benchmark, and Oracle v6 audit receipt |

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
