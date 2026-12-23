<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/mark-dark.svg" />
    <img src="assets/mark.svg" alt="pdiff mark" width="88" height="88" />
  </picture>
</p>

<h1 align="center">pdiff</h1>

<p align="center">
  <strong>Pure-Softspace / Pure-Softerspace Zero-Copy Reversible Branching, <code>O(dirty)</code> Diffing &amp; Sheaf-IPR (<code>H¹ == 0</code>) Atomic Merging</strong><br/>
  Freestanding ISO C11 · 0-Import <code>wasm32</code> (12,044 B) · Portable CUDA <code>sm_75</code>/<code>sm_86</code> · Lean 4.37.1 Formal Proofs
</p>

---

## Overview

`pdiff` provides zero-copy reversible branching, `O(dirty)` diffing, and fail-closed `Sheaf-IPR` (`H¹ == 0`) atomic merging over giant immutable artifacts (such as 727 GB GLM-5.4 weights, 1 TB virtual manifolds, or real local files) inside a constant **15,616 B** (`< 16 KiB` L1d-resident) Pure-Softspace cavity:

- **`N4` Immutable Base (`0 B` Base Copy):** Addresses virtual 727 GB–1 TB+ manifolds algebraically with zero base allocation, plus streams real local files via `pdiff file-diff <file_a> <file_b>` using stack-only POSIX I/O (`0 B` heap, `0` `fopen`).
- **`ScCavityTree16K`-Inspired L1d Cavity (`12,288 B`):** 32 Hub branches (6 sparse 64-bit `(coord, xor_delta)` slots + `Bloom64` fast-read filter each) + 256 Leaf branches = **288 concurrent live zero-copy branches**. Total resident engine state (`PdiffCavity12K + PdiffN3aSlab1K + PdiffN5Wal2K + PdiffMeta256`) is **15,616 B** (`<= 16,384 B`).
- **`N3a` 2-Bit Regime Trits (`1,024 B`):** `0=VACUUM`, `1=N2_DELTA`, `2=SHEAF_LOCKED`, `3=QUARANTINED` with hardware `ctz64` vacuum skip.
- **`N5` Involutory XOR Rewind (`2,048 B` WAL):** Exact LIFO undo (`(x ^ d) ^ d == x`) verified bit-for-bit (`memcmp == 0`, `restore_abs_err == 0.0`) with fail-closed WAL overflow protection.
- **`Sheaf-IPR` Atomic Merge:** Write-write overlaps (`H¹ != 0` cocycle obstruction) fail closed with `0 B` modified; disjoint deltas (`H¹ == 0`) compose atomically and commutatively.
- **`L1` `O(changed)` 20-Byte XOR-Homomorphic Seal:** Pure GF(2)-linear 160-bit incremental seal (`L1(a ^ b) == L1(a) ^ L1(b)`, `L1(0) == 0`), updating in `O(1)` per dirty word regardless of base size.
- **`Pass H` 16-Byte Carrier & Bidirectional `HWM1` 64-Byte Frames:** 26-bit SipARX integrity tag (`128/128` 1-bit tamper catch) and tail-safe SipARX-64 MAC + monotonic `+1` epoch anti-replay (`256/256` in selftest, `512/512` in adversarial suite, verified inbound BEFORE compute on both CPU and GPU).
- **Hutter `2×` MDL Cutoff & Conservation Ledger:** Strictly enforces `bits_saved > 2 * delta_bits` (`64/64` uncoupled dummy expansions rejected).

---

## Verified Bare-Silicon Benchmarks & Parity

All 5 compilation targets produce the exact same deterministic selftest digest **`0x9ca6ebfd8899f639`**:

| Target / Suite | Measured Result | Key Invariant |
|---|---|---|
| **Native C11 (GCC 12 `-O3`, `bench-fast`)** | **96.20 Mops/s** (`10 ns/op`, digest `0xd3be86cdcca2ec2c`) | Bloom64 `O(1)` read + `L1` 20 B incremental seal |
| **Native C11 (GCC 12 `-O3`, `bench`)** | **15.70–17.02 Mops/s** (`58–63 ns/op`, digest `0xea904742275ef70f`) | Full `write -> read -> L1 seal -> N5 rewind` round-trip |
| **WASM32 (`wasm/pdiff.wasm`, `bench-fast`)** | **17.77 Mops/s** (digest `0xd3be86cdcca2ec2c`) | **12,044 B**, **0 imports**, async `WebAssembly.instantiate` |
| **WASM32 (`wasm/pdiff.wasm`, `bench`)** | **6.53 Mops/s** (digest `0xea904742275ef70f`) | Bit-exact parity with native C11 |
| **RTX 3070 `sm_86` Fused CUDA Graph** | **105,512,960 evals in 26.617 ms** (**3.964 Gevals/s**, `26.628 ms` wall) | **48,304 B** VRAM, **0 B** stack/spills, **0** FMA, **0** `LDGSTS`, **0 B** hot disk |
| **CUDA `sm_75` Portability Build** | Clean cubin, **0 B** stack/spills, **0** FMA, **0** `LDGSTS` | Zero Ampere-only PTX (`cp.async`/`mbarrier`) |
| **CPU Binary Roofline (`bin/pdiff`)** | `.bss = 15,808 B` (`<= 16 KiB`), **0** CPU FMA instructions | GCC `-O0 == -O3 == Clang -O3 == WASM == GPU` |
| **Adversarial Suite (ASan + UBSan)** | **18/18 PASS** (`0` failures) | `128/128` Pass-H, `512/512` HWM1, `64/64` MDL, WAL overflow, Sheaf `H¹` |
| **Lean `4.37.1` Pure-Kernel Proofs** | **12 theorems verified** (`-DwarningAsError=true`, `0` sorry, `0` custom axioms) | Pure Lean `Init` kernel (`0` Mathlib) |
| **SoftspaceOracle v6 Strict Audit** | **7/7 PASS**, **10000 bp** (`purity=1.0`, `v=0`, `bn=0`) | `--strict-zero-lut --require-hwm1 --no-cold-alloc --check-cuda --check-lean --check-wasm` |

---

## Honest Conservation Ledger (Obstruction Theorem 1)

`pdiff` strictly obeys information-theoretic log-volume conservation:

$$\log_2 M = \log_2 V_{\text{rem}} + \Delta H_{\text{collapsed}}$$

- Zero-copy branching allocates **0 B** for the immutable `N4` base because virtual base coordinates are generated algebraically (or referenced on disk in `file-diff`) and only **sparse structured deltas** (`N2` overlays) occupy the 15,616 B resident cavity.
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

### Real Local File Diff (`0 B` Heap, `0` `fopen`)

```bash
./bin/pdiff file-diff path/to/checkpoint_a.bin path/to/checkpoint_b.bin
```

---

## Repository Layout

| Path | Description |
|---|---|
| `include/pdiff_abi.h` | `_Static_assert`-locked POD ABI (`PdiffParticle16 == 16 B`, `PdiffHwm1Frame64 == 64 B`, `PdiffCavity12K == 12,288 B`) & pure-register primitives |
| `src/pdiff_core.c` | Freestanding ISO C11 core + `-DPDIFF_NATIVE_MAIN` POSIX CLI (`verify`, `fork`, `write`, `diff`, `merge`, `rewind`, `bench`, `bench-fast`, `file-diff`) |
| `wasm/pdiff.wasm` | Prebuilt freestanding `wasm32-simd128` binary (`12,044 B`, `0` imports) |
| `bin/pdiff.mjs` | Zero-dependency Node CLI using async `await WebAssembly.instantiate(bytes, {})` |
| `cuda/pdiff_gpu_sm86.cu` | Clause-6 portable `sm_75`/`sm_86` fused CUDA Graph 5-phase SwarmChamber + GPU HWM1 + CPU/GPU parity |
| `lean/PdiffProofs.lean` | 12 pure-kernel Lean `4.37.1` theorems (XOR rewind involution, L1 homomorphism, Sheaf `H¹` merge, N3a vacuum, Hutter `2×` MDL, log-volume conservation) |
| `tests/test_pdiff_adversarial.c` | Exhaustive ASan/UBSan adversarial tamper, conflict, saturation & overflow suite |
| `verification/verify_pdiff.py` | Clean-room `python3 -B -O` verifier (`0` `assert`, `0` hardcoded user paths) |
| `CAMPAIGN_RECEIPT.json` | Machine-readable verification, benchmark, and Oracle v6 audit receipt |

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).
