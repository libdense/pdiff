#ifndef PDIFF_ABI_H
#define PDIFF_ABI_H

/*
 * pdiff_abi.h — Pure-Softspace / Pure-Softerspace Dual C11/CUDA ABI & Algebraic Primitives
 *
 * Zero-copy reversible branching, O(dirty) diffing, and Sheaf-IPR (H^1 == 0) atomic merging
 * over virtual TB-scale manifolds and real files inside a constant <= 16 KiB L1d cavity.
 *
 * Round 4 Hardened Invariants:
 *   - 0 heap allocations, 0 static LUTs, 0 libm, 0 FMA, 0 strict-aliasing puns
 *   - True 1-byte Highwayman state table: uint8_t [2b N3a trit | 3b heat | 3b flux]
 *     walked 8 sectors/cycle via SWAR uint64_t + ctz64 vacuum skip
 *   - Bidirectional fail-closed 64 B HWM1 frames + 32 B 1-byte-opcode PdiffBusFrame32
 *   - Active fail-closed PdiffHub128.mac32 & PdiffLeaf32.mac32 integrity stamping/verification
 *   - Tight 128 B PdiffMeta128 (0 dead/reserved fields), uncheated N5 WAL epoch+state restore
 *   - Every cavity slab <= 16,384 B (AP-1_LARGE_STATIC_BUF == 0), total resident = 15,488 B
 *   - Exact bit parity across GCC -O0/-O3, Clang -O3, wasm32 (0 imports), and CUDA sm_75/sm_86
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../build/pdiff_world.inc"

#ifdef __CUDACC__
#define PDIFF_HD __host__ __device__ __forceinline__
#define PDIFF_HD_COMPACT __host__ __device__ __forceinline__
#elif defined(__wasm__)
#define PDIFF_HD static inline
#define PDIFF_HD_COMPACT static __attribute__((noinline, minsize))
#else
#define PDIFF_HD static inline
#define PDIFF_HD_COMPACT static inline
#endif

#ifdef __cplusplus
#define PDIFF_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define PDIFF_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* Bidirectional Highwayman HWM1 protocol constants */
#define PDIFF_MAGIC_HWM1       0x314D5748u /* "HWM1" LE */
#define PDIFF_KIND_REQ         0x30464450u /* "PDF0" LE */
#define PDIFF_KIND_RESP        0x31464450u /* "PDF1" LE */
#define PDIFF_KIND_DAAT        0x44464450u /* "PDFD" LE */
#define PDIFF_BUS_KIND_REQ     0u
#define PDIFF_BUS_KIND_RESP    1u
#define PDIFF_BUS_KIND_DAAT    2u
#define PDIFF_DEFAULT_K0       0x50444946464B3031ULL
#define PDIFF_DEFAULT_K1       0x534F465453504143ULL
#define PDIFF_DEFAULT_SEED     0x5044494646534545ULL

/* Pass-H 16-byte carrier constants (26-bit integrity tag -> 128/128 1-bit tamper catch) */
#define PDIFF_PASSH_TAG_BITS   26u
#define PDIFF_PASSH_TAG_MASK   ((1ULL << PDIFF_PASSH_TAG_BITS) - 1ULL)
#define PDIFF_PASSH_MAGIC6     0x2Au /* 6-bit carrier magic in hi[32..37] */

/* 1-Byte Highwayman State Table: [bits 1:0 = N3a trit | bits 4:2 = heat | bits 7:5 = flux] */
#define PDIFF_N3A_VACUUM       0u
#define PDIFF_N3A_N2_DELTA     1u
#define PDIFF_N3A_SHEAF_LOCKED 2u
#define PDIFF_N3A_QUARANTINED  3u

#define PDIFF_HWM1_TBL_SECTORS 1024u /* 1,024 B = 128 SWAR uint64_t words */
#define PDIFF_SWAR_TRIT_MASK   0x0303030303030303ULL

/* Roofline bus routes */
#define PDIFF_BUS_GPU_BATCH    0u
#define PDIFF_BUS_CPU_LOCAL    1u
#define PDIFF_BUS_ASYNC_COLD   2u
#define PDIFF_BUS_N3A_VACUUM   3u

/* Softshape algebraic classes */
#define PDIFF_SHAPE_VACUUM     0u
#define PDIFF_SHAPE_CONST      1u
#define PDIFF_SHAPE_AFFINE     2u
#define PDIFF_SHAPE_GF2_LINEAR 3u
#define PDIFF_SHAPE_MONOTONE   4u
#define PDIFF_SHAPE_BIJECTIVE  5u
#define PDIFF_SHAPE_NONLINEAR  6u

/* L1d Cavity geometry (Total resident state = 15,488 B <= 16,384 B) */
#define PDIFF_HUB_COUNT        32u
#define PDIFF_HUB_SLOTS        6u
#define PDIFF_LEAF_COUNT       256u
#define PDIFF_BRANCH_CAP       (PDIFF_HUB_COUNT + PDIFF_LEAF_COUNT) /* 288 branches (36 * 8 SWAR) */
#define PDIFF_ROOT_PARENT      0xFFFFFFFFu
#define PDIFF_N5_WAL_CAP       64u /* 2,048 B -> 64 32-byte undo records */

/* 1-Byte Operation Codes (ScHwm1BusFrame32 / PdiffBusFrame32) */
#define PDIFF_OP_VERIFY        1u
#define PDIFF_OP_FORK          2u
#define PDIFF_OP_WRITE         3u
#define PDIFF_OP_DIFF          4u
#define PDIFF_OP_MERGE         5u
#define PDIFF_OP_REWIND        6u
#define PDIFF_OP_BENCH         7u
#define PDIFF_OP_SWARM         8u
#define PDIFF_OP_READ          9u
#define PDIFF_OP_FILE_DIFF     10u

/* Status / error codes */
#define PDIFF_OK                    0
#define PDIFF_ERR_INVALID_BRANCH   -1
#define PDIFF_ERR_CAVITY_FULL      -2
#define PDIFF_ERR_SHEAF_H1_CONFLICT -3
#define PDIFF_ERR_WAL_OVERFLOW     -4
#define PDIFF_ERR_HWM1_REJECT      -5
#define PDIFF_ERR_PASSH_TAMPER     -6
#define PDIFF_ERR_QUARANTINED      -7
#define PDIFF_ERR_MDL_REJECTED     -8
#define PDIFF_ERR_MAC_TAMPER       -9

/* ============================================================================
 * _Static_assert-Locked POD ABI Structures
 * ============================================================================ */

/* Pass-H 16-byte carrier: 64-bit payload + 38-bit metadata + 26-bit integrity tag */
typedef struct {
    uint64_t lo;
    uint64_t hi;
} PdiffParticle16;
PDIFF_STATIC_ASSERT(sizeof(PdiffParticle16) == 16u, "PdiffParticle16 == 16 B");

/* Bidirectional fail-closed 32-byte 1-byte-opcode bus frame (ScHwm1BusFrame32) */
typedef struct {
    uint32_t magic;     /* "HWM1" LE */
    uint8_t  opcode;    /* 1-byte opcode (PDIFF_OP_*) */
    uint8_t  kind;      /* 0=REQ, 1=RESP, 2=DAAT */
    uint8_t  hwm_state; /* 1-byte [2b N3a trit | 3b heat | 3b flux] */
    uint8_t  flags;     /* aux flags / leaf indicator */
    uint32_t epoch;     /* monotonic +1 anti-replay epoch */
    uint32_t arg0;      /* branch_id / dst_branch / steps / rc */
    uint64_t arg1;      /* coord / src_branch / payload / digest */
    uint64_t mac64;     /* SipARX-64 MAC over bytes 0..23 */
} PdiffBusFrame32;
PDIFF_STATIC_ASSERT(sizeof(PdiffBusFrame32) == 32u, "PdiffBusFrame32 == 32 B");

/* Bidirectional fail-closed 64-byte Highwayman HWM1 frame */
typedef struct {
    uint32_t magic;
    uint32_t kind;
    uint64_t epoch;
    uint32_t op_code;
    uint32_t branch_id;
    uint64_t coord;
    uint64_t payload;
    uint64_t state_digest;
    uint32_t aux_flags;
    uint32_t n3a_trit;
    uint32_t mac32_lo;
    uint32_t mac32_hi;
} PdiffHwm1Frame64;
PDIFF_STATIC_ASSERT(sizeof(PdiffHwm1Frame64) == 64u, "PdiffHwm1Frame64 == 64 B");

/* L1 O(changed) 20-byte XOR-homomorphic incremental seal */
typedef struct {
    uint32_t w[5];
} PdiffSeal20;
PDIFF_STATIC_ASSERT(sizeof(PdiffSeal20) == 20u, "PdiffSeal20 == 20 B");

/* Sparse N2 XOR slot (16 B) */
typedef struct {
    uint64_t coord;
    uint64_t xor_delta;
} PdiffSlot16;
PDIFF_STATIC_ASSERT(sizeof(PdiffSlot16) == 16u, "PdiffSlot16 == 16 B");

/* Hub branch (128 B = 2 cache lines): up to 6 sparse 64-bit overlays + Bloom64 + active mac32 */
typedef struct {
    uint32_t    parent_id;
    uint16_t    active_mask;
    uint16_t    flags;
    uint64_t    bloom64;
    uint32_t    depth;
    uint32_t    mac32;
    uint64_t    epoch;
    PdiffSlot16 slots[PDIFF_HUB_SLOTS];
} PdiffHub128;
PDIFF_STATIC_ASSERT(sizeof(PdiffHub128) == 128u, "PdiffHub128 == 128 B");

/* Leaf branch (32 B = 1/2 cache line): inherits hub + 1 sparse 64-bit overlay + active mac32 */
typedef struct {
    uint16_t parent_hub;
    uint16_t flags;
    uint32_t bloom32;
    uint64_t coord;
    uint64_t xor_delta;
    uint32_t epoch;
    uint32_t mac32;
} PdiffLeaf32;
PDIFF_STATIC_ASSERT(sizeof(PdiffLeaf32) == 32u, "PdiffLeaf32 == 32 B");

/* ScCavityTree16K-inspired L1d branch cavity (12,288 B <= 16,384 B) */
typedef struct {
    PdiffHub128 hubs[PDIFF_HUB_COUNT];
    PdiffLeaf32 leaves[PDIFF_LEAF_COUNT];
} PdiffCavity12K;
PDIFF_STATIC_ASSERT(sizeof(PdiffCavity12K) == 12288u, "PdiffCavity12K == 12 KiB");

/* True 1-Byte Highwayman State Table (1,024 B): uint8_t [2b N3a trit | 3b heat | 3b flux] */
typedef struct {
    uint8_t sector[PDIFF_HWM1_TBL_SECTORS];
} PdiffHwm1StateTbl;
PDIFF_STATIC_ASSERT(sizeof(PdiffHwm1StateTbl) == 1024u, "PdiffHwm1StateTbl == 1 KiB");

/* N5 involutory XOR WAL entry (32 B) storing exact prev_epoch & prev_state for uncheated rewind */
typedef struct {
    uint32_t branch_id;
    uint8_t  prev_state; /* exact 1-byte HWM1 state table byte before write */
    uint8_t  flags;      /* bit 0 = valid */
    uint16_t op_tag;     /* op code that pushed this WAL record */
    uint64_t coord;
    uint64_t xor_delta;
    uint64_t prev_epoch; /* exact branch epoch before write */
} PdiffWalEntry32;
PDIFF_STATIC_ASSERT(sizeof(PdiffWalEntry32) == 32u, "PdiffWalEntry32 == 32 B");

typedef struct {
    PdiffWalEntry32 entries[PDIFF_N5_WAL_CAP];
} PdiffN5Wal2K;
PDIFF_STATIC_ASSERT(sizeof(PdiffN5Wal2K) == 2048u, "PdiffN5Wal2K == 2 KiB");

/* Tight 128-byte Metadata & Conservation Ledger (0 dead/reserved fields!) */
typedef struct {
    uint64_t    base_seed;
    uint64_t    logical_bytes;
    uint64_t    epoch;
    uint64_t    hwm_in_epoch;
    uint64_t    hwm_out_epoch;
    uint64_t    leaf_alloc_mask[4];
    PdiffSeal20 l1_seal;
    uint32_t    hub_alloc_mask;
    uint32_t    wal_count;
    uint32_t    total_forks;
    uint32_t    total_writes;
    uint32_t    total_merges;
    uint32_t    total_conflicts;
    uint32_t    total_rewinds;
    uint16_t    mdl_accepted;
    uint16_t    mdl_rejected;
    uint32_t    delta_h_collapsed;
} PdiffMeta128;
PDIFF_STATIC_ASSERT(sizeof(PdiffMeta128) == 128u, "PdiffMeta128 == 128 B");

/* Diff summary (64 B, 0 dead fields) */
typedef struct {
    uint32_t    branch_a;
    uint32_t    branch_b;
    uint32_t    dirty_count;
    uint32_t    overlap_count; /* > 0 => H^1 != 0 Sheaf obstruction */
    uint32_t    vacuum_skipped;
    uint32_t    h1_obstruction;
    PdiffSeal20 diff_seal;
    uint32_t    max_heat_flux; /* highest [3b flux | 3b heat] seen in SWAR walk */
    uint64_t    delta_bits;
    uint64_t    logical_bytes;
} PdiffDiffReport64;
PDIFF_STATIC_ASSERT(sizeof(PdiffDiffReport64) == 64u, "PdiffDiffReport64 == 64 B");

/* Selftest summary (96 B) for native/WASM/GPU 5-way parity */
typedef struct {
    uint32_t passed;
    uint32_t pass_h_caught;
    uint32_t pass_h_tested;
    uint32_t hwm1_caught;
    uint32_t hwm1_tested;
    uint32_t rewind_memcmp_zero;
    uint32_t sheaf_h1_blocked;
    uint32_t sheaf_h0_merged;
    uint32_t l1_homomorphic_ok;
    uint32_t n3a_vacuum_ok;
    uint32_t mdl_dummy_rejected;
    uint32_t mdl_dummy_tested;
    uint32_t wal_overflow_safe;
    uint32_t resident_bytes;
    uint64_t logical_bytes;
    uint64_t parity_digest;
    uint64_t seal_lo64;
    uint64_t seal_hi64;
    uint32_t seal_w4;
    uint32_t branches_cap;
} PdiffSelftestReport96;
PDIFF_STATIC_ASSERT(sizeof(PdiffSelftestReport96) == 96u, "PdiffSelftestReport96 == 96 B");

/* ============================================================================
 * Pure-Register Algebraic Primitives (Zero LUTs, Zero Libm, Zero FMA)
 * ============================================================================ */

PDIFF_HD uint8_t pdiff_state_pack(uint8_t trit, uint8_t heat, uint8_t flux) {
    return (uint8_t)((trit & 3u) | ((heat & 7u) << 2u) | ((flux & 7u) << 5u));
}

PDIFF_HD uint8_t pdiff_state_trit(uint8_t s) {
    return (uint8_t)(s & 3u);
}

PDIFF_HD uint8_t pdiff_state_heat(uint8_t s) {
    return (uint8_t)((s >> 2u) & 7u);
}

PDIFF_HD uint8_t pdiff_state_flux(uint8_t s) {
    return (uint8_t)((s >> 5u) & 7u);
}

PDIFF_HD uint8_t pdiff_hwm_tbl_get(const PdiffHwm1StateTbl *tbl, uint32_t idx) {
    return tbl->sector[idx & (PDIFF_HWM1_TBL_SECTORS - 1u)];
}

PDIFF_HD void pdiff_hwm_tbl_set(PdiffHwm1StateTbl *tbl, uint32_t idx, uint8_t state_byte) {
    tbl->sector[idx & (PDIFF_HWM1_TBL_SECTORS - 1u)] = state_byte;
}

PDIFF_HD uint8_t pdiff_n3a_get(const PdiffHwm1StateTbl *tbl, uint32_t idx) {
    return pdiff_state_trit(pdiff_hwm_tbl_get(tbl, idx));
}

PDIFF_HD void pdiff_n3a_set_trit(PdiffHwm1StateTbl *tbl, uint32_t idx, uint8_t trit) {
    uint32_t i = idx & (PDIFF_HWM1_TBL_SECTORS - 1u);
    uint8_t cur = tbl->sector[i];
    tbl->sector[i] = (uint8_t)((cur & 0xFCu) | (trit & 3u));
}

PDIFF_HD uint64_t pdiff_rotl64(uint64_t x, unsigned r) {
    unsigned s = r & 63u;
    return (x << s) | (x >> ((64u - s) & 63u));
}

PDIFF_HD uint64_t pdiff_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

PDIFF_HD uint64_t pdiff_arx64(uint64_t x) {
    x ^= x >> 29u;
    x *= 0x5471DD78105CDF47ULL;
    x ^= x >> 27u;
    x *= 0x723BF0EDF8D23B79ULL;
    return x ^ (x >> 29u);
}

PDIFF_HD uint32_t pdiff_arx32(uint32_t x) {
    x ^= x >> 16u;
    x *= 0x7FEB352Du;
    x ^= x >> 15u;
    x *= 0x846CA68Bu;
    return x ^ (x >> 16u);
}

PDIFF_HD uint32_t pdiff_ctz32_nz(uint32_t x) {
#if defined(__CUDACC__) && defined(__CUDA_ARCH__)
    return (uint32_t)(__ffs((int)x) - 1);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctz(x);
#else
    uint32_t n = 0u;
    while ((x & 1u) == 0u) { x >>= 1u; n++; }
    return n;
#endif
}

PDIFF_HD uint32_t pdiff_ctz64(uint64_t x) {
    if (x == 0ULL) return 64u;
#if defined(__CUDACC__) && defined(__CUDA_ARCH__)
    return (uint32_t)(__ffsll((long long)x) - 1);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctzll(x);
#else
    uint32_t n = 0u;
    while ((x & 1ULL) == 0ULL) { x >>= 1u; n++; }
    return n;
#endif
}

PDIFF_HD uint32_t pdiff_popcnt64(uint64_t x) {
#if defined(__CUDACC__) && defined(__CUDA_ARCH__)
    return (uint32_t)__popcll(x);
#elif defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_popcountll(x);
#else
    x = x - ((x >> 1u) & 0x5555555555555555ULL);
    x = (x & 0x3333333333333333ULL) + ((x >> 2u) & 0x3333333333333333ULL);
    return (uint32_t)((((x + (x >> 4u)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56u);
#endif
}

PDIFF_HD uint64_t pdiff_load_le64(const uint8_t *p) {
    return ((uint64_t)p[0])        | ((uint64_t)p[1] << 8u)  |
           ((uint64_t)p[2] << 16u) | ((uint64_t)p[3] << 24u) |
           ((uint64_t)p[4] << 32u) | ((uint64_t)p[5] << 40u) |
           ((uint64_t)p[6] << 48u) | ((uint64_t)p[7] << 56u);
}

PDIFF_HD_COMPACT void pdiff_sipround(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3) {
    *v0 += *v1; *v1 = pdiff_rotl64(*v1, 13u); *v1 ^= *v0; *v0 = pdiff_rotl64(*v0, 32u);
    *v2 += *v3; *v3 = pdiff_rotl64(*v3, 16u); *v3 ^= *v2;
    *v0 += *v3; *v3 = pdiff_rotl64(*v3, 21u); *v3 ^= *v0;
    *v2 += *v1; *v1 = pdiff_rotl64(*v1, 17u); *v1 ^= *v2; *v2 = pdiff_rotl64(*v2, 32u);
}

/* Tail-safe SipARX-64 MAC (zero strict-aliasing puns, byte-exact across all arches) */
PDIFF_HD_COMPACT uint64_t pdiff_hwm1_mac64(const uint8_t *buf, size_t nbytes, uint64_t k0, uint64_t k1) {
    uint64_t v0 = 0x736F6D6570736575ULL ^ k0;
    uint64_t v1 = 0x646F72616E646F6DULL ^ k1;
    uint64_t v2 = 0x6C7967656E657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    size_t off = 0u;
    for (; off + 8u <= nbytes; off += 8u) {
        uint64_t m = pdiff_load_le64(buf + off);
        v3 ^= m;
        pdiff_sipround(&v0, &v1, &v2, &v3);
        pdiff_sipround(&v0, &v1, &v2, &v3);
        v0 ^= m;
    }
    if (off < nbytes) {
        uint64_t tail = ((uint64_t)nbytes & 0xFFULL) << 56u;
        for (size_t b = 0u; off + b < nbytes; ++b) {
            tail |= ((uint64_t)buf[off + b]) << (b * 8u);
        }
        v3 ^= tail;
        pdiff_sipround(&v0, &v1, &v2, &v3);
        pdiff_sipround(&v0, &v1, &v2, &v3);
        v0 ^= tail;
    }
    v2 ^= 0xFFULL ^ (uint64_t)nbytes;
    for (uint32_t r = 0u; r < 4u; ++r) pdiff_sipround(&v0, &v1, &v2, &v3);
    return (v0 ^ v1) ^ (v2 ^ v3);
}

/* Bidirectional fail-closed 64-byte HWM1 seal & verify */
PDIFF_HD_COMPACT void pdiff_hwm1_seal(PdiffHwm1Frame64 *f, uint32_t kind, uint64_t epoch, uint64_t k0, uint64_t k1) {
    f->magic = PDIFF_MAGIC_HWM1;
    f->kind  = kind;
    f->epoch = epoch;
    uint64_t tag = pdiff_hwm1_mac64((const uint8_t *)f, 56u, k0, k1);
    f->mac32_lo = (uint32_t)(tag & 0xFFFFFFFFu);
    f->mac32_hi = (uint32_t)(tag >> 32u);
}

PDIFF_HD_COMPACT bool pdiff_hwm1_verify(const PdiffHwm1Frame64 *f, uint32_t exp_kind,
                                        uint64_t *last_epoch, uint64_t k0, uint64_t k1) {
    if (!f || !last_epoch) return false;
    if (*last_epoch == 0xFFFFFFFFFFFFFFFFULL) return false;
    if (f->magic != PDIFF_MAGIC_HWM1 || f->kind != exp_kind) return false;
    if (f->epoch != (*last_epoch + 1ULL)) return false;
    uint64_t tag = pdiff_hwm1_mac64((const uint8_t *)f, 56u, k0, k1);
    uint32_t diff = ((uint32_t)(tag & 0xFFFFFFFFu) ^ f->mac32_lo) |
                    ((uint32_t)(tag >> 32u) ^ f->mac32_hi);
    if (diff != 0u) return false;
    *last_epoch = f->epoch;
    return true;
}

/* Bidirectional fail-closed 32-byte 1-byte-opcode PdiffBusFrame32 seal & verify */
PDIFF_HD_COMPACT void pdiff_bus32_seal(PdiffBusFrame32 *f, uint8_t kind, uint32_t epoch, uint64_t k0, uint64_t k1) {
    f->magic = PDIFF_MAGIC_HWM1;
    f->kind  = kind;
    f->epoch = epoch;
    f->mac64 = pdiff_hwm1_mac64((const uint8_t *)f, 24u, k0, k1);
}

PDIFF_HD_COMPACT bool pdiff_bus32_verify(const PdiffBusFrame32 *f, uint8_t exp_kind,
                                         uint64_t *last_epoch, uint64_t k0, uint64_t k1) {
    if (!f || !last_epoch) return false;
    if (*last_epoch >= 0xFFFFFFFFULL) return false;
    if (f->magic != PDIFF_MAGIC_HWM1 || f->kind != exp_kind) return false;
    if ((uint64_t)f->epoch != (*last_epoch + 1ULL)) return false;
    uint64_t tag = pdiff_hwm1_mac64((const uint8_t *)f, 24u, k0, k1);
    if ((tag ^ f->mac64) != 0ULL) return false;
    *last_epoch = (uint64_t)f->epoch;
    return true;
}

/* Active fail-closed Hub & Leaf MAC32 integrity authentication (O(active) ctz64 walk) */
PDIFF_HD uint32_t pdiff_hub_compute_mac32(const PdiffHub128 *h) {
    uint64_t acc = ((uint64_t)h->parent_id) |
                   ((uint64_t)h->active_mask << 32u) |
                   ((uint64_t)h->flags << 48u);
    acc = pdiff_arx64(acc ^ h->bloom64 ^ ((uint64_t)h->depth << 32u) ^ h->epoch ^ 0x48554233324D4143ULL);
    uint32_t m = (uint32_t)h->active_mask & ((1u << PDIFF_HUB_SLOTS) - 1u);
    while (m != 0u) {
        uint32_t s = pdiff_ctz32_nz(m);
        m &= (m - 1u);
        acc = pdiff_arx64(acc ^ h->slots[s].coord ^ pdiff_rotl64(h->slots[s].xor_delta, s * 7u + 13u));
    }
    return (uint32_t)((acc ^ (acc >> 32u)) & 0xFFFFFFFFu);
}

PDIFF_HD_COMPACT uint32_t pdiff_leaf_compute_mac32(const PdiffLeaf32 *lf) {
    uint64_t acc = ((uint64_t)lf->parent_hub) |
                   ((uint64_t)lf->flags << 16u) |
                   ((uint64_t)lf->bloom32 << 32u);
    acc = pdiff_arx64(acc ^ lf->coord ^ pdiff_rotl64(lf->xor_delta, 17u) ^
                      ((uint64_t)lf->epoch << 11u) ^ 0x4C45414633324D41ULL);
    return (uint32_t)((acc ^ (acc >> 32u)) & 0xFFFFFFFFu);
}

/* Roofline bus router */
PDIFF_HD uint32_t pdiff_decide_bus(uint64_t working_set_bytes, uint32_t batch_size, uint32_t n3a_trit) {
    if ((n3a_trit & 3u) == PDIFF_N3A_VACUUM) return PDIFF_BUS_N3A_VACUUM;
    if (batch_size >= 65536u) return PDIFF_BUS_GPU_BATCH;
    if (working_set_bytes <= 524288ULL && batch_size <= 4096u) return PDIFF_BUS_CPU_LOCAL;
    return PDIFF_BUS_GPU_BATCH;
}

/* N4 virtual immutable base generator (0 B base array, spans 0..2^64-1 words) */
PDIFF_HD uint64_t pdiff_n4_base_word(uint64_t seed, uint64_t coord) {
    return pdiff_splitmix64(seed ^ (coord * 0x9E3779B97F4A7C15ULL));
}

/* Coordinate hash for Bloom64/Bloom32 fast-read path */
PDIFF_HD uint64_t pdiff_coord_bloom64(uint64_t coord) {
    uint64_t h = pdiff_splitmix64(coord ^ 0xB100464000000001ULL);
    return (1ULL << (h & 63u)) | (1ULL << ((h >> 8u) & 63u));
}

PDIFF_HD uint32_t pdiff_coord_bloom32(uint64_t coord) {
    uint64_t h = pdiff_splitmix64(coord ^ 0xB100432000000002ULL);
    return (1u << ((uint32_t)h & 31u)) | (1u << ((uint32_t)(h >> 8u) & 31u));
}

/* ============================================================================
 * L1 O(changed) 20-Byte XOR-Homomorphic Incremental Seal
 * Exact GF(2)-linear operator per coordinate:
 *   L1_delta(c, 0) == 0
 *   L1_delta(c, a ^ b) == L1_delta(c, a) ^ L1_delta(c, b)
 * ============================================================================ */

PDIFF_HD_COMPACT uint64_t pdiff_gf2_lin64(uint64_t key, uint64_t delta) {
    uint64_t m0 = pdiff_splitmix64(key ^ 0xA0761D6478BD642FULL);
    uint64_t m1 = pdiff_splitmix64(key ^ 0xE7037ED1A0B428DBULL);
    uint64_t m2 = pdiff_splitmix64(key ^ 0x8EBC6AF09C88C6E3ULL);
    unsigned r0 = (unsigned)(m0 & 63u);
    unsigned r1 = (unsigned)((m0 >> 6u) & 63u);
    unsigned r2 = (unsigned)((m1 >> 12u) & 63u);
    unsigned r3 = (unsigned)((m2 >> 18u) & 63u);
    return (pdiff_rotl64(delta, r0) & m0) ^
           (pdiff_rotl64(delta, r1) & m1) ^
           (pdiff_rotl64(delta, r2) & m2) ^
           pdiff_rotl64(delta, r3);
}

#ifdef __cplusplus
#define PDIFF_ZERO_INIT {}
#else
#define PDIFF_ZERO_INIT {0}
#endif

PDIFF_HD uint64_t pdiff_glean_n2_apply(uint64_t val, uint64_t xor_delta) {
    pdiff_world w = PDIFF_ZERO_INIT;
    w.slot_val[0] = val;
    pdiff_n2_overlay_step(&w, (int64_t)xor_delta);
    return w.slot_val[0];
}

PDIFF_HD uint64_t pdiff_glean_n2_rewind(uint64_t val, uint64_t xor_delta) {
    pdiff_world w = PDIFF_ZERO_INIT;
    w.slot_val[0] = val;
    pdiff_n2_overlay_step_back(&w, (int64_t)xor_delta);
    return w.slot_val[0];
}

PDIFF_HD uint64_t pdiff_glean_sheaf_merge_slot(uint64_t val, uint64_t src_delta, uint32_t has_conflict) {
    pdiff_world w = PDIFF_ZERO_INIT;
    w.slot_val[0] = val;
    pdiff_sheaf_h0_merge_step(&w, (int64_t)src_delta, (int64_t)has_conflict);
    return w.slot_val[0];
}

PDIFF_HD uint8_t pdiff_glean_n5_frame_fwd(uint8_t tile, uint8_t neigh, uint32_t frame_idx, uint32_t blk_id) {
    pdiff_world w = PDIFF_ZERO_INIT;
    w.tile_b[0] = (uint32_t)tile;
    pdiff_n5_gpu_frame_step(&w, (int64_t)neigh, (int64_t)frame_idx, (int64_t)blk_id);
    return (uint8_t)(w.tile_b[0] & 0xFFu);
}

PDIFF_HD uint8_t pdiff_glean_n5_frame_back(uint8_t tile, uint8_t neigh, uint32_t frame_idx, uint32_t blk_id) {
    pdiff_world w = PDIFF_ZERO_INIT;
    w.tile_b[0] = (uint32_t)tile;
    pdiff_n5_gpu_frame_step_back(&w, (int64_t)neigh, (int64_t)frame_idx, (int64_t)blk_id);
    return (uint8_t)(w.tile_b[0] & 0xFFu);
}

PDIFF_HD_COMPACT void pdiff_seal20_xor_update(PdiffSeal20 *s, uint64_t coord, uint64_t xor_delta) {
    uint64_t k0 = pdiff_splitmix64(coord ^ 0x115EA12000000001ULL);
    uint64_t k1 = pdiff_splitmix64(coord ^ 0x115EA12000000002ULL);
    uint64_t k2 = pdiff_splitmix64(coord ^ 0x115EA12000000003ULL);
    uint64_t d0 = pdiff_gf2_lin64(k0, xor_delta);
    uint64_t d1 = pdiff_gf2_lin64(k1, xor_delta);
    uint64_t d2 = pdiff_gf2_lin64(k2, xor_delta);
    pdiff_world w = PDIFF_ZERO_INIT;
    for (uint32_t i = 0u; i < 5u; ++i) w.seal_w[i] = s->w[i];
    pdiff_l1_seal20_step(&w, (int64_t)d0, (int64_t)d1, (int64_t)d2);
    for (uint32_t i = 0u; i < 5u; ++i) s->w[i] = w.seal_w[i];
}

PDIFF_HD_COMPACT void pdiff_seal20_xor_rewind(PdiffSeal20 *s, uint64_t coord, uint64_t xor_delta) {
    uint64_t k0 = pdiff_splitmix64(coord ^ 0x115EA12000000001ULL);
    uint64_t k1 = pdiff_splitmix64(coord ^ 0x115EA12000000002ULL);
    uint64_t k2 = pdiff_splitmix64(coord ^ 0x115EA12000000003ULL);
    uint64_t d0 = pdiff_gf2_lin64(k0, xor_delta);
    uint64_t d1 = pdiff_gf2_lin64(k1, xor_delta);
    uint64_t d2 = pdiff_gf2_lin64(k2, xor_delta);
    pdiff_world w = PDIFF_ZERO_INIT;
    for (uint32_t i = 0u; i < 5u; ++i) w.seal_w[i] = s->w[i];
    pdiff_l1_seal20_step_back(&w, (int64_t)d0, (int64_t)d1, (int64_t)d2);
    for (uint32_t i = 0u; i < 5u; ++i) s->w[i] = w.seal_w[i];
}

PDIFF_HD void pdiff_seal20_xor_merge(PdiffSeal20 *dst, const PdiffSeal20 *src) {
    pdiff_world w = PDIFF_ZERO_INIT;
    for (uint32_t i = 0u; i < 5u; ++i) w.seal_w[i] = dst->w[i];
    pdiff_l1_seal20_merge(&w, (int64_t)src->w[0], (int64_t)src->w[1],
                          (int64_t)src->w[2], (int64_t)src->w[3], (int64_t)src->w[4]);
    for (uint32_t i = 0u; i < 5u; ++i) dst->w[i] = w.seal_w[i];
}

PDIFF_HD bool pdiff_seal20_eq(const PdiffSeal20 *a, const PdiffSeal20 *b) {
    uint32_t diff = 0u;
    for (uint32_t i = 0u; i < 5u; ++i) diff |= (a->w[i] ^ b->w[i]);
    return diff == 0u;
}

/* ============================================================================
 * Pass-H 16-Byte Carrier (26-bit SipARX Integrity -> 128/128 1-Bit Tamper Catch)
 * ============================================================================ */

PDIFF_HD_COMPACT uint32_t pdiff_pass_h_tag26(uint64_t lo, uint64_t meta38) {
    uint64_t h0 = pdiff_arx64(lo ^ 0x5041535348313601ULL);
    uint64_t h1 = pdiff_arx64(meta38 ^ 0x5041535348313602ULL);
    uint64_t mix = pdiff_splitmix64(h0 ^ pdiff_rotl64(h1, 19u) ^ (lo + meta38));
    return (uint32_t)((mix ^ (mix >> 26u)) & PDIFF_PASSH_TAG_MASK);
}

PDIFF_HD PdiffParticle16 pdiff_pass_h_pack(uint64_t payload64, uint32_t coord32, uint32_t branch6) {
    uint64_t meta38 = ((uint64_t)coord32) |
                      (((uint64_t)(branch6 & 0x3Fu)) << 32u);
    uint64_t keyed_meta = meta38 ^ ((uint64_t)PDIFF_PASSH_MAGIC6 << 32u);
    uint32_t tag26 = pdiff_pass_h_tag26(payload64, keyed_meta);
    PdiffParticle16 p;
    p.lo = payload64;
    p.hi = (meta38 & 0x3FFFFFFFFFULL) | ((uint64_t)tag26 << 38u);
    return p;
}

PDIFF_HD bool pdiff_pass_h_verify(PdiffParticle16 p) {
    uint64_t meta38 = p.hi & 0x3FFFFFFFFFULL;
    uint32_t stored = (uint32_t)((p.hi >> 38u) & PDIFF_PASSH_TAG_MASK);
    uint64_t keyed_meta = meta38 ^ ((uint64_t)PDIFF_PASSH_MAGIC6 << 32u);
    uint32_t expect = pdiff_pass_h_tag26(p.lo, keyed_meta);
    return (stored ^ expect) == 0u;
}

/* ============================================================================
 * Hutter 2x MDL Cutoff, WAFOM Direction Generator & Softshape Classifier
 * ============================================================================ */

/* Hutter 2x MDL cutoff: strictly requires bits_saved > 2 * delta_bits */
PDIFF_HD bool pdiff_hutter_mdl_accept(uint64_t bits_saved, uint64_t delta_bits) {
    if (delta_bits == 0ULL) return false;
    if (delta_bits > (0xFFFFFFFFFFFFFFFFULL >> 1u)) return false;
    return bits_saved > (2ULL * delta_bits);
}

/* Zero-LUT WAFOM carry-XOR direction number generator */
PDIFF_HD uint64_t pdiff_wafom_dir64(uint32_t bit_idx, uint64_t dim_salt) {
    return pdiff_splitmix64(dim_salt ^ ((uint64_t)(bit_idx + 1u) * 0x9E3779B97F4A7C15ULL));
}

/* Softshape classifier */
PDIFF_HD uint32_t pdiff_softshape_classify(uint64_t f0, uint64_t f1, uint64_t f2, uint64_t f3,
                                           uint64_t f_xor12, uint64_t f_sum12) {
    if ((f0 | f1 | f2 | f3) == 0ULL) return PDIFF_SHAPE_VACUUM;
    if (f0 == f1 && f1 == f2 && f2 == f3) return PDIFF_SHAPE_CONST;
    if (f_xor12 == (f1 ^ f2 ^ f0)) return PDIFF_SHAPE_GF2_LINEAR;
    if ((uint64_t)(f_sum12 - f0) == (uint64_t)((f1 - f0) + (f2 - f0))) return PDIFF_SHAPE_AFFINE;
    if (f0 <= f1 && f1 <= f2 && f2 <= f3) return PDIFF_SHAPE_MONOTONE;
    if (f0 != f1 && f0 != f2 && f0 != f3 && f1 != f2 && f1 != f3 && f2 != f3) return PDIFF_SHAPE_BIJECTIVE;
    return PDIFF_SHAPE_NONLINEAR;
}

/* Register-only 64-bit XOR-merge verifier law for SwarmChamber QMC (compact, zero-spill) */
PDIFF_HD uint64_t pdiff_eval_branch_law(uint64_t w0, uint64_t w1, uint64_t base_v, uint64_t delta_v) {
#ifndef __wasm__
    if (w0 == 0ULL) return base_v;
    if ((w0 >> 16u) == 0ULL) {
        uint32_t ins = (uint32_t)w0;
        uint32_t dst = (ins >> 3u) & 3u;
        if (dst != 0u) return base_v;
        uint32_t op  = ins & 7u;
        uint32_t sa  = (ins >> 5u) & 3u;
        uint32_t sb  = (ins >> 7u) & 3u;
        uint64_t a = (sa == 0u) ? base_v : (sa == 1u) ? delta_v : (sa == 2u) ? w0 : w1;
        uint64_t b = (sb == 0u) ? base_v : (sb == 1u) ? delta_v : (sb == 2u) ? w0 : w1;
        if      (op == 1u) return a ^ b;
        else if (op == 2u) return a + b;
        else if (op == 3u) return a - b;
        else if (op == 4u) return a & b;
        else if (op == 5u) return a | b;
        else if (op == 6u) return pdiff_rotl64(a, (unsigned)((ins >> 9u) & 63u));
        else if (op == 7u) return a ^ (a >> 1u);
        return a;
    }
#endif
    uint64_t r0 = base_v;
    uint64_t r1 = delta_v;
    uint64_t r2 = w0;
    uint64_t r3 = w1;
    uint64_t prog = w0;
    for (uint32_t s = 0u; s < 4u && prog != 0ULL; ++s, prog >>= 16u) {
        uint32_t ins = (uint32_t)(prog & 0xFFFFu);
        if (ins == 0u) continue;
        uint32_t op  = ins & 7u;
        uint32_t dst = (ins >> 3u) & 3u;
        uint32_t sa  = (ins >> 5u) & 3u;
        uint32_t sb  = (ins >> 7u) & 3u;
        uint64_t a = (sa == 0u) ? r0 : (sa == 1u) ? r1 : (sa == 2u) ? r2 : r3;
        uint64_t b = (sb == 0u) ? r0 : (sb == 1u) ? r1 : (sb == 2u) ? r2 : r3;
        uint64_t res = a;
        if      (op == 1u) res = a ^ b;
        else if (op == 2u) res = a + b;
        else if (op == 3u) res = a - b;
        else if (op == 4u) res = a & b;
        else if (op == 5u) res = a | b;
        else if (op == 6u) res = pdiff_rotl64(a, (unsigned)((ins >> 9u) & 63u));
        else if (op == 7u) res = a ^ (a >> 1u);
        if      (dst == 0u) r0 = res;
        else if (dst == 1u) r1 = res;
        else if (dst == 2u) r2 = res;
        else                r3 = res;
    }
    return r0;
}

#endif /* PDIFF_ABI_H */
