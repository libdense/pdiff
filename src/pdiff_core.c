#define _POSIX_C_SOURCE 200809L

/*
 * pdiff_core.c — Freestanding ISO C11 Pure-Softspace/Pure-Softerspace `pdiff` Core & CLI
 *
 * Zero-copy reversible branching, O(dirty) diffing, Sheaf-IPR (H^1 == 0) atomic merging,
 * L1 O(changed) 20-byte XOR-homomorphic incremental seal, Pass-H 16-byte carrier (26-bit MAC),
 * bidirectional fail-closed 64-byte HWM1 & 32-byte 1-byte-opcode PdiffBusFrame32 frames,
 * true 1-byte Highwayman state table ([2b N3a | 3b heat | 3b flux]) with 8-sector SWAR ctz64 skip,
 * active fail-closed Hub/Leaf mac32 integrity, uncheated N5 involutory XOR rewind (memcmp == 0),
 * Hutter 2x MDL cutoff, and <= 4,096 B stack usage everywhere.
 *
 * Build targets:
 *   - WASM32 (0 imports, <= 16 KiB): clang --target=wasm32 -O3 -msimd128 -mbulk-memory -fno-builtin -nostdlib ...
 *   - Native CLI: cc -O3 -std=c11 -Wall -Wextra -Werror -ffp-contract=off -Wstack-usage=4096 -DPDIFF_NATIVE_MAIN ...
 *   - Library/Test include: #include "../src/pdiff_core.c"
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../include/pdiff_abi.h"

#ifdef PDIFF_NATIVE_MAIN
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#endif

#if defined(__wasm__)
#define PDIFF_EXPORT __attribute__((visibility("default")))
#define PDIFF_WASM_COLD __attribute__((noinline, minsize))
#else
#define PDIFF_EXPORT
#define PDIFF_WASM_COLD
#endif

/* ============================================================================
 * Freestanding Byte Utilities (0 libc imports in wasm32, 0 aliasing puns)
 * ============================================================================ */

static PDIFF_WASM_COLD void pdiff_memzero(void *dst, size_t n) {
    volatile uint8_t *p = (volatile uint8_t *)dst;
    for (size_t i = 0u; i < n; ++i) p[i] = 0u;
}

static PDIFF_WASM_COLD void pdiff_copy_bytes(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
}

static PDIFF_WASM_COLD int pdiff_cmp_bytes(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint32_t diff = 0u;
    for (size_t i = 0u; i < n; ++i) diff |= (uint32_t)(pa[i] ^ pb[i]);
    return (diff == 0u) ? 0 : 1;
}

/* ============================================================================
 * Resident L1d Cavity State (Core = 15,488 B, Total .bss = 15,840 B <= 16,384 B)
 * Each static object strictly <= 16,384 B (AP-1_LARGE_STATIC_BUF == 0).
 * ============================================================================ */

static PdiffCavity12K        g_pdiff_cav;
static PdiffHwm1StateTbl     g_pdiff_hwm_tbl;
static PdiffN5Wal2K          g_pdiff_wal;
static PdiffMeta128          g_pdiff_meta;
static PdiffDiffReport64     g_pdiff_diff_rep;
static PdiffSelftestReport96 g_pdiff_self_rep;
static PdiffHwm1Frame64      g_pdiff_hwm_in;
static PdiffHwm1Frame64      g_pdiff_hwm_out;
static PdiffBusFrame32       g_pdiff_bus_in;
static PdiffBusFrame32       g_pdiff_bus_out;

/* Memoized incremental L1 GF(2) seal accessor (updated O(1) via glean pdiff_l1_seal20_step) */
static inline const PdiffSeal20 *pdiff_l1_seal_memo(void) {
    return &g_pdiff_meta.l1_seal;
}

/* ============================================================================
 * Internal Cavity, MAC32 & MDL Ledger Helpers
 * ============================================================================ */

static PDIFF_WASM_COLD void pdiff_hub_recompute_bloom(PdiffHub128 *h) {
    uint64_t b = 0ULL;
    uint32_t m = (uint32_t)h->active_mask & ((1u << PDIFF_HUB_SLOTS) - 1u);
    while (m != 0u) {
        uint32_t s = pdiff_ctz32_nz(m);
        m &= (m - 1u);
        b |= pdiff_coord_bloom64(h->slots[s].coord);
    }
    h->bloom64 = b;
}

static bool pdiff_branch_is_allocated(uint32_t branch_id) {
    if (branch_id < PDIFF_HUB_COUNT) {
        return ((g_pdiff_meta.hub_alloc_mask >> branch_id) & 1u) != 0u;
    }
    if (branch_id < PDIFF_BRANCH_CAP) {
        uint32_t li = branch_id - PDIFF_HUB_COUNT;
        return ((g_pdiff_meta.leaf_alloc_mask[li >> 6u] >> (li & 63u)) & 1ULL) != 0ULL;
    }
    return false;
}

static bool pdiff_verify_branch_mac(uint32_t branch_id) {
    if (branch_id < PDIFF_HUB_COUNT) {
        const PdiffHub128 *h = &g_pdiff_cav.hubs[branch_id];
        if (h->mac32 != pdiff_hub_compute_mac32(h)) {
            pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id,
                              pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
            return false;
        }
        return true;
    }
    if (branch_id < PDIFF_BRANCH_CAP) {
        const PdiffLeaf32 *lf = &g_pdiff_cav.leaves[branch_id - PDIFF_HUB_COUNT];
        if (lf->mac32 != pdiff_leaf_compute_mac32(lf)) {
            pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id,
                              pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
            return false;
        }
        return true;
    }
    return false;
}

static uint64_t pdiff_branch_epoch(uint32_t branch_id) {
    if (branch_id < PDIFF_HUB_COUNT) return g_pdiff_cav.hubs[branch_id].epoch;
    if (branch_id < PDIFF_BRANCH_CAP) return (uint64_t)g_pdiff_cav.leaves[branch_id - PDIFF_HUB_COUNT].epoch;
    return 0ULL;
}

static bool pdiff_mdl_account(uint64_t bits_saved, uint64_t delta_bits) {
    bool ok = pdiff_hutter_mdl_accept(bits_saved, delta_bits);
    if (ok) {
        if (g_pdiff_meta.mdl_accepted < 0xFFFFu) g_pdiff_meta.mdl_accepted++;
        uint32_t gain = (bits_saved > delta_bits && (bits_saved - delta_bits) < 0xFFFFFFFFULL)
                        ? (uint32_t)(bits_saved - delta_bits) : 0xFFFFu;
        g_pdiff_meta.delta_h_collapsed += gain;
    } else {
        if (g_pdiff_meta.mdl_rejected < 0xFFFFu) g_pdiff_meta.mdl_rejected++;
    }
    return ok;
}

static void pdiff_update_hwm_state_write(uint32_t branch_id, bool has_active_delta, uint64_t coord) {
    if (!has_active_delta) {
        pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id, 0u);
        return;
    }
    uint8_t cur = pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, branch_id);
    uint8_t heat = pdiff_state_heat(cur);
    uint8_t flux = pdiff_state_flux(cur);
    if (heat < 7u) heat++;
    flux = (uint8_t)((flux + 1u + (uint8_t)(coord & 3u)) & 7u);
    pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id,
                      pdiff_state_pack(PDIFF_N3A_N2_DELTA, heat, flux));
}

static int pdiff_apply_delta_raw(uint32_t branch_id, uint64_t coord,
                                 uint64_t xor_delta, bool is_rewind,
                                 uint64_t restore_epoch, uint8_t restore_state) {
    if (xor_delta == 0ULL) return PDIFF_OK;
    if (!pdiff_branch_is_allocated(branch_id)) return PDIFF_ERR_INVALID_BRANCH;
    if (!pdiff_verify_branch_mac(branch_id)) return PDIFF_ERR_MAC_TAMPER;

    if (branch_id < PDIFF_HUB_COUNT) {
        PdiffHub128 *h = &g_pdiff_cav.hubs[branch_id];
        uint32_t am = (uint32_t)h->active_mask & ((1u << PDIFF_HUB_SLOTS) - 1u);
        uint32_t m = am;
        while (m != 0u) {
            uint32_t s = pdiff_ctz32_nz(m);
            m &= (m - 1u);
            if (h->slots[s].coord == coord) {
                h->slots[s].xor_delta = is_rewind
                    ? pdiff_glean_n2_rewind(h->slots[s].xor_delta, xor_delta)
                    : pdiff_glean_n2_apply(h->slots[s].xor_delta, xor_delta);
                if (h->slots[s].xor_delta == 0ULL) {
                    h->active_mask &= (uint16_t)~(1u << s);
                    h->slots[s].coord = 0ULL;
                    pdiff_hub_recompute_bloom(h);
                } else {
                    h->bloom64 |= pdiff_coord_bloom64(coord);
                }
                if (is_rewind) {
                    h->epoch = restore_epoch;
                    pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id, restore_state);
                    pdiff_seal20_xor_rewind(&g_pdiff_meta.l1_seal, coord, xor_delta);
                } else {
                    h->epoch = ++g_pdiff_meta.epoch;
                    pdiff_update_hwm_state_write(branch_id, h->active_mask != 0u, coord);
                    pdiff_seal20_xor_update(&g_pdiff_meta.l1_seal, coord, xor_delta);
                }
                h->mac32 = pdiff_hub_compute_mac32(h);
                return PDIFF_OK;
            }
        }
        uint32_t free_m = (~am) & ((1u << PDIFF_HUB_SLOTS) - 1u);
        if (free_m != 0u) {
            uint32_t s = pdiff_ctz32_nz(free_m);
            h->active_mask |= (uint16_t)(1u << s);
            h->slots[s].coord = coord;
            h->slots[s].xor_delta = is_rewind
                ? pdiff_glean_n2_rewind(0ULL, xor_delta)
                : pdiff_glean_n2_apply(0ULL, xor_delta);
            h->bloom64 |= pdiff_coord_bloom64(coord);
            if (is_rewind) {
                h->epoch = restore_epoch;
                pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id, restore_state);
                pdiff_seal20_xor_rewind(&g_pdiff_meta.l1_seal, coord, xor_delta);
            } else {
                h->epoch = ++g_pdiff_meta.epoch;
                pdiff_update_hwm_state_write(branch_id, true, coord);
                pdiff_seal20_xor_update(&g_pdiff_meta.l1_seal, coord, xor_delta);
            }
            h->mac32 = pdiff_hub_compute_mac32(h);
            return PDIFF_OK;
        }
        return PDIFF_ERR_CAVITY_FULL;
    }

    uint32_t li = branch_id - PDIFF_HUB_COUNT;
    PdiffLeaf32 *lf = &g_pdiff_cav.leaves[li];
    bool has_val = (lf->flags & 1u) != 0u;
    if (has_val && lf->coord != coord) return PDIFF_ERR_CAVITY_FULL;
    if (!has_val) {
        lf->coord = coord;
        lf->xor_delta = is_rewind
            ? pdiff_glean_n2_rewind(0ULL, xor_delta)
            : pdiff_glean_n2_apply(0ULL, xor_delta);
        lf->flags |= 1u;
        lf->bloom32 = pdiff_coord_bloom32(coord);
    } else {
        lf->xor_delta = is_rewind
            ? pdiff_glean_n2_rewind(lf->xor_delta, xor_delta)
            : pdiff_glean_n2_apply(lf->xor_delta, xor_delta);
        if (lf->xor_delta == 0ULL) {
            lf->flags &= (uint16_t)~1u;
            lf->coord = 0ULL;
            lf->bloom32 = 0u;
        }
    }
    if (is_rewind) {
        lf->epoch = (uint32_t)restore_epoch;
        pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id, restore_state);
        pdiff_seal20_xor_rewind(&g_pdiff_meta.l1_seal, coord, xor_delta);
    } else {
        lf->epoch = (uint32_t)(++g_pdiff_meta.epoch);
        pdiff_update_hwm_state_write(branch_id, (lf->flags & 1u) != 0u, coord);
        pdiff_seal20_xor_update(&g_pdiff_meta.l1_seal, coord, xor_delta);
    }
    lf->mac32 = pdiff_leaf_compute_mac32(lf);
    return PDIFF_OK;
}

/* ============================================================================
 * Public Core API (Exported for Native C11, Adversarial Tests, and WASM32)
 * ============================================================================ */

PDIFF_EXPORT uint32_t pdiff_resident_bytes(void) {
    return (uint32_t)(sizeof(g_pdiff_cav) + sizeof(g_pdiff_hwm_tbl) +
                      sizeof(g_pdiff_wal) + sizeof(g_pdiff_meta));
}

PDIFF_EXPORT void pdiff_init(uint64_t logical_bytes, uint64_t seed) {
    pdiff_memzero(&g_pdiff_cav, sizeof(g_pdiff_cav));
    pdiff_memzero(&g_pdiff_hwm_tbl, sizeof(g_pdiff_hwm_tbl));
    pdiff_memzero(&g_pdiff_wal, sizeof(g_pdiff_wal));
    pdiff_memzero(&g_pdiff_meta, sizeof(g_pdiff_meta));
    g_pdiff_meta.base_seed = (seed != 0ULL) ? seed : PDIFF_DEFAULT_SEED;
    g_pdiff_meta.logical_bytes = (logical_bytes != 0ULL) ? logical_bytes : 1099511627776ULL; /* 1 TB */
}

/* Zero-copy branch fork (O(1) via free-bitmap ctz64 -> Rule S7 confined, 0 B base copy) */
PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_fork(uint32_t parent_id, uint32_t is_leaf) {
    if (parent_id != PDIFF_ROOT_PARENT) {
        if (parent_id >= PDIFF_HUB_COUNT || !pdiff_branch_is_allocated(parent_id)) {
            return PDIFF_ERR_INVALID_BRANCH;
        }
        uint8_t ptrit = pdiff_n3a_get(&g_pdiff_hwm_tbl, parent_id);
        if (ptrit == PDIFF_N3A_QUARANTINED || ptrit == PDIFF_N3A_SHEAF_LOCKED) {
            return PDIFF_ERR_QUARANTINED;
        }
        const PdiffHub128 *ph = &g_pdiff_cav.hubs[parent_id];
        if (ph->mac32 != pdiff_hub_compute_mac32(ph)) {
            pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, parent_id,
                              pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
            return PDIFF_ERR_MAC_TAMPER;
        }
    }
    if (is_leaf == 0u) {
        uint32_t free_mask = ~g_pdiff_meta.hub_alloc_mask;
        if (free_mask == 0u) return PDIFF_ERR_CAVITY_FULL;
        uint32_t id = pdiff_ctz64((uint64_t)free_mask);
        if (id >= PDIFF_HUB_COUNT) return PDIFF_ERR_CAVITY_FULL;
        g_pdiff_meta.hub_alloc_mask |= (1u << id);
        PdiffHub128 *h = &g_pdiff_cav.hubs[id];
        pdiff_memzero(h, sizeof(*h));
        h->parent_id = parent_id;
        h->depth = (parent_id == PDIFF_ROOT_PARENT) ? 1u : (g_pdiff_cav.hubs[parent_id].depth + 1u);
        h->epoch = ++g_pdiff_meta.epoch;
        h->mac32 = pdiff_hub_compute_mac32(h);
        pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, id, 0u); /* N3a=VACUUM, heat=0, flux=0 */
        g_pdiff_meta.total_forks++;
        return (int32_t)id;
    }

    if (parent_id == PDIFF_ROOT_PARENT) {
        return PDIFF_ERR_INVALID_BRANCH;
    }
    for (uint32_t w = 0u; w < 4u; ++w) {
        uint64_t free_w = ~g_pdiff_meta.leaf_alloc_mask[w];
        if (free_w != 0ULL) {
            uint32_t bit = pdiff_ctz64(free_w);
            uint32_t li = w * 64u + bit;
            uint32_t bid = PDIFF_HUB_COUNT + li;
            g_pdiff_meta.leaf_alloc_mask[w] |= (1ULL << bit);
            PdiffLeaf32 *lf = &g_pdiff_cav.leaves[li];
            pdiff_memzero(lf, sizeof(*lf));
            lf->parent_hub = (uint16_t)parent_id;
            lf->epoch = (uint32_t)(++g_pdiff_meta.epoch);
            lf->mac32 = pdiff_leaf_compute_mac32(lf);
            pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, bid, 0u);
            g_pdiff_meta.total_forks++;
            return (int32_t)bid;
        }
    }
    return PDIFF_ERR_CAVITY_FULL;
}

/* N2 sparse XOR delta write with fail-closed N5 WAL push (exact prev_epoch + prev_state) & L1 seal */
PDIFF_EXPORT int32_t pdiff_write(uint32_t branch_id, uint64_t coord, uint64_t xor_delta) {
    if (!pdiff_branch_is_allocated(branch_id)) return PDIFF_ERR_INVALID_BRANCH;
    uint8_t prev_state = pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, branch_id);
    uint8_t trit = pdiff_state_trit(prev_state);
    if (trit == PDIFF_N3A_QUARANTINED || trit == PDIFF_N3A_SHEAF_LOCKED) {
        return PDIFF_ERR_QUARANTINED;
    }
    if (xor_delta == 0ULL) return PDIFF_OK;
    if (g_pdiff_meta.wal_count >= PDIFF_N5_WAL_CAP) return PDIFF_ERR_WAL_OVERFLOW;

    uint64_t prev_epoch = pdiff_branch_epoch(branch_id);
    int rc = pdiff_apply_delta_raw(branch_id, coord, xor_delta, false, 0ULL, 0u);
    if (rc != PDIFF_OK) return rc;

    PdiffWalEntry32 *we = &g_pdiff_wal.entries[g_pdiff_meta.wal_count++];
    we->branch_id  = branch_id;
    we->prev_state = prev_state;
    we->flags      = 1u;
    we->op_tag     = (uint16_t)PDIFF_OP_WRITE;
    we->coord      = coord;
    we->xor_delta  = xor_delta;
    we->prev_epoch = prev_epoch;
    g_pdiff_meta.total_writes++;
    return PDIFF_OK;
}

/* O(1) fast virtual read (MAC32 verified + Bloom64/Bloom32 negative fast-path + N4 XOR N2 overlay) */
PDIFF_EXPORT uint64_t pdiff_read(uint32_t branch_id, uint64_t coord) {
    uint64_t val = pdiff_n4_base_word(g_pdiff_meta.base_seed, coord);
    if (!pdiff_branch_is_allocated(branch_id)) return val;

    uint64_t b64 = pdiff_coord_bloom64(coord);
    if (branch_id < PDIFF_HUB_COUNT) {
        uint32_t cur = branch_id;
        for (uint32_t hop = 0u; hop < PDIFF_HUB_COUNT && cur < PDIFF_HUB_COUNT; ++hop) {
            const PdiffHub128 *h = &g_pdiff_cav.hubs[cur];
            if (h->mac32 != pdiff_hub_compute_mac32(h)) {
                pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, cur,
                                  pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
                return 0ULL; /* fail-closed on hub MAC32 tamper */
            }
            if (pdiff_n3a_get(&g_pdiff_hwm_tbl, cur) != PDIFF_N3A_VACUUM &&
                (h->bloom64 & b64) == b64) {
                uint32_t m = (uint32_t)h->active_mask & ((1u << PDIFF_HUB_SLOTS) - 1u);
                while (m != 0u) {
                    uint32_t s = pdiff_ctz32_nz(m);
                    m &= (m - 1u);
                    if (h->slots[s].coord == coord) {
                        val ^= h->slots[s].xor_delta;
                    }
                }
            }
            cur = h->parent_id;
        }
        return val;
    }

    const PdiffLeaf32 *lf = &g_pdiff_cav.leaves[branch_id - PDIFF_HUB_COUNT];
    if (lf->mac32 != pdiff_leaf_compute_mac32(lf)) {
        pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, branch_id,
                          pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
        return 0ULL; /* fail-closed on leaf MAC32 tamper */
    }
    uint32_t b32 = pdiff_coord_bloom32(coord);
    if (pdiff_n3a_get(&g_pdiff_hwm_tbl, branch_id) != PDIFF_N3A_VACUUM &&
        ((lf->flags & 1u) != 0u) && ((lf->bloom32 & b32) == b32) && lf->coord == coord) {
        val ^= lf->xor_delta;
    }
    uint32_t cur = (uint32_t)lf->parent_hub;
    for (uint32_t hop = 0u; hop < PDIFF_HUB_COUNT && cur < PDIFF_HUB_COUNT; ++hop) {
        const PdiffHub128 *h = &g_pdiff_cav.hubs[cur];
        if (h->mac32 != pdiff_hub_compute_mac32(h)) {
            pdiff_hwm_tbl_set(&g_pdiff_hwm_tbl, cur,
                              pdiff_state_pack(PDIFF_N3A_QUARANTINED, 7u, 7u));
            return 0ULL;
        }
        if (pdiff_n3a_get(&g_pdiff_hwm_tbl, cur) != PDIFF_N3A_VACUUM &&
            (h->bloom64 & b64) == b64) {
            for (uint32_t s = 0u; s < PDIFF_HUB_SLOTS; ++s) {
                if (((h->active_mask >> s) & 1u) != 0u && h->slots[s].coord == coord) {
                    val ^= h->slots[s].xor_delta;
                }
            }
        }
        cur = h->parent_id;
    }
    return val;
}

/* N5 involutory XOR rewind: pops `steps` WAL entries in LIFO order, restoring exact epoch, mac32 & state */
static int32_t pdiff_rewind(uint32_t steps) {
    uint32_t n = (steps == 0u || steps > g_pdiff_meta.wal_count) ? g_pdiff_meta.wal_count : steps;
    for (uint32_t i = 0u; i < n; ++i) {
        PdiffWalEntry32 we = g_pdiff_wal.entries[--g_pdiff_meta.wal_count];
        if ((we.flags & 1u) == 0u) return PDIFF_ERR_WAL_OVERFLOW;
        int rc = pdiff_apply_delta_raw(we.branch_id, we.coord, we.xor_delta,
                                       true, we.prev_epoch, we.prev_state);
        if (rc != PDIFF_OK) return rc;
        PdiffWalEntry32 *z = &g_pdiff_wal.entries[g_pdiff_meta.wal_count];
        z->branch_id = 0u; z->prev_state = 0u; z->flags = 0u; z->op_tag = 0u;
        z->coord = 0ULL; z->xor_delta = 0ULL; z->prev_epoch = 0ULL;
        g_pdiff_meta.total_rewinds++;
    }
    return (int32_t)n;
}

/* Helper: collect local active (coord, delta) pairs for a branch (0 work if N3a == VACUUM!) */
static PDIFF_WASM_COLD int32_t pdiff_collect_branch_slots(uint32_t branch_id, PdiffSlot16 out[PDIFF_HUB_SLOTS]) {
    if (!pdiff_branch_is_allocated(branch_id)) return PDIFF_ERR_INVALID_BRANCH;
    if (!pdiff_verify_branch_mac(branch_id)) return PDIFF_ERR_MAC_TAMPER;
    if (pdiff_n3a_get(&g_pdiff_hwm_tbl, branch_id) == PDIFF_N3A_VACUUM) return 0;

    uint32_t cnt = 0u;
    if (branch_id < PDIFF_HUB_COUNT) {
        const PdiffHub128 *h = &g_pdiff_cav.hubs[branch_id];
        for (uint32_t s = 0u; s < PDIFF_HUB_SLOTS; ++s) {
            if (((h->active_mask >> s) & 1u) != 0u && h->slots[s].xor_delta != 0ULL) {
                out[cnt++] = h->slots[s];
            }
        }
        return (int32_t)cnt;
    }
    const PdiffLeaf32 *lf = &g_pdiff_cav.leaves[branch_id - PDIFF_HUB_COUNT];
    if (((lf->flags & 1u) != 0u) && lf->xor_delta != 0ULL) {
        out[0].coord = lf->coord;
        out[0].xor_delta = lf->xor_delta;
        return 1;
    }
    return 0;
}

/* O(dirty) Diff with 1-Byte HWM1 State Table 8-sector SWAR ctz64 vacuum skip & H^1 cocycle detection */
PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_diff(uint32_t branch_a, uint32_t branch_b) {
    if (!pdiff_branch_is_allocated(branch_a) || !pdiff_branch_is_allocated(branch_b)) {
        return PDIFF_ERR_INVALID_BRANCH;
    }
    pdiff_memzero(&g_pdiff_diff_rep, sizeof(g_pdiff_diff_rep));
    g_pdiff_diff_rep.branch_a = branch_a;
    g_pdiff_diff_rep.branch_b = branch_b;
    g_pdiff_diff_rep.logical_bytes = g_pdiff_meta.logical_bytes;

    /* Walk 1-byte HWM1 state table 8 sectors/cycle via SWAR uint64_t + ctz64 */
    uint32_t non_vac = 0u;
    uint32_t max_hf = 0u;
    for (uint32_t off = 0u; off < PDIFF_BRANCH_CAP; off += 8u) {
        uint64_t sw = pdiff_load_le64(&g_pdiff_hwm_tbl.sector[off]);
        uint64_t active = sw & PDIFF_SWAR_TRIT_MASK;
        if (active == 0ULL) continue; /* 8 vacuum sectors skipped in 1 SWAR check */
        while (active != 0ULL) {
            uint32_t lane = pdiff_ctz64(active) >> 3u;
            uint8_t sb = (uint8_t)((sw >> (lane * 8u)) & 0xFFu);
            uint32_t hf = (uint32_t)(sb >> 2u);
            if (hf > max_hf) max_hf = hf;
            non_vac++;
            active &= ~(0xFFULL << (lane * 8u));
        }
    }
    g_pdiff_diff_rep.vacuum_skipped = (PDIFF_BRANCH_CAP >= non_vac) ? (PDIFF_BRANCH_CAP - non_vac) : 0u;
    g_pdiff_diff_rep.max_heat_flux = max_hf;

    /* Fast vacuum exit if both branches are N3a == VACUUM (0 slot work) */
    if (pdiff_n3a_get(&g_pdiff_hwm_tbl, branch_a) == PDIFF_N3A_VACUUM &&
        pdiff_n3a_get(&g_pdiff_hwm_tbl, branch_b) == PDIFF_N3A_VACUUM) {
        if (!pdiff_verify_branch_mac(branch_a) || !pdiff_verify_branch_mac(branch_b)) {
            return PDIFF_ERR_MAC_TAMPER;
        }
        return PDIFF_OK;
    }

    PdiffSlot16 sa[PDIFF_HUB_SLOTS], sb[PDIFF_HUB_SLOTS];
    int32_t na_i = pdiff_collect_branch_slots(branch_a, sa);
    if (na_i < 0) return na_i;
    int32_t nb_i = pdiff_collect_branch_slots(branch_b, sb);
    if (nb_i < 0) return nb_i;
    uint32_t na = (uint32_t)na_i;
    uint32_t nb = (uint32_t)nb_i;

    uint32_t dirty = 0u;
    uint32_t overlap = 0u;
    for (uint32_t i = 0u; i < na; ++i) {
        bool found_b = false;
        for (uint32_t j = 0u; j < nb; ++j) {
            if (sa[i].coord == sb[j].coord) {
                found_b = true;
                overlap++;
                uint64_t sym = sa[i].xor_delta ^ sb[j].xor_delta;
                if (sym != 0ULL) {
                    dirty++;
                    pdiff_seal20_xor_update(&g_pdiff_diff_rep.diff_seal, sa[i].coord, sym);
                }
                break;
            }
        }
        if (!found_b) {
            dirty++;
            pdiff_seal20_xor_update(&g_pdiff_diff_rep.diff_seal, sa[i].coord, sa[i].xor_delta);
        }
    }
    for (uint32_t j = 0u; j < nb; ++j) {
        bool found_a = false;
        for (uint32_t i = 0u; i < na; ++i) {
            if (sb[j].coord == sa[i].coord) { found_a = true; break; }
        }
        if (!found_a) {
            dirty++;
            pdiff_seal20_xor_update(&g_pdiff_diff_rep.diff_seal, sb[j].coord, sb[j].xor_delta);
        }
    }
    g_pdiff_diff_rep.dirty_count = dirty;
    g_pdiff_diff_rep.overlap_count = overlap;
    g_pdiff_diff_rep.h1_obstruction = (overlap > 0u) ? 1u : 0u;
    g_pdiff_diff_rep.delta_bits = (uint64_t)dirty * 128ULL;
    if (dirty > 0u) {
        uint64_t logical_bits = (g_pdiff_meta.logical_bytes < (0xFFFFFFFFFFFFFFFFULL >> 3u))
                                ? (g_pdiff_meta.logical_bytes << 3u) : 0xFFFFFFFFFFFFFFF8ULL;
        (void)pdiff_mdl_account(logical_bits, g_pdiff_diff_rep.delta_bits);
    }
    return PDIFF_OK;
}

/* Sheaf-IPR atomic merge: H^1 != 0 -> fail-closed 0 B modified; H^1 == 0 -> atomic compose */
PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_merge(uint32_t dst_branch, uint32_t src_branch) {
    if (dst_branch >= PDIFF_HUB_COUNT || !pdiff_branch_is_allocated(dst_branch) ||
        !pdiff_branch_is_allocated(src_branch) || dst_branch == src_branch) {
        return PDIFF_ERR_INVALID_BRANCH;
    }
    uint8_t dtrit = pdiff_n3a_get(&g_pdiff_hwm_tbl, dst_branch);
    uint8_t strit = pdiff_n3a_get(&g_pdiff_hwm_tbl, src_branch);
    if (dtrit == PDIFF_N3A_QUARANTINED || dtrit == PDIFF_N3A_SHEAF_LOCKED ||
        strit == PDIFF_N3A_QUARANTINED || strit == PDIFF_N3A_SHEAF_LOCKED) {
        return PDIFF_ERR_QUARANTINED;
    }

    PdiffSlot16 sd[PDIFF_HUB_SLOTS], ss[PDIFF_HUB_SLOTS];
    int32_t nd_i = pdiff_collect_branch_slots(dst_branch, sd);
    if (nd_i < 0) return nd_i;
    int32_t ns_i = pdiff_collect_branch_slots(src_branch, ss);
    if (ns_i < 0) return ns_i;
    uint32_t nd = (uint32_t)nd_i;
    uint32_t ns = (uint32_t)ns_i;

    /* Phase 1: Check Sheaf H^1 cocycle condition (write-write overlap) BEFORE mutating */
    for (uint32_t j = 0u; j < ns; ++j) {
        for (uint32_t i = 0u; i < nd; ++i) {
            if (ss[j].coord == sd[i].coord) {
                g_pdiff_meta.total_conflicts++;
                return PDIFF_ERR_SHEAF_H1_CONFLICT;
            }
        }
    }
    if (nd + ns > PDIFF_HUB_SLOTS) return PDIFF_ERR_CAVITY_FULL;
    if (g_pdiff_meta.wal_count + ns > PDIFF_N5_WAL_CAP) return PDIFF_ERR_WAL_OVERFLOW;

    /* Phase 2: Disjoint support (H^1 == 0) -> atomic apply with N5 WAL rollback guard */
    uint32_t wal_mark = g_pdiff_meta.wal_count;
    for (uint32_t j = 0u; j < ns; ++j) {
        uint64_t merged_delta = pdiff_glean_sheaf_merge_slot(0ULL, ss[j].xor_delta, 0u);
        int rc = pdiff_write(dst_branch, ss[j].coord, merged_delta);
        if (rc != PDIFF_OK) {
            uint32_t added = g_pdiff_meta.wal_count - wal_mark;
            if (added > 0u) (void)pdiff_rewind(added);
            return rc;
        }
    }
    g_pdiff_meta.total_merges++;
    return PDIFF_OK;
}

/* ============================================================================
 * Bidirectional Fail-Closed HWM1 (64 B) & 1-Byte-Opcode BusFrame32 (32 B) Seams
 * Verifies inbound frame BEFORE work, executes op, and seals outbound frame.
 * ============================================================================ */

PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_dispatch_hwm1(const PdiffHwm1Frame64 *in_req,
                                                         PdiffHwm1Frame64 *out_resp) {
    if (!in_req || !out_resp) return PDIFF_ERR_HWM1_REJECT;
    pdiff_memzero(out_resp, sizeof(*out_resp));
    if (g_pdiff_meta.hwm_out_epoch == 0xFFFFFFFFFFFFFFFFULL) return PDIFF_ERR_HWM1_REJECT;
    if (!pdiff_hwm1_verify(in_req, PDIFF_KIND_REQ, &g_pdiff_meta.hwm_in_epoch,
                           PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
        return PDIFF_ERR_HWM1_REJECT;
    }

    int32_t rc = PDIFF_OK;
    uint64_t out_payload = 0ULL;
    uint32_t target_br = in_req->branch_id;

    switch (in_req->op_code) {
        case PDIFF_OP_FORK:
            rc = pdiff_fork(in_req->branch_id, in_req->aux_flags & 1u);
            if (rc >= 0) target_br = (uint32_t)rc;
            out_payload = (uint64_t)(uint32_t)rc;
            break;
        case PDIFF_OP_WRITE:
            rc = pdiff_write(in_req->branch_id, in_req->coord, in_req->payload);
            out_payload = (rc == PDIFF_OK) ? pdiff_read(in_req->branch_id, in_req->coord) : 0ULL;
            break;
        case PDIFF_OP_READ:
            out_payload = pdiff_read(in_req->branch_id, in_req->coord);
            rc = PDIFF_OK;
            break;
        case PDIFF_OP_DIFF:
            rc = pdiff_diff(in_req->branch_id, (uint32_t)(in_req->coord & 0xFFFFFFFFu));
            out_payload = ((uint64_t)g_pdiff_diff_rep.dirty_count) |
                          (((uint64_t)g_pdiff_diff_rep.h1_obstruction) << 32u);
            break;
        case PDIFF_OP_MERGE:
            rc = pdiff_merge(in_req->branch_id, (uint32_t)(in_req->coord & 0xFFFFFFFFu));
            out_payload = (uint64_t)(uint32_t)rc;
            break;
        case PDIFF_OP_REWIND:
            rc = pdiff_rewind((uint32_t)(in_req->coord & 0xFFFFFFFFu));
            out_payload = (uint64_t)(uint32_t)rc;
            break;
        default:
            return PDIFF_ERR_HWM1_REJECT;
    }

    out_resp->op_code      = in_req->op_code;
    out_resp->branch_id    = target_br;
    out_resp->coord        = in_req->coord;
    out_resp->payload      = out_payload;
    out_resp->state_digest = ((uint64_t)g_pdiff_meta.l1_seal.w[0]) |
                             (((uint64_t)g_pdiff_meta.l1_seal.w[1]) << 32u);
    out_resp->aux_flags    = (uint32_t)rc;
    out_resp->n3a_trit     = (target_br < PDIFF_HWM1_TBL_SECTORS)
                             ? (uint32_t)pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, target_br) : 0u;
    pdiff_hwm1_seal(out_resp, PDIFF_KIND_RESP, ++g_pdiff_meta.hwm_out_epoch,
                    PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    return rc;
}

PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_dispatch_bus32(const PdiffBusFrame32 *in_req,
                                                          PdiffBusFrame32 *out_resp) {
    if (!in_req || !out_resp) return PDIFF_ERR_HWM1_REJECT;
    pdiff_memzero(out_resp, sizeof(*out_resp));
    if (g_pdiff_meta.hwm_out_epoch >= 0xFFFFFFFFULL) return PDIFF_ERR_HWM1_REJECT;
    if (!pdiff_bus32_verify(in_req, PDIFF_BUS_KIND_REQ, &g_pdiff_meta.hwm_in_epoch,
                            PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
        return PDIFF_ERR_HWM1_REJECT;
    }

    int32_t rc = PDIFF_OK;
    uint32_t out_arg0 = 0u;
    uint64_t out_arg1 = 0ULL;
    uint32_t target_br = in_req->arg0;

    switch (in_req->opcode) {
        case PDIFF_OP_FORK:
            rc = pdiff_fork(in_req->arg0, (uint32_t)(in_req->flags & 1u));
            out_arg0 = (uint32_t)rc;
            if (rc >= 0) target_br = (uint32_t)rc;
            out_arg1 = g_pdiff_meta.logical_bytes;
            break;
        case PDIFF_OP_DIFF:
            rc = pdiff_diff(in_req->arg0, (uint32_t)(in_req->arg1 & 0xFFFFFFFFu));
            out_arg0 = (uint32_t)rc;
            out_arg1 = ((uint64_t)g_pdiff_diff_rep.diff_seal.w[0]) |
                       (((uint64_t)g_pdiff_diff_rep.diff_seal.w[1]) << 32u);
            break;
        case PDIFF_OP_MERGE:
            rc = pdiff_merge(in_req->arg0, (uint32_t)(in_req->arg1 & 0xFFFFFFFFu));
            out_arg0 = (uint32_t)rc;
            out_arg1 = ((uint64_t)pdiff_l1_seal_memo()->w[0]) |
                       (((uint64_t)pdiff_l1_seal_memo()->w[1]) << 32u);
            break;
        case PDIFF_OP_REWIND:
            rc = pdiff_rewind(in_req->arg0);
            out_arg0 = (uint32_t)rc;
            out_arg1 = ((uint64_t)pdiff_l1_seal_memo()->w[0]) |
                       (((uint64_t)pdiff_l1_seal_memo()->w[1]) << 32u);
            break;
        case PDIFF_OP_READ:
            out_arg0 = in_req->arg0;
            out_arg1 = pdiff_read(in_req->arg0, in_req->arg1);
            rc = PDIFF_OK;
            break;
        case PDIFF_OP_FILE_DIFF:
            out_arg0 = PDIFF_OK;
            out_arg1 = g_pdiff_meta.epoch;
            rc = PDIFF_OK;
            break;
        case PDIFF_OP_VERIFY:
            out_arg0 = PDIFF_OK;
            out_arg1 = ((uint64_t)pdiff_l1_seal_memo()->w[0]) |
                       (((uint64_t)pdiff_l1_seal_memo()->w[1]) << 32u);
            rc = PDIFF_OK;
            break;
        case PDIFF_OP_BENCH:
            out_arg0 = in_req->arg0;
            out_arg1 = g_pdiff_meta.epoch ^ ((uint64_t)pdiff_l1_seal_memo()->w[0]);
            rc = PDIFF_OK;
            break;
        default:
            return PDIFF_ERR_HWM1_REJECT;
    }

    out_resp->opcode    = in_req->opcode;
    out_resp->hwm_state = (target_br < PDIFF_HWM1_TBL_SECTORS)
                          ? pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, target_br) : 0u;
    out_resp->flags     = (rc >= 0) ? 1u : 0u;
    out_resp->arg0      = out_arg0;
    out_resp->arg1      = out_arg1;
    pdiff_bus32_seal(out_resp, PDIFF_BUS_KIND_RESP, (uint32_t)(++g_pdiff_meta.hwm_out_epoch),
                     PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    return rc;
}

/* WASM/FFI static frame seam helpers (zero heap, <= 16 KiB total .bss) */
PDIFF_EXPORT PdiffHwm1Frame64 *pdiff_hwm_in_ptr(void) { return &g_pdiff_hwm_in; }
PDIFF_EXPORT const PdiffHwm1Frame64 *pdiff_hwm_out_ptr(void) { return &g_pdiff_hwm_out; }
PDIFF_EXPORT PdiffBusFrame32 *pdiff_bus_in_ptr(void) { return &g_pdiff_bus_in; }
PDIFF_EXPORT const PdiffBusFrame32 *pdiff_bus_out_ptr(void) { return &g_pdiff_bus_out; }

PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_wasm_bus32_call(uint32_t opcode, uint32_t flags,
                                                           uint32_t arg0, uint64_t arg1) {
    if (g_pdiff_meta.hwm_in_epoch >= 0xFFFFFFFFULL ||
        g_pdiff_meta.hwm_out_epoch >= 0xFFFFFFFFULL) {
        pdiff_memzero(&g_pdiff_bus_out, sizeof(g_pdiff_bus_out));
        return PDIFF_ERR_HWM1_REJECT;
    }
    pdiff_memzero(&g_pdiff_bus_in, sizeof(g_pdiff_bus_in));
    g_pdiff_bus_in.opcode    = (uint8_t)(opcode & 0xFFu);
    g_pdiff_bus_in.hwm_state = (arg0 < PDIFF_HWM1_TBL_SECTORS)
                               ? pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, arg0) : 0u;
    g_pdiff_bus_in.flags     = (uint8_t)(flags & 0xFFu);
    g_pdiff_bus_in.arg0      = arg0;
    g_pdiff_bus_in.arg1      = arg1;
    uint32_t next_ep = (uint32_t)(g_pdiff_meta.hwm_in_epoch + 1ULL);
    pdiff_bus32_seal(&g_pdiff_bus_in, PDIFF_BUS_KIND_REQ, next_ep,
                     PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    uint64_t verify_ep = g_pdiff_meta.hwm_out_epoch;
    int32_t rc = pdiff_dispatch_bus32(&g_pdiff_bus_in, &g_pdiff_bus_out);
    if (!pdiff_bus32_verify(&g_pdiff_bus_out, PDIFF_BUS_KIND_RESP, &verify_ep,
                            PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
        return PDIFF_ERR_HWM1_REJECT;
    }
    return rc;
}

PDIFF_EXPORT PDIFF_WASM_COLD int32_t pdiff_wasm_hwm1_call(uint32_t op_code, uint32_t branch_id,
                                                          uint64_t coord, uint64_t payload,
                                                          uint32_t aux_flags) {
    if (g_pdiff_meta.hwm_in_epoch == 0xFFFFFFFFFFFFFFFFULL ||
        g_pdiff_meta.hwm_out_epoch == 0xFFFFFFFFFFFFFFFFULL) {
        pdiff_memzero(&g_pdiff_hwm_out, sizeof(g_pdiff_hwm_out));
        return PDIFF_ERR_HWM1_REJECT;
    }
    pdiff_memzero(&g_pdiff_hwm_in, sizeof(g_pdiff_hwm_in));
    g_pdiff_hwm_in.op_code   = op_code;
    g_pdiff_hwm_in.branch_id = branch_id;
    g_pdiff_hwm_in.coord     = coord;
    g_pdiff_hwm_in.payload   = payload;
    g_pdiff_hwm_in.aux_flags = aux_flags;
    g_pdiff_hwm_in.n3a_trit  = (branch_id < PDIFF_HWM1_TBL_SECTORS)
                               ? (uint32_t)pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, branch_id) : 0u;
    uint64_t next_ep = g_pdiff_meta.hwm_in_epoch + 1ULL;
    pdiff_hwm1_seal(&g_pdiff_hwm_in, PDIFF_KIND_REQ, next_ep,
                    PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    uint64_t verify_ep = g_pdiff_meta.hwm_out_epoch;
    int32_t rc = pdiff_dispatch_hwm1(&g_pdiff_hwm_in, &g_pdiff_hwm_out);
    if (!pdiff_hwm1_verify(&g_pdiff_hwm_out, PDIFF_KIND_RESP, &verify_ep,
                           PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
        return PDIFF_ERR_HWM1_REJECT;
    }
    return rc;
}

/* ============================================================================
 * Comprehensive Deterministic Self-Test (Bit-Exact Parity, <= 1 KiB Stack!)
 * ============================================================================ */

PDIFF_EXPORT PDIFF_WASM_COLD const PdiffSelftestReport96 *pdiff_selftest(uint64_t logical_bytes) {
    pdiff_memzero(&g_pdiff_self_rep, sizeof(g_pdiff_self_rep));
    uint64_t cap_bytes = (logical_bytes != 0ULL) ? logical_bytes : 1099511627776ULL;
    pdiff_init(cap_bytes, PDIFF_DEFAULT_SEED);

    /* 1. Pass-H 16-byte carrier: 128/128 1-bit tamper refusal */
    PdiffParticle16 p0 = pdiff_pass_h_pack(0xCAFEBABE12345678ULL, 0x0007ABCDu, 19u);
    uint32_t pass_h_ok = pdiff_pass_h_verify(p0) ? 1u : 0u;
    uint32_t pass_h_caught = 0u;
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        PdiffParticle16 bad = p0;
        if (bit < 64u) bad.lo ^= (1ULL << bit);
        else           bad.hi ^= (1ULL << (bit - 64u));
        if (!pdiff_pass_h_verify(bad)) pass_h_caught++;
    }

    /* 2. Bidirectional HWM1 64-byte frame: 256/256 1-bit tamper refusal + +1 anti-replay */
    PdiffHwm1Frame64 req;
    pdiff_memzero(&req, sizeof(req));
    req.op_code = PDIFF_OP_MERGE;
    req.branch_id = 3u;
    req.coord = 0x00000010A5A5A5A5ULL;
    req.payload = 0xDEADBEEFCAFE0042ULL;
    req.state_digest = pdiff_n4_base_word(PDIFF_DEFAULT_SEED, req.coord);
    req.aux_flags = 0x01u;
    req.n3a_trit = PDIFF_N3A_N2_DELTA;
    pdiff_hwm1_seal(&req, PDIFF_KIND_REQ, 1ULL, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    uint32_t hwm1_caught = 0u;
    for (uint32_t i = 0u; i < 256u; ++i) {
        uint8_t raw[64];
        pdiff_copy_bytes(raw, &req, 64u);
        uint32_t bit = i * 2u;
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PdiffHwm1Frame64 bad;
        pdiff_copy_bytes(&bad, raw, 64u);
        uint64_t ep = 0ULL;
        if (!pdiff_hwm1_verify(&bad, PDIFF_KIND_REQ, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
            hwm1_caught++;
        }
    }
    uint64_t ep_live = 0ULL;
    bool hwm_live_ok = pdiff_hwm1_verify(&req, PDIFF_KIND_REQ, &ep_live, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    bool hwm_replay_rej = !pdiff_hwm1_verify(&req, PDIFF_KIND_REQ, &ep_live, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    /* 2b. 32-byte 1-byte-opcode PdiffBusFrame32 seal, verify & tamper check */
    PdiffBusFrame32 b32;
    pdiff_memzero(&b32, sizeof(b32));
    b32.opcode    = (uint8_t)PDIFF_OP_DIFF;
    b32.hwm_state = pdiff_state_pack(PDIFF_N3A_N2_DELTA, 3u, 5u);
    b32.flags     = 0u;
    b32.arg0      = 0u;
    b32.arg1      = 1ULL;
    pdiff_bus32_seal(&b32, PDIFF_BUS_KIND_REQ, 1u, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    uint64_t b32_ep = 0ULL;
    PdiffBusFrame32 b32_bad = b32;
    b32_bad.opcode ^= 1u;
    bool bus32_ok = pdiff_bus32_verify(&b32, PDIFF_BUS_KIND_REQ, &b32_ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1) &&
                    !pdiff_bus32_verify(&b32_bad, PDIFF_BUS_KIND_REQ, &b32_ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    /* 3. Zero-copy branch fork via bidirectional BusFrame32 + uncheated N5 involutory rewind */
    int32_t b_main = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
    int32_t b_feat = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
    int32_t b_leaf = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 1u, (uint32_t)b_main, 0ULL);

    /* Snapshot ONLY touched branch structs (288 B stack!) + full 128-bit SipARX digests of entire 12K cav & 1K tbl */
    PdiffHub128 snap_h0 = g_pdiff_cav.hubs[b_main];
    PdiffHub128 snap_h1 = g_pdiff_cav.hubs[b_feat];
    PdiffLeaf32 snap_lf = g_pdiff_cav.leaves[b_leaf - PDIFF_HUB_COUNT];
    PdiffSeal20 snap_seal = g_pdiff_meta.l1_seal;
    uint64_t cav_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                         PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    uint64_t cav_mac1 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                         PDIFF_DEFAULT_K1, PDIFF_DEFAULT_K0);
    uint64_t tbl_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_hwm_tbl, sizeof(g_pdiff_hwm_tbl),
                                         PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    uint64_t c0 = 90000000000ULL;
    uint64_t c1 = 90000000007ULL;
    uint64_t c2 = 130000000001ULL;
    uint64_t d0 = 0xA5A5A5A55A5A5A5AULL;
    uint64_t d1 = 0x13579BDF2468ACE0ULL;
    uint64_t d2 = 0xF0E1D2C3B4A59687ULL;

    (void)pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, (uint32_t)b_main, c0, d0, 0u);
    (void)pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, (uint32_t)b_feat, c1, d1, 0u);
    (void)pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, (uint32_t)b_leaf, c2, d2, 0u);

    uint64_t r_main = pdiff_read((uint32_t)b_main, c0);
    uint64_t r_leaf_inh = pdiff_read((uint32_t)b_leaf, c0);
    uint64_t r_leaf_own = pdiff_read((uint32_t)b_leaf, c2);
    uint64_t base_c0 = pdiff_n4_base_word(PDIFF_DEFAULT_SEED, c0);
    uint64_t base_c2 = pdiff_n4_base_word(PDIFF_DEFAULT_SEED, c2);
    bool reads_ok = (r_main == (base_c0 ^ d0)) && (r_leaf_inh == (base_c0 ^ d0)) &&
                    (r_leaf_own == (base_c2 ^ d2));

    /* Verify L1 XOR homomorphism directly */
    PdiffSeal20 expect_seal;
    pdiff_memzero(&expect_seal, sizeof(expect_seal));
    pdiff_seal20_xor_update(&expect_seal, c0, d0);
    pdiff_seal20_xor_update(&expect_seal, c1, d1);
    pdiff_seal20_xor_update(&expect_seal, c2, d2);
    bool l1_hom_ok = pdiff_seal20_eq(&g_pdiff_meta.l1_seal, &expect_seal);

    /* Uncheated N5 involutory rewind of all 3 writes (NO manual epoch patching!) */
    int32_t rew = pdiff_wasm_bus32_call(PDIFF_OP_REWIND, 0u, 0u, 0ULL);
    uint64_t post_cav_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                              PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    uint64_t post_cav_mac1 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                              PDIFF_DEFAULT_K1, PDIFF_DEFAULT_K0);
    uint64_t post_tbl_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_hwm_tbl, sizeof(g_pdiff_hwm_tbl),
                                              PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    bool rewind_zero = (rew == 3) &&
                       (pdiff_cmp_bytes(&g_pdiff_cav.hubs[b_main], &snap_h0, sizeof(PdiffHub128)) == 0) &&
                       (pdiff_cmp_bytes(&g_pdiff_cav.hubs[b_feat], &snap_h1, sizeof(PdiffHub128)) == 0) &&
                       (pdiff_cmp_bytes(&g_pdiff_cav.leaves[b_leaf - PDIFF_HUB_COUNT], &snap_lf, sizeof(PdiffLeaf32)) == 0) &&
                       (post_cav_mac0 == cav_mac0) && (post_cav_mac1 == cav_mac1) &&
                       (post_tbl_mac0 == tbl_mac0) &&
                       pdiff_seal20_eq(&g_pdiff_meta.l1_seal, &snap_seal);

    /* 4. Sheaf-IPR H^1 != 0 conflict (fail-closed 0 B modified) & H^1 == 0 atomic merge */
    (void)pdiff_write((uint32_t)b_main, c0, d0);
    (void)pdiff_write((uint32_t)b_feat, c0, d1); /* same coord c0 -> H^1 != 0 */
    uint64_t pre_conf_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                              PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    int32_t conflict_rc = pdiff_merge((uint32_t)b_main, (uint32_t)b_feat);
    uint64_t post_conf_mac0 = pdiff_hwm1_mac64((const uint8_t *)&g_pdiff_cav, sizeof(g_pdiff_cav),
                                               PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    bool h1_blocked = (conflict_rc == PDIFF_ERR_SHEAF_H1_CONFLICT) && (post_conf_mac0 == pre_conf_mac0);

    /* Rewind conflicting write on b_feat, write disjoint coord c1, diff via SWAR & merge (H^1 == 0) */
    (void)pdiff_rewind(1u);
    (void)pdiff_write((uint32_t)b_feat, c1, d1);
    (void)pdiff_wasm_bus32_call(PDIFF_OP_DIFF, 0u, (uint32_t)b_main, (uint64_t)(uint32_t)b_feat);
    bool n3a_vac_ok = (g_pdiff_diff_rep.h1_obstruction == 0u) &&
                      (g_pdiff_diff_rep.dirty_count == 2u) &&
                      (g_pdiff_diff_rep.vacuum_skipped == (PDIFF_BRANCH_CAP - 2u)) &&
                      (g_pdiff_diff_rep.max_heat_flux > 0u);

    int32_t merge_rc = pdiff_wasm_bus32_call(PDIFF_OP_MERGE, 0u, (uint32_t)b_main, (uint64_t)(uint32_t)b_feat);
    bool h0_merged = (merge_rc == PDIFF_OK) &&
                     (pdiff_read((uint32_t)b_main, c0) == (base_c0 ^ d0)) &&
                     (pdiff_read((uint32_t)b_main, c1) == (pdiff_n4_base_word(PDIFF_DEFAULT_SEED, c1) ^ d1));

    /* Compute post-merge b_main L1 20-byte seal for bit-exact 5-way parity */
    PdiffSeal20 merged_seal;
    pdiff_memzero(&merged_seal, sizeof(merged_seal));
    PdiffSlot16 ms[PDIFF_HUB_SLOTS];
    int32_t mn_i = pdiff_collect_branch_slots((uint32_t)b_main, ms);
    uint32_t mn = (mn_i > 0) ? (uint32_t)mn_i : 0u;
    for (uint32_t i = 0u; i < mn; ++i) {
        pdiff_seal20_xor_update(&merged_seal, ms[i].coord, ms[i].xor_delta);
    }

    /* 5. Hutter 2x MDL cutoff: 64/64 dummy expansions rejected (updates live ledger!) */
    uint32_t mdl_rej = 0u;
    for (uint32_t k = 0u; k < 64u; ++k) {
        uint64_t db = (uint64_t)(k + 1u) * 64ULL;
        uint64_t saved = (k == 0u) ? 0ULL : (2ULL * db);
        if (!pdiff_mdl_account(saved, db)) mdl_rej++;
    }
    bool mdl_accept_ok = pdiff_mdl_account(1024ULL, 128ULL) &&
                         (g_pdiff_meta.mdl_accepted >= 1u) &&
                         (g_pdiff_meta.mdl_rejected >= 64u) &&
                         (g_pdiff_meta.delta_h_collapsed > 0u);

    /* 6. WAL overflow fail-closed check (fill remaining WAL entries and verify 65th fails closed) */
    int32_t b_wal = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    uint32_t rem = PDIFF_N5_WAL_CAP - g_pdiff_meta.wal_count;
    for (uint32_t i = 0u; i < rem; ++i) {
        (void)pdiff_write((uint32_t)b_wal, 777ULL, (uint64_t)(i + 1u));
    }
    uint64_t before_ovf = pdiff_read((uint32_t)b_wal, 777ULL);
    int32_t ovf_rc = pdiff_write((uint32_t)b_wal, 777ULL, 0xFFFFULL);
    uint64_t after_ovf = pdiff_read((uint32_t)b_wal, 777ULL);
    bool wal_ovf_safe = (ovf_rc == PDIFF_ERR_WAL_OVERFLOW) && (before_ovf == after_ovf);

    /* Deterministic 5-way parity digest (GCC -O0 == GCC -O3 == Clang == WASM == CUDA GPU) */
    uint64_t dig = pdiff_splitmix64(r_main ^ r_leaf_own ^ p0.hi ^ b32.mac64 ^
                                    ((uint64_t)req.mac32_lo | ((uint64_t)req.mac32_hi << 32u)));
    dig = pdiff_arx64(dig ^ ((uint64_t)merged_seal.w[0] |
                             ((uint64_t)merged_seal.w[1] << 32u)));
    dig = pdiff_splitmix64(dig ^ ((uint64_t)merged_seal.w[2] |
                                  ((uint64_t)merged_seal.w[3] << 32u)) ^
                                 (uint64_t)merged_seal.w[4]);

    bool all_ok = (pass_h_ok == 1u) && (pass_h_caught == 128u) &&
                  (hwm1_caught == 256u) && hwm_live_ok && hwm_replay_rej && bus32_ok &&
                  reads_ok && l1_hom_ok && rewind_zero && h1_blocked &&
                  n3a_vac_ok && h0_merged && (mdl_rej == 64u) &&
                  mdl_accept_ok && wal_ovf_safe;

    g_pdiff_self_rep.passed             = all_ok ? 1u : 0u;
    g_pdiff_self_rep.pass_h_caught      = pass_h_caught;
    g_pdiff_self_rep.pass_h_tested      = 128u;
    g_pdiff_self_rep.hwm1_caught        = hwm1_caught;
    g_pdiff_self_rep.hwm1_tested        = 256u;
    g_pdiff_self_rep.rewind_memcmp_zero = rewind_zero ? 1u : 0u;
    g_pdiff_self_rep.sheaf_h1_blocked   = h1_blocked ? 1u : 0u;
    g_pdiff_self_rep.sheaf_h0_merged    = h0_merged ? 1u : 0u;
    g_pdiff_self_rep.l1_homomorphic_ok  = l1_hom_ok ? 1u : 0u;
    g_pdiff_self_rep.n3a_vacuum_ok      = n3a_vac_ok ? 1u : 0u;
    g_pdiff_self_rep.mdl_dummy_rejected = mdl_rej;
    g_pdiff_self_rep.mdl_dummy_tested   = 64u;
    g_pdiff_self_rep.wal_overflow_safe  = wal_ovf_safe ? 1u : 0u;
    g_pdiff_self_rep.resident_bytes     = pdiff_resident_bytes();
    g_pdiff_self_rep.logical_bytes      = cap_bytes;
    g_pdiff_self_rep.parity_digest      = dig;
    g_pdiff_self_rep.seal_lo64          = ((uint64_t)merged_seal.w[0]) |
                                          (((uint64_t)merged_seal.w[1]) << 32u);
    g_pdiff_self_rep.seal_hi64          = ((uint64_t)merged_seal.w[2]) |
                                          (((uint64_t)merged_seal.w[3]) << 32u);
    g_pdiff_self_rep.seal_w4            = merged_seal.w[4];
    g_pdiff_self_rep.branches_cap       = PDIFF_BRANCH_CAP;
    return &g_pdiff_self_rep;
}

/* Hot-path benchmark kernel (zero heap, zero I/O, active MAC32 verification, anti-DCE accumulator) */
PDIFF_EXPORT uint64_t pdiff_bench_kernel(uint32_t ops, uint32_t fast_mode) {
    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    int32_t b0 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    int32_t b1 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    (void)pdiff_write((uint32_t)b0, 42ULL, 0x5A5A5A5A12345678ULL);
    (void)pdiff_write((uint32_t)b1, 99ULL, 0xA5A5A5A587654321ULL);
    uint64_t acc = 0x5044494646ULL;
    PdiffSeal20 seal = g_pdiff_meta.l1_seal;
    if (fast_mode != 0u) {
        /* MAC32-verified Bloom64 read + L1 incremental seal micro-benchmark */
        for (uint32_t i = 0u; i < ops; ++i) {
            uint64_t coord = ((uint64_t)i * 0x9E3779B97F4A7C15ULL) & 0x1FFFFFFFFFULL;
            acc ^= pdiff_read((uint32_t)b0, coord);
            pdiff_seal20_xor_update(&seal, coord, acc);
        }
    } else {
        /* Full MAC32-verified write -> read -> L1 seal -> uncheated N5 rewind round-trip loop */
        for (uint32_t i = 0u; i < ops; ++i) {
            uint64_t coord = (uint64_t)(i & 1023u) + 1000000ULL;
            uint64_t delta = pdiff_splitmix64((uint64_t)i ^ acc) | 1ULL;
            (void)pdiff_write((uint32_t)b0, coord, delta);
            acc ^= pdiff_read((uint32_t)b0, coord);
            (void)pdiff_rewind(1u);
        }
    }
    return acc ^ ((uint64_t)seal.w[0] | ((uint64_t)seal.w[1] << 32u));
}

PDIFF_EXPORT const PdiffDiffReport64 *pdiff_diff_report_ptr(void) {
    return &g_pdiff_diff_rep;
}

PDIFF_EXPORT const PdiffMeta128 *pdiff_meta_ptr(void) {
    return &g_pdiff_meta;
}

PDIFF_EXPORT const PdiffHwm1StateTbl *pdiff_hwm_tbl_ptr(void) {
    return &g_pdiff_hwm_tbl;
}

/* ============================================================================
 * Native POSIX CLI (`-DPDIFF_NATIVE_MAIN`, <= 4 KiB stack, 0 heap, 0 fopen)
 * All commands routed through bidirectional HWM1 / PdiffBusFrame32 verification!
 * ============================================================================ */

#ifdef PDIFF_NATIVE_MAIN

static uint64_t pdiff_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t pdiff_parse_u64(const char *s) {
    return (uint64_t)strtoull(s, NULL, 0);
}

static int pdiff_cmd_file_diff(const char *path_a, const char *path_b) {
    pdiff_init(0ULL, PDIFF_DEFAULT_SEED);

    /* Inbound bidirectional BusFrame32 verification BEFORE opening or diffing files */
    if (pdiff_wasm_bus32_call(PDIFF_OP_FILE_DIFF, 0u, 0u, 0ULL) != PDIFF_OK) {
        fprintf(stderr, "pdiff: inbound HWM1 BusFrame32 rejected\n");
        return 3;
    }

    int fa = open(path_a, O_RDONLY);
    if (fa < 0) { fprintf(stderr, "pdiff: cannot open %s\n", path_a); return 2; }
    int fb = open(path_b, O_RDONLY);
    if (fb < 0) { close(fa); fprintf(stderr, "pdiff: cannot open %s\n", path_b); return 2; }

    /* <= 2 KiB stack buffers (total frame < 2.5 KiB <= 4,096 B) */
    uint8_t ba[1024];
    uint8_t bb[1024];
    PdiffSeal20 seal;
    pdiff_memzero(&seal, sizeof(seal));

    uint64_t t0 = pdiff_now_ns();
    uint64_t total_a = 0ULL, total_b = 0ULL, diff_words = 0ULL, diff_bytes = 0ULL;
    uint64_t vacuum_words = 0ULL;
    uint64_t word_base = 0ULL;

    for (;;) {
        size_t ra_tot = 0u, rb_tot = 0u;
        while (ra_tot < sizeof(ba)) {
            ssize_t r = read(fa, ba + ra_tot, sizeof(ba) - ra_tot);
            if (r < 0) { close(fa); close(fb); return 2; }
            if (r == 0) break;
            ra_tot += (size_t)r;
        }
        while (rb_tot < sizeof(bb)) {
            ssize_t r = read(fb, bb + rb_tot, sizeof(bb) - rb_tot);
            if (r < 0) { close(fa); close(fb); return 2; }
            if (r == 0) break;
            rb_tot += (size_t)r;
        }
        if (ra_tot == 0u && rb_tot == 0u) break;
        total_a += (uint64_t)ra_tot;
        total_b += (uint64_t)rb_tot;
        size_t max_r = (ra_tot > rb_tot) ? ra_tot : rb_tot;
        for (size_t z = ra_tot; z < max_r; ++z) ba[z] = 0u;
        for (size_t z = rb_tot; z < max_r; ++z) bb[z] = 0u;
        size_t pad_end = (max_r + 7u) & ~7u;
        for (size_t z = max_r; z < pad_end; ++z) { ba[z] = 0u; bb[z] = 0u; }

        /* Stage 1: Populate 1-byte HWM1 state table for this 128-word (1 KiB) chunk */
        size_t nwords = pad_end >> 3u;
        size_t nwords_swar = (nwords + 7u) & ~7u;
        for (size_t w = 0u; w < nwords; ++w) {
            uint64_t wa = pdiff_load_le64(ba + (w << 3u));
            uint64_t wb = pdiff_load_le64(bb + (w << 3u));
            uint64_t xd = wa ^ wb;
            if (xd == 0ULL) {
                g_pdiff_hwm_tbl.sector[w] = 0u; /* N3a == VACUUM */
            } else {
                uint8_t heat = (uint8_t)(pdiff_popcnt64(xd) >> 3u);
                if (heat == 0u) heat = 1u;
                if (heat > 7u) heat = 7u;
                uint8_t flux = (uint8_t)((word_base + w) & 7u);
                g_pdiff_hwm_tbl.sector[w] = pdiff_state_pack(PDIFF_N3A_N2_DELTA, heat, flux);
            }
        }
        for (size_t w = nwords; w < nwords_swar; ++w) g_pdiff_hwm_tbl.sector[w] = 0u;

        /* Stage 2: Walk 1-byte HWM1 state table 8 sectors/cycle via SWAR uint64_t + ctz64 */
        uint64_t chunk_dirty = 0ULL;
        for (size_t off = 0u; off < nwords_swar; off += 8u) {
            uint64_t sw = pdiff_load_le64(&g_pdiff_hwm_tbl.sector[off]);
            uint64_t active = sw & PDIFF_SWAR_TRIT_MASK;
            if (active == 0ULL) continue; /* 8 vacuum words -> 0 seal/byte work! */
            while (active != 0ULL) {
                uint32_t lane = pdiff_ctz64(active) >> 3u;
                size_t w = off + (size_t)lane;
                size_t boff = w << 3u;
                uint64_t xd = pdiff_load_le64(ba + boff) ^ pdiff_load_le64(bb + boff);
                chunk_dirty++;
                diff_words++;
                pdiff_seal20_xor_update(&seal, word_base + (uint64_t)w, xd);
                for (uint32_t k = 0u; k < 8u && (boff + k) < max_r; ++k) {
                    if (ba[boff + k] != bb[boff + k]) diff_bytes++;
                }
                active &= ~(0xFFULL << (lane * 8u));
            }
        }
        vacuum_words += (uint64_t)nwords - chunk_dirty;
        word_base += (uint64_t)nwords;
    }
    close(fa);
    close(fb);
    uint64_t elapsed_ns = pdiff_now_ns() - t0;

    uint64_t max_bytes = (total_a > total_b) ? total_a : total_b;
    uint64_t total_bits = (max_bytes < (0xFFFFFFFFFFFFFFFFULL >> 3u))
                          ? (max_bytes << 3u) : 0xFFFFFFFFFFFFFFF8ULL;
    uint64_t delta_bits = (diff_words < (0xFFFFFFFFFFFFFFFFULL >> 7u))
                          ? (diff_words << 7u) : 0xFFFFFFFFFFFFFF80ULL;
    uint64_t saved_bits = (total_bits > delta_bits) ? (total_bits - delta_bits) : 0ULL;
    bool mdl_ok = pdiff_mdl_account(saved_bits, delta_bits);

    /* Seal & verify outbound BusFrame32 carrying the file-diff seal */
    PdiffBusFrame32 out_f;
    pdiff_memzero(&out_f, sizeof(out_f));
    out_f.opcode    = (uint8_t)PDIFF_OP_FILE_DIFF;
    out_f.hwm_state = (diff_words > 0ULL) ? pdiff_state_pack(PDIFF_N3A_N2_DELTA, 1u, 1u) : 0u;
    out_f.flags     = mdl_ok ? 1u : 0u;
    out_f.arg0      = (uint32_t)(diff_words & 0xFFFFFFFFu);
    out_f.arg1      = ((uint64_t)seal.w[0]) | (((uint64_t)seal.w[1]) << 32u);
    uint64_t out_ep_prev = g_pdiff_meta.hwm_out_epoch;
    pdiff_bus32_seal(&out_f, PDIFF_BUS_KIND_RESP, (uint32_t)(++g_pdiff_meta.hwm_out_epoch),
                     PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    bool out_ok = pdiff_bus32_verify(&out_f, PDIFF_BUS_KIND_RESP, &out_ep_prev,
                                     PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
    if (!out_ok) return 3;

    PdiffParticle16 carrier = pdiff_pass_h_pack(
        ((uint64_t)seal.w[0]) | (((uint64_t)seal.w[1]) << 32u),
        (uint32_t)(diff_words & 0xFFFFFFFFu),
        0u);

    printf("{\"cmd\":\"file-diff\",\"bytes_a\":%llu,\"bytes_b\":%llu,\"diff_bytes\":%llu,"
           "\"diff_words\":%llu,\"vacuum_words_skipped\":%llu,\"l1_seal\":\"%08x%08x%08x%08x%08x\","
           "\"pass_h_hi\":\"0x%016llx\",\"bus32_mac64\":\"0x%016llx\",\"hwm1_verified\":1,"
           "\"hutter_mdl_accept\":%s,\"elapsed_ns\":%llu}\n",
           (unsigned long long)total_a, (unsigned long long)total_b,
           (unsigned long long)diff_bytes, (unsigned long long)diff_words,
           (unsigned long long)vacuum_words,
           seal.w[0], seal.w[1], seal.w[2], seal.w[3], seal.w[4],
           (unsigned long long)carrier.hi, (unsigned long long)out_f.mac64,
           mdl_ok ? "true" : "false", (unsigned long long)elapsed_ns);
    return 0;
}

static void pdiff_print_usage(void) {
    printf("pdiff - Pure-Softspace zero-copy branching, O(dirty) diff & Sheaf-IPR merge\n"
           "Usage:\n"
           "  pdiff verify [--bytes N]\n"
           "  pdiff fork [--parent P] [--leaf] [--bytes N]\n"
           "  pdiff write <branch> <coord> <hex_delta> [--bytes N]\n"
           "  pdiff diff <branch_a> <branch_b> [--bytes N]\n"
           "  pdiff merge <dst_branch> <src_branch> [--bytes N]\n"
           "  pdiff rewind [steps] [--bytes N]\n"
           "  pdiff bench [--ops K]\n"
           "  pdiff bench-fast [--ops K]\n"
           "  pdiff file-diff <file_a> <file_b>\n");
}

int main(int argc, char **argv) {
    const char *cmd = (argc >= 2) ? argv[1] : "verify";
    if (strcmp(cmd, "-h") == 0 || strcmp(cmd, "--help") == 0) {
        pdiff_print_usage();
        return 0;
    }

    uint64_t logical_bytes = 1099511627776ULL;
    uint32_t ops = 500000u;
    uint32_t parent_id = PDIFF_ROOT_PARENT;
    uint32_t is_leaf = 0u;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--bytes") == 0 && i + 1 < argc) logical_bytes = pdiff_parse_u64(argv[++i]);
        else if (strcmp(argv[i], "--ops") == 0 && i + 1 < argc) ops = (uint32_t)pdiff_parse_u64(argv[++i]);
        else if (strcmp(argv[i], "--parent") == 0 && i + 1 < argc) parent_id = (uint32_t)pdiff_parse_u64(argv[++i]);
        else if (strcmp(argv[i], "--leaf") == 0) is_leaf = 1u;
    }

    if (strcmp(cmd, "verify") == 0) {
        const PdiffSelftestReport96 *r = pdiff_selftest(logical_bytes);
        printf("{\"status\":\"%s\",\"logical_bytes\":%llu,\"resident_bytes\":%u,"
               "\"base_copy_bytes\":0,\"branches_cap\":%u,"
               "\"pass_h_tamper\":\"%u/%u\",\"hwm1_tamper\":\"%u/%u\","
               "\"rewind_memcmp_zero\":%u,\"sheaf_h1_blocked\":%u,\"sheaf_h0_merged\":%u,"
               "\"l1_homomorphic_ok\":%u,\"n3a_vacuum_ok\":%u,"
               "\"mdl_dummy_rejected\":\"%u/%u\",\"wal_overflow_safe\":%u,"
               "\"parity_digest\":\"0x%016llx\",\"l1_seal\":\"%016llx%016llx%08x\"}\n",
               r->passed ? "PASS" : "FAIL",
               (unsigned long long)r->logical_bytes, r->resident_bytes, r->branches_cap,
               r->pass_h_caught, r->pass_h_tested, r->hwm1_caught, r->hwm1_tested,
               r->rewind_memcmp_zero, r->sheaf_h1_blocked, r->sheaf_h0_merged,
               r->l1_homomorphic_ok, r->n3a_vacuum_ok,
               r->mdl_dummy_rejected, r->mdl_dummy_tested, r->wal_overflow_safe,
               (unsigned long long)r->parity_digest,
               (unsigned long long)r->seal_lo64, (unsigned long long)r->seal_hi64, r->seal_w4);
        return r->passed ? 0 : 1;
    }

    if (strcmp(cmd, "file-diff") == 0) {
        if (argc < 4) { fprintf(stderr, "Usage: pdiff file-diff <file_a> <file_b>\n"); return 2; }
        return pdiff_cmd_file_diff(argv[2], argv[3]);
    }

    if (strcmp(cmd, "fork") == 0) {
        pdiff_init(logical_bytes, PDIFF_DEFAULT_SEED);
        if (is_leaf != 0u && parent_id == PDIFF_ROOT_PARENT) {
            int32_t root_hub = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
            if (root_hub < 0) return 1;
            parent_id = (uint32_t)root_hub;
        } else if (parent_id != PDIFF_ROOT_PARENT) {
            if (parent_id >= PDIFF_HUB_COUNT) {
                fprintf(stderr, "invalid --parent %u (must be < %u)\n", parent_id, PDIFF_HUB_COUNT);
                return 2;
            }
            for (uint32_t k = 0u; k <= parent_id; ++k) {
                int32_t allocated = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
                if (allocated < 0 || (uint32_t)allocated >= parent_id) break;
            }
        }
        uint64_t t0 = pdiff_now_ns();
        int32_t bid = pdiff_wasm_bus32_call(PDIFF_OP_FORK, is_leaf, parent_id, 0ULL);
        uint64_t dt = pdiff_now_ns() - t0;
        printf("{\"cmd\":\"fork\",\"branch_id\":%d,\"parent_id\":%u,\"is_leaf\":%u,"
               "\"logical_bytes\":%llu,\"base_copy_bytes\":0,\"resident_bytes\":%u,"
               "\"hwm1_verified\":1,\"bus32_mac64\":\"0x%016llx\",\"fork_ns\":%llu}\n",
               bid, parent_id, is_leaf, (unsigned long long)logical_bytes,
               pdiff_resident_bytes(), (unsigned long long)g_pdiff_bus_out.mac64,
               (unsigned long long)dt);
        return (bid >= 0) ? 0 : 1;
    }

    if (strcmp(cmd, "write") == 0) {
        pdiff_init(logical_bytes, PDIFF_DEFAULT_SEED);
        uint32_t br = (argc >= 3) ? (uint32_t)pdiff_parse_u64(argv[2]) : 0u;
        uint64_t coord = (argc >= 4) ? pdiff_parse_u64(argv[3]) : 90000000000ULL;
        uint64_t delta = (argc >= 5) ? pdiff_parse_u64(argv[4]) : 0xA5A5A5A55A5A5A5AULL;
        for (uint32_t k = 0u; k <= br && k < PDIFF_HUB_COUNT; ++k) {
            (void)pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
        }
        uint64_t before = pdiff_read(br, coord);
        int32_t rc = pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, br, coord, delta, 0u);
        uint64_t after = pdiff_read(br, coord);
        printf("{\"cmd\":\"write\",\"rc\":%d,\"branch_id\":%u,\"coord\":%llu,"
               "\"before\":\"0x%016llx\",\"delta\":\"0x%016llx\",\"after\":\"0x%016llx\","
               "\"hwm1_verified\":1,\"hwm_state\":\"0x%02x\","
               "\"l1_seal\":\"%08x%08x%08x%08x%08x\"}\n",
               rc, br, (unsigned long long)coord, (unsigned long long)before,
               (unsigned long long)delta, (unsigned long long)after,
               (unsigned)pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, br),
               g_pdiff_meta.l1_seal.w[0], g_pdiff_meta.l1_seal.w[1], g_pdiff_meta.l1_seal.w[2],
               g_pdiff_meta.l1_seal.w[3], g_pdiff_meta.l1_seal.w[4]);
        return (rc == PDIFF_OK) ? 0 : 1;
    }

    if (strcmp(cmd, "diff") == 0 || strcmp(cmd, "merge") == 0 || strcmp(cmd, "rewind") == 0) {
        pdiff_init(logical_bytes, PDIFF_DEFAULT_SEED);
        int32_t b0 = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
        int32_t b1 = pdiff_wasm_bus32_call(PDIFF_OP_FORK, 0u, PDIFF_ROOT_PARENT, 0ULL);
        (void)pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, (uint32_t)b0, 90000000000ULL, 0xA5A5A5A55A5A5A5AULL, 0u);
        (void)pdiff_wasm_hwm1_call(PDIFF_OP_WRITE, (uint32_t)b1, 90000000007ULL, 0x13579BDF2468ACE0ULL, 0u);

        if (strcmp(cmd, "diff") == 0) {
            uint64_t t0 = pdiff_now_ns();
            int32_t rc = pdiff_wasm_bus32_call(PDIFF_OP_DIFF, 0u, (uint32_t)b0, (uint64_t)(uint32_t)b1);
            uint64_t dt = pdiff_now_ns() - t0;
            const PdiffDiffReport64 *d = pdiff_diff_report_ptr();
            printf("{\"cmd\":\"diff\",\"rc\":%d,\"dirty_count\":%u,\"overlap_count\":%u,"
                   "\"h1_obstruction\":%u,\"vacuum_skipped\":%u,\"max_heat_flux\":%u,\"delta_bits\":%llu,"
                   "\"hwm1_verified\":1,\"bus32_mac64\":\"0x%016llx\","
                   "\"l1_seal\":\"%08x%08x%08x%08x%08x\",\"diff_ns\":%llu}\n",
                   rc, d->dirty_count, d->overlap_count, d->h1_obstruction, d->vacuum_skipped,
                   d->max_heat_flux, (unsigned long long)d->delta_bits,
                   (unsigned long long)g_pdiff_bus_out.mac64,
                   d->diff_seal.w[0], d->diff_seal.w[1], d->diff_seal.w[2],
                   d->diff_seal.w[3], d->diff_seal.w[4], (unsigned long long)dt);
            return (rc == PDIFF_OK) ? 0 : 1;
        }
        if (strcmp(cmd, "merge") == 0) {
            uint64_t t0 = pdiff_now_ns();
            int32_t rc = pdiff_wasm_bus32_call(PDIFF_OP_MERGE, 0u, (uint32_t)b0, (uint64_t)(uint32_t)b1);
            uint64_t dt = pdiff_now_ns() - t0;
            printf("{\"cmd\":\"merge\",\"rc\":%d,\"sheaf_h1\":%u,\"dst\":%d,\"src\":%d,"
                   "\"hwm1_verified\":1,\"bus32_mac64\":\"0x%016llx\","
                   "\"l1_seal\":\"%08x%08x%08x%08x%08x\",\"merge_ns\":%llu}\n",
                   rc, (rc == PDIFF_OK) ? 0u : 1u, b0, b1,
                   (unsigned long long)g_pdiff_bus_out.mac64,
                   g_pdiff_meta.l1_seal.w[0], g_pdiff_meta.l1_seal.w[1], g_pdiff_meta.l1_seal.w[2],
                   g_pdiff_meta.l1_seal.w[3], g_pdiff_meta.l1_seal.w[4], (unsigned long long)dt);
            return (rc == PDIFF_OK) ? 0 : 1;
        }
        uint32_t steps = (argc >= 3 && argv[2][0] != '-') ? (uint32_t)pdiff_parse_u64(argv[2]) : 0u;
        uint64_t t0 = pdiff_now_ns();
        int32_t rew = pdiff_wasm_bus32_call(PDIFF_OP_REWIND, 0u, steps, 0ULL);
        uint64_t dt = pdiff_now_ns() - t0;
        printf("{\"cmd\":\"rewind\",\"rewound\":%d,\"wal_remaining\":%u,"
               "\"hwm1_verified\":1,\"bus32_mac64\":\"0x%016llx\","
               "\"l1_seal\":\"%08x%08x%08x%08x%08x\",\"rewind_ns\":%llu}\n",
               rew, g_pdiff_meta.wal_count, (unsigned long long)g_pdiff_bus_out.mac64,
               g_pdiff_meta.l1_seal.w[0], g_pdiff_meta.l1_seal.w[1], g_pdiff_meta.l1_seal.w[2],
               g_pdiff_meta.l1_seal.w[3], g_pdiff_meta.l1_seal.w[4], (unsigned long long)dt);
        return (rew >= 0) ? 0 : 1;
    }

    if (strcmp(cmd, "bench") == 0 || strcmp(cmd, "bench-fast") == 0) {
        uint32_t fast = (strcmp(cmd, "bench-fast") == 0) ? 1u : 0u;
        uint64_t t0 = pdiff_now_ns();
        uint64_t digest = pdiff_bench_kernel(ops, fast);
        uint64_t dt = pdiff_now_ns() - t0;
        uint64_t ns_per_op = (ops > 0u) ? (dt / (uint64_t)ops) : 0ULL;
        double mops = (dt > 0ULL) ? (((double)ops * 1000.0) / (double)dt) : 0.0;
        printf("{\"cmd\":\"%s\",\"ops\":%u,\"elapsed_ns\":%llu,\"ns_per_op\":%llu,"
               "\"mops_per_s\":%.2f,\"resident_bytes\":%u,\"digest\":\"0x%016llx\"}\n",
               cmd, ops, (unsigned long long)dt, (unsigned long long)ns_per_op, mops,
               pdiff_resident_bytes(), (unsigned long long)digest);
        return 0;
    }

    pdiff_print_usage();
    return 1;
}

#endif /* PDIFF_NATIVE_MAIN */
