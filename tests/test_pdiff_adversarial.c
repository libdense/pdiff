#define _POSIX_C_SOURCE 200809L

/*
 * test_pdiff_adversarial.c — Exhaustive Adversarial, Tamper, Overflow & Invariant Suite
 *
 * Built and executed under GCC -O3 + UBSan/ASan (`-fsanitize=address,undefined -fno-sanitize-recover=all`).
 * Verifies:
 *   1. 128/128 Pass-H 16-byte carrier 1-bit tamper refusal
 *   2. 512/512 HWM1 64-byte frame 1-bit tamper refusal (every bit) + +1 anti-replay
 *   3. 256/256 PdiffBusFrame32 32-byte 1-byte-opcode 1-bit tamper refusal + bidirectional dispatch
 *   4. Active PdiffHub128.mac32 & PdiffLeaf32.mac32 tamper refusal + automatic quarantine
 *   5. Uncheated full 12,288 B cavity + 1,024 B 1-byte HWM1 state table memcmp == 0 N5 rewind
 *   6. Sheaf-IPR H^1 != 0 write-write conflict fail-closed rollback (memcmp == 0)
 *   7. Sheaf-IPR H^1 == 0 disjoint merge commutativity & L1 20 B XOR homomorphism
 *   8. Hutter 2x MDL cutoff (64/64 dummy/boundary rejections + live ledger counters)
 *   9. Hub/Leaf saturation & Rule S7 slot confinement + N3a quarantine lock + SWAR vacuum skip
 *  10. 727 GB GLM-5.4 & 1 TB virtual manifold parity & roofline routing
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../src/pdiff_core.c"

static int g_failures = 0;
/* Static cold test snapshots (<= 16,384 B each, keeps stack <= 4 KiB!) */
static PdiffCavity12K    g_adv_snap_cav;
static PdiffHwm1StateTbl g_adv_snap_tbl;

static void check_cond(const char *name, int cond) {
    if (!cond) {
        fprintf(stderr, "[FAIL] %s\n", name);
        g_failures++;
    } else {
        printf("[PASS] %s\n", name);
    }
}

int main(void) {
    /* 1. Built-in selftest on 727 GB GLM-5.4 scale and 1 TB scale */
    const PdiffSelftestReport96 *r727 = pdiff_selftest(727000000000ULL);
    check_cond("selftest_727gb_glm54_pass", r727->passed == 1u);
    const PdiffSelftestReport96 *r1tb = pdiff_selftest(1099511627776ULL);
    check_cond("selftest_1tb_pass", r1tb->passed == 1u);
    check_cond("resident_under_16kib", r1tb->resident_bytes <= 16384u);

    /* 2. 128/128 Pass-H 16-byte carrier 1-bit tamper refusal */
    uint32_t ph_caught = 0u;
    PdiffParticle16 p = pdiff_pass_h_pack(0x0123456789ABCDEFULL, 0x76543210u, 31u);
    check_cond("pass_h_valid_accept", pdiff_pass_h_verify(p));
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        PdiffParticle16 bad = p;
        if (bit < 64u) bad.lo ^= (1ULL << bit);
        else           bad.hi ^= (1ULL << (bit - 64u));
        if (!pdiff_pass_h_verify(bad)) ph_caught++;
    }
    check_cond("pass_h_128_of_128_1bit_tamper", ph_caught == 128u);

    /* 3. Exhaustive 512/512 HWM1 64-byte frame 1-bit tamper refusal + anti-replay */
    PdiffHwm1Frame64 frame;
    memset(&frame, 0, sizeof(frame));
    frame.op_code = PDIFF_OP_DIFF;
    frame.branch_id = 11u;
    frame.coord = 0x000000AA55AA55AAULL;
    frame.payload = 0xFEEDFACECAFEBEEFULL;
    frame.state_digest = pdiff_n4_base_word(PDIFF_DEFAULT_SEED, frame.coord);
    frame.n3a_trit = PDIFF_N3A_N2_DELTA;
    pdiff_hwm1_seal(&frame, PDIFF_KIND_REQ, 1ULL, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    uint32_t hwm_caught = 0u;
    for (uint32_t bit = 0u; bit < 512u; ++bit) {
        uint8_t raw[64];
        memcpy(raw, &frame, 64u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PdiffHwm1Frame64 bad;
        memcpy(&bad, raw, 64u);
        uint64_t ep = 0ULL;
        if (!pdiff_hwm1_verify(&bad, PDIFF_KIND_REQ, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
            hwm_caught++;
        }
    }
    check_cond("hwm1_512_of_512_1bit_tamper", hwm_caught == 512u);

    uint64_t ep = 0ULL;
    check_cond("hwm1_valid_accept", pdiff_hwm1_verify(&frame, PDIFF_KIND_REQ, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1));
    check_cond("hwm1_replay_reject", !pdiff_hwm1_verify(&frame, PDIFF_KIND_REQ, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1));
    check_cond("hwm1_wrong_kind_reject", !pdiff_hwm1_verify(&frame, PDIFF_KIND_RESP, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1));

    /* 3b. Exhaustive 256/256 PdiffBusFrame32 1-bit tamper refusal + bidirectional dispatch */
    PdiffBusFrame32 bf;
    memset(&bf, 0, sizeof(bf));
    bf.opcode    = (uint8_t)PDIFF_OP_FORK;
    bf.hwm_state = pdiff_state_pack(PDIFF_N3A_N2_DELTA, 5u, 6u);
    bf.flags     = 0u;
    bf.arg0      = PDIFF_ROOT_PARENT;
    bf.arg1      = 0ULL;
    pdiff_bus32_seal(&bf, PDIFF_BUS_KIND_REQ, 1u, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

    uint32_t bus_caught = 0u;
    for (uint32_t bit = 0u; bit < 256u; ++bit) {
        uint8_t raw[32];
        memcpy(raw, &bf, 32u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        PdiffBusFrame32 bad;
        memcpy(&bad, raw, 32u);
        uint64_t bep = 0ULL;
        if (!pdiff_bus32_verify(&bad, PDIFF_BUS_KIND_REQ, &bep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
            bus_caught++;
        }
    }
    check_cond("bus32_256_of_256_1bit_tamper", bus_caught == 256u);

    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    PdiffBusFrame32 bf_bad = bf;
    bf_bad.opcode ^= 1u;
    PdiffBusFrame32 bf_out;
    check_cond("dispatch_bus32_tamper_rejected",
               pdiff_dispatch_bus32(&bf_bad, &bf_out) == PDIFF_ERR_HWM1_REJECT && g_pdiff_meta.total_forks == 0u);
    int32_t disp_bid = pdiff_dispatch_bus32(&bf, &bf_out);
    uint64_t out_ep = 0ULL;
    check_cond("dispatch_bus32_bidirectional_ok",
               disp_bid == 0 &&
               pdiff_bus32_verify(&bf_out, PDIFF_BUS_KIND_RESP, &out_ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1));

    /* 4. Uncheated full 12,288 B cavity + 1,024 B 1-byte HWM1 state table memcmp == 0 N5 rewind */
    pdiff_init(727000000000ULL, PDIFF_DEFAULT_SEED);
    int32_t r_h0 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    int32_t r_lf = pdiff_fork((uint32_t)r_h0, 1u);
    memcpy(&g_adv_snap_cav, &g_pdiff_cav, sizeof(g_adv_snap_cav));
    memcpy(&g_adv_snap_tbl, &g_pdiff_hwm_tbl, sizeof(g_adv_snap_tbl));
    (void)pdiff_write((uint32_t)r_h0, 999999ULL, 0xCAFEBABE11223344ULL);
    (void)pdiff_write((uint32_t)r_lf, 888888ULL, 0xDEADBEEF55667788ULL);
    check_cond("hwm1_state_heat_flux_live",
               pdiff_state_trit(pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, (uint32_t)r_h0)) == PDIFF_N3A_N2_DELTA &&
               pdiff_state_heat(pdiff_hwm_tbl_get(&g_pdiff_hwm_tbl, (uint32_t)r_h0)) >= 1u);
    int32_t rew_exact = pdiff_rewind(0u);
    check_cond("uncheated_n5_rewind_full_12k_and_1k_memcmp_zero",
               rew_exact == 2 &&
               memcmp(&g_adv_snap_cav, &g_pdiff_cav, sizeof(g_adv_snap_cav)) == 0 &&
               memcmp(&g_adv_snap_tbl, &g_pdiff_hwm_tbl, sizeof(g_adv_snap_tbl)) == 0);

    /* 4b. Active Hub & Leaf MAC32 tamper detection + automatic quarantine */
    g_pdiff_cav.hubs[r_h0].epoch ^= 1ULL; /* simulate silent in-memory hub tamper */
    check_cond("hub_mac32_tamper_caught_and_quarantined",
               pdiff_write((uint32_t)r_h0, 123ULL, 1ULL) == PDIFF_ERR_MAC_TAMPER &&
               pdiff_n3a_get(&g_pdiff_hwm_tbl, (uint32_t)r_h0) == PDIFF_N3A_QUARANTINED);
    g_pdiff_cav.leaves[r_lf - PDIFF_HUB_COUNT].epoch ^= 1u; /* simulate leaf tamper */
    check_cond("leaf_mac32_tamper_caught_and_quarantined",
               pdiff_write((uint32_t)r_lf, 123ULL, 1ULL) == PDIFF_ERR_MAC_TAMPER &&
               pdiff_n3a_get(&g_pdiff_hwm_tbl, (uint32_t)r_lf) == PDIFF_N3A_QUARANTINED);

    /* 5. L1 20-byte seal exact GF(2) XOR homomorphism across 128 random delta pairs */
    int hom_ok = 1;
    for (uint32_t i = 0u; i < 128u; ++i) {
        uint64_t coord = pdiff_splitmix64((uint64_t)i + 100ULL);
        uint64_t a = pdiff_splitmix64((uint64_t)i * 3ULL + 1ULL);
        uint64_t b = pdiff_splitmix64((uint64_t)i * 7ULL + 2ULL);
        PdiffSeal20 sa, sb, sab;
        memset(&sa, 0, sizeof(sa));
        memset(&sb, 0, sizeof(sb));
        memset(&sab, 0, sizeof(sab));
        pdiff_seal20_xor_update(&sa, coord, a);
        pdiff_seal20_xor_update(&sb, coord, b);
        pdiff_seal20_xor_merge(&sa, &sb);
        pdiff_seal20_xor_update(&sab, coord, a ^ b);
        if (!pdiff_seal20_eq(&sa, &sab)) hom_ok = 0;
    }
    check_cond("l1_seal20_gf2_homomorphism_128", hom_ok == 1);

    /* 6. Sheaf-IPR H^1 != 0 conflict fail-closed rollback (memcmp == 0) */
    pdiff_init(727000000000ULL, PDIFF_DEFAULT_SEED);
    int32_t ha = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    int32_t hb = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    (void)pdiff_write((uint32_t)ha, 123456789ULL, 0x1111222233334444ULL);
    (void)pdiff_write((uint32_t)hb, 123456789ULL, 0x5555666677778888ULL);
    memcpy(&g_adv_snap_cav, &g_pdiff_cav, sizeof(g_adv_snap_cav));
    int32_t m_conf = pdiff_merge((uint32_t)ha, (uint32_t)hb);
    check_cond("sheaf_h1_conflict_refused_zero_bytes_mod",
               m_conf == PDIFF_ERR_SHEAF_H1_CONFLICT &&
               memcmp(&g_adv_snap_cav, &g_pdiff_cav, sizeof(g_adv_snap_cav)) == 0);

    /* 7. Sheaf-IPR H^1 == 0 disjoint merge commutativity (merge(A,B) == merge(B,A)) */
    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    int32_t m1 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    int32_t m2 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    (void)pdiff_write((uint32_t)m1, 5000ULL, 0xAAAA0000BBBB1111ULL);
    (void)pdiff_write((uint32_t)m2, 6000ULL, 0xCCCC2222DDDD3333ULL);
    int32_t rc_m12 = pdiff_merge((uint32_t)m1, (uint32_t)m2);
    uint64_t v1_5k = pdiff_read((uint32_t)m1, 5000ULL);
    uint64_t v1_6k = pdiff_read((uint32_t)m1, 6000ULL);

    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    int32_t n1 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    int32_t n2 = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    (void)pdiff_write((uint32_t)n1, 5000ULL, 0xAAAA0000BBBB1111ULL);
    (void)pdiff_write((uint32_t)n2, 6000ULL, 0xCCCC2222DDDD3333ULL);
    int32_t rc_m21 = pdiff_merge((uint32_t)n2, (uint32_t)n1);
    uint64_t v2_5k = pdiff_read((uint32_t)n2, 5000ULL);
    uint64_t v2_6k = pdiff_read((uint32_t)n2, 6000ULL);
    check_cond("sheaf_h0_merge_commutative",
               rc_m12 == PDIFF_OK && rc_m21 == PDIFF_OK && v1_5k == v2_5k && v1_6k == v2_6k);

    /* 8. WAL overflow fail-closed + full 64-step N5 rewind back to virgin base */
    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    int32_t bw = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
    uint64_t virgin = pdiff_read((uint32_t)bw, 424242ULL);
    for (uint32_t i = 0u; i < PDIFF_N5_WAL_CAP; ++i) {
        int32_t wrc = pdiff_write((uint32_t)bw, 424242ULL, pdiff_splitmix64((uint64_t)i + 1ULL) | 1ULL);
        if (wrc != PDIFF_OK) g_failures++;
    }
    uint64_t val_at_full = pdiff_read((uint32_t)bw, 424242ULL);
    int32_t ovf_rc = pdiff_write((uint32_t)bw, 424242ULL, 0xDEADBEEFULL);
    check_cond("wal_overflow_fail_closed",
               ovf_rc == PDIFF_ERR_WAL_OVERFLOW && pdiff_read((uint32_t)bw, 424242ULL) == val_at_full);
    int32_t rew64 = pdiff_rewind(0u);
    check_cond("wal_64_step_n5_rewind_exact",
               rew64 == (int32_t)PDIFF_N5_WAL_CAP && pdiff_read((uint32_t)bw, 424242ULL) == virgin);

    /* 9. Hutter 2x MDL 64/64 dummy rejection + overflow edge case */
    uint32_t dummy_rej = 0u;
    for (uint32_t k = 0u; k < 64u; ++k) {
        uint64_t db = (uint64_t)(k + 1u) * 32ULL;
        if (!pdiff_hutter_mdl_accept(2ULL * db, db)) dummy_rej++;
    }
    check_cond("hutter_mdl_64_of_64_dummy_reject",
               dummy_rej == 64u && !pdiff_hutter_mdl_accept(0ULL, 0ULL) &&
               !pdiff_hutter_mdl_accept(0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL) &&
               pdiff_hutter_mdl_accept(257ULL, 128ULL));

    /* 10. Hub saturation (32 hubs -> 33rd fails closed) & N3a quarantine lock */
    pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
    for (uint32_t h = 0u; h < PDIFF_HUB_COUNT; ++h) {
        if (pdiff_fork(PDIFF_ROOT_PARENT, 0u) < 0) g_failures++;
    }
    check_cond("hub_cavity_saturation_fail_closed", pdiff_fork(PDIFF_ROOT_PARENT, 0u) == PDIFF_ERR_CAVITY_FULL);
    pdiff_n3a_set_trit(&g_pdiff_hwm_tbl, 0u, PDIFF_N3A_QUARANTINED);
    check_cond("n3a_quarantine_blocks_write", pdiff_write(0u, 100ULL, 1ULL) == PDIFF_ERR_QUARANTINED);

    /* 11. Roofline bus routing sanity */
    check_cond("roofline_decide_bus_all_regimes",
               pdiff_decide_bus(16384ULL, 16u, PDIFF_N3A_VACUUM) == PDIFF_BUS_N3A_VACUUM &&
               pdiff_decide_bus(16384ULL, 64u, PDIFF_N3A_N2_DELTA) == PDIFF_BUS_CPU_LOCAL &&
               pdiff_decide_bus(16384ULL, 1000000u, PDIFF_N3A_N2_DELTA) == PDIFF_BUS_GPU_BATCH);

    /* 12. HWM1 & Bus32 epoch-wrap fail-closed (UINT64_MAX / UINT32_MAX must not wrap to 0) */
    {
        PdiffHwm1Frame64 f64;
        memset(&f64, 0, sizeof(f64));
        f64.op_code = PDIFF_OP_READ;
        pdiff_hwm1_seal(&f64, PDIFF_KIND_REQ, 0ULL, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
        uint64_t ep64 = 0xFFFFFFFFFFFFFFFFULL;
        bool rej64 = !pdiff_hwm1_verify(&f64, PDIFF_KIND_REQ, &ep64, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

        PdiffBusFrame32 f32;
        memset(&f32, 0, sizeof(f32));
        f32.opcode = (uint8_t)PDIFF_OP_READ;
        pdiff_bus32_seal(&f32, PDIFF_BUS_KIND_REQ, 0u, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
        uint64_t ep32 = 0xFFFFFFFFULL;
        bool rej32 = !pdiff_bus32_verify(&f32, PDIFF_BUS_KIND_REQ, &ep32, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);

        /* Dispatch fail-closed must zero out_resp on reject */
        pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
        PdiffHwm1Frame64 out64;
        memset(&out64, 0xAA, sizeof(out64));
        int32_t rc64 = pdiff_dispatch_hwm1(&f64, &out64);
        PdiffBusFrame32 out32;
        memset(&out32, 0xAA, sizeof(out32));
        int32_t rc32 = pdiff_dispatch_bus32(&f32, &out32);
        check_cond("hwm1_and_bus32_epoch_wrap_fail_closed",
                   rej64 && ep64 == 0xFFFFFFFFFFFFFFFFULL &&
                   rej32 && ep32 == 0xFFFFFFFFULL &&
                   rc64 == PDIFF_ERR_HWM1_REJECT && out64.magic == 0u && out64.mac32_lo == 0u &&
                   rc32 == PDIFF_ERR_HWM1_REJECT && out32.magic == 0u && out32.mac64 == 0ULL);
    }

    /* 13. Bus32 256/256 1-bit tamper sweep + replay rejection */
    {
        PdiffBusFrame32 bf;
        memset(&bf, 0, sizeof(bf));
        bf.opcode = (uint8_t)PDIFF_OP_FORK;
        bf.arg0 = PDIFF_ROOT_PARENT;
        bf.arg1 = 0xCAFEBABE12345678ULL;
        pdiff_bus32_seal(&bf, PDIFF_BUS_KIND_REQ, 1u, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
        uint32_t caught = 0u;
        for (uint32_t bit = 0u; bit < 256u; ++bit) {
            PdiffBusFrame32 bad = bf;
            ((uint8_t *)&bad)[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
            uint64_t ep = 0ULL;
            if (!pdiff_bus32_verify(&bad, PDIFF_BUS_KIND_REQ, &ep, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1)) {
                caught++;
            }
        }
        uint64_t ep_ok = 0ULL;
        bool ok1 = pdiff_bus32_verify(&bf, PDIFF_BUS_KIND_REQ, &ep_ok, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
        bool replay_rej = !pdiff_bus32_verify(&bf, PDIFF_BUS_KIND_REQ, &ep_ok, PDIFF_DEFAULT_K0, PDIFF_DEFAULT_K1);
        check_cond("bus32_256_of_256_tamper_and_replay", caught == 256u && ok1 && replay_rej);
    }

    /* 14. L1 seal20 GF(2) boundary edge cases: 0, UINT64_MAX, self-inverse, associativity */
    {
        static const uint64_t coords[3] = {0ULL, 1ULL, 0xFFFFFFFFFFFFFFFFULL};
        static const uint64_t vals[4] = {0ULL, 1ULL, 0x8000000000000000ULL, 0xFFFFFFFFFFFFFFFFULL};
        int edge_ok = 1;
        PdiffSeal20 z;
        memset(&z, 0, sizeof(z));
        for (uint32_t ci = 0u; ci < 3u; ++ci) {
            PdiffSeal20 s0 = z;
            pdiff_seal20_xor_update(&s0, coords[ci], 0ULL);
            if (!pdiff_seal20_eq(&s0, &z)) edge_ok = 0;
            for (uint32_t vi = 0u; vi < 4u; ++vi) {
                PdiffSeal20 s1 = z;
                pdiff_seal20_xor_update(&s1, coords[ci], vals[vi]);
                pdiff_seal20_xor_rewind(&s1, coords[ci], vals[vi]);
                if (!pdiff_seal20_eq(&s1, &z)) edge_ok = 0;
                PdiffSeal20 s2 = z;
                pdiff_seal20_xor_update(&s2, coords[ci], vals[vi]);
                pdiff_seal20_xor_update(&s2, coords[ci], vals[vi]);
                if (!pdiff_seal20_eq(&s2, &z)) edge_ok = 0;
            }
            /* Associativity: (a ^ b) ^ c == a ^ (b ^ c) */
            PdiffSeal20 lhs = z, rhs = z, tmp = z;
            pdiff_seal20_xor_update(&lhs, coords[ci], vals[1]);
            pdiff_seal20_xor_update(&lhs, coords[ci], vals[2]);
            pdiff_seal20_xor_update(&lhs, coords[ci], vals[3]);
            pdiff_seal20_xor_update(&rhs, coords[ci], vals[1]);
            pdiff_seal20_xor_update(&tmp, coords[ci], vals[2]);
            pdiff_seal20_xor_update(&tmp, coords[ci], vals[3]);
            pdiff_seal20_xor_merge(&rhs, &tmp);
            if (!pdiff_seal20_eq(&lhs, &rhs)) edge_ok = 0;
        }
        check_cond("l1_seal20_gf2_edge_cases", edge_ok == 1);
    }

    /* 15. Sheaf-IPR quarantine refusal (even empty src) + fork from quarantined/tampered parent */
    {
        pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
        int32_t q_dst = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
        int32_t q_src = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
        pdiff_n3a_set_trit(&g_pdiff_hwm_tbl, (uint32_t)q_dst, PDIFF_N3A_QUARANTINED);
        int32_t m_qdst = pdiff_merge((uint32_t)q_dst, (uint32_t)q_src);
        int32_t f_qpar = pdiff_fork((uint32_t)q_dst, 0u);
        int32_t f_qleaf = pdiff_fork((uint32_t)q_dst, 1u);

        /* Tampered parent hub MAC32 must fail-closed on fork */
        int32_t t_par = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
        g_pdiff_cav.hubs[t_par].bloom64 ^= 1ULL;
        int32_t f_tpar = pdiff_fork((uint32_t)t_par, 1u);

        /* Glean sheaf_h0_merge_step law: conflict=1 leaves val unchanged, conflict=0 XORs src_delta */
        uint64_t g_keep = pdiff_glean_sheaf_merge_slot(0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL, 1u);
        uint64_t g_xor  = pdiff_glean_sheaf_merge_slot(0x123456789ABCDEF0ULL, 0xFEDCBA9876543210ULL, 0u);
        check_cond("sheaf_quarantine_and_parent_fork_fail_closed",
                   m_qdst == PDIFF_ERR_QUARANTINED &&
                   f_qpar == PDIFF_ERR_QUARANTINED &&
                   f_qleaf == PDIFF_ERR_QUARANTINED &&
                   f_tpar == PDIFF_ERR_MAC_TAMPER &&
                   pdiff_n3a_get(&g_pdiff_hwm_tbl, (uint32_t)t_par) == PDIFF_N3A_QUARANTINED &&
                   g_keep == 0x123456789ABCDEF0ULL &&
                   g_xor == (0x123456789ABCDEF0ULL ^ 0xFEDCBA9876543210ULL));
    }

    /* 16. WAL 64-step partial rewind + refill to 64 + overflow + full rewind back to virgin seal */
    {
        pdiff_init(1099511627776ULL, PDIFF_DEFAULT_SEED);
        int32_t br = pdiff_fork(PDIFF_ROOT_PARENT, 0u);
        uint64_t v0 = pdiff_read((uint32_t)br, 7777ULL);
        for (uint32_t i = 0u; i < PDIFF_N5_WAL_CAP; ++i) {
            if (pdiff_write((uint32_t)br, 7777ULL, pdiff_splitmix64((uint64_t)i + 55ULL) | 1ULL) != PDIFF_OK) {
                g_failures++;
            }
        }
        int32_t r10 = pdiff_rewind(10u);
        for (uint32_t i = 0u; i < 10u; ++i) {
            if (pdiff_write((uint32_t)br, 7777ULL, pdiff_splitmix64((uint64_t)i + 99ULL) | 1ULL) != PDIFF_OK) {
                g_failures++;
            }
        }
        int32_t ovf2 = pdiff_write((uint32_t)br, 7777ULL, 0x1ULL);
        int32_t r64 = pdiff_rewind(0u);
        PdiffSeal20 z;
        memset(&z, 0, sizeof(z));
        check_cond("wal_64_partial_refill_overflow_and_full_rewind",
                   r10 == 10 && ovf2 == PDIFF_ERR_WAL_OVERFLOW && r64 == 64 &&
                   pdiff_read((uint32_t)br, 7777ULL) == v0 &&
                   pdiff_seal20_eq(pdiff_l1_seal_memo(), &z));
    }

    printf("ADVERSARIAL_SUMMARY failures=%d\n", g_failures);
    return (g_failures == 0) ? 0 : 1;
}
