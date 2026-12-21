//! Property-based invariant tests for core mathematical, digest, split, and attestation guarantees.

use hardground_core::{
    TaskDomain, ast_fingerprint, base64_decode, base64_encode, claim_test_slice, paired_e_value,
    partition_indices, sign_test_p_loss,
};
use proptest::prelude::*;
use std::collections::BTreeSet;
use tempfile::tempdir;

proptest! {
    #[test]
    fn sign_test_p_loss_bounds_and_monotonicity(
        wins in 0usize..60,
        losses in 0usize..60,
    ) {
        let p = sign_test_p_loss(wins, losses);
        prop_assert!((0.0..=1.0).contains(&p), "p={p} out of [0, 1]");
        if losses > 0 {
            let p_less = sign_test_p_loss(wins, losses - 1);
            prop_assert!(p <= p_less + 1e-12, "p({wins},{losses})={p} > p({wins},{})={p_less}", losses - 1);
        }
        if wins > 0 {
            let p_more_wins = sign_test_p_loss(wins + 1, losses);
            prop_assert!(p_more_wins >= p - 1e-12, "expected monotone in wins");
        }
    }

    #[test]
    fn paired_e_value_null_expectation_equals_one(n in 0usize..=25) {
        let mut expected = 0.0_f64;
        let denom = (1u64 << n) as f64;
        for w in 0..=n {
            let l = n - w;
            let rep = paired_e_value(w, l, 0.05).expect("paired_e_value");
            prop_assert!(rep.e_value >= 0.0 && rep.e_value.is_finite());
            prop_assert!((0.0..=1.0).contains(&rep.p_anytime));
            // Compute exact C(n, w)
            let mut c: u64 = 1;
            let k = w.min(l);
            for i in 1..=k {
                c = c * ((n - i + 1) as u64) / (i as u64);
            }
            expected += ((c as f64) / denom) * rep.e_value;
        }
        prop_assert!(
            (expected - 1.0).abs() < 1e-9,
            "E_H0[E] = {expected} for n={n}"
        );
    }

    #[test]
    fn partition_indices_disjoint_and_complete(
        n_train in 5usize..120,
        n_test in 0usize..60,
        seed in any::<u64>(),
        dev_frac in 0usize..40,
        anchor_frac in 0usize..40,
        exclude_tail_raw in 0usize..60,
    ) {
        let dev_size = dev_frac.min((n_train - 1) / 3);
        let anchor_size = anchor_frac.min((n_train - 1) / 3);
        let exclude_tail = if n_test == 0 { 0 } else { exclude_tail_raw % (n_test + 1) };
        let part = partition_indices(n_train, n_test, seed, dev_size, anchor_size, exclude_tail)
            .expect("partition_indices");

        prop_assert_eq!(part.dev.len(), dev_size);
        prop_assert_eq!(part.anchor.len(), anchor_size);
        prop_assert_eq!(part.train.len(), n_train - dev_size - anchor_size);
        prop_assert_eq!(part.test.len(), n_test - exclude_tail);

        let mut seen = BTreeSet::new();
        for &i in part.anchor.iter().chain(&part.dev).chain(&part.train) {
            prop_assert!(i < n_train);
            prop_assert!(seen.insert(i), "duplicate train index {i}");
        }
        prop_assert_eq!(seen.len(), n_train);
    }

    #[test]
    fn ast_fingerprint_is_deterministic_and_alpha_invariant(
        a in "[a-z][a-z0-9]{1,6}",
        b in "[a-z][a-z0-9]{1,6}",
        c in "[a-z][a-z0-9]{1,6}",
        num in 0u32..999,
    ) {
        prop_assume!(a != b && b != c && a != c);
        let fa = format!("fn_{a}");
        let pb = format!("p_{b}");
        let pc = format!("q_{c}");
        let src1 = format!("def {fa}({pb}, {pc}):\n    return {pb} + {pc} + {num}");
        let src2 = format!("def fn_x(arg1, arg2):\n    return arg1 + arg2 + {}", num + 1);
        let fp1 = ast_fingerprint(TaskDomain::Python, &src1);
        let fp2 = ast_fingerprint(TaskDomain::Python, &src2);
        prop_assert_eq!(&fp1, &fp2);
        prop_assert_eq!(fp1.len(), 64);
    }

    #[test]
    fn base64_roundtrip_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..256)) {
        let encoded = base64_encode(&data);
        let decoded = base64_decode(&encoded).expect("base64_decode");
        prop_assert_eq!(decoded, data);
    }

    #[test]
    fn claim_test_slice_prevents_cross_owner_overlap(
        size in 1usize..50,
        idx_a in 0usize..10,
        idx_b in 0usize..10,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger = dir.path().join("test_slices.json");
        claim_test_slice(&ledger, "sql_eval", idx_a, size, "alice").expect("alice claim");
        // Same owner, exact same slice must succeed (idempotent resume).
        claim_test_slice(&ledger, "sql_eval", idx_a, size, "alice").expect("alice resume");
        let bob = claim_test_slice(&ledger, "sql_eval", idx_b, size, "bob");
        if idx_a == idx_b {
            prop_assert!(bob.is_err(), "overlapping claim by bob must fail");
        } else {
            prop_assert!(bob.is_ok(), "disjoint claim by bob must succeed");
        }
    }
}
