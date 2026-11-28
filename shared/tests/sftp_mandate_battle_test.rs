//! Contention tests for `shared::sftp_mandate`.
//!
//! The functions are pure. These tests pin that property under load:
//! many threads hashing and comparing at once reach the same answers as
//! one thread, with no shared state between calls.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::sync::{Arc, Barrier};
use std::thread;

use shared::sftp_mandate::{SecretHash, format_secret, hash_secret};

fn secret_for(seed: u8) -> String {
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = seed
            .wrapping_mul(31)
            .wrapping_add(u8::try_from(i).expect("small"));
    }
    format_secret(&bytes)
}

#[test]
fn battle_concurrent_hashing_matches_the_single_thread_answer() {
    const THREADS: usize = 16;
    const ROUNDS: usize = 500;

    let reference: Vec<SecretHash> = (0..THREADS)
        .map(|i| hash_secret(&secret_for(u8::try_from(i).expect("small"))).expect("well formed"))
        .collect();
    let reference = Arc::new(reference);
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|me| {
            let reference = Arc::clone(&reference);
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                for round in 0..ROUNDS {
                    let other = (me + round) % THREADS;
                    let mine =
                        hash_secret(&secret_for(u8::try_from(me).expect("small"))).expect("mine");
                    assert!(mine.matches(&reference[me]), "thread {me} round {round}");
                    assert_eq!(
                        mine.matches(&reference[other]),
                        other == me,
                        "thread {me} compared with {other}"
                    );
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("no thread panicked");
    }
}

#[test]
fn battle_concurrent_rejection_of_malformed_candidates() {
    const THREADS: usize = 8;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|me| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                let good = secret_for(u8::try_from(me).expect("small"));
                for cut in 0..good.len() {
                    assert!(
                        hash_secret(&good[..cut]).is_none(),
                        "prefix of length {cut}"
                    );
                }
                assert!(hash_secret(&good).is_some());
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("no thread panicked");
    }
}
