//! Week 10 (Member 3): every individual crypto call's duration, for
//! `evaluation/`.
//!
//! `benches/crypto.rs` (criterion) gives the standard, outlier-aware mean
//! per operation, but each criterion sample is itself an average over many
//! iterations, so the per-call distribution is gone. That matters here:
//! ML-DSA-65 signing uses rejection sampling, so a minority of handshakes
//! pay several times the median, and a handshake's latency is a single
//! call, not an average. This writes one row per call (operation, level,
//! nanoseconds) so p95/p99 and the bootstrap work from raw samples.
//!
//! Each call gets fresh inputs (new keys, new ciphertext, a new real
//! transcript), built outside the timed region; the order of operations is
//! shuffled per round so no operation always runs on a warm cache after the
//! same predecessor.
//!
//! ```text
//! cargo run --release -p vpn_core --example crypto_samples -- --n 2000 --out evaluation/raw/crypto/m2.csv
//! ```

use std::fs::File;
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::time::Instant;

use kem::{Decapsulate, Encapsulate};
use ml_kem::{KemCore, MlKem512, MlKem768, MlKem1024};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use vpn_core::crypto::ServerAuthenticator;
use vpn_core::crypto::hybrid_kem::{
    build_handshake_transcript, client_decapsulate, generate_client_keypairs, generate_nonce,
    server_encapsulate,
};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Copy, Debug)]
enum Op {
    Keygen,
    Encaps,
    Decaps,
    Sign,
    Verify,
    X25519Keygen,
    X25519Dh,
    Handshake,
}

fn time<T>(f: impl FnOnce() -> T) -> u64 {
    let t = Instant::now();
    black_box(f());
    t.elapsed().as_nanos() as u64
}

fn transcript<K: KemCore>(name: &[u8]) -> Vec<u8> {
    let client = generate_client_keypairs::<K>();
    let enc = server_encapsulate::<K>(client.x25519_public(), client.mlkem_public()).unwrap();
    build_handshake_transcript::<K>(
        name,
        &generate_nonce(),
        &generate_nonce(),
        &client,
        &enc.server_x25519_public,
        &enc.ciphertext,
    )
}

fn one<K: KemCore>(op: Op, name: &'static str, auth: &ServerAuthenticator) -> u64 {
    let mut rng = rand::thread_rng();
    match op {
        Op::Keygen => time(|| K::generate(&mut rng)),
        Op::Encaps => {
            let (_dk, ek) = K::generate(&mut rng);
            time(|| ek.encapsulate(&mut rng).unwrap())
        }
        Op::Decaps => {
            let (dk, ek) = K::generate(&mut rng);
            let (ct, _) = ek.encapsulate(&mut rng).unwrap();
            time(|| dk.decapsulate(&ct).unwrap())
        }
        Op::Sign => {
            let m = transcript::<K>(name.as_bytes());
            time(|| auth.sign(&m))
        }
        Op::Verify => {
            let m = transcript::<K>(name.as_bytes());
            let sig = auth.sign(&m);
            let vk = auth.verifying_key();
            time(|| assert!(ServerAuthenticator::verify(vk, &m, &sig)))
        }
        Op::X25519Keygen => time(|| PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng))),
        Op::X25519Dh => {
            let a = StaticSecret::random_from_rng(rand::rngs::OsRng);
            let b = PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng));
            time(|| a.diffie_hellman(&b))
        }
        Op::Handshake => {
            // Both sides of one handshake, in protocol order, through core.
            let (cn, sn) = (generate_nonce(), generate_nonce());
            let vk = auth.verifying_key();
            time(|| {
                let client = generate_client_keypairs::<K>();
                let enc = server_encapsulate::<K>(client.x25519_public(), client.mlkem_public()).unwrap();
                let t = build_handshake_transcript::<K>(
                    name.as_bytes(),
                    &cn,
                    &sn,
                    &client,
                    &enc.server_x25519_public,
                    &enc.ciphertext,
                );
                let sig = auth.sign(&t);
                let s = client_decapsulate::<K>(&client, &enc.server_x25519_public, &enc.ciphertext).unwrap();
                assert!(ServerAuthenticator::verify(vk, &t, &sig));
                s
            })
        }
    }
}

fn main() {
    let (mut n, mut warmup, mut seed) = (1000usize, 50usize, 1u64);
    let mut out = String::from("crypto_samples.csv");
    let mut host = String::from("unknown");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--n" => n = val().parse().expect("--n"),
            "--warmup" => warmup = val().parse().expect("--warmup"),
            "--seed" => seed = val().parse().expect("--seed"),
            "--host" => host = val(),
            "--out" => out = val(),
            other => panic!("unknown argument {other}"),
        }
    }

    let auth = ServerAuthenticator::generate();
    let mut jobs: Vec<(Op, &'static str)> = Vec::new();
    for lvl in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
        for op in [Op::Keygen, Op::Encaps, Op::Decaps, Op::Sign, Op::Verify, Op::Handshake] {
            jobs.push((op, lvl));
        }
    }
    jobs.push((Op::X25519Keygen, "classical"));
    jobs.push((Op::X25519Dh, "classical"));

    let mut rng = StdRng::seed_from_u64(seed);
    let mut w = BufWriter::new(File::create(&out).expect("create --out"));
    writeln!(w, "host,round,op,level,ns,warmup").unwrap();
    for round in 0..(warmup + n) {
        jobs.shuffle(&mut rng);
        for &(op, lvl) in &jobs {
            let ns = match lvl {
                "ML-KEM-512" => one::<MlKem512>(op, "ML-KEM-512", &auth),
                "ML-KEM-1024" => one::<MlKem1024>(op, "ML-KEM-1024", &auth),
                _ => one::<MlKem768>(op, "ML-KEM-768", &auth),
            };
            let op_name = format!("{op:?}").to_lowercase();
            writeln!(w, "{host},{round},{op_name},{lvl},{ns},{}", round < warmup).unwrap();
        }
    }
    eprintln!("wrote {} rows to {out}", (warmup + n) * jobs.len());
}
