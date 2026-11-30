//! Week 10 (Member 3): per-operation crypto cost, for `evaluation/`.
//!
//! Every primitive a handshake runs, measured on its own: ML-KEM-512/768/1024
//! keygen / encapsulate / decapsulate (FIPS 203), ML-DSA-65 sign / verify
//! (FIPS 204) over a real handshake transcript, and X25519 — the classical
//! half of the hybrid, and the whole of the "classical WireGuard" baseline's
//! key-agreement cost.
//!
//! Also one whole handshake's crypto (both sides) through `core`'s own
//! `hybrid_kem` functions, so the sum of primitives can be checked against
//! the real call path.
//!
//! ```text
//! cargo bench -p vpn_core --bench crypto                       # all
//! cargo bench -p vpn_core --bench crypto -- --save-baseline m2 # keep raw samples
//! ```
//!
//! Criterion writes every raw sample (iteration counts and total times per
//! sample) to `target/criterion/<group>/<bench>/new/sample.json`;
//! `evaluation/scripts/collect_criterion.py` copies those, not the summary,
//! into `evaluation/raw/`.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem512, MlKem768, MlKem1024};
use vpn_core::crypto::ServerAuthenticator;
use vpn_core::crypto::hybrid_kem::{
    build_handshake_transcript, client_decapsulate, generate_client_keypairs, generate_nonce,
    server_encapsulate,
};
use x25519_dalek::{PublicKey, StaticSecret};

fn kem_level<K: KemCore>(c: &mut Criterion, name: &str) {
    let mut rng = rand::thread_rng();
    let mut g = c.benchmark_group(format!("kem/{name}"));

    g.bench_function("keygen", |b| b.iter(|| black_box(K::generate(&mut rng))));

    let (dk, ek) = K::generate(&mut rand::thread_rng());
    g.bench_function("encaps", |b| {
        let mut rng = rand::thread_rng();
        b.iter(|| black_box(ek.encapsulate(&mut rng).expect("encapsulate")))
    });

    let (ct, _ss) = ek.encapsulate(&mut rand::thread_rng()).expect("encapsulate");
    g.bench_function("decaps", |b| b.iter(|| black_box(dk.decapsulate(black_box(&ct)).expect("decapsulate"))));
    g.finish();

    // Sizes are printed once so the run log records what the pcaps must show.
    eprintln!(
        "SIZES {name}: ek={} dk={} ct={}",
        ek.as_bytes().len(),
        dk.as_bytes().len(),
        ct.len()
    );
}

fn transcript_for<K: KemCore>(name: &[u8]) -> Vec<u8> {
    let client = generate_client_keypairs::<K>();
    let enc = server_encapsulate::<K>(client.x25519_public(), client.mlkem_public()).expect("encaps");
    build_handshake_transcript::<K>(
        name,
        &generate_nonce(),
        &generate_nonce(),
        &client,
        &enc.server_x25519_public,
        &enc.ciphertext,
    )
}

/// ML-DSA-65 sign / verify over real transcripts, a FRESH one per iteration.
///
/// `ml-dsa`'s `Signer::sign` is deterministic and uses rejection sampling,
/// so signing one fixed message always takes that message's number of
/// rejection rounds: a fixed-message bench measures one draw from the
/// distribution, not the distribution (the Week 10 pilot saw 0.16 ms vs
/// 0.99 ms between two single transcripts). Every handshake signs a new
/// transcript (fresh nonces, keys and ciphertext), so the per-iteration
/// message is what matches production. Transcript construction happens in
/// the untimed setup closure.
fn dsa(c: &mut Criterion) {
    let auth = ServerAuthenticator::generate();
    let vk = auth.verifying_key().clone();
    let mut g = c.benchmark_group("dsa/ML-DSA-65");
    g.sample_size(200);
    // The signed transcript grows with the KEM level (it carries the
    // client's ML-KEM public key and the ciphertext).
    let levels: [(&str, fn() -> Vec<u8>); 3] = [
        ("ML-KEM-512", || transcript_for::<MlKem512>(b"ML-KEM-512")),
        ("ML-KEM-768", || transcript_for::<MlKem768>(b"ML-KEM-768")),
        ("ML-KEM-1024", || transcript_for::<MlKem1024>(b"ML-KEM-1024")),
    ];
    for (label, make) in levels {
        g.bench_function(BenchmarkId::new("sign", label), |b| {
            b.iter_batched(make, |m| black_box(auth.sign(&m)), criterion::BatchSize::SmallInput)
        });
        g.bench_function(BenchmarkId::new("verify", label), |b| {
            b.iter_batched(
                || {
                    let m = make();
                    let sig = auth.sign(&m);
                    (m, sig)
                },
                |(m, sig)| assert!(ServerAuthenticator::verify(&vk, &m, &sig)),
                criterion::BatchSize::SmallInput,
            )
        });
        eprintln!("SIZES transcript {label}: {} bytes", make().len());
    }
    g.finish();
}

fn x25519(c: &mut Criterion) {
    let mut g = c.benchmark_group("x25519");
    g.bench_function("keygen", |b| {
        b.iter(|| {
            let s = StaticSecret::random_from_rng(rand::rngs::OsRng);
            black_box(PublicKey::from(&s))
        })
    });
    let a = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let bpub = PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng));
    g.bench_function("dh", |b| b.iter(|| black_box(a.diffie_hellman(black_box(&bpub)))));
    g.finish();
}

/// All the crypto of one hybrid handshake, both sides, through `core`'s own
/// functions in protocol order: client keygen (X25519 + ML-KEM) -> server
/// encapsulate + DH -> transcript -> ML-DSA-65 sign -> client decapsulate +
/// DH -> verify. This is the total crypto CPU one handshake costs the
/// system; the analysis checks it against the sum of the primitives above.
fn handshake_total<K: KemCore>(c: &mut Criterion, name: &'static str) {
    let auth = ServerAuthenticator::generate();
    let vk = auth.verifying_key().clone();
    let mut g = c.benchmark_group(format!("handshake/{name}"));
    g.bench_function("both_sides", |b| {
        b.iter_batched(
            || (generate_nonce(), generate_nonce()),
            |(cn, sn)| {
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
                let secret = client_decapsulate::<K>(&client, &enc.server_x25519_public, &enc.ciphertext).unwrap();
                assert!(ServerAuthenticator::verify(&vk, &t, &sig));
                black_box(secret)
            },
            criterion::BatchSize::SmallInput,
        )
    });
    g.finish();
}

/// The learned policy's per-tick cost: one ONNX forward pass through
/// `core::rl::Policy` (the `ort` session the client runs every 5 s tick).
/// The rule-based baseline's per-tick cost is a few comparisons, so this is
/// the agent's only recurring overhead beyond the handshakes it triggers.
fn policy(c: &mut Criterion) {
    let mut p = vpn_core::rl::Policy::from_embedded().expect("embedded policy");
    let state = [0.35f32, 0.6, 0.3, 0.05, 0.5, 0.2, 0.4];
    c.bench_function("policy/onnx_logits", |b| b.iter(|| black_box(p.logits(black_box(&state)).unwrap())));
}

fn all(c: &mut Criterion) {
    kem_level::<MlKem512>(c, "ML-KEM-512");
    kem_level::<MlKem768>(c, "ML-KEM-768");
    kem_level::<MlKem1024>(c, "ML-KEM-1024");
    dsa(c);
    x25519(c);
    handshake_total::<MlKem512>(c, "ML-KEM-512");
    handshake_total::<MlKem768>(c, "ML-KEM-768");
    handshake_total::<MlKem1024>(c, "ML-KEM-1024");
    policy(c);
}

criterion_group!(benches, all);
criterion_main!(benches);
