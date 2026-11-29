//! `load-test` — Week 10 load / soak generator (see `handshake_server::loadgen`).
//!
//! ```text
//! load-test <host:port> <vk-hex | @path> [--workers N] [--duration-secs N]
//!           [--keys-per-worker N] [--rekeys N] [--chaos P] [--think-ms N]
//!           [--algos 512,768,1024] [--json FILE]
//! ```
//!
//! Exits non-zero if any operation ended unexpectedly. Run it against a test
//! instance with a relaxed guard (`server/loadtest/README.md`): against the
//! production server, the per-IP rate limit will (correctly) refuse most of it.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use handshake_server::loadgen::{self, LoadConfig};
use handshake_server::wire::AlgoCode;

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let target = args.next().context("usage: load-test <host:port> <vk-hex|@path> [options]")?;
    let vk_arg = args.next().context("need the server verifying key (hex or @path)")?;
    let mut cfg = LoadConfig {
        target,
        verifying_key: Vec::new(),
        workers: 8,
        duration: Duration::from_secs(60),
        keys_per_worker: 2,
        rekeys_per_session: 2,
        chaos: 0.0,
        think: Duration::ZERO,
        algos: vec![AlgoCode::MlKem512, AlgoCode::MlKem768, AlgoCode::MlKem1024],
    };
    let mut json_out: Option<String> = None;
    while let Some(a) = args.next() {
        let mut val = || args.next().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--workers" => cfg.workers = val()?.parse()?,
            "--duration-secs" => cfg.duration = Duration::from_secs(val()?.parse()?),
            "--keys-per-worker" => cfg.keys_per_worker = val()?.parse()?,
            "--rekeys" => cfg.rekeys_per_session = val()?.parse()?,
            "--chaos" => cfg.chaos = val()?.parse()?,
            "--think-ms" => cfg.think = Duration::from_millis(val()?.parse()?),
            "--algos" => {
                cfg.algos = val()?
                    .split(',')
                    .map(|s| match s.trim() {
                        "512" => Ok(AlgoCode::MlKem512),
                        "768" => Ok(AlgoCode::MlKem768),
                        "1024" => Ok(AlgoCode::MlKem1024),
                        o => bail!("bad level {o:?} in --algos"),
                    })
                    .collect::<Result<_>>()?
            }
            "--json" => json_out = Some(val()?),
            other => bail!("unknown argument {other}"),
        }
    }
    let vk_hex = match vk_arg.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
        None => vk_arg,
    };
    cfg.verifying_key = hex::decode(vk_hex.trim()).context("verifying key must be hex")?;
    if !(0.0..=1.0).contains(&cfg.chaos) {
        bail!("--chaos must be between 0 and 1");
    }

    println!(
        "load-test: {} workers x {} keys, {} rekeys/session, chaos {}, {}s against {}",
        cfg.workers,
        cfg.keys_per_worker,
        cfg.rekeys_per_session,
        cfg.chaos,
        cfg.duration.as_secs(),
        cfg.target
    );
    let report = loadgen::run(cfg, |elapsed, ops| {
        println!("  {:>5}s  {ops} ops", elapsed.as_secs());
    });
    print!("{}", loadgen::render(&report));
    if let Some(p) = json_out {
        std::fs::write(&p, serde_json::to_string_pretty(&report)?).with_context(|| format!("writing {p}"))?;
    }
    if !report.passed() {
        std::process::exit(1);
    }
    Ok(())
}
