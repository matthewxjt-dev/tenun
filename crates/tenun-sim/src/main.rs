mod bench;
mod gossip;
mod versus;
mod world;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "tenun-sim", about = "Tenun simulations and benchmarks")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// N agents edit concurrently and gossip until every replica is identical.
    Gossip {
        #[arg(long, default_value_t = 300)]
        agents: usize,
        #[arg(long, default_value_t = 30)]
        edits: usize,
        #[arg(long, default_value_t = 10)]
        edit_rounds: usize,
        #[arg(long, default_value_t = 8)]
        modules: usize,
        #[arg(long, default_value_t = 40)]
        defs: usize,
        #[arg(long, default_value_t = 2.0)]
        skew: f64,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Same concurrent edit pairs merged by Tenun and by a git-style 3-way line merge.
    Versus {
        #[arg(long, default_value_t = 5000)]
        trials: usize,
        #[arg(long, default_value_t = 2)]
        modules: usize,
        #[arg(long, default_value_t = 12)]
        defs: usize,
        #[arg(long, default_value_t = 2.0)]
        skew: f64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Core throughput: sign, verify, materialize, state root, reconciliation.
    Bench {
        #[arg(long, default_value_t = 1_000_000)]
        changes: usize,
        #[arg(long, default_value_t = 100_000)]
        lineages: usize,
        #[arg(long, default_value_t = 1_000_000)]
        sync_ids: usize,
        #[arg(long, default_value_t = 0.01)]
        diff: f64,
    },
}

fn main() {
    match Cli::parse().cmd {
        Cmd::Gossip {
            agents,
            edits,
            edit_rounds,
            modules,
            defs,
            skew,
            seed,
        } => gossip::run(&gossip::GossipCfg {
            agents,
            edits,
            edit_rounds,
            modules,
            defs,
            skew,
            seed,
        }),
        Cmd::Versus {
            trials,
            modules,
            defs,
            skew,
            seed,
        } => versus::run(trials, modules, defs, skew, seed),
        Cmd::Bench {
            changes,
            lineages,
            sync_ids,
            diff,
        } => bench::run(changes, lineages, sync_ids, diff),
    }
}
