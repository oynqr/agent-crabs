#![forbid(unsafe_code)]

use std::hint::black_box;

use agent_crabs::cli::{self, CompletionShell};
use criterion::{Criterion, criterion_group, criterion_main};

const KEYGEN: [&str; 10] = [
    "keygen",
    "-C",
    "alice@example.org",
    "-o",
    "/home/alice/.ssh/id_mldsa.pub",
    "--allowed-signers",
    "/home/alice/.ssh/allowed_signers",
    "--min-devices",
    "2",
    "--user-verification",
];
const DAEMON: [&str; 13] = [
    "daemon",
    "--agent-socket",
    "/run/agent-crabs/alice/agent.sock",
    "--prompt-socket",
    "/run/agent-crabs/alice/prompt.sock",
    "--state-directory",
    "/var/lib/agent-crabs/alice",
    "--ticket-minutes",
    "15",
    "--ticket-purpose",
    "sshsig:git",
    "--log-level",
    "info",
];
const KEYGEN_HELP: [&str; 2] = ["keygen", "--help"];

fn benches(criterion: &mut Criterion) {
    criterion.bench_function("cli/parse_keygen", |bencher| {
        bencher.iter(|| cli::parse(black_box(KEYGEN)).unwrap());
    });
    criterion.bench_function("cli/parse_daemon", |bencher| {
        bencher.iter(|| cli::parse(black_box(DAEMON)).unwrap());
    });
    criterion.bench_function("cli/keygen_help", |bencher| {
        bencher.iter(|| cli::parse(black_box(KEYGEN_HELP)).unwrap());
    });
    criterion.bench_function("cli/completion_bash", |bencher| {
        bencher.iter(|| cli::completion_script(black_box(CompletionShell::Bash)));
    });
    criterion.bench_function("cli/completion_zsh", |bencher| {
        bencher.iter(|| cli::completion_script(black_box(CompletionShell::Zsh)));
    });
}

criterion_group!(cli_benches, benches);
criterion_main!(cli_benches);
