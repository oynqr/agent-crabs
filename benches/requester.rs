#![forbid(unsafe_code)]

use std::hint::black_box;
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;

use agent_crabs::requester::{ProcessStat, Requester, arguments};
use criterion::{Criterion, criterion_group, criterion_main};

const STAT_LINE: &str = "4242 (ssh) S 17 4242 4000 34819 4242 4194560 1 2 3 4 5 6 7 8 20 0 1 0 987654 1000 10 18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0";
const CMDLINE: &[u8] = b"ssh\0-o\0ForwardAgent=yes\0-p\x002222\0user@host.example.org\0";

fn benches(criterion: &mut Criterion) {
    criterion.bench_function("requester/parse_stat", |bencher| {
        bencher.iter(|| ProcessStat::parse(black_box(STAT_LINE)));
    });
    criterion.bench_function("requester/split_cmdline", |bencher| {
        bencher.iter(|| arguments(black_box(CMDLINE)));
    });
    let pid = std::process::id();
    let uid = rustix::process::getuid().as_raw();
    criterion.bench_function("requester/read_stat", |bencher| {
        bencher.iter(|| ProcessStat::read(black_box(pid)).unwrap());
    });
    let (_ours, theirs) = UnixStream::pair().unwrap();
    criterion.bench_function("requester/describe", |bencher| {
        bencher.iter(|| Requester::describe(black_box(pid), uid, Some(theirs.as_fd())));
    });
    criterion.bench_function("requester/basic", |bencher| {
        bencher.iter(|| Requester::basic(black_box(pid), uid));
    });
}

criterion_group!(requester, benches);
criterion_main!(requester);
