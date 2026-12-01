#!/usr/bin/env bash
# Run the same HTTP push benchmark against a main commit and this checkout.
set -euo pipefail

root="$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
baseline="$(git -C "$root" rev-parse --verify --end-of-options "${1:-main}^{commit}")"
: "${GITHEARTH_TEST_DATABASE_URL:?set a disposable PostgreSQL server URL}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
baseline_tree="$(mktemp -d "${TMPDIR:-/tmp}/gh-journal-bench.XXXXXX")"
trap 'rm -rf "$baseline_tree"' EXIT

git -C "$root" archive "$baseline" | tar -xf - -C "$baseline_tree"
test_dir=crates/githearth-server/tests
cp "$root/$test_dir/git_push/publication_benchmark.rs" "$baseline_tree/$test_dir/git_push/"
cat >> "$baseline_tree/$test_dir/git_push.rs" <<'RUST'

#[path = "git_push/publication_benchmark.rs"]
mod publication_benchmark;
RUST

run_benchmark() (
    cd "$1"
    profile="$2"
    shift 2
    # Integration tests embed the absolute hook executable path. Give each
    # revision its own output directory even when Cargo's cache is shared.
    GITHEARTH_RUN_PUSH_BENCHMARK=1 cargo test --locked --profile "$profile" \
        --config "profile.$profile.inherits='dev'" \
        -p githearth-server --test git_push \
        "$@" publication_benchmark::http_push_publication_benchmark -- --exact --ignored --nocapture
)

# Build both revisions before measuring either one.
run_benchmark "$baseline_tree" journal-push-benchmark --no-run
run_benchmark "$root" journal-push-candidate --no-run

runs="${GITHEARTH_BENCHMARK_RUNS:-3}"
for ((run=1; run<=runs; run++)); do
    printf 'Baseline %s (run %s/%s)\n' "$baseline" "$run" "$runs"
    run_benchmark "$baseline_tree" journal-push-benchmark
    printf 'Candidate %s (current checkout, run %s/%s)\n' "$(git -C "$root" rev-parse HEAD)" "$run" "$runs"
    run_benchmark "$root" journal-push-candidate
done
