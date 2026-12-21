#!/usr/bin/env bash
# oxfuzz -- quality gates.
#
#   scripts/tests/gates.sh                 # every gate, in Engineering Protocol 4.5 order
#   scripts/tests/gates.sh clippy test     # only the named gates
#
# This file is the single definition of what each gate means. Continuous
# integration (.github/workflows/ci.yml and .gitlab-ci.yml) invokes named gates
# rather than restating the commands, so the three cannot drift. Named gates
# also let developers rerun only the relevant checks without duplicating commands.
set -euo pipefail

cd "$(dirname "$0")/../.."

# clang-analysis is deliberately absent: it needs a built LLVM image and a
# clang-analysis CLI, so it runs only when named (.github/workflows/ci.yml).
ALL_GATES=(fmt clippy check check-no-default-features check-feature-matrix test feature-behavior doc deny coverage performance script-tests translation-pairing sidecar-tests frontend-test frontend-lint)

# Keep the two package groups separate so each instrumented test run has an
# explicit package set and its own report.
COVERAGE_DOMAIN_CRATES=(hf-discovery hf-harness hf-engine hf-crash)
# Domain packages do not inherit the shipping service's default features.
COVERAGE_DOMAIN_FEATURES="hf-harness/managed-mutators"
COVERAGE_INFRASTRUCTURE_CRATES=(
  hf-provider hf-session hf-context hf-storage hf-knowledge hf-diagnostics
  hf-spill hf-guardrails hf-prompt hf-tools hf-skills hf-runtime hf-scheduler
  hf-service
)

# Each product subsystem is independently selectable in hf-cli and forwards to
# hf-web and hf-service. Checking them one at a time catches undeclared feature
# coupling that default and all-feature builds both hide. The list must name
# every non-default feature of crates/hf-cli/Cargo.toml; test_gates.py enforces it.
PRODUCT_FEATURES=(
  managed-mutators
  model-budgets
  harness-behavior
  clang-analysis
  ai-target-ranking
  campaign-allocation
  automotive-lab
  automotive-scapy
  campaign-health
  build-context
  concolic-enrichment
  build-doctor
  campaign-trust
  change-aware
  coverage-blockers
  harness-tournament
  harness-work-order
  native-analysis
  oracle-studio
  patch-to-proof
  proof-carrying
  run-closeout
  semgrep-enrichment
  triage-disposition
  unreached-surface
  binary-only-fuzzing
  crash-alerts
  crash-bisection
  go-native-fuzzing
  jvm-jazzer
  js-jazzer
  python-atheris
  control-replay
  finding-repair
)

# Output noise that hides real results in a workspace this size.
TEST_NOISE='^\s*Compiling\|^\s*Running\|^\s*Downloading\|^\s*Downloaded\|^\s*Blocking\|^\s*Finished\|^\s*Doc-tests\|^running\|^test \|^$'

gate_fmt() {
  cargo fmt --all -- --check
}

gate_clippy() {
  # `--fix` is deliberately absent: it mutates the working tree, which is
  # correct locally and wrong as a gate. Engineering Protocol 4.5 keeps the fixing pass as
  # a developer step; this is the verifying pass.
  # --all-targets extends linting to test/example/bench code, which a plain
  # `cargo clippy --workspace` never compiles and therefore never lints.
  cargo clippy --workspace --all-targets -- -D warnings
}

gate_check() {
  cargo check --workspace
}

gate_check_no_default_features() {
  # Feature-absent code and tests must meet the same warning policy as the
  # default build. A plain check missed dead helpers and feature-specific test
  # compile failures because it neither denied warnings nor compiled all targets.
  cargo clippy --workspace --all-targets --no-default-features -- -D warnings
}

gate_check_feature_matrix() {
  local feature
  for feature in "${PRODUCT_FEATURES[@]}"; do
    cargo clippy --workspace --all-targets --no-default-features \
      --features "hf-cli/${feature}" -- -D warnings
  done
}

gate_test() {
  # The filter is display-only and must never decide the gate's status.
  # Wrapping grep in a group that always succeeds covers its exit-1-on-no-match
  # behavior, and there is no `head`, so no SIGPIPE. Under pipefail a failing
  # `cargo test` still fails the pipeline.
  # --no-fail-fast so one failing test binary cannot hide what the rest of the
  # suite would have found: a platform job once burned one full CI cycle per
  # hidden failure until the gate reported them all at once.
  cargo test --workspace --no-fail-fast 2>&1 | { grep -v "${TEST_NOISE}" || true; }
}

gate_feature_behavior() {
  # Compile-only feature checks cannot establish the behavior of a disabled
  # route or an enabled standalone service operation.
  ./scripts/cargo-test-filtered.sh -p hf-harness --no-default-features --test managed_mutator_feature_off
  ./scripts/cargo-test-filtered.sh -p hf-engine --no-default-features --test managed_mutators feature_disabled_dispatch_rejects_native_plugin_requests
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --features managed-mutators --test managed_mutators
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --features model-budgets --test model_budgets
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --lib model_budget::tests
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --features harness-behavior --test harness_qualification stable_sequence_is_measured_and_promotable
  ./scripts/cargo-test-filtered.sh -p hf-web --no-default-features --test build_doctor_disabled_api
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features \
    --features proof-carrying --test run_replay
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features \
    --features patch-to-proof --test finding_review
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --features clang-analysis --test clang_analysis
  ./scripts/cargo-test-filtered.sh -p hf-service --no-default-features --features clang-analysis --lib clang_analysis
  ./scripts/cargo-test-filtered.sh -p hf-discovery --features clang-analysis --test clang_analysis
  ./scripts/cargo-test-filtered.sh -p hf-cli --no-default-features --features clang-analysis --bin oxfuzz clang_cli_tests
  # Semgrep enrichment is off by default; its tests run with the feature on.
  ./scripts/cargo-test-filtered.sh -p hf-discovery --features semgrep-enrichment --lib semgrep
  ./scripts/cargo-test-filtered.sh -p hf-service --features semgrep-enrichment --lib semgrep
  ./scripts/cargo-test-filtered.sh -p hf-web --features semgrep-enrichment --test semgrep_api
}

gate_doc() {
  # -D warnings because rustdoc warnings are not errors by default, so a broken
  # intra-doc link otherwise ships green. --document-private-items because
  # rustdoc does not link-check non-public items at all, and this crate has many
  # pub(super) ones.
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items
}

gate_deny() {
  local binary
  if command -v cargo-deny >/dev/null; then
    binary="$(command -v cargo-deny)"
  elif [ -x "${HOME}/.cargo/bin/cargo-deny" ]; then
    binary="${HOME}/.cargo/bin/cargo-deny"
  else
    echo "cargo-deny is required; install it with: cargo install cargo-deny --locked" >&2
    return 1
  fi
  # Dependency-policy warnings are actionable findings. Promoting them here
  # prevents advisory, duplicate-version, and stale-policy notices from being
  # reported while the gate still exits successfully.
  "${binary}" check -D warnings
}

gate_coverage() {
  # Linux CI enforces the checked-in baseline. Other hosts report measurements
  # because the Linux source set cannot describe their platform-specific code.
  local binary
  if command -v cargo-llvm-cov >/dev/null; then
    binary="$(command -v cargo-llvm-cov)"
  elif [ -x "${HOME}/.cargo/bin/cargo-llvm-cov" ]; then
    binary="${HOME}/.cargo/bin/cargo-llvm-cov"
  else
    echo "cargo-llvm-cov is required; install it with: cargo install cargo-llvm-cov --locked" >&2
    echo "the llvm-tools-preview rustup component is also required" >&2
    return 1
  fi
  local coverage_target="${CARGO_TARGET_DIR:-target}/llvm-cov-target"
  local coverage_reports="${CARGO_TARGET_DIR:-target}/coverage"
  mkdir -p "${coverage_reports}"
  # --no-report retains old profiles and objects, including other feature sets.
  "${binary}" llvm-cov clean --workspace
  coverage_group() {
    local report="$1"
    local features="$2"
    shift 2
    local crate_args=()
    local crate
    for crate in "$@"; do
      crate_args+=(-p "${crate}")
    done
    local test_args=("${crate_args[@]}")
    if [ -n "${features}" ]; then
      test_args=(--features "${features}" "${crate_args[@]}")
    fi
    "${binary}" llvm-cov --no-report "${test_args[@]}"
    # The restrictive-umask child tests intentionally create mode-000 profile
    # files. Restore owner read access only on this run's generated profiles so
    # llvm-profdata can merge them; test artifacts remain in the coverage dir.
    if [ -d "${coverage_target}" ]; then
      find "${coverage_target}" -maxdepth 1 -type f -name 'oxfuzz-*.profraw' \
        -exec chmod u+r {} +
    fi
    # report consumes these freshly collected feature-enabled objects; it does
    # not support --features. Keep its package selection identical to collection.
    "${binary}" llvm-cov report --json --summary-only "${crate_args[@]}" \
      --output-path "${report}"
  }
  coverage_group "${coverage_reports}/domain.json" "${COVERAGE_DOMAIN_FEATURES}" "${COVERAGE_DOMAIN_CRATES[@]}"
  coverage_group "${coverage_reports}/infrastructure.json" "" "${COVERAGE_INFRASTRUCTURE_CRATES[@]}"
  local baseline_args=(--measure)
  if [ "$(uname -s)" = Linux ]; then
    baseline_args=(--baseline config/quality/coverage-baseline.json)
  else
    echo "Coverage is diagnostic on $(uname -s); the enforced baseline is Linux-only."
  fi
  python3 scripts/check_coverage.py \
    --domain "${coverage_reports}/domain.json" \
    --infrastructure "${coverage_reports}/infrastructure.json" \
    --domain-packages "${COVERAGE_DOMAIN_CRATES[@]}" \
    --infrastructure-packages "${COVERAGE_INFRASTRUCTURE_CRATES[@]}" \
    "${baseline_args[@]}"
}

gate_performance() {
  # Compile the real dispatch benchmark and validate both retained-report
  # formats. Timing thresholds run only on a named stable runner.
  cargo bench -p hf-tools --bench dispatch --no-run
  python3 -m unittest scripts.tests.test_dispatch_samples scripts.tests.test_history_samples
}

# Requires a built LLVM 18 qualification image and a clang-analysis CLI.
gate_clang_analysis() {
  python3 scripts/tests/qualify_clang_extractor.py
  python3 scripts/tests/qualify_clang_pipeline.py --cli "${CARGO_TARGET_DIR:-target}/debug/oxfuzz" --image "${OXFUZZ_CLANG_TEST_IMAGE:-oxfuzz/clang-analysis:test}"
  python3 scripts/tests/qualify_clang_pipeline.py --cli "${CARGO_TARGET_DIR:-target}/debug/oxfuzz" --image "${OXFUZZ_CLANG_TEST_IMAGE:-oxfuzz/clang-analysis:test}" --exploration
}

gate_script_tests() {
  # scripts/tests/test_*.py had no runner before this gate existed.
  python3 -m unittest discover \
    --start-directory scripts/tests \
    --top-level-directory scripts/tests \
    --pattern 'test_*.py'
  # The unit tests exercise the scanner on fixtures; this runs it on the tree.
  python3 scripts/check_retired_engine_references.py
  node --test scripts/tests/release_candidate.test.cjs scripts/tests/performance_candidate.test.cjs scripts/tests/build_app.test.cjs
}

gate_translation_pairing() {
  # Needs no toolchain and finishes instantly, so it runs beside script-tests
  # rather than behind the Rust gates: a documentation-only change should not
  # wait on a workspace build to learn that its counterpart is stale.
  python3 scripts/verify_translation_pairing.py
}

gate_frontend_test() {
  npm --prefix crates/hf-gui ci
  npm --prefix crates/hf-gui audit --audit-level=moderate
  npm --prefix crates/hf-gui test
  npm --prefix crates/hf-gui run build
}

# The optional automotive sidecar's Python tests, against its pinned Scapy, in
# a throwaway virtual environment. No CI job ran them before, and a capture
# that is not PCAP reached users as "sidecar operation failed unexpectedly".
gate_sidecar_tests() {
  local venv python
  python="$(sidecar_python)"
  venv="$(mktemp -d)"
  "${python}" -m venv "${venv}"
  "${venv}/bin/python" -m pip install --quiet --no-deps \
    -r sidecars/scapy_automotive/requirements-can.txt
  sidecar_unittests "${venv}/bin/python"
}

# The first Python on PATH new enough for the sidecar (its pyproject.toml
# requires 3.11). macOS ships an older python3 first on PATH.
sidecar_python() {
  local candidate
  for candidate in python3 python3.14 python3.13 python3.12 python3.11; do
    if command -v "${candidate}" >/dev/null &&
      "${candidate}" -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
      command -v "${candidate}"
      return 0
    fi
  done
  echo "the sidecar tests need Python 3.11 or newer; none is on PATH" >&2
  return 1
}

# Run every sidecar test module with `python`; the modules import their
# shared fixtures (`test_validation`) as top-level modules.
sidecar_unittests() {
  local python="$1"
  (
    cd sidecars/scapy_automotive/tests
    local modules=() file
    for file in test_*.py; do
      modules+=("${file%.py}")
    done
    PYTHONPATH=../src:. "${python}" -m unittest "${modules[@]}"
  )
}

gate_frontend_lint() {
  npm --prefix crates/hf-gui run lint
}

run_gate() {
  local name="$1"
  local function_name="gate_${name//-/_}"
  if ! declare -F "${function_name}" >/dev/null; then
    echo "unknown gate '${name}'; valid gates: ${ALL_GATES[*]}" >&2
    exit 2
  fi
  echo "== ${name}"
  "${function_name}"
}

if [ "$#" -eq 0 ]; then
  set -- "${ALL_GATES[@]}"
fi

for gate in "$@"; do
  run_gate "${gate}"
done

echo "All gates passed."
