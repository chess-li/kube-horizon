#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

export PYTHONPATH="${REPO_ROOT}${PYTHONPATH:+:${PYTHONPATH}}"
export DISPLAY="${DISPLAY:-:99}"
export VK_DRIVER_FILES="${VK_DRIVER_FILES:-/usr/share/vulkan/icd.d/lvp_icd.json}"

usage() {
  cat <<'EOF'
Usage: ./tests/e2e/run_e2e.sh [OPTIONS]

Opaque-box E2E test suite runner for Kube Horizon (GPUI + Rust OpenLens).

Options:
  --tier 1|2|3|4|all     Run specified E2E tier(s) sequentially via stdlib unittest (default: all)
  --self-test            Run full harness self-test (mocks, fixtures, driver, X11, RSS gate)
  --strict-coverage      With --self-test, enforce hard F01-F34 & Tier 1-4 coverage thresholds
  --list                 List discovered @e2e_test cases and print F01-F34 coverage matrix
  -k, --filter PATTERN   Filter tests by substring pattern (works with --list and --tier)
  -h, --help             Show this help message and exit 0

Environment Variables:
  KUBE_HORIZON_BIN               Path to driver-enabled binary (default: target/debug/kube-horizon)
  KUBE_HORIZON_RELEASE_BIN       Path to clean --release binary (default: target/release/kube-horizon)
  DISPLAY                        X11 display (default: :99)
  VK_DRIVER_FILES                Vulkan ICD JSON (default: /usr/share/vulkan/icd.d/lvp_icd.json)
  KUBE_HORIZON_RSS_DURATION_SECS Override clean --release RSS sampling duration in seconds
  KUBE_HORIZON_SKIP_K3D          Set to 1 to skip optional Scenario 18 live k3d smoke test
EOF
}

MODE="run"
TIER="all"
STRICT_COVERAGE=0
FILTER_PATTERN=""
SAW_SELF_TEST=0
SAW_LIST=0
SAW_TIER=0
SAW_FILTER=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --self-test)
      SAW_SELF_TEST=1
      MODE="self-test"
      shift
      ;;
    --strict-coverage)
      STRICT_COVERAGE=1
      shift
      ;;
    --list)
      SAW_LIST=1
      MODE="list"
      shift
      ;;
    --tier)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: --tier requires an argument (1|2|3|4|all)." >&2
        exit 2
      fi
      SAW_TIER=1
      TIER="$2"
      shift 2
      ;;
    --tier=*)
      SAW_TIER=1
      TIER="${1#--tier=}"
      shift
      ;;
    -k|--filter)
      if [[ $# -lt 2 ]]; then
        echo "ERROR: $1 requires a pattern argument." >&2
        exit 2
      fi
      SAW_FILTER=1
      FILTER_PATTERN="$2"
      shift 2
      ;;
    -k=*|--filter=*)
      SAW_FILTER=1
      FILTER_PATTERN="${1#*=}"
      shift
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      echo "Run './tests/e2e/run_e2e.sh --help' for usage." >&2
      exit 2
      ;;
  esac
done

case "$TIER" in
  1|2|3|4|all) ;;
  *)
    echo "ERROR: Invalid --tier value '$TIER'. Expected one of: 1, 2, 3, 4, all." >&2
    exit 2
    ;;
esac

if [[ "$SAW_SELF_TEST" -eq 1 && "$SAW_LIST" -eq 1 ]]; then
  echo "ERROR: --self-test cannot be combined with --list." >&2
  exit 2
fi

if [[ "$SAW_SELF_TEST" -eq 1 && "$SAW_TIER" -eq 1 ]]; then
  echo "ERROR: --self-test cannot be combined with --tier." >&2
  exit 2
fi

if [[ "$SAW_SELF_TEST" -eq 1 && "$SAW_FILTER" -eq 1 ]]; then
  echo "ERROR: --self-test cannot be combined with -k/--filter." >&2
  exit 2
fi

if [[ "$STRICT_COVERAGE" -eq 1 && "$SAW_SELF_TEST" -eq 0 ]]; then
  echo "ERROR: --strict-coverage is only valid together with --self-test." >&2
  exit 2
fi

if [[ "$SAW_FILTER" -eq 1 && -z "$FILTER_PATTERN" ]]; then
  echo "ERROR: -k/--filter requires a non-empty pattern." >&2
  exit 2
fi

if [[ "$MODE" == "self-test" ]]; then
  ARGS=(--self-test)
  if [[ "$STRICT_COVERAGE" -eq 1 ]]; then
    ARGS+=(--strict-coverage)
  fi
  exec python3 -m tests.e2e.harness.self_test "${ARGS[@]}"
fi

if [[ "$MODE" == "list" ]]; then
  ARGS=(--list --tier "$TIER")
  if [[ -n "$FILTER_PATTERN" ]]; then
    ARGS+=(-k "$FILTER_PATTERN")
  fi
  exec python3 -m tests.e2e.harness.self_test "${ARGS[@]}"
fi

# Run E2E tier(s) sequentially (single-threaded on shared Xvfb :99 display)
RUN_ARGS=(--run-tier "$TIER")
if [[ -n "$FILTER_PATTERN" ]]; then
  RUN_ARGS+=(-k "$FILTER_PATTERN")
fi
exec python3 -m tests.e2e.harness.self_test "${RUN_ARGS[@]}"
