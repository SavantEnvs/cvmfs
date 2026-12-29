#!/usr/bin/env bash
#
# mayhem/test.sh — RUN upstream's gtest suite (build-test/cvmfs_unittests) and the known-answer
# self-test (build-test/cvmfs_selftest) that mayhem/build.sh built. The self-test checks asserted values of real cvmfs parsers
# (hash, JSON, xattr, zlib, pathspec, sanitizers, manifest, options) and prints one PASS/FAIL line per check.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# 1) upstream's gtest suite (every test file that builds offline; see mayhem/build.sh for what is left out). Counts come from
#    gtest's own result lines.
GT="$SRC/build-test/cvmfs_unittests"
[ -x "$GT" ] || { echo "missing $GT: mayhem/build.sh must build it" >&2; emit_ctrf cvmfs-gtest 0 1; exit 1; }
RUNNER="$SRC/build-test/cvmfs_selftest"
[ -x "$RUNNER" ] || { echo "missing $RUNNER: mayhem/build.sh must build it" >&2; emit_ctrf cvmfs-gtest 0 1; exit 1; }

# Upstream's own filter (*Slow, as in its CTest registration), plus tests that cannot pass offline here: the three
# T_Dns.CaresResolver* tests need a working (or a never-answering) DNS resolver, and
# T_Util.ManagedExecExecuteBinaryDoubleFork hangs waiting on a helper binary that is not built.
GT_FILTER='-*Slow:T_Dns.CaresResolverTimeout:T_Dns.CaresResolverIpv4:T_Dns.CaresResolverSameResult:T_Util.ManagedExecExecuteBinaryDoubleFork'
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gout=$(cd "$work" && "$GT" --gtest_filter="$GT_FILTER" 2>&1); grc=$?
echo "$gout"
gran=$(printf '%s\n' "$gout" | sed -n 's/^\[==========\] \([0-9]*\) tests\? from .* ran\..*/\1/p' | tail -1)
gpassed=$(printf '%s\n' "$gout" | sed -n 's/^\[  PASSED  \] \([0-9]*\) tests\?\./\1/p' | tail -1)
gfailed=$(printf '%s\n' "$gout" | sed -n 's/^\[  FAILED  \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1)
gskipped=$(printf '%s\n' "$gout" | sed -n 's/^\[  SKIPPED \] \([0-9]*\) tests\?, listed below.*/\1/p' | tail -1)
gran=${gran:-0}; gpassed=${gpassed:-0}; gfailed=${gfailed:-0}; gskipped=${gskipped:-0}
# A crash or early exit leaves tests unreported: count them as failed. Upstream has about 1000 such tests here.
[ "$grc" -eq 0 ] || [ "$gfailed" -gt 0 ] || gfailed=1
GT_EXPECTED=900
[ "$gran" -ge "$GT_EXPECTED" ] || gfailed=$((gfailed + 1))

# 2) the integration's known-answer self-test (value checks of the fuzzed parsers)
out=$(cd "$work" && "$RUNNER" 2>&1); rc=$?
echo "$out"
passed=$(printf '%s\n' "$out" | grep -c '^PASS ')
failed=$(printf '%s\n' "$out" | grep -c '^FAIL ')
EXPECTED=14
[ "$rc" -eq 0 ] || failed=$((failed + 1))
[ $((passed + failed)) -ge "$EXPECTED" ] || failed=$((failed + EXPECTED - passed))
emit_ctrf cvmfs-gtest $((gpassed + passed)) $((gfailed + failed)) "$gskipped"
