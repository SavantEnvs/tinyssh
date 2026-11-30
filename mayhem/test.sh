#!/usr/bin/env bash
#
# mayhem/test.sh — run tinyssh's own regression suite (tests/test-*.sh), built by mayhem/build.sh in
# mayhem/out/test/tests. Each test script drives the real tinysshd / protocol test programs and its
# output is compared byte-for-byte with the committed golden tests/<name>.exp — a behavioral
# known-answer oracle (crypto KATs, KEX/auth/channel protocol transcripts, makekey/printkey output).
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"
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

T="$SRC/mayhem/out/test/tests"
if [ ! -x "$T/tinysshd" ] || [ ! -f "$T/test.sh" ]; then
  echo "test.sh: $T not built — run mayhem/build.sh first" >&2
  emit_ctrf "tinyssh-tests" 0 1
  exit 1
fi

# The same list upstream's `make test` runs (TESTS in tests/Makefile).
tests=$(sed -n 's/^TESTS= *//p' "$T/Makefile")
[ -n "$tests" ] || { echo "test.sh: no TESTS in $T/Makefile" >&2; emit_ctrf "tinyssh-tests" 0 1; exit 1; }
log=$(mktemp)
# shellcheck disable=SC2086
( cd "$T" && sh test.sh $tests ) >"$log" 2>&1
cat "$log"
expected=$(echo $tests | wc -w)
passed=$(grep -c '^test-.*\.sh OK$' "$log" || true)
failed=$(( expected - passed ))
rm -f "$log"
emit_ctrf "tinyssh-tests" "$passed" "$failed"
