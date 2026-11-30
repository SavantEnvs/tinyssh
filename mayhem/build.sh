#!/usr/bin/env bash
#
# mayhem/build.sh — build tinyssh's fuzz target and its own regression suite.
#
# tinyssh's plain Makefile builds in the source directory, so each build runs in its own copy of the
# tree under mayhem/out/ (gitignored by mayhem/.gitignore, so `git clean -ffdX` removes it):
#   mayhem/out/fuzz  upstream `tinysshd` (multi-call binary) built with afl-clang-fast + ASan/UBSan
#                    + DWARF 3 — the AFL target mayhem/Mayhemfile_tinysshd-stdin runs — and
#                    tinysshd_session, the client driver behind mayhem/Mayhemfile_tinysshd-session
#   mayhem/out/kd    host key directory for that target (tinysshd-makekey)
#   mayhem/out/test  upstream's tests/ suite (golden .exp diffs), built with the project's normal flags
# The copy is refreshed on every run (tar keeps source mtimes, so make rebuilds what changed): an
# edited source file is rebuilt on re-run, and the build needs no network.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${AFL_CC:=afl-clang-fast}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT/fuzz" "$OUT/test"

sync_tree() {   # copy the upstream tree (everything but .git and our layer) into $1
  tar -C "$SRC" --exclude=./.git --exclude=./mayhem --exclude=./.github -cf - . | tar -C "$1" -xf -
}

# 1) Fuzz build: upstream's own Makefile, compiler = afl-clang-fast (AFL coverage), project compiled
#    with $SANITIZER_FLAGS $DEBUG_FLAGS. CFLAGS goes through the environment so the Makefile's own
#    `CFLAGS+=... -Icryptoint` still applies; -O1 is appended after its -Os.
sync_tree "$OUT/fuzz"
$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.c" -o "$OUT/lsan_off.o"
( cd "$OUT/fuzz" && env CC="$AFL_CC" CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS" \
    LDFLAGS="$SANITIZER_FLAGS $OUT/lsan_off.o" \
    make -j"$MAYHEM_JOBS" tinysshd )
# The session driver (mayhem/tinysshd_session.c): links the same instrumented objects (all but
# tinysshd.o, the multi-call main) and forks main_tinysshd() as its server.
( cd "$OUT/fuzz" && objs=$(ls *.o | grep -vx 'tinysshd.o') \
  && $AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -W -Wall -fwrapv -Icryptoint -I. \
       "$SRC/mayhem/tinysshd_session.c" $objs "$OUT/lsan_off.o" $(cat libs) -o "$OUT/fuzz/tinysshd_session" )
# Host key directory for the target (tinysshd-makekey refuses an existing dir: create it once).
if [ ! -f "$OUT/kd/ed25519.pk" ]; then
  rm -rf "$OUT/kd"
  ln -sf tinysshd "$OUT/fuzz/tinysshd-makekey"
  "$OUT/fuzz/tinysshd-makekey" "$OUT/kd"
fi

# 2) Test build: upstream's tests/ programs with the project's NORMAL flags (no sanitizers).
sync_tree "$OUT/test"
( cd "$OUT/test/tests" && env -u CFLAGS -u LDFLAGS CC="$CC" \
    CFLAGS="$COVERAGE_FLAGS" LDFLAGS="$COVERAGE_FLAGS" make -j"$MAYHEM_JOBS" all )
echo "build.sh: done"
