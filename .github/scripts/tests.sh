#!/usr/bin/env bash
# The whole Python test suite, in several parts at the same time: as many as this machine has
# processors, or PARTS. Fails when any part fails, and then shows what that part printed.
# Run from the repository root, after `uv sync`. Arguments go to pytest: tests.sh -x
set -euo pipefail

parts=${PARTS:-$(nproc)}
out=$(mktemp -d)
pids=()
# Ctrl-C does not reach the background jobs of a script: end them here.
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$out"' EXIT

# The biggest files first, dealt out like cards, so that the parts take about as long.
mapfile -t files < <(find tests -name 'test_*.py' -printf '%s %p\n' | sort -k1,1nr -k2 | cut -d' ' -f2-)
if ((parts > ${#files[@]})); then parts=${#files[@]}; fi
for ((i = 0; i < ${#files[@]}; i++)); do
  part=$((i % parts))
  if ((i / parts % 2)); then part=$((parts - 1 - part)); fi
  echo "${files[i]}" >>"$out/files$part"
done

# A test that hangs is ended by pytest (pyproject.toml). This limit is for a part that hangs
# between or after its tests: SIGABRT makes Python say where every thread stands, and the log
# is shown before GitHub stops the job (15 minutes) and all logs are lost.
limit=${PART_LIMIT:-600}
for ((p = 0; p < parts; p++)); do
  mapfile -t mine <"$out/files$p"
  PYTHONFAULTHANDLER=1 timeout --signal=ABRT --kill-after=10 "$limit" \
    uv run --no-sync pytest "$@" "${mine[@]}" >"$out/log$p" 2>&1 &
  pids[p]=$!
done

failed=0
for ((p = 0; p < parts; p++)); do
  code=0
  wait "${pids[p]}" || code=$?
  if ((code)); then
    failed=1
    echo "== part $((p + 1)) of $parts failed (exit code $code): $(paste -sd' ' "$out/files$p")"
    cat "$out/log$p"
  else
    echo "== part $((p + 1)) of $parts: $(tail -n 1 "$out/log$p")"
  fi
done
pids=()
exit "$failed"
