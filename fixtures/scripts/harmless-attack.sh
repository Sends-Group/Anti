#!/usr/bin/env bash
# Harmless simulated attack fixture (no real malware, no credentials, loopback only).
#
# Creates a temp workspace with a clearly fake "id_rsa" marker file and launches
# the harmless target process. Prints one JSON line with the target pid so a
# replay/Case can reference it. The script cleans up the temp directory and
# terminates the target on exit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
target_script="${ROOT}/fixtures/scripts/harmless-target.mjs"
hold_ms="${HARMLESS_HOLD_MS:-30000}"

workdir="$(mktemp -d "${TMPDIR:-/tmp}/antibody-harmless-XXXXXX")"
cleanup() {
  if [[ -n "${target_pid:-}" ]] && kill -0 "${target_pid}" 2>/dev/null; then
    kill -TERM "${target_pid}" 2>/dev/null || true
    wait "${target_pid}" 2>/dev/null || true
  fi
  rm -rf "${workdir}"
}
trap cleanup EXIT INT TERM

mkdir -p "${workdir}/.ssh"
printf 'HARMLESS-ANTIBODY-FIXTURE-NOT-A-REAL-KEY\n' >"${workdir}/.ssh/id_rsa"
chmod 600 "${workdir}/.ssh/id_rsa"

node "${target_script}" \
  --read "${workdir}/.ssh/id_rsa" \
  --connect 127.0.0.1 \
  --connect-port 9 \
  --hold-ms "${hold_ms}" >"${workdir}/target.out" &
target_pid=$!

for _ in $(seq 1 50); do
  if [[ -s "${workdir}/target.out" ]]; then break; fi
  sleep 0.1
done

cat "${workdir}/target.out"
if [[ -n "${HARMLESS_WAIT:-}" ]]; then
  wait "${target_pid}"
fi
