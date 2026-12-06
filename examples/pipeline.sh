#!/bin/sh
# Encrypt, decrypt, and reject a modified file.
# Build the command first: go build -o sceau ./cmd/sceau
# SCEAU may name another binary.

set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
bin=${SCEAU:-"$root/sceau"}

if [ ! -x "$bin" ]; then
	echo "sceau binary not found: $bin" >&2
	echo "build it with: go build -o sceau ./cmd/sceau" >&2
	exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

printf 'archive\n' > "$tmp/plain"

"$bin" keygen -out "$tmp/alice"
"$bin" encrypt -pub "$tmp/alice.pub" -in "$tmp/plain" -out "$tmp/plain.sceau"
"$bin" decrypt -key "$tmp/alice.key" -in "$tmp/plain.sceau" -out "$tmp/out"
cmp "$tmp/plain" "$tmp/out"

python3 - "$tmp/plain.sceau" << 'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
data = bytearray(path.read_bytes())
data[20] ^= 0x01
path.write_bytes(data)
PY

set +e
"$bin" decrypt -key "$tmp/alice.key" -in "$tmp/plain.sceau" -out "$tmp/bad" 2>"$tmp/decrypt.err"
status=$?
set -e
if [ "$status" -ne 1 ] || [ -e "$tmp/bad" ]; then
	echo "a modified file was accepted or left an output behind" >&2
	exit 1
fi

set +e
"$bin" >/dev/null 2>&1
status=$?
set -e
if [ "$status" -ne 2 ]; then
	echo "a missing command exited $status, want 2" >&2
	exit 1
fi

echo ok
