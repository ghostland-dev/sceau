#!/bin/sh
# Cross-compile sceau for the systems the command is built for.
# Archives and SHA256SUMS land in dist/. The version is what
# `sceau version` prints.

set -eu

cd "$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

ver=$(go run ./cmd/sceau version)
case "$ver" in
*[!0-9.]*)
	echo "unexpected version: $ver" >&2
	exit 1
	;;
esac

rm -rf dist
mkdir -p dist

pack() {
	os=$1
	arch=$2
	name=sceau
	if [ "$os" = windows ]; then
		name=sceau.exe
	fi
	stage=$(mktemp -d)
	CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
		go build -trimpath -o "$stage/$name" ./cmd/sceau
	base="sceau_${ver}_${os}_${arch}"
	if [ "$os" = windows ]; then
		python3 - "$stage/$name" "dist/${base}.zip" << 'PY'
import sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(src, "sceau.exe")
PY
	else
		tar -C "$stage" -czf "dist/${base}.tar.gz" "$name"
	fi
	rm -rf "$stage"
}

pack linux amd64
pack linux arm64
pack darwin amd64
pack darwin arm64
pack windows amd64
pack windows arm64

(
	cd dist
	sha256sum *.tar.gz *.zip > SHA256SUMS
)

echo "dist/ sceau ${ver}"
