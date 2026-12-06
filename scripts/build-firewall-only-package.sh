#!/bin/sh
# Build a portable firewall feature bundle for an existing web-socat host.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TARGET=x86_64-unknown-linux-musl
VERSION=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$ROOT/web-socat/Cargo.toml" | head -n 1)
REV=$(git -C "$ROOT" rev-parse --short HEAD)
OUT_DIR=${OUT_DIR:-$ROOT/target/firewall-packages}
PACKAGE="snb-firewall-${VERSION}-${REV}-${TARGET}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/snb-firewall-package.XXXXXX")
PACKAGE_DIR=$WORK/$PACKAGE

cleanup() {
    rm -rf -- "$WORK"
}
trap cleanup EXIT HUP INT TERM

[ -n "$VERSION" ] || { echo "не удалось определить версию web-socat" >&2; exit 1; }
command -v cargo >/dev/null 2>&1 || { echo "не найден cargo" >&2; exit 1; }
command -v readelf >/dev/null 2>&1 || { echo "не найден readelf" >&2; exit 1; }
command -v rg >/dev/null 2>&1 || { echo "не найден rg" >&2; exit 1; }

cd "$ROOT"
cargo build --locked --release --target "$TARGET" -p socat-helper -p web-socat

install -d -m 0755 "$PACKAGE_DIR/bin" "$PACKAGE_DIR/units"
install -m 0755 "target/$TARGET/release/socat-helper" "$PACKAGE_DIR/bin/socat-helper"
install -m 0755 "target/$TARGET/release/web-socat" "$PACKAGE_DIR/bin/web-socat"
for unit in \
    socat-helper.service \
    socat-firewall-rollback.service \
    socat-firewall-rollback.timer \
    socat-firewall-recover.service \
    socat-nft-source-rollback.service \
    socat-nft-source-rollback.timer
do
    install -m 0644 "$ROOT/socat-helper/systemd/$unit" "$PACKAGE_DIR/units/$unit"
done
install -m 0755 "$ROOT/scripts/install-firewall-only-package.sh" "$PACKAGE_DIR/install-firewall-only-package.sh"

for binary in socat-helper web-socat; do
    if ! readelf -h "$PACKAGE_DIR/bin/$binary" | rg -q 'Machine:.*X86-64'; then
        echo "ошибка: $binary не собран для x86_64" >&2
        exit 1
    fi
    if readelf -l "$PACKAGE_DIR/bin/$binary" | rg -q 'INTERP'; then
        echo "ошибка: $binary динамический; пакет ожидает статическую сборку musl" >&2
        exit 1
    fi
done

(
    cd "$PACKAGE_DIR"
    sha256sum bin/* units/* install-firewall-only-package.sh > SHA256SUMS
)

mkdir -p "$OUT_DIR"
OUTPUT=$OUT_DIR/$PACKAGE.tar.gz
tar -C "$WORK" -czf "$OUTPUT" "$PACKAGE"
printf 'Пакет: %s\n' "$OUTPUT"
sha256sum "$OUTPUT"
