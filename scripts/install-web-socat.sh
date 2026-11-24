#!/bin/sh
# Install web-socat on Astra Linux. Idempotent: safe to rerun after upgrade.
set -eu

PREFIX=${PREFIX:-/usr/local/sbin}
UNIT_DIR=/etc/systemd/system
CONFIG_DIR=/etc/web-socat
STATE_DIR=/var/lib/web-socat
RUN_DIR=/run/socat-helper
TLS_DIR=/etc/socat-rust/tls
SOURCE=$(dirname "$0")/..

fail() {
    echo "ошибка: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "запускать от root"

for binary in socat-rust socat-helper web-socat; do
    [ -x "$SOURCE/target/x86_64-unknown-linux-musl/release/$binary" ] ||
        fail "нет $SOURCE/target/x86_64-unknown-linux-musl/release/$binary, сначала соберите"
done

getent group web-socat >/dev/null || groupadd --system web-socat
getent passwd web-socat >/dev/null ||
    useradd --system --gid web-socat --home-dir "$STATE_DIR" --shell /usr/sbin/nologin web-socat

install -d -m 0755 "$CONFIG_DIR" "$TLS_DIR" "$UNIT_DIR"
install -d -m 0750 -o web-socat -g web-socat "$STATE_DIR" "$STATE_DIR/backups" "$STATE_DIR/tls"
install -d -m 0755 "$RUN_DIR"

install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/socat-rust" "$PREFIX/socat-rust"
install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/socat-helper" "$PREFIX/socat-helper"
install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/web-socat" "$PREFIX/web-socat"

install -m 0644 "$SOURCE/socat-helper/systemd/socat-helper.service" "$UNIT_DIR/socat-helper.service"
install -m 0644 "$SOURCE/web-socat/systemd/web-socat.service" "$UNIT_DIR/web-socat.service"
install -m 0644 "$SOURCE/systemd/socat-rust-tmpfiles.conf" /usr/lib/tmpfiles.d/socat-rust.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/socat-rust.conf

if [ ! -e "$CONFIG_DIR/config.toml" ]; then
    install -m 0640 -o root -g web-socat "$SOURCE/web-socat/config.example.toml" "$CONFIG_DIR/config.toml"
    echo "создан $CONFIG_DIR/config.toml — задайте пароли: web-socat hash-password"
fi

if [ ! -e "$CONFIG_DIR/tls/cert.pem" ]; then
    web-socat gen-cert --cn "$(hostname -f 2>/dev/null || hostname)" --out "$CONFIG_DIR/tls"
    chown root:web-socat "$CONFIG_DIR/tls/cert.pem" "$CONFIG_DIR/tls/key.pem"
    chmod 0644 "$CONFIG_DIR/tls/cert.pem"
    chmod 0640 "$CONFIG_DIR/tls/key.pem"
fi

[ -e /etc/socat-rust/relays.toml ] || fail "нет /etc/socat-rust/relays.toml"
socat-rust --config /etc/socat-rust/relays.toml config-check >/dev/null

systemctl daemon-reload
systemctl enable --now socat-helper.service web-socat.service

echo "готово: https://$(hostname -f 2>/dev/null || hostname):8443"
echo "учётные записи: $CONFIG_DIR/config.toml, журнал: journalctl -u web-socat"
