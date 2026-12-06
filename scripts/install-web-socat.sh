#!/bin/sh
# Install or upgrade web-socat on Astra Linux with a file-level rollback path.
set -eu

PREFIX=${PREFIX:-/usr/local/sbin}
UNIT_DIR=/etc/systemd/system
CONFIG_DIR=/etc/web-socat
STATE_DIR=/var/lib/web-socat
RUN_DIR=/run/socat-helper
HELPER_STATE_DIR=/var/lib/socat-helper
FIREWALL_STATE_DIR=$HELPER_STATE_DIR/firewall
NFT_SOURCE_STATE_DIR=$HELPER_STATE_DIR/nft-source
TLS_DIR=/etc/socat-rust/tls
BACKUP_ROOT=/var/backups/socat-web-install
SOURCE=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
UPGRADE_STAMP=$(date -u +%Y%m%dT%H%M%SZ)

fail() {
    echo "ошибка: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "запускать от root"
for binary in socat-rust socat-helper web-socat; do
    [ -x "$SOURCE/target/x86_64-unknown-linux-musl/release/$binary" ] ||
        fail "нет $SOURCE/target/x86_64-unknown-linux-musl/release/$binary, сначала соберите"
done
for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer; do
    [ -f "$SOURCE/socat-helper/systemd/$unit" ] || fail "нет unit $unit"
done
[ -f "$SOURCE/web-socat/systemd/web-socat.service" ] || fail "нет unit web-socat.service"
[ -f "$SOURCE/systemd/socat-rust-tmpfiles.conf" ] || fail "нет конфигурации tmpfiles"
[ -f "$SOURCE/web-socat/config.example.toml" ] || fail "нет шаблона конфигурации web-socat"
[ -x /usr/sbin/nft ] || fail "нет /usr/sbin/nft"
[ -e /etc/socat-rust/relays.toml ] || fail "нет /etc/socat-rust/relays.toml"
command -v systemctl >/dev/null 2>&1 || fail "нет systemctl"
command -v systemd-analyze >/dev/null 2>&1 || fail "нет systemd-analyze"

# Не менять режим или владельца существующего каталога с политиками.
if [ -e "$FIREWALL_STATE_DIR" ]; then
    [ "$(stat -c '%u:%a' "$FIREWALL_STATE_DIR")" = "0:700" ] ||
        fail "$FIREWALL_STATE_DIR должен принадлежать root и иметь режим 0700"
fi
if [ -e "$NFT_SOURCE_STATE_DIR" ]; then
    [ "$(stat -c '%u:%a' "$NFT_SOURCE_STATE_DIR")" = "0:700" ] ||
        fail "$NFT_SOURCE_STATE_DIR должен принадлежать root и иметь режим 0700"
fi
"$SOURCE/target/x86_64-unknown-linux-musl/release/socat-rust" \
    --config /etc/socat-rust/relays.toml config-check >/dev/null

install -d -m 0700 "$BACKUP_ROOT"
BACKUP_THIS=$(mktemp -d "$BACKUP_ROOT/$UPGRADE_STAMP.XXXXXX")
install -d -m 0700 "$BACKUP_THIS/bin" "$BACKUP_THIS/units" "$BACKUP_THIS/state"
for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer web-socat.service; do
    if [ -f "$UNIT_DIR/$unit" ]; then
        cp -a "$UNIT_DIR/$unit" "$BACKUP_THIS/units/"
    fi
done
for binary in socat-rust socat-helper web-socat; do
    if [ -f "$PREFIX/$binary" ]; then
        cp -a "$PREFIX/$binary" "$BACKUP_THIS/bin/"
    fi
done
if [ -f /usr/lib/tmpfiles.d/socat-rust.conf ]; then
    cp -a /usr/lib/tmpfiles.d/socat-rust.conf "$BACKUP_THIS/"
fi
for unit in socat-helper.service web-socat.service; do
    systemctl is-enabled "$unit" >"$BACKUP_THIS/state/$unit.enabled" 2>/dev/null || echo disabled >"$BACKUP_THIS/state/$unit.enabled"
    systemctl is-active "$unit" >"$BACKUP_THIS/state/$unit.active" 2>/dev/null || echo inactive >"$BACKUP_THIS/state/$unit.active"
done

CREATED_CONFIG=0
CREATED_CERT=0
HELPER_STATE_EXISTED=0
FIREWALL_STATE_EXISTED=0
[ -d "$HELPER_STATE_DIR" ] && HELPER_STATE_EXISTED=1
[ -d "$FIREWALL_STATE_DIR" ] && FIREWALL_STATE_EXISTED=1
CHANGES_STARTED=1
SUCCESS=0

rollback() {
    result=$?
    trap - EXIT
    if [ "$CHANGES_STARTED" -ne 1 ] || [ "$SUCCESS" -eq 1 ]; then
        exit "$result"
    fi

    echo "ошибка: установка прервана; восстанавливаю сохранённые файлы и состояние служб" >&2
    set +e
    rollback_failed=0
    systemctl stop web-socat.service socat-helper.service >/dev/null 2>&1 || true
    for binary in socat-rust socat-helper web-socat; do
        if [ -f "$BACKUP_THIS/bin/$binary" ]; then
            install -m 0755 "$BACKUP_THIS/bin/$binary" "$PREFIX/$binary" || rollback_failed=1
        else
            rm -f "$PREFIX/$binary" || rollback_failed=1
        fi
    done
    for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer web-socat.service; do
        if [ -f "$BACKUP_THIS/units/$unit" ]; then
            install -m 0644 "$BACKUP_THIS/units/$unit" "$UNIT_DIR/$unit" || rollback_failed=1
        else
            rm -f "$UNIT_DIR/$unit" || rollback_failed=1
        fi
    done
    if [ -f "$BACKUP_THIS/socat-rust.conf" ]; then
        install -m 0644 "$BACKUP_THIS/socat-rust.conf" /usr/lib/tmpfiles.d/socat-rust.conf || rollback_failed=1
    else
        rm -f /usr/lib/tmpfiles.d/socat-rust.conf || rollback_failed=1
    fi
    if [ "$CREATED_CERT" -eq 1 ]; then
        rm -f "$CONFIG_DIR/tls/cert.pem" "$CONFIG_DIR/tls/key.pem" || rollback_failed=1
        rmdir "$CONFIG_DIR/tls" 2>/dev/null || true
    fi
    if [ "$CREATED_CONFIG" -eq 1 ]; then
        rm -f "$CONFIG_DIR/config.toml" || rollback_failed=1
        rmdir "$CONFIG_DIR" 2>/dev/null || true
    fi
    if [ "$FIREWALL_STATE_EXISTED" -eq 0 ]; then rmdir "$FIREWALL_STATE_DIR" 2>/dev/null || true; fi
    if [ "$HELPER_STATE_EXISTED" -eq 0 ]; then rmdir "$HELPER_STATE_DIR" 2>/dev/null || true; fi

    systemctl daemon-reload || rollback_failed=1
    for unit in socat-helper.service web-socat.service; do
        previous_enabled=$(cat "$BACKUP_THIS/state/$unit.enabled" 2>/dev/null || echo disabled)
        case "$previous_enabled" in
            enabled) systemctl enable "$unit" >/dev/null 2>&1 || rollback_failed=1 ;;
            masked) systemctl mask "$unit" >/dev/null 2>&1 || rollback_failed=1 ;;
            masked-runtime) systemctl mask --runtime "$unit" >/dev/null 2>&1 || rollback_failed=1 ;;
            *) systemctl disable "$unit" >/dev/null 2>&1 || true ;;
        esac
        previous_active=$(cat "$BACKUP_THIS/state/$unit.active" 2>/dev/null || echo inactive)
        if [ "$previous_active" = active ]; then
            systemctl restart "$unit" || rollback_failed=1
        else
            systemctl stop "$unit" >/dev/null 2>&1 || rollback_failed=1
        fi
    done
    if [ "$rollback_failed" -ne 0 ]; then
        echo "ошибка: автоматический откат завершился не полностью; резервная копия: $BACKUP_THIS" >&2
    else
        echo "предыдущая версия восстановлена; резервная копия: $BACKUP_THIS" >&2
    fi
    exit "$result"
}
trap rollback EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

getent group web-socat >/dev/null || groupadd --system web-socat
getent passwd web-socat >/dev/null || useradd --system --gid web-socat --home-dir "$STATE_DIR" --shell /usr/sbin/nologin web-socat
install -d -m 0755 "$CONFIG_DIR" "$TLS_DIR" "$UNIT_DIR"
install -d -m 0750 -o web-socat -g web-socat "$STATE_DIR" "$STATE_DIR/backups" "$STATE_DIR/tls"
install -d -m 0755 "$RUN_DIR"
install -d -m 0700 -o root -g root "$FIREWALL_STATE_DIR"
install -d -m 0700 -o root -g root "$NFT_SOURCE_STATE_DIR"
mkdir -p /var/backups/snb-nft-migration-20261205

install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/socat-rust" "$PREFIX/socat-rust"
install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/socat-helper" "$PREFIX/socat-helper"
install -m 0755 "$SOURCE/target/x86_64-unknown-linux-musl/release/web-socat" "$PREFIX/web-socat"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-helper.service" "$UNIT_DIR/socat-helper.service"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-firewall-rollback.service" "$UNIT_DIR/socat-firewall-rollback.service"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-firewall-rollback.timer" "$UNIT_DIR/socat-firewall-rollback.timer"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-firewall-recover.service" "$UNIT_DIR/socat-firewall-recover.service"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-nft-source-rollback.service" "$UNIT_DIR/socat-nft-source-rollback.service"
install -m 0644 "$SOURCE/socat-helper/systemd/socat-nft-source-rollback.timer" "$UNIT_DIR/socat-nft-source-rollback.timer"
install -m 0644 "$SOURCE/web-socat/systemd/web-socat.service" "$UNIT_DIR/web-socat.service"
install -m 0644 "$SOURCE/systemd/socat-rust-tmpfiles.conf" /usr/lib/tmpfiles.d/socat-rust.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/socat-rust.conf

if [ ! -e "$CONFIG_DIR/config.toml" ]; then
    CREATED_CONFIG=1
    install -m 0640 -o root -g web-socat "$SOURCE/web-socat/config.example.toml" "$CONFIG_DIR/config.toml"
    echo "создан $CONFIG_DIR/config.toml — задайте пароли: web-socat hash-password"
fi
if [ ! -e "$CONFIG_DIR/tls/cert.pem" ]; then
    CREATED_CERT=1
    web-socat gen-cert --cn "$(hostname -f 2>/dev/null || hostname)" --out "$CONFIG_DIR/tls"
    chown root:web-socat "$CONFIG_DIR/tls/cert.pem" "$CONFIG_DIR/tls/key.pem"
    chmod 0644 "$CONFIG_DIR/tls/cert.pem"
    chmod 0640 "$CONFIG_DIR/tls/key.pem"
fi

systemd-analyze verify "$UNIT_DIR/socat-helper.service" "$UNIT_DIR/socat-firewall-rollback.service" "$UNIT_DIR/socat-firewall-rollback.timer" "$UNIT_DIR/socat-firewall-recover.service" "$UNIT_DIR/socat-nft-source-rollback.service" "$UNIT_DIR/socat-nft-source-rollback.timer" "$UNIT_DIR/web-socat.service"
systemctl daemon-reload
systemctl enable socat-helper.service web-socat.service
systemctl restart socat-helper.service web-socat.service
if ! systemctl is-active --quiet socat-helper.service web-socat.service; then
    fail "службы не перешли в active"
fi

SUCCESS=1
trap - EXIT HUP INT TERM
echo "готово: web-socat запущен; адрес и порт указаны в $CONFIG_DIR/config.toml"
echo "учётные записи: $CONFIG_DIR/config.toml, журнал: journalctl -u web-socat"
echo "резервная копия для отката: $BACKUP_THIS"
