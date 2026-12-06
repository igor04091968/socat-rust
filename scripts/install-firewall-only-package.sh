#!/bin/sh
# Install the firewall feature into an existing web-socat installation.
set -eu

PACKAGE_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
UNIT_DIR=/etc/systemd/system
FIREWALL_STATE_DIR=/var/lib/socat-helper/firewall
NFT_SOURCE_STATE_DIR=/var/lib/socat-helper/nft-source
BACKUP_ROOT=/var/backups/snb-firewall-install
PRIORITY=20
FORWARD=auto
FORWARD_IPV6=auto
DRY_RUN=0
CHANGES_STARTED=0
SUCCESS=0

fail() { echo "ошибка: $*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Установка firewall-функции в существующую панель web-socat.
  install-firewall-only-package.sh [--priority N] [--enable-forward|--disable-forward]
                                  [--enable-forward-ipv6|--disable-forward-ipv6] [--dry-run]
По умолчанию сохраняются текущие FORWARD-настройки helper-службы.
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --priority) [ "$#" -ge 2 ] || fail "для --priority нужно число"; PRIORITY=$2; shift 2 ;;
        --enable-forward) FORWARD=1; shift ;;
        --disable-forward) FORWARD=0; shift ;;
        --enable-forward-ipv6) FORWARD_IPV6=1; shift ;;
        --disable-forward-ipv6) FORWARD_IPV6=0; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; fail "неизвестный параметр: $1" ;;
    esac
done

case "$PRIORITY" in -* ) PRIORITY_DIGITS=${PRIORITY#-} ;; *) PRIORITY_DIGITS=$PRIORITY ;; esac
case "$PRIORITY_DIGITS" in ''|*[!0-9]*) fail "priority должен быть целым числом" ;; esac
[ "${#PRIORITY_DIGITS}" -le 3 ] || fail "priority должен быть в диапазоне -999..999"
if [ "$PRIORITY" -ge -999 ] && [ "$PRIORITY" -le 999 ]; then
    :
else
    fail "priority должен быть в диапазоне -999..999"
fi
[ "$(id -u)" -eq 0 ] || fail "запускать от root"
[ "$(uname -m)" = x86_64 ] || fail "пакет собран только для x86_64"

command -v systemctl >/dev/null 2>&1 || fail "нет systemctl"
command -v systemd-analyze >/dev/null 2>&1 || fail "нет systemd-analyze"
command -v nft >/dev/null 2>&1 || fail "нет nft"
command -v sha256sum >/dev/null 2>&1 || fail "нет sha256sum"
[ -x /usr/sbin/nft ] || fail "nft должен находиться в /usr/sbin/nft"
[ -x "$PACKAGE_DIR/bin/socat-helper" ] || fail "в пакете нет socat-helper"
[ -x "$PACKAGE_DIR/bin/web-socat" ] || fail "в пакете нет web-socat"
[ -f "$PACKAGE_DIR/SHA256SUMS" ] || fail "в пакете нет SHA256SUMS"
(cd "$PACKAGE_DIR" && sha256sum -c SHA256SUMS >/dev/null) || fail "контрольные суммы пакета не совпадают"

# Bootstrap панели и firewall source намеренно остаётся за пределами пакета.
[ -f /etc/web-socat/config.toml ] || fail "сначала настройте /etc/web-socat/config.toml"
[ -x /usr/local/sbin/web-socat ] || fail "не установлен web-socat"
[ -x /usr/local/sbin/socat-helper ] || fail "не установлен socat-helper"
[ -f "$UNIT_DIR/web-socat.service" ] || fail "не найден web-socat.service"
[ -f "$UNIT_DIR/socat-helper.service" ] || fail "не найден socat-helper.service"
[ -f /etc/nftables/snb.nft ] || fail "не найден /etc/nftables/snb.nft"
systemctl cat snb-nft.service >/dev/null 2>&1 || fail "не найден snb-nft.service"
getent group web-socat >/dev/null 2>&1 || fail "не найдена группа web-socat"
getent passwd web-socat >/dev/null 2>&1 || fail "не найден пользователь web-socat"
systemctl is-active --quiet web-socat.service || fail "web-socat.service должен быть active"
systemctl is-active --quiet socat-helper.service || fail "socat-helper.service должен быть active"
web_exec=$(systemctl show -p ExecStart --value web-socat.service)
case "$web_exec" in *"/usr/local/sbin/web-socat"*) ;; *) fail "web-socat.service не запускает /usr/local/sbin/web-socat" ;; esac
helper_exec=$(systemctl show -p ExecStart --value socat-helper.service)
if [ "$FORWARD" = auto ]; then
    case "$helper_exec" in *--firewall-forward-enabled*) FORWARD=1 ;; *) FORWARD=0 ;; esac
fi
if [ "$FORWARD_IPV6" = auto ]; then
    case "$helper_exec" in *--firewall-forward-ipv6-enabled*) FORWARD_IPV6=1 ;; *) FORWARD_IPV6=0 ;; esac
fi
[ "$FORWARD_IPV6" -eq 0 ] || [ "$FORWARD" -eq 1 ] || fail "IPv6 forwarding требует включённого FORWARD"

for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer; do
    [ -f "$PACKAGE_DIR/units/$unit" ] || fail "в пакете нет $unit"
done
for state_dir in "$FIREWALL_STATE_DIR" "$NFT_SOURCE_STATE_DIR"; do
    if [ -e "$state_dir" ]; then
        [ "$(stat -c '%u:%a' "$state_dir")" = "0:700" ] || fail "$state_dir должен принадлежать root и иметь режим 0700"
    fi
done

HELPER_ARGS="--firewall-recover-on-start --firewall-priority $PRIORITY"
[ "$FORWARD" -eq 0 ] || HELPER_ARGS="$HELPER_ARGS --firewall-forward-enabled"
[ "$FORWARD_IPV6" -eq 0 ] || HELPER_ARGS="$HELPER_ARGS --firewall-forward-ipv6-enabled"
VERIFY_DIR=$(mktemp -d)
trap 'rm -rf -- "$VERIFY_DIR"' EXIT
VERIFY_ROOT=$VERIFY_DIR/root
mkdir -p "$VERIFY_ROOT/usr/local/sbin" "$VERIFY_ROOT/etc/systemd/system"
install -m 0755 "$PACKAGE_DIR/bin/socat-helper" "$VERIFY_ROOT/usr/local/sbin/socat-helper"
install -m 0755 "$PACKAGE_DIR/bin/web-socat" "$VERIFY_ROOT/usr/local/sbin/web-socat"
for unit in "$PACKAGE_DIR"/units/*; do install -m 0644 "$unit" "$VERIFY_ROOT/etc/systemd/system/"; done
install -m 0644 "$UNIT_DIR/web-socat.service" "$VERIFY_ROOT/etc/systemd/system/web-socat.service"
TMP_UNIT=$VERIFY_ROOT/etc/systemd/system/socat-helper.service
sed "s|^ExecStart=.*|ExecStart=/usr/local/sbin/socat-helper $HELPER_ARGS|" \
    "$PACKAGE_DIR/units/socat-helper.service" > "$TMP_UNIT"
for unit in network.target local-fs.target network-pre.target multi-user.target timers.target sysinit.target; do
    printf '[Unit]\nDescription=%s\n' "$unit" > "$VERIFY_ROOT/etc/systemd/system/$unit"
done
systemd-analyze --root="$VERIFY_ROOT" verify \
    "$VERIFY_ROOT/etc/systemd/system/socat-helper.service" \
    "$VERIFY_ROOT/etc/systemd/system/socat-firewall-rollback.service" \
    "$VERIFY_ROOT/etc/systemd/system/socat-firewall-rollback.timer" \
    "$VERIFY_ROOT/etc/systemd/system/socat-firewall-recover.service" \
    "$VERIFY_ROOT/etc/systemd/system/socat-nft-source-rollback.service" \
    "$VERIFY_ROOT/etc/systemd/system/socat-nft-source-rollback.timer" \
    "$VERIFY_ROOT/etc/systemd/system/web-socat.service"

if [ "$DRY_RUN" -eq 1 ]; then
    rm -rf -- "$VERIFY_DIR"
    printf 'Проверка пройдена. Обновятся два бинарника панели/helper и firewall-unit-файлы.\n'
    printf 'FORWARD=%s IPv6_FORWARD=%s priority=%s; новые правила nftables не применяются.\n' "$FORWARD" "$FORWARD_IPV6" "$PRIORITY"
    exit 0
fi

STAMP=$(date -u +%Y%m%dT%H%M%SZ)
install -d -m 0700 "$BACKUP_ROOT"
BACKUP=$(mktemp -d "$BACKUP_ROOT/$STAMP.XXXXXX")
install -d -m 0700 "$BACKUP/bin" "$BACKUP/units" "$BACKUP/state"
for binary in web-socat socat-helper; do cp -a "/usr/local/sbin/$binary" "$BACKUP/bin/"; done
for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer; do
    if [ -f "$UNIT_DIR/$unit" ]; then cp -a "$UNIT_DIR/$unit" "$BACKUP/units/"; fi
done
for unit in socat-helper.service web-socat.service; do
    systemctl is-active "$unit" > "$BACKUP/state/$unit.active" 2>/dev/null || echo inactive > "$BACKUP/state/$unit.active"
done

CREATED_FIREWALL_STATE=0
CREATED_NFT_SOURCE_STATE=0
[ -d "$FIREWALL_STATE_DIR" ] || CREATED_FIREWALL_STATE=1
[ -d "$NFT_SOURCE_STATE_DIR" ] || CREATED_NFT_SOURCE_STATE=1
rm -rf -- "$VERIFY_DIR"
CHANGES_STARTED=1

rollback() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$CHANGES_STARTED" -ne 1 ] || [ "$SUCCESS" -eq 1 ]; then exit "$result"; fi
    echo "ошибка: установка прервана; восстанавливаю резервную копию $BACKUP" >&2
    set +e
    rollback_failed=0
    rm -rf -- "$VERIFY_DIR" || rollback_failed=1
    systemctl stop web-socat.service socat-helper.service >/dev/null 2>&1 || true
    for binary in web-socat socat-helper; do
        if install -m 0755 "$BACKUP/bin/$binary" "/usr/local/sbin/.$binary.rollback.$$"; then
            mv -f "/usr/local/sbin/.$binary.rollback.$$" "/usr/local/sbin/$binary" || rollback_failed=1
        else
            rollback_failed=1
        fi
    done
    for unit in socat-helper.service socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer; do
        if [ -f "$BACKUP/units/$unit" ]; then
            if install -m 0644 "$BACKUP/units/$unit" "$UNIT_DIR/.$unit.rollback.$$"; then
                mv -f "$UNIT_DIR/.$unit.rollback.$$" "$UNIT_DIR/$unit" || rollback_failed=1
            else
                rollback_failed=1
            fi
        else
            rm -f "$UNIT_DIR/$unit" || true
        fi
    done
    systemctl daemon-reload || rollback_failed=1
    for unit in socat-helper.service web-socat.service; do
        previous_active=$(cat "$BACKUP/state/$unit.active" 2>/dev/null || echo inactive)
        if [ "$previous_active" = active ]; then
            systemctl restart "$unit" || rollback_failed=1
        else
            systemctl stop "$unit" >/dev/null 2>&1 || rollback_failed=1
        fi
    done
    [ "$CREATED_FIREWALL_STATE" -eq 0 ] || rmdir "$FIREWALL_STATE_DIR" 2>/dev/null || true
    [ "$CREATED_NFT_SOURCE_STATE" -eq 0 ] || rmdir "$NFT_SOURCE_STATE_DIR" 2>/dev/null || true
    if [ "$rollback_failed" -eq 0 ]; then
        echo "предыдущая версия восстановлена; резервная копия: $BACKUP" >&2
    else
        echo "ошибка: автоматический откат завершился не полностью; проверьте $BACKUP" >&2
    fi
    exit "$result"
}
trap rollback EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

install -d -m 0700 -o root -g root "$FIREWALL_STATE_DIR" "$NFT_SOURCE_STATE_DIR"
install -d -m 0755 /var/backups/snb-nft-migration-20261205
for binary in web-socat socat-helper; do
    install -m 0755 "$PACKAGE_DIR/bin/$binary" "/usr/local/sbin/.$binary.new.$$"
    mv -f "/usr/local/sbin/.$binary.new.$$" "/usr/local/sbin/$binary"
done
install -m 0644 "$TMP_UNIT" "$UNIT_DIR/.socat-helper.service.new.$$"
mv -f "$UNIT_DIR/.socat-helper.service.new.$$" "$UNIT_DIR/socat-helper.service"
for unit in socat-firewall-rollback.service socat-firewall-rollback.timer socat-firewall-recover.service socat-nft-source-rollback.service socat-nft-source-rollback.timer; do
    install -m 0644 "$PACKAGE_DIR/units/$unit" "$UNIT_DIR/.$unit.new.$$"
    mv -f "$UNIT_DIR/.$unit.new.$$" "$UNIT_DIR/$unit"
done

rm -rf -- "$VERIFY_DIR"
systemctl daemon-reload
systemctl restart socat-helper.service
systemctl restart web-socat.service
systemctl is-active --quiet socat-helper.service || fail "socat-helper.service не active"
systemctl is-active --quiet web-socat.service || fail "web-socat.service не active"
/usr/local/sbin/socat-helper --protocol-version >/dev/null
/usr/local/sbin/web-socat --version >/dev/null

SUCCESS=1
trap - EXIT HUP INT TERM
echo "готово: firewall-часть обновлена; источник nftables и новые правила не применялись"
echo "резервная копия: $BACKUP"
