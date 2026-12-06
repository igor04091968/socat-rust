# Установка firewall-функции отдельно

Пакет добавляет firewall-функцию в уже настроенную панель `web-socat`. Он не устанавливает ретранслятор `socat-rust`, не меняет его unit-файлы и сохраняет конфигурацию панели и relay-профилей.

## Требования к серверу

- Linux x86_64, systemd и `nft` по пути `/usr/sbin/nft`.
- Уже настроенная и работающая панель: `/usr/local/sbin/web-socat`, `/etc/web-socat/config.toml`, пользователь и группа `web-socat`, активный `web-socat.service`.
- Установленный и активный `socat-helper.service`.
- Источник `/etc/nftables/snb.nft` и `snb-nft.service`, который загружает этот файл.
- До установки обследуйте nftables hooks и порядок KESL на целевом сервере. Установщик сохраняет текущие параметры FORWARD из helper-службы; если они не заданы, FORWARD останется выключен.

Пакет не разворачивает новую панель с нуля: пароли, TLS-сертификат, разрешённые сети и способ загрузки `/etc/nftables/snb.nft` остаются настройками целевого сервера. Отдельного бинарника только для firewall-раздела нет: обновляется общий `web-socat`, который обслуживает и остальные страницы панели.

## Сборка и доставка

В корне репозитория:

```sh
scripts/build-firewall-only-package.sh
```

Скрипт собирает статические `socat-helper` и `web-socat` для `x86_64-unknown-linux-musl`, упаковывает только эти бинарники, firewall systemd units и установщик. Архив и его SHA-256 выводятся в конце; пакет сохраняется в `target/firewall-packages/`. Сверьте SHA-256 после передачи архива.

Передайте один созданный архив на сервер, распакуйте его с правами root и сначала выполните предварительную проверку:

```sh
scp target/firewall-packages/<имя-пакета>.tar.gz admin@server:/tmp/
ssh admin@server
sudo mkdir -p /root/snb-firewall-package
sudo tar -xzf /tmp/<имя-пакета>.tar.gz -C /root/snb-firewall-package --strip-components=1
sudo /root/snb-firewall-package/install-firewall-only-package.sh --dry-run
```

После проверки hooks и приоритета на сервере установите пакет. Значение priority по умолчанию равно `20`; укажите `--priority N`, если аудит целевой машины требует другого значения. Текущие настройки FORWARD сохраняются. Параметры можно явно заменить флагами `--enable-forward`/`--disable-forward` и `--enable-forward-ipv6`/`--disable-forward-ipv6`.

```sh
sudo /root/snb-firewall-package/install-firewall-only-package.sh --priority 20
```

Для подтверждённого IPv4-маршрутизатора, где FORWARD сейчас выключен, добавьте `--enable-forward`. IPv6 forwarding требует включённого FORWARD:

```sh
sudo /root/snb-firewall-package/install-firewall-only-package.sh --priority 20 --enable-forward --enable-forward-ipv6
```

## Что меняет установщик

- Атомарно заменяет `/usr/local/sbin/web-socat` и `/usr/local/sbin/socat-helper`.
- Обновляет helper и firewall rollback/recovery units. Параметры FORWARD записываются в `ExecStart` helper-unit.
- Перезапускает только `socat-helper.service` и `web-socat.service`.
- Создаёт закрытые каталоги firewall-состояния, если их нет; существующие модели и ревизии остаются на месте.
- Создаёт `/var/backups/snb-nft-migration-20261205`, который сейчас задан в firewall backend и systemd units как writable path.
- Сохраняет прежние бинарники и unit-файлы в `/var/backups/snb-firewall-install/<UTC-stamp>.*`. При ошибке файлы и прежнее состояние служб восстанавливаются автоматически.

Установщик проверяет контрольные суммы пакета, конфигурацию и активность служб, наличие `nft`, источника и `snb-nft.service`, а также корректность systemd units. `--dry-run` выполняет эти проверки без установки.

Установщик не редактирует `/etc/nftables/snb.nft`, не запускает `snb-nft.service`, не загружает новые правила в ядро и не устанавливает пакеты или модули. При запуске helper восстанавливает ранее подтверждённое состояние, если оно уже сохранено на сервере. Новые правила нужно отдельно проверить и применить администратором из панели.

## Откат

Перезапуск кратко прерывает веб-панель и helper socket; уже работающие relay-службы не перезапускаются. Enabled-состояние служб не меняется. При ошибке установщик сам восстанавливает файлы и активность служб. Для ручного отката используйте каталог резервной копии из вывода установки: верните старые бинарники и сохранённые unit-файлы, удалите из системы только те unit-файлы, которых не было в копии, затем выполните `systemctl daemon-reload` и перезапустите службы, которые были active до установки.

Откат обновления не требует удалять состояние firewall. Не очищайте `/var/lib/socat-helper/firewall` или `/var/lib/socat-helper/nft-source`.
