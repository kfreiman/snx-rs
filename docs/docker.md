# Docker Usage

This project includes a Dockerfile for building and running snx-rs as a containerized Check Point VPN client.

## Using the Project's Dockerfile

The root `Dockerfile` builds a static binary using musl cross-compilation and supports multiple base images (alpine by default, or archlinux).

### Building the Image

```bash
# Build with default alpine base
docker build -t snx-rs .

# Build with archlinux base
docker build -t snx-rs --build-arg BASE=archlinux .
```

### Running the Container

The container runs as a non-root user (`snxuser`, UID 1000) with a configuration directory at `/home/snxuser/.config/snx-rs`.

To connect to a VPN server:

```bash
# Basic usage (replace placeholders with your server and credentials)
docker run -it --rm \
  --net=host \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  snx-rs \
  snx-rs -s vpn.example.com -o vpn_Username_Password -u username
```

To persist configuration across runs, mount a volume:

```bash
# With configuration volume
docker run -it --rm \
  --net=host \
  --cap-add=NET_ADMIN \
  --cap-add=NET_RAW \
  -v $PWD/config:/home/snxuser/.config/snx-rs \
  snx-rs \
  snx-rs <command>
```

> **Note:** The `--net=host` and network capabilities (`NET_ADMIN`, `NET_RAW`) are required for VPN tunnel establishment.

### Privileges

On Linux, snx-rs does not require the root user: it checks for the `CAP_NET_ADMIN` capability instead.
The image sets this capability on the binary (`setcap cap_net_admin+ep`), so `snxuser` gets it as long as
the container is started with `--cap-add=NET_ADMIN`. Without that flag, snx-rs refuses to start, even when the
container runs as root, because Docker does not grant `NET_ADMIN` by default.

The file capability is ignored when the container runs with `--security-opt no-new-privileges`. In that case,
run the container as root (`--user root`) instead.

Because the container user cannot modify `/etc/resolv.conf`, use the `no-dns=true` option and configure name
resolution for the VPN domains separately, or run the container as root.

### Running as a regular user on the host

`CAP_NET_ADMIN` covers the kernel side of the tunnel, but systemd-resolved and NetworkManager authorize D-Bus
callers through polkit, which only trusts the root user. When snx-rs runs as a regular user with
`CAP_NET_ADMIN` on a host that uses systemd-resolved, setting up DNS fails with
`org.freedesktop.DBus.Error.InteractiveAuthorizationRequired`.

The repository ships a polkit rule, [`package/50-snx-rs.rules`](../package/50-snx-rs.rules), that grants
these permissions to the members of the `snx-rs` group. It is not installed by the packages. To use it:

```bash
sudo groupadd --system snx-rs
sudo usermod -aG snx-rs <user running snx-rs>
sudo install -m 0644 package/50-snx-rs.rules /etc/polkit-1/rules.d/50-snx-rs.rules
```

polkit checks the groups of the running snx-rs process, not the user database, so the new group membership must be
active in the process that starts snx-rs: `id` must list `snx-rs`. Logging out may not be enough because the
`systemd --user` manager keeps running while any session of the user is open, and applications it launches inherit
its old groups. Reboot, or start snx-rs with `sg snx-rs -c "snx-rs ..."`.

Alternatively, run snx-rs as root or use the `no-dns=true` option.

### Dockerfile Details

- **Build stage:** Uses `rust:1.92-slim` with musl cross-compilation to produce a static binary
- **Runtime stage:** Configurable base image (alpine or archlinux) with required dependencies (iproute2, openssl, ca-certificates, bash, sudo)
- **Security:** Runs as non-root user with a dedicated configuration directory
- **Entry point:** `snx-rs` with default command `--help`

## Alternative: Pre-built Container

For a ready-to-use Docker container, check [leleobhz/snx-rs-docker](https://github.com/leleobhz/snx-rs-docker).

## Check Point bridge IdP authentication

`run_combined_vpn.sh bridge` watches the standalone container logs for an identity-provider challenge. When the challenge URL is printed, it starts a separate Playwright Docker container with host networking. The Playwright container follows the redirect to the published `127.0.0.1:7779` callback, so the VPN container receives the authentication result without opening a host browser.

The helper image is built lazily from `docker/playwright/Dockerfile`. The script automatically loads `./.env` (or the file specified by `ENV_FILE`). Configure the identity-provider credentials before starting the bridge:

```sh
export PLAYWRIGHT_USERNAME='user@example.com'
export PLAYWRIGHT_PASSWORD='password'
./run_combined_vpn.sh bridge
```

`PLAYWRIGHT_OTP` can contain a one-time code when the provider exposes a compatible OTP input. A named Docker volume, `snx-rs-playwright-profile` by default, keeps the browser session between authentication attempts. The normal combined-VPN stop does not remove this volume, so it can be reused after a restart. Set `PLAYWRIGHT_PROFILE_VOLUME=` to disable it, or remove the volume to force a new login.

For Google Prompt, approve the sign-in notification on the phone while the worker is waiting. The worker can resend the prompt when Google exposes a `Resend it` button, but it cannot force a prompt when Google reports that the device cannot be reached. The worker is headless and does not bypass CAPTCHA, security-key prompts, or MFA policies. If those are required, the flow fails instead of falling back to a host browser. Set `PLAYWRIGHT_ENABLED=false` to disable the watcher and use the existing manual flow.

## Check Point вместе с AmneziaVPN

`run_combined_vpn.sh bridge` не добавляет маршруты Check Point только в основную таблицу Linux. Он создаёт отдельную таблицу policy routing (по умолчанию `18001`) и правила с приоритетом `50`: адрес Check Point отправляется через обычный физический интерфейс, а корпоративные подсети — в Docker bridge. Поэтому включение или выключение AmneziaVPN не перехватывает ни IPsec-соединение, ни трафик через Check Point.

При необходимости таблицу и приоритет можно изменить через `HOST_ROUTE_TABLE` и `HOST_ROUTE_RULE_PRIORITY`. Скрипт повторно применяет policy-маршруты во время health-check, а при завершении удаляет только правила своей таблицы.

Чтобы AmneziaVPN могла установить handshake после включения Check Point, скрипт также закрепляет IPv4 endpoints Amnezia через физический uplink. По умолчанию endpoints читаются из `~/.config/AmneziaVPN.ORG/AmneziaVPN.conf`. Их можно явно задать через `AMNEZIA_ENDPOINTS` — список IPv4-адресов через пробел или запятую. Путь к конфигурации можно изменить через `AMNEZIA_CONFIG_FILE`.

## Единый запуск двух VPN

Для одновременной работы AmneziaWG и Check Point bridge используйте единый
скрипт:

```sh
./run_combined_vpn.sh start
```

Скрипт сначала поднимает Amnezia (подключённый AmneziaVPN или встроенный
`amneziawg-go`), а затем Check Point bridge. Bridge создаёт правила с
приоритетом `50`, поэтому корпоративные подсети идут в Check Point, а
остальной трафик — через Amnezia. В эту же policy-таблицу добавляется правило
для Docker bridge subnet: ответы от Check Point возвращаются в контейнер, а не
попадают в full-tunnel Amnezia. Bridge также закрепляет адреса endpoint-ов
Amnezia за обычным физическим интерфейсом, чтобы туннели не зацикливались.

Управление:

```sh
./run_combined_vpn.sh status
./run_combined_vpn.sh logs both
./run_combined_vpn.sh stop
./run_combined_vpn.sh restart
```

Опции выбора профиля AmneziaWG передаются после `start` или `restart`,
например `./run_combined_vpn.sh start --profile 0`. Скрипт не нужно запускать
от root; встроенные модули сами используют `sudo` для сетевых операций.

По умолчанию `run_combined_vpn.sh` работает в режиме `AMNEZIA_MODE=auto`:
если `AmneziaVPN.service` уже подключён и интерфейс `amn0` существует, скрипт
оставляет клиент запущенным и использует его как первый VPN вместо собственного
`amneziawg-go`. Это удобно, когда AmneziaVPN уже проверенно работает. Принудительно
выбрать поведение можно через `AMNEZIA_MODE=existing` (использовать клиент) или
`AMNEZIA_MODE=script` (остановить клиент и запустить `amneziawg-go`).

DNS для общего трафика настраивается на интерфейсе AmneziaWG с routing-доменом `~.`.
Если в выбранном профиле нет корректных DNS-серверов (например, `AmneziaVPN.conf`
не содержит `primaryDns`/`secondaryDns` и в профиле остаются плейсхолдеры), используются
резервные серверы из `AWG_FALLBACK_DNS` (по умолчанию `1.1.1.1,1.0.0.1`), чтобы DNS-запросы
не уходили на фильтрующий DNS физического провайдера. Пустое `AWG_FALLBACK_DNS=`
отключает резерв и оставляет DNS без изменений.

Для IPsec bridge нужен rootful Docker, потому что контейнеру необходимы сетевые
привилегии. Если текущий Docker CLI подключён к rootless daemon, скрипт
автоматически переключается на системный Docker через `sudo`. Это можно явно
настроить через `DOCKER_USE_SUDO=auto|true|false`; значение `false` оставляет
текущий daemon и завершает запуск с понятной ошибкой для rootless Docker.

Состояние IKE по умолчанию хранится в именованном Docker volume
`snx-rs-sessions`, поэтому запуск не зависит от существования `/opt/snx` и прав
другого пользователя. Для bind mount можно задать `SNX_SESSIONS_VOLUME`,
например `SNX_SESSIONS_VOLUME="$HOME/.local/share/snx-rs"`.

Если установлен обычный клиент AmneziaVPN, объединённый скрипт перед запуском
останавливает `AmneziaVPN.service` и удаляет конфликтующий интерфейс `amn0`.
Это необходимо: одновременно работающие `amn0` и `amneziawg0` могут менять
маршрутизацию и блокировать forwarding Docker-контейнера. Чтобы запретить
автоматическую остановку сервиса, используйте `STOP_CONFLICTING_AMNEZIA=false`;
в этом случае старый клиент и его интерфейс нужно остановить вручную.
