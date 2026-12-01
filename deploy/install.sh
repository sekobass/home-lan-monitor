#!/usr/bin/env bash
set -euo pipefail

if (( EUID != 0 )); then
    echo 'sudo bash deploy/install.sh で実行してください。' >&2
    exit 1
fi

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
prefix=/opt/home-lan-monitor
settings=/etc/home-lan-monitor
state=/var/lib/home-lan-monitor
units=(home-lan-monitor.service home-lan-dashboard.service)

if [[ $(/usr/bin/python3 -c 'import sys; print(int(sys.version_info >= (3, 11)))') != 1 ]]; then
    echo 'Python 3.11 以上が必要です。Raspberry Pi OS Bookworm 以降を使用してください。' >&2
    exit 1
fi
for unit in "${units[@]}"; do
    if [[ $(systemctl show --property=ActiveState --value "$unit") =~ ^(active|activating|deactivating|reloading)$ ]]; then
        echo "$unit が稼働中です。README のアップデート手順を参照してください。" >&2
        exit 1
    fi
done
config="$settings/config.toml"
if [[ ! -e "$config" ]]; then
    config="$repo/config.example.toml"
fi
port=$(PYTHONPATH="$repo" /usr/bin/python3 -B -c 'import sys; from lan_monitor.config import Config; print(Config.load(sys.argv[1]).port)' "$config")
listeners=$(ss -H -ltn "sport = :$port")
if [[ -n "$listeners" ]]; then
    echo "TCP $port は使用中です。既存サービスを起動したまま README のポート変更手順を参照してください。" >&2
    exit 1
fi

missing_packages=()
for package in arp-scan python3-venv; do
    if [[ $(dpkg-query -W -f='${Status}' "$package" 2>/dev/null) != 'install ok installed' ]]; then
        missing_packages+=("$package")
    fi
done
if (( ${#missing_packages[@]} )); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --no-install-recommends "${missing_packages[@]}"
fi

for group in home-lan-scan home-lan-web home-lan-data; do
    getent group "$group" >/dev/null || groupadd --system "$group"
done
for account in home-lan-scan home-lan-web; do
    if ! id "$account" >/dev/null 2>&1; then
        useradd --system --gid "$account" --no-create-home --shell /usr/sbin/nologin "$account"
    elif [[ $(id -g "$account") != "$(getent group "$account" | cut -d: -f3)" || $(id -u "$account") == 0 ]]; then
        echo "専用アカウント $account の設定が想定と異なります。" >&2
        exit 1
    fi
done

install -d -m 0755 "$prefix/app/lan_monitor/templates" "$prefix/app/lan_monitor/static" "$settings"
install -d -m 2770 -o root -g home-lan-data "$state"
if [[ ! -e "$settings/config.toml" ]]; then
    install -m 0644 "$repo/config.example.toml" "$settings/config.toml"
fi
if [[ ! -e "$settings/ntfy.env" ]]; then
    install -m 0600 "$repo/deploy/ntfy.env.example" "$settings/ntfy.env"
fi
install -m 0644 "$repo"/lan_monitor/*.py "$prefix/app/lan_monitor/"
install -m 0644 "$repo"/lan_monitor/templates/*.html "$prefix/app/lan_monitor/templates/"
install -m 0644 "$repo"/lan_monitor/static/* "$prefix/app/lan_monitor/static/"
/usr/bin/python3 -m venv "$prefix/venv"
"$prefix/venv/bin/python" -m pip --disable-pip-version-check install -r "$repo/requirements.txt"

# Run init-db with the same write access as the services; never create a root-owned DB.
(
    umask 0007
    cd "$prefix/app"
    runuser -u home-lan-web -g home-lan-web -G home-lan-data -- \
        "$prefix/venv/bin/python" -B -m lan_monitor --config "$settings/config.toml" init-db
)
for unit in "${units[@]}"; do
    install -m 0644 "$repo/deploy/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
echo 'インストールしました。README に従って認証・通知を設定し、2つのサービスを起動してください。'
