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
units=(home-lan-monitor.service home-lan-dashboard.service home-lan-oui.timer home-lan-oui.service home-lan-syslog.service home-lan-ap.service)

if [[ $(/usr/bin/python3 -c 'import sys; print(int(sys.version_info >= (3, 11)))') != 1 ]]; then
    echo 'Python 3.11 以上が必要です。Raspberry Pi OS Bookworm 以降を使用してください。' >&2
    exit 1
fi
if ! command -v ss >/dev/null || [[ ! -x /usr/sbin/ip ]]; then
    echo 'iproute2 の ss と /usr/sbin/ip が必要です。' >&2
    exit 1
fi
# A fresh install has no loaded units. Treat a manager error separately.
loaded_units=$(systemctl list-units --all --plain --no-legend --no-pager "${units[@]}")
busy_units=$(awk '$3 != "inactive" && $3 != "failed" { print $1 }' <<< "$loaded_units")
if [[ -n "$busy_units" ]]; then
    echo "対象サービスが稼働中です。README のアップデート手順を参照してください。" >&2
    exit 1
fi
config="$settings/config.toml"
for file in "$config" "$settings/ntfy.env" "$settings/auth.json" "$settings/buffalo.env"; do
    if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then
        echo "$file に通常のファイルを配置してください。" >&2
        exit 1
    fi
done
if [[ ! -e "$config" ]]; then
    config="$repo/config.example.toml"
fi
install_config=$(PYTHONPATH="$repo" /usr/bin/python3 -B -c '
import sys
from lan_monitor.config import Config
config = Config.load(sys.argv[1])
print(config.port, int(config.mdns_enabled))
' "$config")
read -r port mdns_enabled <<< "$install_config"
listeners=$(ss -H -ltn "sport = :$port")
if [[ -n "$listeners" ]]; then
    echo "TCP $port は使用中です。既存サービスを起動したまま README のポート変更手順を参照してください。" >&2
    exit 1
fi

is_installed() {
    [[ $(dpkg-query -W -f='${Status}' "$1" 2>/dev/null) == 'install ok installed' ]]
}
missing_packages=()
for package in arp-scan python3-venv; do
    if ! is_installed "$package"; then
        missing_packages+=("$package")
    fi
done
if (( ${#missing_packages[@]} )); then
    apt-get update
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --no-install-recommends "${missing_packages[@]}"
fi
if [[ "$mdns_enabled" == 1 ]]; then
    missing_avahi=()
    for package in avahi-utils avahi-daemon; do
        if ! is_installed "$package"; then
            missing_avahi+=("$package")
        fi
    done
    if (( ${#missing_avahi[@]} )); then
        if ! { (( ${#missing_packages[@]} )) || apt-get update; } ||
            ! DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --no-install-recommends "${missing_avahi[@]}"; then
            echo 'Avahi をインストールできません。mDNS 自動識別を利用できない場合も、ARP 監視は継続できます。' >&2
        fi
    fi
fi

for group in home-lan-scan home-lan-web home-lan-ap home-lan-data; do
    getent group "$group" >/dev/null || groupadd --system "$group"
done
for account in home-lan-scan home-lan-web home-lan-ap; do
    if ! id "$account" >/dev/null 2>&1; then
        useradd --system --gid "$account" --no-create-home --shell /usr/sbin/nologin "$account"
    elif [[ $(id -g "$account") != "$(getent group "$account" | cut -d: -f3)" || $(id -u "$account") == 0 ]]; then
        echo "専用アカウント $account の設定が想定と異なります。" >&2
        exit 1
    fi
done

install -d -m 0755 -o root -g root "$prefix/app/lan_monitor/templates" "$prefix/app/lan_monitor/static"
install -d -m 0750 -o root -g home-lan-data "$settings"
install -d -m 2770 -o root -g home-lan-data "$state"

configure_file() {
    local file=$1 group=$2 mode=$3 sample=${4:-}
    if [[ -e "$file" ]]; then
        chmod "$mode" "$file"
        chown "root:$group" "$file"
    elif [[ -n "$sample" ]]; then
        install -m "$mode" -o root -g "$group" "$sample" "$file"
    fi
}
configure_file "$settings/config.toml" home-lan-data 0640 "$repo/config.example.toml"
configure_file "$settings/ntfy.env" root 0600 "$repo/deploy/ntfy.env.example"
configure_file "$settings/buffalo.env" root 0600 "$repo/deploy/buffalo.env.example"
configure_file "$settings/auth.json" home-lan-web 0640
install -m 0644 "$repo"/lan_monitor/*.py "$prefix/app/lan_monitor/"
install -m 0644 "$repo"/lan_monitor/templates/*.html "$prefix/app/lan_monitor/templates/"
install -m 0644 "$repo"/lan_monitor/static/* "$prefix/app/lan_monitor/static/"
/usr/bin/python3 -m venv "$prefix/venv"
"$prefix/venv/bin/python" -m pip --disable-pip-version-check install -r "$repo/requirements.txt"

# Verify both service identities can read the config and write the DB.
# Set the umask inside runuser, after PAM session setup.
(
    cd "$prefix/app"
    init_db() {
        local account=$1
        shift
        runuser -u "$account" -g "$account" -G home-lan-data -- \
            /bin/sh -c 'umask 0007; exec "$@"' sh \
            "$prefix/venv/bin/python" -B -m lan_monitor --config "$settings/config.toml" init-db "$@"
    }
    init_db home-lan-web --shared
    init_db home-lan-scan
    init_db home-lan-ap
)
for unit in "${units[@]}"; do
    install -m 0644 "$repo/deploy/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
echo 'インストールしました。README に従って認証・通知を設定し、2つのサービスを起動してください。'
