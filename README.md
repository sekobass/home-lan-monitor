# 自宅LAN監視（home-lan-monitor）

Raspberry Pi で同一 LAN の IPv4 機器を監視し、新しい MAC アドレスを検出すると ntfy 経由で iPhone に通知します。日本語の管理画面では mDNS・Bonjour による自動識別情報の閲覧、機器の承認・承認解除、名前や設置場所などの編集、検出履歴の閲覧、CSV 出力ができます。承認は資産管理のための記録です。ネットワークへの接続を許可・遮断する機能はありません。

## Raspberry Pi への導入

対象は Raspberry Pi OS Bookworm 以降（Python 3.11 以上、systemd、標準の `iproute2`）を使用する `raspi-main` です。初期設定は `192.168.3.55`、監視対象は `192.168.3.0/24`、管理画面は TCP `8081` です。

### 1. ポート確認とインストール

Raspberry Pi 上で、実装が含まれる `main` ブランチを取得します。すでにクローン済みの場合は「アップデートとアンインストール」を参照してください。

```bash
git clone --branch main https://github.com/sekobass/home-lan-monitor.git
cd home-lan-monitor
sudo ss -ltnp 'sport = :8081'
```

待受プロセスが表示されなければ、次のコマンドでインストールします。

```bash
sudo bash deploy/install.sh
```

8081 が使用中の場合は、既存サービスを稼働させたまま管理画面に別の空きポートを割り当てます。インストーラーを実行する前に、取得済みのリポジトリから設定例を配置し、`[web]` の `port` を編集してください。設定ファイルがすでにある場合は内容を維持します。任意の空きポートの例は 8181 です。

```bash
sudo ss -ltnp 'sport = :8181'
if ! sudo test -e /etc/home-lan-monitor/config.toml; then
    sudo install -d -m 0750 -o root -g root /etc/home-lan-monitor
    sudo install -m 0640 -o root -g root config.example.toml /etc/home-lan-monitor/config.toml
fi
sudoedit /etc/home-lan-monitor/config.toml
sudo bash deploy/install.sh
```

インストーラーも設定されたポートを確認し、使用中なら作業を中断します。アプリは `/opt/home-lan-monitor`、設定は `/etc/home-lan-monitor`、データは `/var/lib/home-lan-monitor` に配置します。各サービスは専用の非 root ユーザーで動作し、ARP 送信に必要な `CAP_NET_RAW` は監視サービスに付与します。

### 2. パスワードと通知の設定

初期パスワードは対話入力で設定します。12 文字以上のパスワードを用意してください。パスワードの scrypt ハッシュとランダムな Flask 署名キーを専用ファイルに保存します。

```bash
cd /opt/home-lan-monitor/app
sudo ../venv/bin/python -m lan_monitor --config /etc/home-lan-monitor/config.toml \
    set-password --group home-lan-web
sudoedit /etc/home-lan-monitor/ntfy.env
```

`ntfy.env` で `NTFY_SERVER=https://ntfy.sh`、`NTFY_TOPIC` に自分のトピック、必要に応じて `NTFY_TOKEN`、通知を使う場合は `NTFY_ENABLED=true` を設定します。トピックは推測されにくいものを選び、iPhone の ntfy アプリで同じトピックを購読してください。初回の一括通知を受け取るには、最初のサービス起動前に通知を有効にしてください。

`config.toml` の `[monitor]` で監視間隔（既定 300 秒）、タイムアウト、監視インターフェースを調整できます。`interface` が空なら Web の IP アドレスを持つインターフェースを優先し、候補から 1 つだけスキャンします。固定する場合は `ip -br address` で対象名を確認し、例として `interface = "eth0"` と設定します。ポートを変更した場合はアクセス URL の末尾も変更してください。

### 3. 起動と運用

```bash
# 自動起動を有効にして開始
sudo systemctl enable --now home-lan-monitor.service home-lan-dashboard.service

# 稼働・待受確認
systemctl status home-lan-monitor.service home-lan-dashboard.service
sudo ss -ltnp 'sport = :8081'

# ログ
sudo journalctl -u home-lan-monitor.service -u home-lan-dashboard.service -f

# 停止または再起動
sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service
sudo systemctl restart home-lan-monitor.service home-lan-dashboard.service
```

起動後は同じ LAN のブラウザで `http://192.168.3.55:8081/` を開きます。最終スキャン、初回登録台数、iPhone での一括通知を確認してください。管理画面から手動スキャンと ntfy テスト通知も確認できます。パスワードを変更する場合は手順 2 の `set-password` をもう一度実行し、管理画面サービスを再起動します。署名キーも更新されるため、ログインし直してください。

管理画面は設定された LAN の IP アドレスにのみ待ち受け、設定された監視サブネット外からの要求を拒否します。**LAN 内の HTTP 通信は暗号化されません。** パスワードやセッションを保護するため、信頼できる LAN 内で利用してください。ルーターのポート開放やインターネットへの公開は行わないでください。

### 4. Raspberry Pi 実機での確認

以下は既定のパス、IP アドレス、ポートを使った確認例です。設定を変更した場合は対応する値に置き換えてください。検証は設定、パスワード作成、サービス起動の後に行います。

```bash
# ユニットの構文とファイルの所有者・モードを確認
sudo systemd-analyze verify /etc/systemd/system/home-lan-{monitor,dashboard}.service
sudo stat -c '%a %U:%G %n' /etc/home-lan-monitor{,/config.toml,/auth.json,/ntfy.env} \
    /var/lib/home-lan-monitor{,/monitor.sqlite3}
```

| 対象 | 期待するモードと所有者 |
| --- | --- |
| `/etc/home-lan-monitor` | `0750 root:home-lan-data` |
| `config.toml` | `0640 root:home-lan-data` |
| `auth.json` | `0640 root:home-lan-web` |
| `ntfy.env` | `0600 root:root` |
| `/var/lib/home-lan-monitor` | `2770 root:home-lan-data` |
| 新規作成された `monitor.sqlite3` | `0660 home-lan-web:home-lan-data` |

Bookworm の systemd システムマネージャーは、サービスを fork する前に `EnvironmentFile` を読み込み、変数を監視プロセスに渡します。監視ユーザーへのファイル読み取り権限の追加は不要です。[systemd v252 の実装](https://github.com/systemd/systemd/blob/v252/src/core/execute.c#L5178-L5255)

次のコマンドは、通知設定の値を表示せず、監視プロセスに設定が渡されたことを確認します。サービスが起動中で `MainPID` が 0 以外であることを確認してから実行してください。

```bash
monitor_pid=$(systemctl show -p MainPID --value home-lan-monitor.service)
dashboard_pid=$(systemctl show -p MainPID --value home-lan-dashboard.service)
systemctl is-active home-lan-monitor.service home-lan-dashboard.service
systemctl is-enabled home-lan-monitor.service home-lan-dashboard.service
ps -o pid,user:16,group:16,comm -p "$monitor_pid,$dashboard_pid"
sudo /usr/bin/python3 - "$monitor_pid" <<'PYTHON'
from pathlib import Path
import sys

entries = Path("/proc", sys.argv[1], "environ").read_bytes().split(b"\0")
if not any(entry.startswith(b"NTFY_ENABLED=") for entry in entries):
    raise SystemExit("監視サービスに NTFY_ENABLED が設定されていません")
print("監視サービスへの EnvironmentFile の読み込み OK")
PYTHON
```

両サービスと同じグループ構成で、設定ファイルの読み取りと SQLite の WAL モード・書き込みトランザクションの開始を確認します。DB の内容を変更せずに終了します。

```bash
(
    set -e
    for account in home-lan-web home-lan-scan; do
        sudo runuser -u "$account" -g "$account" -G home-lan-data -- \
            test -r /etc/home-lan-monitor/config.toml
        sudo runuser -u "$account" -g "$account" -G home-lan-data -- \
            /usr/bin/python3 - "$account" <<'PYTHON'
from contextlib import closing
import sqlite3
import sys

uri = "file:/var/lib/home-lan-monitor/monitor.sqlite3?mode=rw"
with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
    if db.execute("PRAGMA journal_mode").fetchone() != ("wal",):
        raise SystemExit("WAL モードではありません")
    db.execute("BEGIN IMMEDIATE")
    db.execute("SELECT initialized FROM monitor_status").fetchone()
    db.rollback()
print(sys.argv[1], "DB アクセス OK")
PYTHON
    done
    sudo runuser -u home-lan-web -g home-lan-web -G home-lan-data -- \
        test -r /etc/home-lan-monitor/auth.json
    sudo runuser -u home-lan-scan -g home-lan-scan -G home-lan-data -- \
        test ! -r /etc/home-lan-monitor/auth.json
    for account in home-lan-web home-lan-scan; do
        sudo runuser -u "$account" -g "$account" -G home-lan-data -- \
            test ! -r /etc/home-lan-monitor/ntfy.env
    done
)
```

ARP の権限を確認するには、まず次のコマンドでインストールしたバイナリと両プロセスの権限を確認します。監視プロセスの `CapEff`・`CapBnd`・`CapAmb` は `0000000000002000`（`CAP_NET_RAW`）、管理画面はすべてゼロ、両方の `NoNewPrivs` は `1` が期待値です。インストーラーはバイナリへの `setcap` や setuid の設定を行いません。`getcap` は既存のファイル capability が付いているか調べるための任意の確認です。

```bash
dpkg-query -W arp-scan
stat -c '%a %U:%G %n' /usr/sbin/arp-scan
if command -v getcap >/dev/null; then
    getcap /usr/sbin/arp-scan
fi
for pid in "$monitor_pid" "$dashboard_pid"; do
    sudo grep -E '^(Uid|Gid|Groups|CapEff|CapBnd|CapAmb|NoNewPrivs):' "/proc/$pid/status"
done
```

`http://192.168.3.55:8081/` から手動スキャンを実行し、ログに新しい「スキャン完了」が出て、管理画面に機器が表示されることを確認します。これで監視ユニットの制限下で実際に `arp-scan` を実行できたか確認できます。あわせて管理画面からテスト通知を送り、iPhone で受信を確認してください。通常の再起動後には同じコマンドで自動起動も確認できます。

```bash
sudo ss -ltnp '( sport = :8080 or sport = :8081 )'
sudo journalctl -b -u home-lan-monitor.service -u home-lan-dashboard.service -n 50 --no-pager
```

## 検出と通知の動作

- 初回の正常なスキャンで全機器を「未確認」として登録し、通知が有効なら一括通知を 1 件キューに追加します。以後は新しい MAC アドレスを初めて登録したときに通知します。
- 同じ MAC の複数 IP を保持し、IP の集合が変わった場合は変更前と変更後を履歴に記録します。正常なスキャンで 3 回続けて応答がなければオフラインになります。エラーになったスキャンはこの回数に含みません。オフライン後も機器と最後に確認した IP を保持します。
- 承認を解除した機器は、オフライン状態から再検出された最初の 1 回だけ通知対象になります。端末がプライベート MAC を変更した場合は別の機器として登録されます。ARP が届く範囲のみを観測するため、端末のスリープや Wi-Fi のクライアント分離で検出されないことがあります。
- 手動スキャン要求は SQLite に保存され、定期スキャンと同じ監視プロセスで実行されます。すでに待機中・実行中のスキャンと重複しません。ダッシュボードは約 30 秒ごとに表と監視状況を差し替え、ページと表のスクロール位置、展開した mDNS 詳細を保持します。フィルターの操作・未適用の変更、列幅のドラッグ、承認の確認、編集画面、非表示のタブでは自動更新を保留します。
- ntfy には IP、MAC、機器名を送信しません。HTTPS の証明書を検証し、設定したサーバーからのリダイレクトは追いません。送信失敗時は最短 30 秒から最大 1 時間の指数バックオフで再送します。サーバーが秒数の `Retry-After` を返した場合はその値も考慮します。既存の送信待ちは通知を無効にしている間は保持します。端末への配信成否とは別に、管理画面には ntfy サーバーへの送信結果を表示します。通信タイムアウトや送信後のプロセス停止では、サーバー側で受理済みの通知を再送する可能性があります。

## mDNS・Bonjour による自動識別

正常な ARP スキャンごとに、Avahi を使ってローカルの公開サービスを一括取得します。サービスが見つからない IPv4 アドレスの一部は逆引きし、新規機器を優先します。通常は 300 秒ごとに更新し、管理画面から手動スキャンを実行した場合も取得します。

- 機器一覧の「名称」は「自動識別名称（手動登録名称）」です。片方しかない場合はその名称を表示し、同じ名称は一度だけ表示します。編集画面で変更できるのは手動登録名称です。
- 17 列の一覧では承認状態・接続状態・名称が横スクロール中も固定されます。未確認行は薄い黄色、オフライン機器の文字はグレーです。初期表示順は未承認優先、オンライン優先、IP アドレス昇順です。見出しを選ぶとその列の昇順・降順を切り替えられます。「列フィルター」は列ごとの部分一致検索です。
- 列幅は見出しの右端をドラッグするか、列幅変更ボタンにフォーカスして左右の矢印キーで調整できます。狭い画面では残りの列を操作できるよう固定列幅を調整します。省略されたセルは、マウスオーバーやセルのタップで全文を確認できます。列幅、並べ替えとフィルターはブラウザに保存されます。「列幅を初期化」は幅だけを戻し、「表示設定を初期化」は並べ替え、フィルター、列幅、自動更新を初期状態に戻します。
- ホスト名、サービスインスタンス名、許可した TXT の製品識別子、MAC メーカー情報を組み合わせます。Amazon 系サービスの TXT `n` は、完全一致を優先し、完全一致しない場合は名前に含まれる既知の製品名・型式だけを抽出します。たとえば所有者名や連番が付いた `FireTVStick4KMax` からは「Fire TV Stick」と「Fire TV Stick 4K Max」が得られます。メールアドレスや URL を含む値は部分照合から除外し、異なる製品名が競合した場合は判定を保留します。
- サービスだけで製品を特定しません。確度は明示的な製品名・型式が「高」、複数の根拠での推定が「中」、限定的な根拠が「低」、十分な根拠がなければ「不明」です。変更可能な `n` の部分一致だけで確度を「高」にはしません。
- 同じ MAC の情報は、一覧の一行に集約します。サービスの照合には、その回の ARP で確認した IPv4 とインターフェースを使います。IPv6 のみで取得した情報は、ARP の MAC に安全に対応づけられる IPv4 が得られない限り採用しません。プライベート MAC が変わると別の機器として扱います。
- 同じ IPv4 が別の MAC に移った場合は 300 秒間照合を保留し、その IP で過去に別の MAC に結びついたホスト名を除外します。自動識別結果は MAC ごとに保存し、承認状態にかかわらず定期・手動スキャンで再解析します。不明だった項目や同等以上の確度の項目は取得結果で更新し、弱い判定で確度の高い判定を上書きしません。同等以上の確度で別製品と判定した場合は、旧製品の型式を引き継ぎません。直近の取得日時と、以前の値を保持している項目の取得日時を詳細欄で確認できます。取得失敗やオフライン時は前回の結果と日時を保持します。
- 自動識別では、許可した TXT 項目のうち既知の製品名・型式に一致する内容を使います。ホスト名やサービスは LAN 上の機器が自己申告するため、識別確度は機器の真正性や安全性を保証しません。自動識別による更新では既存のメーカー欄、承認、手動登録情報を変更せず、新規機器通知も発生しません。

### 機器情報の編集

機器一覧の「編集」を選ぶと、取得済みの IP・MAC、接続状況、承認状態、名称、機器の識別結果、初回・最終検出日時（JST）を確認できます。オフライン機器の IP は最終検出 IP として表示します。「mDNS・Bonjour情報」を開くと、ホスト名、検出サービス、識別根拠、名称の取得元と取得日時、mDNS 情報の取得日時を確認できます。値が取得できていない項目は「不明」と表示します。

IP アドレス、MAC アドレス、機器申告名称、ホスト名は「コピー」でクリップボードに転記できます。複数の IP やホスト名はまとめてコピーします。ブラウザがコピーを制限している場合は値が選択されるので、コピー操作を手動で行ってください。

下の編集欄では、手動登録名称、設置場所、用途、備考を変更できます。保存とキャンセルのどちらでも、一覧に戻る際に並べ替えとフィルターを保持します。

### 機器申告名称と CSV

機器が公開する固有の名称は、自動識別名称と手動登録名称とは別の「機器申告名称」列に表示します。Amazon 系の `n` や Google Cast の `fn` など名称と確認できる TXT 項目を優先し、続いて AirPlay・SMB・IPP など機器を指すサービスのインスタンス名、ホスト名の順に利用します。取得元と名称の最終取得日時は「mDNS・Bonjour情報」で確認できます。オフラインや取得失敗時は前回値を保持し、優先度の高い取得元からの名前が一時的に消えた場合は、ホスト名などで上書きしません。

値は最大 256 文字で、制御文字を除き、メールアドレス・URL・認証情報の形式に該当する値を除外します。TXT レコード全体は保存しません。所有者名を含む名称は認証済み管理画面に表示し、通常ログや ntfy 通知には含めません。機器申告名称は機器の真正性や安全性を保証するものではありません。

「絞り込み結果CSV」は現在表示している機器を出力します。「CSV出力設定」では全件と絞り込み結果を選択できます。名称、推定型式、機器種別、識別確度などは一覧と同じ値・順序で出力します。機器申告名称を追加する場合は「機器申告名称を含める」を選びます。出力ファイルには個人情報が含まれる場合があります。

インストーラーは未導入の場合に `avahi-utils` と `avahi-daemon` の導入を試みます。Avahi が利用できない場合や mDNS がタイムアウトした場合も ARP 監視と通知は継続します。既存の設定ファイルでは mDNS が自動的に有効になります。変更する場合は `config.toml` の既存の `[monitor]` に追記し、監視サービスを再起動します。取得全体の既定タイムアウトは 8 秒です。

```toml
mdns_enabled = true
mdns_timeout_seconds = 8
```

Raspberry Pi 実機では、次のコマンドで Avahi の稼働と解決結果を確認できます。サービス一覧の例は TXT 列を除いて表示します。

```bash
systemctl is-active avahi-daemon.service home-lan-monitor.service
avahi-browse -aprtk -d local | cut -d ';' -f1-9
sudo journalctl -u home-lan-monitor.service -n 50 --no-pager
```

同じ LAN のブラウザで管理画面を開き、手動スキャン後に一覧の「機器申告名称」と「mDNS・Bonjour情報」を確認します。Wi-Fi のクライアント分離、端末の省電力、そもそも機器が情報を公開しない場合は、表示できる情報が限られます。

## バックアップと復元

データには機器情報、承認、検出履歴、通知キューが含まれます。稼働中の SQLite を単純にファイルコピーすると WAL に残った変更が抜けることがあるため、SQLite のバックアップ API を使います。次の例は実行のたびに日時の付いた DB バックアップを作ります。

```bash
sudo install -d -m 0700 /var/backups/home-lan-monitor
sudo /usr/bin/python3 - <<'PY'
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

source = Path("/var/lib/home-lan-monitor/monitor.sqlite3")
directory = Path("/var/backups/home-lan-monitor")
stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
backup = directory / f"monitor-{stamp}.sqlite3"
backup.touch(mode=0o600, exist_ok=False)
with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True, timeout=30)) as src:
    with closing(sqlite3.connect(backup, timeout=30)) as dst:
        src.backup(dst)
        if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise SystemExit("バックアップの整合性確認に失敗しました")
print(backup)
PY
```

別の Pi に移す場合は `/etc/home-lan-monitor/config.toml`、`auth.json`、`ntfy.env` も安全な場所へ別途保存し、権限を維持して戻してください。復元の例では、まず現在の DB をバックアップしてから両サービスを停止します。コマンドのバックアップ名を実際のファイルに置き換えてください。

```bash
sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service
sudo /usr/bin/python3 - /var/backups/home-lan-monitor/monitor-YYYYMMDDTHHMMSSffffffZ.sqlite3 <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3
import sys

backup = Path(sys.argv[1]).resolve(strict=True)
target = Path("/var/lib/home-lan-monitor/monitor.sqlite3").resolve(strict=True)
if backup == target:
    raise SystemExit("別のバックアップファイルを指定してください")
with closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as src:
    if src.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise SystemExit("バックアップの整合性確認に失敗しました")
    with closing(sqlite3.connect(f"{target.as_uri()}?mode=rw", uri=True)) as dst:
        src.backup(dst)
PY
sudo systemctl start home-lan-monitor.service home-lan-dashboard.service
```

復元点に戻るため、復元点以降に登録した機器や履歴は現在の DB から失われます。復元点で送信待ちだった通知は再送される可能性があります。

## アップデートとアンインストール

アップデート前に「バックアップと復元」の手順で DB をバックアップし、現在導入済みのコミット ID とバックアップファイル名を記録してください。インストーラーは既存 DB と設定を使います。既存の自動識別データに新しい取得日時や根拠を加える処理は、上書きインストール後のスキャンで順次行われます。`config.toml`、`auth.json`、`ntfy.env`、登録済み機器、承認状態、履歴は維持されます。作業ツリーがクリーンな状態で実装を含む `main` を取得し、本プロジェクトのサービス 2 つを停止してからインストールします。

```bash
cd ~/home-lan-monitor
git fetch origin
git switch main
git pull --ff-only origin main
sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service &&
    sudo bash deploy/install.sh &&
    sudo systemctl start home-lan-monitor.service home-lan-dashboard.service
```

インストールすると、既存データを保持したまま機器申告名称のテーブルを追加します。起動後、管理画面で手動スキャンし、機器一覧で名称と取得日時を確認します。定期スキャンを待つ場合の既定間隔は 300 秒です。

### ロールバック

プログラムだけ戻す場合は、記録しておいた旧コミットを一時ディレクトリに展開してインストールします。現在の DB をそのまま使うため、更新後に記録された機器情報や履歴も残ります。下の `c2c6fae` は今回の更新前バージョンの例です。

```bash
cd ~/home-lan-monitor
old_commit=c2c6fae
old_tree=$(mktemp -d)
(
    set -euo pipefail
    git archive "$old_commit" | tar -x -C "$old_tree"
    sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service
    sudo bash "$old_tree/deploy/install.sh"
    sudo systemctl start home-lan-monitor.service home-lan-dashboard.service
)
```

DB も更新前の内容に戻す必要がある場合は、現在の DB を先に別名でバックアップしたうえで、「バックアップと復元」の手順で更新前のバックアップを指定します。復元点以降の変更が現在の DB から失われ、送信待ちだった通知が再送される可能性があります。

### アンインストール

アンインストール時は本プロジェクトのサービス定義とアプリを削除します。データと設定は将来の再導入に利用できます。

```bash
sudo systemctl disable --now home-lan-monitor.service home-lan-dashboard.service
sudo rm /etc/systemd/system/home-lan-monitor.service /etc/systemd/system/home-lan-dashboard.service
sudo systemctl daemon-reload
sudo rm -rf /opt/home-lan-monitor
```

データ・設定も廃棄する場合は必要なバックアップを取ってから、`/var/lib/home-lan-monitor`、`/etc/home-lan-monitor` を個別に削除してください。専用ユーザー、グループ、OS パッケージは他で利用していないことを確認した場合にのみ削除してください。

## 開発とテスト

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -v
bash -n deploy/install.sh
```

テストは一時 SQLite と模擬データを使用します。実際の LAN スキャンや ntfy 送信は行いません。ブラウザ確認は任意です。

```bash
.venv/bin/python -m pip install playwright==1.62.0
.venv/bin/python -m playwright install chromium
.venv/bin/python -m tests.browser_smoke
# システムの Chromium を使用する場合
.venv/bin/python -m tests.browser_smoke --chromium /usr/bin/chromium
```

ブラウザテストは模擬データを読み込んだ Waitress をループバックに起動し、1920×1080、1366×768、1024×768、390×844 で固定列、設定復元、自動更新、省略表示、承認・解除の確認、CSV、編集画面のコピーと保存・キャンセルを検証します。実機での検証項目はポートの空き状況と 8080 の既存サービスとの共存、`arp-scan` の実行権限と検出結果、systemd 自動起動、LAN 内の接続、iPhone への通知受信です。
