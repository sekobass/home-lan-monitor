# 自宅LAN監視（home-lan-monitor）

Raspberry Pi で同一 LAN の IPv4 機器を監視し、新しい MAC アドレスを検出すると ntfy 経由で iPhone に通知します。日本語の管理画面では機器の承認・承認解除、名前や設置場所などの編集、検出履歴の閲覧、CSV 出力ができます。承認は資産管理のための記録です。ネットワークへの接続を許可・遮断する機能はありません。

## Raspberry Pi への導入

対象は Raspberry Pi OS Bookworm 以降（Python 3.11 以上、systemd）を使用する `raspi-main` です。初期設定は `192.168.3.55`、監視対象は `192.168.3.0/24`、管理画面は TCP `8081` です。

### 1. ポート確認とインストール

Raspberry Pi 上で実行します。次の確認コマンドが何も表示しなければ、現在 TCP 8081 に待ち受けはありません。

```bash
sudo ss -ltnp 'sport = :8081'
```

8081 が使用中の場合は既存サービスの稼働を続けたまま、管理画面に別の空きポートを割り当ててください。初回導入前は以下のように設定ファイルを用意し、`[web]` の `port` を変更します。すでにファイルがある場合は `sudoedit` で編集できます。

```bash
git clone https://github.com/sekobass/home-lan-monitor.git
cd home-lan-monitor
sudo install -d -m 0755 /etc/home-lan-monitor
if ! sudo test -e /etc/home-lan-monitor/config.toml; then
    sudo install -m 0644 config.example.toml /etc/home-lan-monitor/config.toml
fi
sudoedit /etc/home-lan-monitor/config.toml
```

ポート変更が不要な初回導入では設定ファイルの事前作成を省略できます。リポジトリを取得し、この実装を含むリビジョンからインストールしてください。

```bash
# 上の手順で取得済みの場合は clone を省略
git clone https://github.com/sekobass/home-lan-monitor.git
cd home-lan-monitor
sudo bash deploy/install.sh
```

インストーラーも設定されたポートを確認し、使用中なら作業を中断します。アプリは `/opt/home-lan-monitor`、設定は `/etc/home-lan-monitor`、データは `/var/lib/home-lan-monitor` に配置します。各サービスは専用の非 root ユーザーで動作し、ARP 送信に必要な `CAP_NET_RAW` は監視サービスに付与します。

### 2. パスワードと通知の設定

初期パスワードは対話入力で設定します。12 文字以上のパスワードを用意してください。パスワードの scrypt ハッシュとランダムな Flask 署名キーを専用ファイルに保存します。

```bash
cd /opt/home-lan-monitor/app
sudo ../venv/bin/python -m lan_monitor --config /etc/home-lan-monitor/config.toml set-password
sudo chown root:home-lan-web /etc/home-lan-monitor/auth.json
sudo chmod 0640 /etc/home-lan-monitor/auth.json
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

## 検出と通知の動作

- 初回の正常なスキャンで全機器を「未確認」として登録し、通知が有効なら一括通知を 1 件キューに追加します。以後は新しい MAC アドレスを初めて登録したときに通知します。
- 同じ MAC の複数 IP を保持し、IP の集合が変わった場合は変更前と変更後を履歴に記録します。正常なスキャンで 3 回続けて応答がなければオフラインになります。エラーになったスキャンはこの回数に含みません。オフライン後も機器と最後に確認した IP を保持します。
- 承認を解除した機器は、オフライン状態から再検出された最初の 1 回だけ通知対象になります。端末がプライベート MAC を変更した場合は別の機器として登録されます。ARP が届く範囲のみを観測するため、端末のスリープや Wi-Fi のクライアント分離で検出されないことがあります。
- 手動スキャン要求は SQLite に保存され、定期スキャンと同じ監視プロセスで実行されます。すでに待機中・実行中のスキャンと重複しません。管理画面は約 30 秒ごとに自動更新し、絞り込みフォームの編集中やタブが非表示の場合は更新を保留します。
- ntfy には IP、MAC、機器名を送信しません。HTTPS の証明書を検証し、設定したサーバーからのリダイレクトは追いません。送信失敗時は最短 30 秒から最大 1 時間の指数バックオフで再送します。サーバーが秒数の `Retry-After` を返した場合はその値も考慮します。既存の送信待ちは通知を無効にしている間は保持します。端末への配信成否とは別に、管理画面には ntfy サーバーへの送信結果を表示します。通信タイムアウトや送信後のプロセス停止では、サーバー側で受理済みの通知を再送する可能性があります。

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

アップデート前には DB をバックアップしてください。インストーラーの再実行で `config.toml`、`auth.json`、`ntfy.env` と DB は維持されます。置き換え中に処理が走らないよう、本プロジェクトのサービス 2 つを停止してから実行します。

```bash
cd ~/home-lan-monitor
git pull --ff-only
sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service
sudo bash deploy/install.sh
sudo systemctl start home-lan-monitor.service home-lan-dashboard.service
```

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

ブラウザテストは模擬データを読み込んだ Waitress をループバックに起動し、デスクトップと iPhone 13 相当の表示でログイン、絞り込み、編集、承認解除の確認、CSV、検出履歴を確認します。実機での検証項目はポートの空き状況と 8080 の既存サービスとの共存、`arp-scan` の実行権限と検出結果、systemd 自動起動、LAN 内の接続、iPhone への通知受信です。
