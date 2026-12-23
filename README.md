# 自宅LAN監視（home-lan-monitor）

Raspberry Pi で同一 LAN の IPv4 機器を監視し、新しい MAC アドレスを検出すると ntfy 経由で iPhone に通知します。日本語の管理画面では mDNS・Bonjour による自動識別情報の閲覧、機器の承認・承認解除、名前や設置場所などの編集、検出履歴の閲覧、CSV 出力ができます。承認は資産管理のための記録です。通常の台帳承認はネットワークへの接続を許可・遮断しません。検証済みのBUFFALO APのMAC接続管理は別の機能です。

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

`config.toml` の `[monitor]` で監視間隔（既定 60 秒）、タイムアウト、監視インターフェースを調整できます。`interface` が空なら Web の IP アドレスを持つインターフェースを優先し、候補から 1 つだけスキャンします。固定する場合は `ip -br address` で対象名を確認し、例として `interface = "eth0"` と設定します。ポートを変更した場合はアクセス URL の末尾も変更してください。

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
- 同じ MAC の複数 IP を保持し、IP の集合が変わった場合は変更前と変更後を履歴に記録します。オフライン判定には、ARP または補助確認で最後に検出してから既定 15 分の経過と、間隔に応じた回数の連続未検出が必要です。既定の 60 秒間隔では正常なスキャン 15 回が必要です。スキャンエラーは回数に含まず、手動スキャンを連続実行しても経過時間の条件を短縮できません。オフライン後も機器と最後に確認した IP を保持します。
- 承認を解除した機器は、オフライン状態から再検出された最初の 1 回だけ通知対象になります。補助検出による再接続にもこの既存の条件を適用します。端末がプライベート MAC を変更した場合は別の機器として登録されます。端末のスリープや Wi-Fi のクライアント分離で検出されないことがあります。
- 手動スキャン要求は SQLite に保存され、定期スキャンと同じ監視プロセスで実行されます。すでに待機中・実行中のスキャンと重複しません。ダッシュボードは約 30 秒ごとに表と監視状況を差し替え、ページと表のスクロール位置、展開した mDNS 詳細を保持します。フィルターの操作・未適用の変更、列幅のドラッグ、承認の確認、編集画面、非表示のタブでは自動更新を保留します。
- ntfy には IP、MAC、機器名を送信しません。HTTPS の証明書を検証し、設定したサーバーからのリダイレクトは追いません。送信失敗時は最短 30 秒から最大 1 時間の指数バックオフで再送します。サーバーが秒数の `Retry-After` を返した場合はその値も考慮します。既存の送信待ちは通知を無効にしている間は保持します。端末への配信成否とは別に、管理画面には ntfy サーバーへの送信結果を表示します。通信タイムアウトや送信後のプロセス停止では、サーバー側で受理済みの通知を再送する可能性があります。

### ARP に応答しない既知機器の補助検出

正常な ARP スキャンで見つからなかった登録済み機器を対象に、選択中のインターフェースの Linux 近隣キャッシュを確認します。以前の IP・MAC 対応と一致し、ゲートウェイを経由しない経路で TCP 接続でき、直後にも同じ MAC が `REACHABLE` の場合に「補助オンライン」と表示します。最終検出日時と方法は一覧の詳細と編集画面で確認できます。近隣キャッシュや mDNS の履歴だけでは最終検出日時を更新しません。

1 スキャンにつき最大 4 台、1 台あたり最大 2 ポート、全体で最大 2.5 秒の通信枠です。保存済みの TCP ポートを優先し、設定した候補を加えます。TCP 接続にはアプリケーションのデータを送らず、洗濯機監視で使う TCP 8080 と管理画面のポートは対象から外します。補助検出は新規登録、製品識別、承認には使いません。詳細調査には通常の ARP 検出と調査前後の再照合が必要です。

```toml
# 既存の [monitor] セクションに設定します。
auxiliary_presence = true
auxiliary_tcp_ports = [4070, 443, 80]
```

#### Raspberry Pi での切り分け

対象機器と同じ LAN にある Pi で、以下の IP とインターフェースを環境に合わせて実行します。`nc` が使える場合は、TCP 接続前後で近隣エントリの MAC と状態を比較できます。

```bash
peer=192.168.3.18
iface=eth0
ip -4 route get "$peer"
ip -s -4 neigh show to "$peer" dev "$iface"
sudo arp-scan --interface="$iface" --retry=2 "$peer"
nc -z -w 1 "$peer" 4070
ip -s -4 neigh show to "$peer" dev "$iface"
```

ARP 応答が見えない場合は、同じインターフェースで `sudo tcpdump -p -n -e -i "$iface" "arp and host $peer"` を実行しながら `arp-scan` を再実行します。ARP 要求と応答のどちらが見えるか、接続前後で MAC が同じかを確認します。複数のインターフェースがある場合は別々に確認し、アプリが使った側は `ARP 監視インターフェース` のログと照合します。TCP 接続と `REACHABLE` が確認できても、ARP スキャンに応答しない原因までは確定できません。

## mDNS・Bonjour による自動識別

正常な ARP スキャンごとに、Avahi を使ってローカルの公開サービスを一括取得します。サービスが見つからない IPv4 アドレスの一部は逆引きし、新規・再接続機器を優先します。通常は 60 秒ごとに更新し、管理画面から手動スキャンを実行した場合も取得します。

- 機器一覧の「名称」は「自動識別名称（手動登録名称）」です。片方しかない場合はその名称を表示し、同じ名称は一度だけ表示します。編集画面で変更できるのは手動登録名称です。
- 一覧の左端に展開ボタン、選択、編集・承認・詳細調査を表示します。概要は承認状態、接続状態、名称、IP、メーカー、推定型式、今回の調査結果です。狭い画面ではこれらを縦に並べます。MAC、機器申告名称、ホスト名、mDNS と取得根拠は機器行の直下に展開できます。複数の行を展開でき、自動更新で展開・選択・スクロール位置を保持します。
- PC の一覧は操作と状態を 1 行にまとめて表示します。調査結果のバッジにマウスを重ねるか「調査結果の意味」を開くと、各状態の説明を確認できます。
- 未確認行は薄い黄色、オフライン機器の文字はグレーです。初期表示順は未承認優先、オンライン優先、IP アドレス昇順です。並べ替えメニューでは詳細項目も選べます。「列フィルター」は列ごとの部分一致検索です。PC では名称、IP、メーカー、型式の列幅をドラッグや矢印キーで調整できます。列幅、並べ替え、フィルターはブラウザに保存されます。
- オフラインかつ未承認の機器は、展開した詳細の「この機器を削除」または一覧上部の「一括削除」で整理できます。「未確認・メーカー不明・オフラインを選択」で対象を絞れます。削除前に名称・MAC・IP・最終検出日時を確認します。1回最大200台、確認は5分間有効で、スキャン中は削除を保留し、確認後に再検出・承認された機器は除外します。削除はDBの登録、詳細調査、検出履歴、関連通知を対象とし、ネットワーク切断ではありません。削除操作の履歴とIP再利用時の誤識別防止用データ（近隣IP所有者の保留情報、既知のmDNSホスト名）は残します。送信開始済みの通知は取り消せない場合があります。削除した機器が再びARPで検出された場合は新規未承認として登録・通知します。削除前にDBのバックアップを推奨します。
- 「表示中を全選択」「未確認機器を選択」から一括承認・承認解除ができます。実行前に変更対象の件数を確認します。オフライン機器も承認操作の対象です。詳細調査はオンライン機器のみを受け付けます。
- 検証済みの両APが設定されている場合、個別承認の確認画面で「承認のみ」「承認＋両AP登録」を選べます。一括操作にも「一括承認＋両AP登録」があります。後者は新たに承認する既知の機器だけを対象とし、承認とAP登録申請を同一DBトランザクションに保存します。申請の重複・上限・異常停止などで受け付けられない場合は全件を変更しません。実機への登録は既存の専用サービスで順次実行され、失敗時はAP接続管理で確認・復旧します。承認解除でも「承認解除のみ」「承認解除＋両AP登録削除」を選択できます。一括解除＋AP削除も利用でき、1〜50台の対象名称・MACを確認後、5分以内に確定します。管理機器のAP削除は拒否し、確認後の機器世代・AP操作履歴変更や申請エラー時は全件ロールバックします。通常の承認解除ではAP削除を行いません。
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

「絞り込み結果CSV」は現在表示している機器を出力します。「CSV出力設定」では全件と絞り込み結果を選択できます。名称、推定型式、機器種別、識別確度などは一覧と同じ値・順序で出力します。機器一覧と検出履歴の CSV は Excel で開けるよう UTF-8 BOM 付きです。機器申告名称を追加する場合は「機器申告名称を含める」を選びます。出力ファイルには個人情報が含まれる場合があります。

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

## 詳細調査

機器行の「詳細調査」で個別に実行できます。一覧上部では、未確認機器、型式が不明な機器、チェックした機器を一括で要求できます。「調査結果一覧」で待機・調査中・完了・失敗・中止の件数と機器別の結果を確認し、個別またはすべての待機中・実行中の調査を中止できます。実行中の通信はタイムアウトまでに終了し、中止した結果は保存されません。

| 取得元 | 確認する内容 |
| --- | --- |
| NetBIOS（UDP 137） | Node Status の機器名と既知の製品型式。たとえば `LT-V200-` に機器固有の接尾辞が付いた名前から BUFFALO LT-V200 を推定します。SMBv1 の有効化は不要です。 |
| SSDP・UPnP | `upnp:rootdevice`、`ssdp:all`、WFADevice を M-SEARCH で検索します。マルチキャストで対象機器の応答が見つからない場合、手動調査では対象の UDP 1900 にユニキャストで検索します。通知された IPv4 が応答元と異なる場合も、実際の応答元の IPv4 に、通知されたポートとパスで接続します。 |
| Spotify Connect | mDNS が通知したポートと `CPath` に `GET ?action=getInfo` を送信します。ブランド、型式、種別、機器名、単体の別名だけを採用します。機器の別名は「機器申告名称」に表示され、手動登録した設置場所は保持します。 |
| HTTP | 型式が不明な場合に限り TCP 80 のルートに GET を送り、HTML のタイトル、明示された製品・型式メタデータ、許可した Server ヘッダーの値を確認します。 |

Spotify Connect では、mDNS で取得した `CPath` を優先します。`CPath` を取得できなかった Amazon 製機器の手動調査で、TCP 4070 が開いている場合は `/spotifyConnect?action=getInfo`、`/spotifyzc?action=getInfo` の順に試します。固定パスは 1 回ずつ、各 1.25 秒までです。製品名や型式が取得できた時点で Spotify Connect の問い合わせを終了します。Amazon の製品情報や OUI と複数の公開サービス・機器申告名称が整合する場合は、Echo 系列を候補として表示できます。Echo Dot や Echo Show の型式には製品情報が必要です。

調査は、設定した監視範囲内のプライベート IPv4 で、その回の ARP スキャンにより MAC との対応を確認できた機器に限ります。Pi 自身は調査対象から外します。調査前と保存前にも対象の MAC を ARP で照合します。HTTP は応答元に直接接続し、外部 URL、リダイレクト、認証、フォーム、設定変更を扱いません。XML の DTD・外部エンティティを拒否し、HTTP の本文は最大 128 KiB です。手動調査では TCP 80・443・445・631 の接続も確認します。接続でのみ確認した開放ポートのサービスは「不明」と表示します。nmap は不要です。

機器の編集画面の「詳細調査」では、取得元ごとの確認したポート、取得項目、判定理由、確度、最終成功日時、調査日時と失敗理由を確認できます。明示された型式の確度は「高」です。情報が競合した項目は保留し、弱い根拠や失敗で以前の高確度の情報を消しません。認証情報、アカウント情報、レスポンスの原文は保存しません。機器申告名称は認証後の画面に表示し、通常ログや ntfy には送りません。

調査はバックグラウンドで 1 台ずつ実行します。型式や十分な確度の製品名を取得済みの機器は自動調査の対象から外します。未識別の機器は、正常なスキャン 1 回につき既定で最大 4 台を追加します。新規機器と、正常なスキャンで一度でも未検出になった後に再検出された機器を優先します。再接続時は通常の再調査間隔を待たずに調査できます。最後の調査完了から既定で 60 秒の間隔を空け、待機・実行中の同じ機器は重複させません。待機と実行中は計 64 台までで、そのうち自動調査の上限と同じ数の枠を新規・再接続機器向けに確保します。

自動調査で失敗した機器は既定で 5 分後から再調査できます。それ以外の自動再調査は既定 24 時間、手動再調査は 60 秒空けます。`config.toml` の既存の `[monitor]` で調整できます。自動調査だけを停止するには `auto_investigation_limit = 0` に設定します。

```toml
interval_seconds = 60
offline_after_seconds = 900
auto_investigation_limit = 4
investigation_failure_retry_seconds = 300
investigation_refresh_seconds = 86400
investigation_reconnect_cooldown_seconds = 60
```

SSDP のマルチキャスト応答は同じスキャンの調査で再利用します。デバイス記述の取得先は重複を除き、WFADevice や `simplecfg.xml` を優先して最大 3 件まで試します。調査前と保存前の ARP 再照合は各プロセス最大 5 秒で、タイムアウトまたは応答なしのときだけ 1 回再試行します。MAC が不一致なら取得情報を保存しません。プロトコルの問い合わせは最大 9 秒、ARP 再照合を含む通信全体は最大 29 秒です。中止は実行中の通信が戻った時点で確認し、再試行と保存を止めます。PING の不応答や詳細調査の失敗でオフラインにはなりません。

今回の調査で製品名称や型式を取得できた場合は「識別成功」、サービスや開放ポートだけ確認できた場合は「一部取得」です。アコーディオンや編集画面では、今回のプロトコル別結果・日時と過去に保存済みの根拠を分けて表示します。取得できなかった場合も以前の識別情報は維持します。UPnP のデバイス記述では UTF-8、UTF-16 の BOM 付き、Shift_JIS 系の宣言を扱います。

追加の Python パッケージは不要です。詳細調査は既存設定でも既定で有効です。停止する場合は `config.toml` の既存の `[monitor]` に `enhanced_discovery = false` を追加し、監視とダッシュボードの両サービスを再起動します。

### IEEE の OUI データ

監視サービスの起動約15秒後と以降1日ごとに、home-lan-oui.timer が登録データの状態を確認します。未取得、読み込み不能、または更新から7日以上の場合、IEEE の MA-L・MA-M・MA-S の公開 CSV を取得します。個別の MAC は送信しません。失敗時は以前のファイルと arp-scan の情報を使い、翌日に再試行します。更新後は一覧を再読み込みしてください。

確認には `systemctl list-timers home-lan-oui.timer` と `sudo journalctl -u home-lan-oui.service -n 10` を使います。次のコマンドでは経過日数に関係なく更新できます。

```bash
cd /opt/home-lan-monitor/app
sudo ../venv/bin/python -m lan_monitor --config /etc/home-lan-monitor/config.toml update-oui
```

一覧と詳細画面では、製品のメーカーと MAC の登録先を区別します。ローカル管理 MAC やプライベート MAC に対して、OUI を根拠にメーカーを推定しません。

### Raspberry Pi での詳細調査の確認

```bash
systemctl is-active home-lan-monitor.service home-lan-dashboard.service
sudo ss -ltn '( sport = :8080 or sport = :8081 )'
avahi-browse -aprtk -d local | cut -d ';' -f1-9
sudo journalctl -u home-lan-monitor.service -n 50 --no-pager
```

管理画面で同じ LAN にある機器を手動スキャンし、次の手順で確認します。クラウドの自動テストでは、これらの応答形式を模擬しています。

1. Echo Dot の行で「詳細調査」を選び、「調査結果一覧」から機器詳細を開きます。「Spotify Connect」に `Echo Dot` の型式と機器申告名称が表示されることを確認します。4070/TCP に応答しても getInfo が取得できない場合は、サービス「不明」と失敗理由を確認できます。
2. BUFFALO ルーターをそれぞれ調査します。「UPnP・SSDP」で `WSR-1166DHPL2` と `WSR-1166DHPL` が区別され、WFADevice の応答を使った場合は `deviceType` に WFADevice が表示されることを確認します。LT-V200 がある場合は「NetBIOS」でも型式を確認できます。
3. 一括調査中に手動スキャンを実行し、監視の最終スキャン日時が更新されることと、待機中の調査を中止できることを確認します。

### 調査結果が反映されないとき

```bash
systemctl show home-lan-monitor.service \
  -p MainPID -p User -p Group -p SupplementaryGroups \
  -p AmbientCapabilities -p CapabilityBoundingSet -p RestrictAddressFamilies -p NoNewPrivileges
ip -br address
sudo journalctl -u home-lan-monitor.service -b -n 100 --no-pager
```

- 起動ログの `詳細調査開始` で、実行 UID、`SO_BINDTODEVICE` API の有無、通信時間上限を確認します。通信段階で権限が不足すると、調査詳細と journal に対象インターフェースと処理エラーが記録されます。インストール時の標準ユニットは `home-lan-scan` と `CAP_NET_RAW` を使います。
- `ARP 監視インターフェース` と `詳細調査の対象を更新` で `eth0`・`wlan0` のどちらを使ったか確認します。手動コマンドと同じ LAN インターフェースかを照合してください。このアプリは設定した監視ネットワークを 1 インターフェースでスキャンします。
- 一覧で対象機器の調査結果を展開し、マルチキャストの記述候補数、手動調査時のユニキャスト、UPnP XML の解析、保存前の ARP 照合の順に確認します。「対象外」の場合は最新の正常な ARP スキャンが対象 IP と MAC の対応を確認したかを確認します。手動で Spotify の固定パスや SSDP ユニキャストを使用した場合は、通常の自動調査と取得経路が異なります。
- 「調査結果一覧」で待機中、調査中、完了した結果を確認します。権限、応答待ち、解析、保存前照合の記録を時刻で突き合わせられます。journal に機器名、認証情報、レスポンス原文は出力しません。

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

別の Pi に移す場合は `/etc/home-lan-monitor/config.toml`、`auth.json`、`ntfy.env` も安全な場所へ別途保存し、権限を維持して戻してください。任意の OUI ファイルは DB と同じディレクトリの `oui.json` です。詳細調査の結果とキューは DB バックアップに含まれます。復元の例では、まず現在の DB をバックアップしてから両サービスを停止します。コマンドのバックアップ名を実際のファイルに置き換えてください。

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

インストールは既存データを保持したまま、詳細調査のキュー、取得根拠、今回のプロトコル別結果を保存するテーブルを用意します。マージ前に PR の実装を評価する場合は、上の `git switch main` と `git pull` の代わりに `git switch --detach origin/feature/enhanced-device-discovery` を使います。既存の `config.toml` に `interval_seconds = 300` が設定されている場合は、60 秒で運用するために `interval_seconds = 60` へ変更してください。設定を省略した場合の既定値は 60 秒です。起動後は管理画面から手動スキャンを実行し、「Raspberry Pi での詳細調査の確認」に従って結果を確認します。

### ロールバック

プログラムだけ戻す場合は、記録しておいた旧コミットを一時ディレクトリに展開してインストールします。現在の DB をそのまま使うため、更新後に記録された機器情報や履歴も残ります。下の `8cd759f` は今回の更新前バージョンの例です。

```bash
cd ~/home-lan-monitor
old_commit=8cd759f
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
sudo rm /etc/systemd/system/home-lan-oui.{timer,service}
sudo systemctl daemon-reload
sudo rm -rf /opt/home-lan-monitor
```

データ・設定も廃棄する場合は必要なバックアップを取ってから、`/var/lib/home-lan-monitor`、`/etc/home-lan-monitor` を個別に削除してください。専用ユーザー、グループ、OS パッケージは他で利用していないことを確認した場合にのみ削除してください。

## BUFFALO AP 接続管理

既存の台帳承認・承認解除、ARP監視、通知は変更しません。AP接続管理は別の台帳です。
- 両APのログ転送先を Pi の管理画面用 IP（既定 192.168.3.55）に設定します。UDP 514 の受信サービスは別ユニットで、明示的に起動するまで動きません。
- 既存の 192.168.3.0/24 環境では送信元 192.168.3.16、192.168.3.17 を既定値とします。他の環境では設定ファイルの末尾に [ap] セクションを追加し sources に受信対象APを指定してください。sources = [] は無効化です。
- UDP は送信元 IP を制限しますが認証されません。ログから接続許可を自動変更しません。未知の形式は破棄し、観測された BUFFALO 形式のログのみ受信日時・AP・内容を保存します。ログは直近30日かつ最大50,000件（受信時に古い記録を整理）です。
- 一覧の機器詳細に最終WPA2認証AP、受信時刻、後続の切断ログ有無を表示します。ログ欠落・遅延・順序逆転のため現在の接続先を保証しません。ログを受信していない機器は不明のままです。
- 「AP接続管理」で未検出機器のMACと名称を入力し、両APへの登録・削除を実行できます（対象外のAP構成では希望の保存のみ）。既存機器の詳細からも操作画面へ移動できます。両APの実際の登録有無は管理者が各APのWeb画面で確認後に記録します。希望と確認結果が異なる場合は不一致、確認がない場合は未確認です。希望変更時は以前の確認を取り消します。
- 接続拒否端末の自動検知は未実装です。自動操作は下記の専用サービスを明示的に起動して利用します。MACリスト変更は他の端末にも一時的な再接続を発生させる可能性があります。

既存DBをバックアップし、READMEの通常の更新手順を実施してください。更新前に、既に導入した場合は syslog も停止します。OUIタイマーが稼働している場合は更新中のみ停止し、更新後に戻してください。

```bash
# 以前に起動した一時 Python 受信プログラムは Ctrl+C で停止します。
sudo ss -lunp 'sport = :514'
# 更新後に受信サービスを開始
sudo systemctl enable --now home-lan-syslog.service
sudo systemctl status home-lan-syslog.service --no-pager
sudo journalctl -u home-lan-syslog.service -n 20 --no-pager
sudo ss -lunp 'sport = :514'
```

管理画面の「AP接続管理」にログが届くことを確認してください。既存の監視サービス・ダッシュボードと同じSQLiteに新規テーブルを追加し、既存の登録・承認・履歴は変更しません。ログ収集を停止する場合は `sudo systemctl disable --now home-lan-syslog.service` を実行します。アップデート・ロールバック・アンインストールの前に同サービスを停止し、アンインストールの場合はユニットファイルも削除してください。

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

ブラウザテストは模擬データを読み込んだ Waitress をループバックに起動し、1920×1080、1366×768、1024×768、390×844 で横スクロールのない一覧、アコーディオン、自動更新、選択と一括承認・承認解除、並べ替え設定の復元、編集とコピー、CSV、詳細調査の中止を検証します。実機での検証項目はポートの空き状況と 8080 の既存サービスとの共存、`arp-scan` の実行権限と検出結果、systemd 自動起動、LAN 内の接続、iPhone への通知受信です。

### BUFFALO 実機操作（AP16/AP17限定）

WSR-1166DHPL2 (192.168.3.16、UTF-8、時刻初期化あり) と WSR-1166DHPL (192.168.3.17、CP932、時刻初期化なし) を対象にします。機種/フォームが異なる場合は停止します。既存のMACフィルター有効/無効の設定は変更しません。MACアドレスは偽装可能なので強い認証の代替ではありません。

更新前は既存のDBバックアップを作り、以下のサービスを停止してください。更新後は以前有効だったサービスを再開します。AP操作用サービスは初期状態で無効です。

```sh
sudo systemctl stop home-lan-monitor.service home-lan-dashboard.service home-lan-syslog.service home-lan-oui.timer home-lan-oui.service
# home-lan-ap.service が既にインストール済みの場合も停止
sudo bash deploy/install.sh
sudo systemctl start home-lan-monitor.service home-lan-dashboard.service home-lan-syslog.service home-lan-oui.timer
sudoedit /etc/home-lan-monitor/buffalo.env
sudo stat -c '%a %U:%G %n' /etc/home-lan-monitor/buffalo.env
```

root:root 0600 の buffalo.env に各APの実際のパスワードを設定します。systemd EnvironmentFile の書式に従い、必要なら引用符で囲んでください。GitHub・チャット・端末履歴にはパスワードを書かないでください。APの管理画面はHTTPのため、認証情報のLAN内通信は暗号化されません。信頼できる有線LANでの利用を推奨します。専用サービス以外にはこのファイルを渡しません。

```sh
sudo systemctl enable --now home-lan-ap.service
sudo systemctl status home-lan-ap.service --no-pager
```

「AP接続管理」で先に「両APの登録一覧を取得（変更なし）」を実行し、ページを再読み込みして両APのMAC一覧と差分を確認します。MAC・機器名を入力し、両APに登録を選んで「登録実行」を押すと、希望保存と実機処理の待機列登録を1回のDBトランザクションで行います。削除は対象MACと名称を表示する確認画面で確定した場合のみ実行します。確認は5分以内かつ対象の操作履歴が変化していない場合のみ有効です。既存申請の「両APへ登録・不足分を同期」も引き続き利用できます。専用サービスが両APを順次操作します。実機の状態に依存するので、操作前に復旧できる環境にいることを確認してください。異なるMACの変更要求は最大50件までFIFOで待機できます。同一MACの重複・逆操作は完了まで拒否します。通常のMAC操作は待機時間で失効せず、変更完了から30秒後に次の変更を開始します。異常時は後続変更を停止し、明示的な実機一覧取得の成功後に再開します（失敗した操作は再送しません）。制限の自動復旧を優先します。待機中のMAC操作・一覧取得・制限解除は個別に取消できます。制限有効化（復旧）は取消不可です。制限操作・一覧取得には従来の5分の待機期限を適用します。

両APの登録一覧と変更フォームを事前確認し、変更前リストをSQLiteに保存します。対象MACだけを追加/削除し、登録済み/削除済みの場合は書き込みしません。既知のAPおよびPiの管理用MACは削除禁止とします。AP16から順に変更し、POST後35秒待機、5秒間隔で最大120秒を目安に復帰確認します（各HTTP要求のタイムアウト分は追加され得ます）。認証の自動試行は各取得処理につき1回だけです。POSTは再送しません。全件の変更前後照合が成功してから次のAPへ進みます。不一致や通信異常の場合は後続APを変更せず、操作履歴に要確認を記録し、既存のntfy通知キューへ機器情報を含まない異常通知を追加します。途中停止時も実行中の処理は再送しません。異常時は一覧取得で実機状態を確認し、必要な場合のみ管理者が再申請してください。差分を一括上書きする機能はありません。

停止: `sudo systemctl disable --now home-lan-ap.service`。設定ファイルを変更した場合は専用サービスを再起動します。アップデート/復元/アンインストールの前に専用サービスも停止してください。バックアップには buffalo.env を別途安全に保存してください。実機変更前のバックアップはSQLiteの ap_job_backups テーブルに記録されます（自動復元はしません）。


### MACアクセス制限の一時解除・復旧

AP接続管理の「両APの登録一覧・制限状態を取得（変更なし）」で、AP16/AP17の2.4GHz・5GHzの実機状態を取得します。「全APのアクセス制限を解除」で5・10・30・60分（初期値10分）または手動復旧を選び、確認画面で確定します。解除中もWi-Fiパスワード認証は必要ですが、パスワードを知る未登録端末が接続可能になります。

制限解除は両APが制限有効で正常に取得できた場合のみ、既存MAC一覧をDBに保存し、順次実行します。各POST後35秒以上待機し、実機の両周波数帯とMAC一覧の完全一致を確認します。解除タイマーは最初の設定変更前から計時してDBに保存するため、Pi再起動後も期限を保持します。期限到達時は実行中の操作が終了してから復旧を開始し、待機中の操作は取消して復旧を優先します。手動復旧も同じボタン「全APのアクセス制限を有効化」で行います。

解除途中の失敗・中断時は、実機再取得から始める新しい復旧ジョブを優先します。復旧は片方のAPに異常があっても他方を試みます。復旧失敗時は自動POST再送を行わず、画面と既存ntfyのAP設定異常通知で確認を促します。空のMACリストへの制限有効化は拒否します。Pi停止中、サービス停止中、ネットワーク障害中は自動復旧できません。指定時間は復旧開始の目安であり、完了時刻の保証ではありません。作業時は有線接続とAP管理画面からの復旧手段を確保してください。


### iPhone用 Wi-Fi簡易管理

自宅Wi-Fiに接続したiPhoneのSafariで `http://<PiのIP>:8081/wifi` を開き、既存の管理パスワードでログインします。Safariの共有メニューから「ホーム画面に追加」を選べば、ホーム画面から起動できます。既存ダッシュボードと同じLAN内限定・セッション認証・CSRF保護・試行回数制限・操作キューを使用します。APのパスワードはiPhoneに渡しません。制限解除・有効化・実機状態取得・復旧予定・操作結果だけを表示します。実行中は読み取り画面を自動更新します。無線切断時には再接続してください。登録リストにないiPhoneは制限の復旧後に再接続できない場合があります。HTTPSではない既存LAN内HTTPを利用するため、外部公開・ポート転送はしないでください。実機iPhoneでの表示・ホーム画面追加は導入後に確認してください。


### MAC登録時の機器名自動設定

PCのAP接続管理とiPhone用 /wifi のどちらでも、MACアドレスだけで登録できます。機器名が空欄の場合、保存済みの手動名称、既存AP申請の名称、機器申告名称、識別結果の名称・型式の順に使用します。名称不明ならMACアドレス付きの「名称不明」で登録します。登録時の追加ネットワーク探索は行いません。任意入力した機器名を優先し、LAN台帳の承認とは独立した操作です。

解除処理開始（最初の設定変更前）から両APの制限復旧確認までに受信したWPA2認証成功を解除期間別にSQLiteへ保存します。両APの最終取得リストと比較し、少なくとも片方で未登録の機器を表示します。24時間経過や元のsyslogの保持期限で消えず、現在接続中を保証するものではありません。管理者が対象を確認して「両APに登録」を押した場合のみ既存の実機処理キューに登録します。機器の検出だけで自動許可することはありません。「一覧から削除」は確認画面で確定すると、それまでの該当候補を非表示にします。同じ解除期間で再認証しても復活せず、次の解除期間で再認証した場合は再表示されます。元のsyslog、LAN台帳、AP登録リストは変更しません。旧バージョンの解除期間は保存済みのAP操作履歴・バックアップ時刻・残存syslogから初回更新時に推定復元し、推定と明記します。既に消えたログや受信できなかったログは復元できません。CLI等でLANモニターを介さず解除した期間は自動記録の対象外です。最新情報を得るにはLANモニターの検出とAP状態取得を実行してください。


### AP操作 CLI

実機操作サービスを起動済みの環境で、次のコマンドを利用できます。削除・追加は既存のAP操作キューに申請し、実機への直接POSTは行いません。LAN台帳の承認状態も変更しません。比較は最後に保存した実機一覧に基づきます。先に refresh で更新し、status で完了を確認してください。

```sh
cd /opt/home-lan-monitor/app
sudo runuser -u home-lan-web -g home-lan-web -G home-lan-data -- ../venv/bin/python -m lan_monitor.ap_cli --config /etc/home-lan-monitor/config.toml refresh
sudo runuser -u home-lan-web -g home-lan-web -G home-lan-data -- ../venv/bin/python -m lan_monitor.ap_cli --config /etc/home-lan-monitor/config.toml compare
sudo runuser -u home-lan-web -g home-lan-web -G home-lan-data -- ../venv/bin/python -m lan_monitor.ap_cli --config /etc/home-lan-monitor/config.toml remove 02:00:00:00:00:01 --yes
sudo runuser -u home-lan-web -g home-lan-web -G home-lan-data -- ../venv/bin/python -m lan_monitor.ap_cli --config /etc/home-lan-monitor/config.toml status
```

例のMACは実際の対象に置き換えてください。追加は `add MAC --name NAME` です。変更前後の照合、バックアップ、管理機器の削除禁止、自動再送禁止は従来どおりです。
