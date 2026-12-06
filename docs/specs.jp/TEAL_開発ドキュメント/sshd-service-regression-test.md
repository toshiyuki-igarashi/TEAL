# SSHサービス停止障害と回帰試験 — Test 17

基準日: 2026-12-06。環境: teal-uefi-test、Ubuntu 24.04.5 LTS、Linux 6.8.12-teal。時刻はUTC。実測・実装確認・推定を区別する。

## 1. 障害と原因

2026-12-05、既存SSHセッションは維持されたが、新規SSH/SCPは `Connection refused`。ポート22のLISTENなし、ssh.serviceはExecStartPre失敗、ssh.socketはservice-start-limit-hit。

| UTC | 証拠 |
|---|---|
| 06:27:53 | apt-daily-upgrade.service開始 |
| 06:28:47–48 | systemd reload、generatorによるsshd_config READ拒否 |
| 06:29:43 | systemd reexec、generator失敗 |
| 06:30:41–44 | libssl3t64、libssl-dev、openssl更新 |
| 06:30:45–46 | systemd reexec、SSH停止・再起動、sshd -tがPermission denied |
| 06:30:47 | restart limit到達、ssh.socket停止 |
| 06:31:17 | apt-daily-upgrade終了 |

Epoch1 ENFORCEのTEAL監査ログで generator と sshd の READ がDENY、Rule IDなし。自動更新に伴うサービス再起動が契機で、正当なREAD許可の不足が直接原因。needrestartが具体的に再起動を要求したかは未確定。既存接続が維持されたのはリスナーと既存セッション処理の寿命が異なるためと整合する。

## 2. 復旧とポリシー修正

Epoch4 AUDITでSSHを復旧（ユーザー報告）。復旧時に /run/sshd が存在しないエラーも確認。修正前は実際のREADがACCESS_ALLOWEDでもpolicy decisionはDENY。サービス正常だけではAUDIT合格としない。

`10-platform-trust.json` の `os-sshd-config` の前に以下の限定ALLOWを追加。

| Rule ID | UID | origin_program | Object | Action |
|---|---:|---|---|---|
| allow-sshd-read-config | 0 | /usr/sbin/sshd | /etc/ssh/sshd_config | READ |
| allow-sshd-generator-read-config | 0 | /usr/lib/systemd/system-generators/sshd-socket-generator | /etc/ssh/sshd_config | READ |

提案設定はstandard、max_uses=1、pre_approval.enabled=false、silent_io/inherit/allow_nameless_ipc=false、Login Contextなし。実際の最終JSON全文は別途Git作業ツリーで照合する。既存 `os-sshd-config`（system_admin、WRITE/FILE_UNLINK、need_approval、security_officer threshold1）は変更なし。その他のルールもdiffでUNCHANGED。READ以外の例外やsshd_config.d全体の許可を追加しない。

更新前ハッシュ `067a61f1a7173af2d1ab1005d8230dbb6601a526e9fcd17b76fdb90d0415b884`

更新後ハッシュ `6f2dc3f9b4765ca8d398717dcb42f56913cc4ad871d73a1444a970e64ad31393`、Epoch5。更新要求ログと後続実測で確認。承認コマンドの原始ログは今回の提示にない。

## 3. 試験結果

| ID | 試験 | 結果・証拠 |
|---|---|---|
| 17.0 | ポリシー修正・適用 | PASS、Epoch5・新Rule ID |
| 17.1 | AUDIT sshd -t | PASS、12-05 08:58:52 exit0、ALLOW |
| 17.2 | AUDIT daemon-reload | PASS、exit0、generator ALLOW |
| 17.3 | AUDIT SSH再起動 | PASS、exit0、sshd -t/-D ALLOW、IPv4/IPv6 LISTEN、新規SSH/SCP成功 |
| 17.4 | ENFORCE sshd -t | PASS、12-06 01:20:39 exit0、ALLOW |
| 17.5 | ENFORCE daemon-reload | PASS、01:21:17 generator ALLOW T-000000389、journal reload完了 |
| 17.6 | ENFORCE SSH再起動 | PASS、01:22:13 exit0、ExecStartPre成功、ssh.service/socket active、IPv4/IPv6 LISTEN |
| 17.7 | ENFORCE 新規SSH | PASS、01:23:56頃 sysadminログイン |
| 17.8 | ENFORCE SCP | PASS、eval.rs 6714 bytes転送 |
| 17.9 | 許可外READ | PASS、01:24:49 root cat exit1、DENY、Rule IDなし |
| 17.10a | 事前承認なしWRITE | PASS、01:25:27 root python3 O_WRONLY open拒否、os-sshd-config一致、承認待ちなし |
| 17.10b | MPA事前承認後WRITE | 未実施、次期回帰試験 |
| 17.11 | READ拒否通知 | PASS、メール受信 |
| 17.12 | WRITE拒否通知 | PASS、メール受信 |

合計13 PASS、1未実施。17.10をa/bに分割したため全14項目。今回の修正範囲の合格と、全運用・MPA回帰の完了を区別する。

### Fast Path

01:22:13.937052672 ACCESS_ALLOWED T-000000404、01:22:13.968679863 TICKET_CONSUMED 同ID、同Epoch5・対象・プログラム。差約31.6ms。後続sshd -Dが消費した可能性はあるが、消費プロセスの引数までは確定できない。max_uses=1と整合する。

### 事前承認と監査表示

試験で `os.open(path, os.O_WRONLY)` のみを実施。書き込み・切り詰め・削除なし。`PermissionError`、Rule ID os-sshd-config、最終DENY。`teal-cli list` は空。

12-02提供版 `decision(20261202-065218).rs` の `process_need_approval()` は明示的な事前承認を前提とし、未承認時NeedApproval、`reply_to_kernel()` で拒否する。自動承認要求を期待した当初の17.10の判定基準を修正した。稼働バイナリとソースの同一性は未確認。

`teal_lsm(20261202-073026).c` の `teal_event_from_file_open()` はFMODE_WRITEをWRITEに変換。通知もWRITE。一方teal-logview debugはWRITE UNLINKを表示。ルール操作集合を表示している可能性があるが、表示実装未確認。B17として残す。

### 通知証拠

| 項目 | READ | WRITE |
|---|---|---|
| Representative Audit Event ID | 7f3c3e5f-f3c2-4412-99c2-f3dba236523a | 3af9d09f-c9a7-43c9-9dd2-1aeb1a31e552 |
| Program | /usr/bin/cat | /usr/bin/python3.12 |
| Rule ID | None | os-sshd-config |
| Action | READ | WRITE |
| Epoch | 5 | 5 |
| Occurrences | 1 | 1 |

両通知はUID0、target parent /etc/ssh、sample /etc/ssh/sshd_config、early flush=false。Assessmentは原因未確定と明記。単発DENYの送信を確認したのであり、多数イベントの集約上限・再送・障害時永続化はこの試験の対象外。

## 4. 終了状態と残件

試験後AUDITに戻したとのユーザー報告。最終STATUS/list/hashはコミット前に確認。追加した2ルールとFLUSH定義は標準設定として残す。自動更新全体の再実行、daemon-reexecの修正後実測、MPA承認後WRITE、表示改善は未完了。ソース修正はSSH復旧については不要と判断。

## 5. 証拠資料

提供ログ `貼り付けたテキスト（1）(20261205-082329).txt`、`(20261205-083645).txt`、`(20261206-012808).txt`、`(20261206-014430).txt`（同じ接頭辞）、会話中のpolicy diff・AUDIT試験出力、上記12-02ソース。メールアドレスなど不要な個人情報は収録しない。原始ログはアクセス制限された試験記録として別途保存する。
