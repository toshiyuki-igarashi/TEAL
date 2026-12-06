# Login Context 回帰試験報告 — Test 15 / 16

基準日: 2026-12-05。対象はPAM Session LifecycleおよびWorkstation Login Contextの現行実装。PASSは当該試験条件での合格であり、あらゆる環境や競合条件の保証ではない。

## 1. 環境

| 環境 | 構成 | 試験範囲 |
|---|---|---|
| CF-SZ5 | Ubuntu 24.04系、TEAL組込み6.8.12、LightDM/XFCE/X11、systemd teald.service | 実機AUDIT、GUI、SSH、console、systemd-user |
| teal-uefi-test | QEMU、6.8.12-teal、手動起動teald、serverポリシー | AUDIT/ENFORCE、Fast Path、MPA/FLUSH |

UID1000=toshiyuki、UID1001=iga（実機）/tealadmin（VM）。Audit SIDはPOSIX SIDと別。以下の時刻は特記しない限りUTC、Epochは起動ごとに再利用され得るため日時と併記。

## 2. Test 15 — PAM Session Lifecycle

2026-12-03の実機AUDIT試験で以下を確認（会話中の試験結果による集約。全原始ログは本パッケージに含めない）。

| 試験内容 | 結果 |
|---|---|
| GUIログインによるSID2登録 | PASS |
| sudo -i（root）で親登録を変更しない | PASS |
| 同一UID sudoのopen/closeでも親登録を維持 | PASS |
| GUIログアウトでSID2解除 | PASS |
| GUI再ログインでSID5登録 | PASS |
| Chrome等TTYなしプロセスも登録照合成立 | PASS |
| teald再起動後の旧SID5は未登録 | PASS |
| GUI再ログインSID9で登録回復 | PASS |
| localhost SSH SID11 ADD/DEL | PASS |
| 物理console SID29 ADD/DEL | PASS |

修正前には同一UIDのsudo終了で親GUI SIDが消去される問題があった。サービス制限により回帰試験で解消を確認。teald終了時の監査ログ競合は別課題。

## 3. Test 16 — Workstation Login Context

実機テスト用ファイル `/opt/teal-test/login-context.txt`、ルール `test-login-context-allow`（UID1000、READ、両ログインフラグtrue）と後続denyルール。AUDITのACCESS_ALLOWEDは実際の操作を通したことを示し、policy_eval.decisionがdenyでも矛盾しない。

| 番号 | 実測内容 | 評価 |
|---|---|---|
| 16.0 | 実験ルール適用、Epoch2 AUDIT | PASS |
| 16.1 | LightDM再ログイン SID30 | PASS |
| 16.2 | GUI端末 SID30、ALLOW | PASS |
| 16.3 | setsid、同SID、TTYなし、ALLOW | PASS |
| 16.4 | systemd-run --user SID3、未登録、DENY | PASS |
| 16.5 | teald再起動 Epoch3、旧SID30 DENY | PASS |
| 16.6 | GUI再ログイン SID35、GUI/setsid ALLOW、systemd-user DENY | PASS |
| 16.7 | console SID37、TTYありALLOW、setsid DENY | PASS |
| 16.8 | SSH -t / -T の評価（下記修正後） | PASS |
| 16.9 | UID別SSH CIDR、ローカルGUI/consoleへの非適用 | PASS |
| 16.10 | server/workstation切替と復元 | PASS |
| 16.11 | QEMU Fast Path回帰（現行対応範囲） | PASS |
| 16.12 | QEMU server ENFORCE最終試験（手順変更あり） | PASS（目的達成） |

### 3.1 SSH TTY修正

初回SSH -tが登録済みでもDENY。監査の `syscall_context.subject.session_tty` は `pts1` であり、当初の `pts/` のみの判定では不成立。`strip_prefix("pts")` を追加し、数字列条件を維持した。12-04 Epoch4の再試験: 00:06:17 SID127 pts1 pam_verified=true ALLOW、00:06:59 SID128 TTYなし pam_verified=true DENY。

### 3.2 SSH接続元・system_type

Epoch5: loopback許可、SSH -t ALLOW/-T DENY。Epoch6: 192.0.2.0/24指定によりloopback -t/-TともDENY。Epoch7: 制約撤去で-t ALLOW。Epoch8: 同制約を再設定してもGUI SID125はTTYあり/なしALLOW、console SID142はTTYありALLOW/なしDENY。Epoch9: server化でGUIのTTYなしDENY、TTYありALLOW、systemd-user DENY、consoleとSSHはTTYありALLOW/なしDENY。Epoch10: workstation復元、同GUI SID125でTTYなしALLOW、再ログイン不要。roles制約は撤去。

## 4. Test 16.11 — Fast Path

QEMUの `90-test-fastpath.json` は6種類のALLOWと5種類の後続DENY。対象 `/opt/teal-test/fastpath-{basic,no-cache,session,ttl,uses,epoch}.txt`、UID1000、/usr/bin/cat、READ。no-cacheだけログイン条件なし、他は両フラグtrue。通常チケット（特殊フラグなし）。

| ケース | TTL秒 | max_uses |
|---|---:|---:|
| basic / no-cache / session | 120 | 100 |
| ttl | 10 | 100 |
| uses | 120 | 3 |
| epoch | 600 | 100 |

| 番号 | 確認事項 | 結果 |
|---|---|---|
| 16.11.0 | 準備・AUDIT 12評価 | PASS |
| A/B | 正規登録から発行、複数Fast Hit | PASS（アクセスと監査から判断） |
| C | 未登録セッションに通常チケットを発行しない | PASS |
| D | 既発行チケットはSID独立 | PASS |
| E | TTL失効と再発行 | PASS |
| F | max_uses消費と再発行 | PASS |
| G1 | ENFORCE中の未対応POLICY_UPDATE拒否 | PASS |
| G2 | FLUSHによるEpoch移行・旧チケット無効化 | PASS |
| G3 | ENFORCE中のポリシー置換 | 未実装・未試験 |

### 4.1 C/D/E/F の実測（12-05、Epoch1）

A=teald起動前SSH SID6（未登録）、B=起動後SSH SID8（登録済み）。

- C: 12-04 23:56:27～35、Aの5アクセスすべてALLOW、チケットなし、TICKET_ADD skipped警告5件。ログイン条件なしでもNoCacheが成立。
- D: 00:03:33 A DENY → 00:04:22 B ALLOW/T-000000026 → 00:04:48頃 A ALLOW、追加Slow Pathログなし。
- E: 00:14:11 A DENY → 00:14:14 B T-000000036 → 00:14:19 A ALLOW → 00:14:35 A DENY → 00:14:39 B T-000000037。両EXPIREDログは00:15:13。GC通知前に利用不可であることを確認。
- F: 00:19:08 A DENY → 00:19:21 B T-000000049 → 00:19:34/36/38 A ALLOW → 00:19:40/42 A DENY → 00:19:59 B T-000000050。00:19:38にTICKET_CONSUMED、対象パス・ID一致。初回Slow Pathはmax_usesに含まれないことを確認。

### 4.2 G1/G2 — Epoch移行

06:51～06:54のENFORCE中のPOLICY_UPDATEは `Guard policy replacement in ENFORCE requires epoch-bound decision barrier (pending stage)` により拒否。Epoch1維持。admin.rsの意図的な拒否条件をソース確認。

STOP・MPA承認後、AUDITでFLUSH管理定義を追加、Epoch2。A DENY/B ALLOWのポリシー評価を維持。START後に次を実施。

| 時刻 | Epoch | 操作 | 結果 |
|---|---:|---|---|
| 07:34:01 | 2 | A READ | DENY |
| 07:34:13 | 2 | B READ | ALLOW / T-000000313 |
| 07:34:20 | 2 | A READ | ALLOW（Fast Hit） |
| 07:34:48 | 2 | admin FLUSH | PENDING |
| 07:35:08 | 2→3 | security_officer署名承認 | OK |
| 07:35:47 | 3 | A READ | DENY |
| 07:35:56 | 3 | B READ | ALLOW / T-000000327 |
| 07:36:06 | 3 | A READ | ALLOW（Fast Hit） |

旧チケットは発行から約94秒で利用不可（TTL600、max_uses100未消費）。カーネルログ: Guard epoch 2 -> 3, REUSE, entries=32; DAEMON_READY epoch=3。両ログ間1.033ms（FLUSH全体の時間ではない）。STATUSはENFORCE=true、is_flushed=true、Epoch3、drops0、pending0、storm=false。PAMセッション維持と新規チケット発行を確認。Epoch照合単独の実測ではなくキャッシュ消去を伴う試験。ソースではファイル・ソケットのEpoch照合も確認済み。

## 5. Test 16.12 — server ENFORCE

12-05、Epoch3、basicファイル。

| 時刻 | セッション | TTY | 結果 |
|---|---|---|---|
| 07:46:39 | B 登録済み | なし | DENY / exit1 |
| 07:46:57 | A 未登録 | あり | DENY / exit1 |
| 07:47:13 | B 登録済み | あり | ALLOW / T-000000353 / exit0 |
| 07:47:34 | A 未登録 | なし | ALLOW / exit0、追加Slow Pathログなし |

当初の4番目はBのTTYなしを予定していたが、実測はAのTTYなし。Fast Pathの登録・TTY独立性を確認したため目的達成と判断。Bの当該組み合わせ自体は未実施。

## 6. 環境復元

QEMU: STOP・MPA、実験用11ルールとbundle参照を削除。FLUSH管理定義は標準採用として維持。更新後Epoch4 AUDIT、Guard COMMIT entries32、READY4、drops0、pendingなし。stage-init後Current/Staged hash一致:

`067a61f1a7173af2d1ab1005d8230dbb6601a526e9fcd17b76fdb90d0415b884`

実機: TEALなしカーネル、teald停止状態でユーザーがsudoにより復元済み。復元後のTEAL起動確認は未実施。TEALカーネルでVMが動作しない件は別課題として延期。

## 7. 結論・証拠範囲

現行実装の回帰試験は目的を達成。Workstation GUIそのもののENFORCE、ENFORCE中ポリシー置換、並行Decision競合、別GUI環境、管理操作のLogin Context強制、RIMは未完了。監査ログの不整合等はbacklog参照。

根拠: ユーザー提供のTest 15/16端末出力、監査ログ、ソース抜粋。特に添付 `貼り付けたテキスト（1）(20261203-131330).txt`、`(20261204-003707).txt`、`(20261205-070129).txt`、`(20261205-070537).txt`、`(20261205-071634).txt`、`(20261205-073930).txt`（同じ接頭辞）。12-05のD/E/F、16.12、復元は会話中の直接提示ログ。初期試験の集約には会話の引継ぎ記録も使用。生ログ一式とソースの最終コミットIDは別途リポジトリ側で保存・記録すること。

## 8. 後続検証（2026-12-06追記）

上記Epoch4のハッシュはTest 16終了時点の履歴である。その後SSH障害対策として2件のREADルールを追加し、Epoch5へ更新した。新しい基準ハッシュは `6f2dc3f9b4765ca8d398717dcb42f56913cc4ad871d73a1444a970e64ad31393`。Test 17の結果は [SSHサービス回帰試験報告](sshd-service-regression-test.md) に分離した。ユーザー報告では試験後AUDITへ復帰済み（最終STATUSは別途確認）。
