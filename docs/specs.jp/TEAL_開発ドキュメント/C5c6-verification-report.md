# C5c6 終了処理・監査証跡の総合実機検証報告書

- 検証期間：2026-12-27 ～ 2026-12-28（ログ時刻は UTC）
- 対象ブランチ：`fix/mode-transition-ticket-lifecycle`
- 最終検証対象コミット：`3ec9d29`
- 対象環境：QEMU/KVM VM `teal-uefi-test`、Ubuntu 24.04、Linux 6.8.12-teal-c5b5c、READY protocol v8
- 判定：**PASS（計画した C5c6 の実機検証範囲）**
- 本書は提供された実機ログ・コミット記録を基に作成した。未実行試験を合格とみなさない。

## 1. 目的と設計方針

C5c5 で実装した Supervisor、Worker の受付停止・完了管理、Netlink 終了管理、Evidence 永続化、AI・Notification の終了管理、MPA による SHUTDOWN 認可を連携させ、実機で認可・終了・復旧・監査の整合性を評価する。

設計の中心は「teald を絶対に停止させない」ことではなく、「teald が停止しても、ENFORCE 中の Kernel Guard が対象とする重要な操作の防御が失われない」ことである。通常運用に必要な操作や保守・復旧に必要な操作の不必要な拒否を避ける。

正常な保守停止は、ネットワーク接続を運用上制限し、MPA 承認を経て AUDIT に移行した後、別途 SHUTDOWN を承認する。外部シグナルによる終了は MPA を経た終了とは区別する。TEAL-NET による自動的な復旧用ネットワーク制限は将来工程であり、本検証では未実装として扱う。

## 2. 検証工程の総括

| 工程 | 検証内容 | 判定 |
|---|---|---|
| C5c6a | 実機構築、release build、systemd、起動・Guard 同期 | PASS |
| C5c6b | SHUTDOWN 権限、独立承認、拒否、状態条件 | PASS |
| C5c6c | MPA 認可済み正常終了、永続化、再起動抑止 | 修正後 PASS |
| C5c6d | 外部 SIGTERM/SIGINT、AUDIT/ENFORCE 復旧、復旧後回帰 | 修正後 PASS |
| C5c6e | teald 不在時の選択的防御、チケット無効化、復旧、試験環境復元 | PASS |

## 3. C5c6a：初期環境

### 3.1 ビルド・配置

- `d5fbf68` により Supervisor を標準起動経路に統合した release をビルド。
- `cargo build --locked --release -p teald -p teal-cli` 成功。提示されたビルドログに warning/error なし。
- 初期 release teald SHA-256：
  `fc6197bd68829cb4fc2e68f1b8cd50208ad4402c4790b522f2cc097692d458ea`
- 初期 release teal-cli SHA-256：
  `1b30961ee66dc76783bcf8c37e427e815d970786f7509b9c78553a5e876ee4e4`
- インストール済みファイルの SHA-256 はビルド成果物と一致。
- カーネルは GRUB で 6.8.12-teal-c5b5c を選択して起動確認。
- teald.service と teal-mailer.socket を使用。systemd unit の verify 成功。

### 3.2 systemd 設定と起動

| 項目 | 設定 |
|---|---|
| Restart | always |
| RestartSec | 2 秒 |
| SuccessExitStatus | 42 |
| RestartPreventExitStatus | 42 |
| TimeoutStopSec | 45 秒 |
| Supervisor 共通 deadline | 30 秒 |

初期起動 PID 1120、Epoch 1、AUDIT、Guard 50 entries / 1811 bytes（後述の Guard mask 修正前）。DAEMON_READY ACK、Managed Workers Ready、DRAIN から AUDIT への遷移、管理者・承認者のログインと GUARD_VERIFY を確認した。

## 4. C5c6b：SHUTDOWN 管理認可

| 項目 | 実測結果 |
|---|---|
| admin からの要求（規定条件下） | PENDING |
| security_officer による直接要求 | 拒否 |
| 同一要求の重複 | 拒否 |
| 要求者の自己承認 | 拒否 |
| 不一致 audit_id | 拒否 |
| 独立承認者による DENY | 成功、pending 消去 |
| DENY 後の古い要求への承認 | 拒否 |
| ENFORCE 中の SHUTDOWN | 拒否（AUDIT が必要） |
| STOP の MPA 承認 | AUDIT へ移行 |
| 拒否試験中の daemon 稼働 | PID 1120 維持、再起動 0 |

拒否された要求の監査レコードでは、元の audit_id および要求者、Epoch、MPA 必要数と必要ロールが確認できた。承認要件と実際の署名証跡は区別する。

## 5. C5c6c：MPA 正常終了

### 5.1 初期不具合

2026-12-27 02:09:52 の MPA 認可済み終了は INCOMPLETE（exit=1、412 ms）となった。Netlink TX Worker が最後の外部 producer の消滅時に早期終了し、明示的な shutdown 境界まで生存すべきセッションの寿命と一致していなかった。

修正：`0d48bcc fix(shutdown): preserve Netlink TX lifetime until explicit shutdown`。

- NetlinkSession が TX channel 所有権を維持。
- 明示的な受付停止・drain を維持し、producer の自然な消滅と Worker の予期しない終了を区別。
- 回帰試験：730 passed / 0 failed / 30 ignored（修正時点）。

### 5.2 修正後の実機結果

2026-12-27 02:33:48、PID 6528、Epoch 6、要求者 UID 1001、承認者 UID 1000。

```text
result=COMPLETE cause=AuthorizedManagement mpa_authorized=true
audit_id=45ec2b68-cead-47a4-bc87-5fea3472b1e1
exit_code=42 all_reports_clean=true elapsed_ms=379 issues=[]
```

Evidence 同期、Notification 永続化、Worker/Netlink 終了を確認。systemd による自動再起動が抑止された。管理認可の成功だけで exit=42 を発行するのではなく、終了処理完了を要件とする。

## 6. C5c6d：外部終了と自動復旧

### 6.1 AUDIT

| 原因 | 完了時刻 UTC | 終了時間 | exit | MPA |
|---|---|---:|---:|---|
| SIGTERM | 12-27 13:21:20 | 312 ms | 0 | false |
| SIGINT | 12-27 13:27:45 | 412 ms | 0 | false |

いずれも COMPLETE、all_reports_clean=true、issues=[]。systemd の自動再起動後に Epoch 8/9 に進み、Guard 整合性を確認した。明示的な systemctl stop による停止とは異なる。

### 6.2 ENFORCE 復旧の初期不具合

2026-12-27 23:54:47 の SIGTERM 自体は正常終了（393 ms）したが、再起動が systemd 203/EXEC で失敗した。sudoers の読み取り拒否等、復旧に必要な操作が阻害されたため VM 再起動が必要となった。

原因は Guard manifest のコンパイルにおいて複数操作を持つ MPA ルールが広い operation mask（511）へ展開され、WRITE/UNLINK のルールが無関係な READ や EXECUTE、CONNECT にも影響したことである。

修正：`3ec9d29 fix(guard): preserve explicit operation masks in MPA guard compilation`。

- 明示された複数操作の bit mask の和を保持。
- wildcard、空、未対応 mask の保守的な扱いを維持。
- 明示的 CONNECT と RENAME の target semantics を維持。
- 6 件の回帰テスト追加。
- 最終ワークスペース検証：736 passed / 0 failed / 30 ignored。ignored は実行済み成功に含めない。
- release build の提示ログでは warning/error なし。

| Guard | 修正前 | 修正後 |
|---|---:|---:|
| entries | 50 | 27 |
| bytes | 1811 | 992 |

修正後の基準 digest：
`96ec4b451ba23243e44b309bd5242c62541367acfc9881aa8907f18c035f56ca`

### 6.3 修正後の ENFORCE 復旧

2026-12-28 00:45:18、PID 4989、Epoch 3 からの SIGTERM は COMPLETE、exit=0、328 ms、all_reports_clean=true。PID 5277 が約 2.5 秒で復旧し、Epoch 4、ENFORCE、Guard digest 一致。sudo および SSH の復旧を確認。

終了境界付近には sleep の一時的な Permission denied が一度観測された。復旧後は正常。原因の厳密な確定は未実施であり、運用上は停止・復旧に先立ち通常ワークロードを停止する。境界以降の新規 REQ 全件を処理する保証は設けない。

### 6.4 復旧後の回帰

通常 READ の Slow Path/Fast Path、MPA 新規承認後の READ/Fast Path、未承認 MPA READ 拒否、Epoch 4 監査・DENY SMTP 受理を確認。

## 7. C5c6e：teald 不在時の Kernel Guard

### 7.1 試験準備

専用の試験ディレクトリ `/opt/teal-test/c5c6e` を用意。所有者 tealadmin、mode 0750。対象ファイル protected.txt と normal.txt は root:tealadmin、0660。DAC でアクセス可能であることを確認。

試験ポリシー `93-test-c5c6e.json` のルール：
- test-c5c6e-protected：Python 3.12、対象を exact 指定、WRITE/FILE_UNLINK を MPA 要求。
- test-c5c6e-protected-read：同対象・同プログラムの READ 許可。
- test-c5c6e-normal：非保護試験ファイルの READ/WRITE/UNLINK 許可。

MPA による STOP（Epoch 5）、POLICY_UPDATE（Epoch 6）。Guard 28 entries / 1035 bytes、追加された保護対象の operation mask は 18。digest：

`5d7da39cd5142bea7a4f5004d1ece033a0bca2347c65f97986d5634c4c910468`

AUDIT で正負の判定と実操作が成功することを確認し、試験ファイルを復元。その後 START で Epoch 7、ENFORCE。保護対象の READ は許可、未承認 WRITE/UNLINK は拒否。通常 READ は許可。

### 7.2 teald 停止と既存チケットの無効化

| UTC | 内容 |
|---|---|
| 12-28 01:29:34 | MPA チケット T-000000172 承認（TTL 120 秒、max_uses 100） |
| 01:29:48 | 承認済み READ 2 回成功 |
| 01:30:04 | systemctl stop により PID 5277 終了、MainPID=0 |
| 01:30:20 | 直前承認済み・未承認の両方の MPA READ を拒否 |
| 01:30:32 | tealadmin WRITE/UNLINK 拒否 |
| 01:30:56 | euid=0 の WRITE/UNLINK 拒否 |
| 01:32:34 | 手動 systemctl start、PID 6104、Epoch 8 ENFORCE |

承認から 46 秒後の拒否であり、120 秒の TTL 満了ではない。Kernel ログの切断通知と 'All queues and ticket caches flushed' も確認した。

### 7.3 teald 不在期間の操作結果

| 操作 | 結果 |
|---|---|
| 直前承認済み MPA READ | DENY |
| 未承認 MPA READ | DENY |
| protected READ（非保護操作） | ALLOW |
| protected WRITE/UNLINK、tealadmin | DENY、errno=13 |
| protected WRITE/UNLINK、euid=0 | DENY、errno=13 |
| normal READ/WRITE/UNLINK | ALLOW |
| B054 normal READ、sleep、sudo | ALLOW |
| SSH ログイン | 成功 |
| teald 手動再起動 | 成功 |

Kernel ログに `reason=RECOVERING class=PROTECTED verdict=DENY rc=-11`（対象 READ/WRITE/UNLINK）が記録された。非保護操作については既存 OS のアクセス権を前提とした ALLOW が確認できた。

protected.txt は inode 1087898、25 bytes、SHA-256 は試験前と一致：

`1ffbc97f95bd71f7458294e77d81ee7b2f32bc9ddd0a66d21686f8a6bf485547`

### 7.4 停止時の Supervisor 報告（PID 5277）

```text
result=COMPLETE cause=Sigterm mpa_authorized=false
exit_code=0 all_reports_clean=true elapsed_ms=388 issues=[]
```

| Worker / lane | admitted | completed | failed | abandoned |
|---|---:|---:|---:|---:|
| Admin | 43 | 43 | 0 | 0 |
| PAM ingress | 5 | 5 | 0 | 0 |
| Decision | 4922 | 4922 | 0 | 0 |
| Netlink RX REQ | 7157 | 7157 | 0 | 0 |
| Netlink RX INFO | 45 | 45 | 0 | 0 |
| Netlink TX | 11002 | 11002 | 0 | 0 |
| Audit REQ | 2235 | 2235 | 0 | 0 |
| Audit INFO | 45 | 45 | 0 | 0 |
| Audit Internal | 4927 | 4927 | 0 | 0 |
| Ticket audit sweep | 269 | 269 | 0 | 0 |
| Evidence | 7207 | 7207 | 0 | 0 |

- Netlink RX/TX join、session release、PAM session cleanup 成功。
- TX のうち confirmed=91、sent_unconfirmed=10911。queue drain を全メッセージの kernel ACK と同一視しない。
- RX 境界後 REQ=2、INFO=0。受付済み work の失敗ではないが、境界以降の新規要求がすべて認可される保証はない。
- Evidence writer/periodic/rotation join 成功、final_sync_ok=true。
- AI は無効（None）。AI 有効時の終了は先行 C5c5e の検証を参照し、今回の実機ログからは主張しない。
- Notification: deny_enqueued=10、deny_accepted=10、pending=0、pending_uncertain=0、snapshot=Saved、deadline_exceeded=false。
- 終了中の JSONL 記録と、teald 不在中の kernel journal は別の証跡。後者が自動的に JSONL へ復元されたとは主張しない。

### 7.5 復旧後の認可・監査

旧 Guard を verify し、Epoch 7 から 8 へ進み ENFORCE を復元。両管理者は再ログイン・登録して GUARD_VERIFY 成功。通常 READ、承認前/後の MPA READ、未承認対象拒否、protected READ/WRITE/UNLINK を再検証。

| 項目 | 結果 |
|---|---|
| 通常 Slow/Fast READ | ALLOW、T-000000026 |
| MPA 承認前 READ | DENY |
| MPA 新規承認 | T-000000028 |
| 新規承認後 Slow/Fast READ | ALLOW |
| 未承認 MPA READ | DENY |
| protected READ / WRITE / UNLINK | ALLOW / DENY / DENY |
| 監査 Epoch | 8 |
| DENY SMTP 受理 | 5 件（当該回帰ログ時点） |
| daemon | PID 6104 active/running、NRestarts=0 |

sha256sum による READ は試験ルールの subject と一致しないため拒否され、監査にも記録された。その後許可された Python 3.12 の hashlib で元の SHA-256 と一致を確認した。これは試験手順のコマンド選択の問題であり、保護の異常ではない。

## 8. 試験環境の復元（2026-12-28）

MPA STOP（Epoch 9）、stage-init（force=false、13 files）、試験ポリシーファイルの撤去、既存ルール不変、MPA POLICY_UPDATE（audit_id=d6f7c9d7-3702-4635-a792-2ac9caf53935）、Epoch 10 AUDIT。ファイルの最終 SHA-256 と inode を確認し、試験ファイル・ディレクトリを撤去。START により Epoch 11 ENFORCE に復帰。

| 項目 | 試験前基準 | 試験終了時 |
|---|---|---|
| Policy bundle SHA-256 | bb72bd93a6d6390e5064e079f13a12b7095de862c4ec95792a85274beb0fba32 | 同一 |
| Guard SHA-256 | 96ec4b451ba23243e44b309bd5242c62541367acfc9881aa8907f18c035f56ca | 同一 |
| Guard entries / bytes | 27 / 992 | 27 / 992 |
| Guard verification | true | true |
| ENFORCE | true | true |
| Epoch | 4（準備前） | 11 |
| Netlink drops | 0 | 0 |
| pending | なし | なし |

最終通常 READ rc=0、未承認 MPA READ rc=1。最終確認時点での VM は PID 6104 の daemon を稼働させ、試験前のポリシーへ復元されている。

## 9. 残存制約と運用マニュアルへの反映

1. 停止後も保証する操作は実際の active Guard に登録され、LSM が対応する対象・操作に限る。root のすべての操作、既に開いた fd 等、カーネル侵害、再起動・ブート経路を網羅するものではない。
2. 今回の不在試験は SIGTERM による正常な後処理後の daemon 不在を評価した。SIGKILL、OOM、電源断、ディスク障害等の破壊的停止への永続化・防御保証を別途検証する。
3. 外部シグナルの警告は structured journal で確認した。外部シグナル自身の遠隔通知配信を実証したわけではない。SIGKILL 等で daemon 自体が通知不能な場合も考慮し、外部監視を運用設計に含める。
4. systemctl stop は明示的な OS サービス停止であるため Restart=always でも自動再起動しない。通常の kill シグナルと同一視しない。MPA で認可された SHUTDOWN の完了（exit 42）を通常の保守停止経路とする。
5. 保守・障害復旧ではネットワークを制限し、通常ワークロードを停止し、信頼できる管理ログインとコンソールから操作する。復旧後の Guard verify・認可・監査確認を経て通常運用に戻す。既存ポリシーのブート資産保護対象が実稼働カーネルの版を覆うことも個別にレビューする。
6. TEAL-NET の将来設計では、保守/復旧用に限定した通信範囲・SSH 接続元・ログインコンテキストを daemon 停止時にも有効にする方法を検討する。現段階では自動ネットワーク隔離を保証しない。
7. 更新時は別環境で AUDIT による許可/拒否の判定確認、ENFORCE による実操作の正負試験を済ませる。境界後の要求・未確認送信・未送信通知を区別して扱う。

## 10. 結論

C5c6 の計画した実機試験は、二つの実装不具合（TX lifetime、Guard operation mask）の修正と再検証を経て合格した。MPA 正常終了、外部終了の識別、systemd 自動復旧、受付済み work の処理完了・Evidence 最終同期・Notification 保存、および ENFORCE 中の daemon 不在時の選択的防御と復旧を確認した。

本書の PASS は今回の VM、ポリシー、操作および試験条件の範囲であり、あらゆる障害や攻撃に対する保証ではない。次工程として運用マニュアルを整備し、C5 全体の実装と検証結果を総括する。

## 11. 関連コミット・証跡

| コミット | 内容 |
|---|---|
| d5fbf68 | Production Supervisor/finalize |
| 0d48bcc | Netlink TX lifetime fix |
| 3ec9d29 | Guard operation mask fix |

先行文書：C5c5a-shutdown-design.md、C5c5c1-netlink-shutdown-design.md、C5c5c5-verification-report.md、C5c5d4-verification-report.md、C5c5e1-evidence-ai-notification-shutdown-design.md、C5c5f2a-shutdown-supervisor-design.md および C5c5e 検証報告書。

実機ログ参照：2026-12-27 02:14/02:23/02:37、13:23/13:30、23:59、2026-12-28 00:10/00:20/00:30/00:47/00:55、01:23/01:35/01:44/01:53 頃に提供された端末出力（ファイル名の日時）。元ログは別途保持する。
