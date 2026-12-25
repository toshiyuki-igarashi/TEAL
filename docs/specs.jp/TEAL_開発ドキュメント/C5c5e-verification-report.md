# C5c5e Evidence・AI・Notification終了管理 検証報告書

検証日: 2026-12-25 (JST)
対象: TEAL / Kernel-MPA、teald v0.5.0
ブランチ: fix/mode-transition-ticket-lifecycle
基準: C5c5e4コミット 6ef8d6c + C5c5e5総合回帰検証差分

## 1. 目的と判定

C5c5eは、Audit Workerから引き渡された監査情報を終了時にも処理し、監査証跡を保存するとともに、AI解析や通知の終了を監査証跡の保存から独立して管理する工程である。

C5c5e1〜C5c5e5の実装・単体・コンポーネント間総合回帰検証を合格とする。最終ワークスペース検証は **668 passed / 0 failed / 30 ignored**、tealdライブラリは **505 passed / 0 failed / 26 ignored**。C5c5e5追加テスト7件はすべて合格し、提示された最終ログにはコンパイラ警告がない。

これはコンポーネントとしての合格であり、実際のtealdプロセス全体のMPA付き正常終了や、電源断時の永続化を保証するものではない。C5c5f1、C5c5f2、C5c6が残る。

## 2. 開発範囲と履歴

| 工程 | 開発内容 | コミット / 状態 |
|---|---|---|
| C5c5e1 | 現行フロー分析・終了設計 | 9999b23 |
| C5c5e2 | Evidence受付停止・書き込み完了・永続化失敗管理 | de7c4c2 |
| C5c5e3 | AI Collector・Analysis Workerの終了管理 | dc1dfcc |
| C5c5e4 | Notification終了管理・未送信通知の永続化 | 6ef8d6c |
| C5c5e5 | Evidence・AI・Notification総合回帰検証 | 検証完了、報告書作成時点では未コミット |

C5c5e1設計書: C5c5e1-evidence-ai-notification-shutdown-design.md。
先行工程C5c5d4ではAudit WorkerからEvidenceキューへの引き渡しまでを検証済み。本工程では、その先の書き込み、同期、派生処理と通知保存を検証対象とする。

## 3. 終了順序と責任境界

1. 終了開始に合わせてAIの新規provider解析受付を停止する。未完了の解析はキャンセル可能とし、取得済み結果は保存・通知引き渡しを続行する。
2. Audit Worker等のEvidence生産者が完了するまでEvidence受付を開いておく。
3. Evidence受付を停止し、受理済みレコードを処理する。Writerと補助タスクの完了、最終同期の成否を確認する。
4. AIへの転送が終了した状態でCollector・Analysis Workerの完了を待つ。未解析件数、結果保存と通知引き渡しの成否を区別する。
5. DENY/AI等の通知生産者がすべて完了してからNotification受付を停止する。Sender・集約Sweeperの終了を管理し、未配送通知と未完了集約を既存の回復機構で保存する。
6. すべての必須処理、失敗、期限超過を集約する。個々のキュー空やタスク終了だけをもって正常終了としない。

この順序はC5c5f2で実際のmainの終了シーケンスに接続する。各段階の受理済み処理は後段の受付停止より先に引き渡す。

## 4. C5c5e2: Evidence

変更ファイル: evidence/lifecycle.rs、evidence/mod.rs、evidence/storage.rs、main.rs。

- WorkerGateとwork permitで、受付・完了・失敗・キャンセルを管理する。
- キューのバックプレッシャー中に終了要求が発生しても受理済みレコードを保持する。
- 専用Writerと補助タスクを管理し、キュー受付成功、書き込み成功、永続化同期成功を別の状態として扱う。
- ローテーション時には旧ファイルを同期する。新Writerのオープンに失敗した場合は旧Writerを保持する。
- 周期同期の失敗は最終同期の成功だけで帳消しにしない。
- Writer panic、途中キャンセル、期限超過を正常完了とみなさない。同期処理を待つハンドルを保持する。
- AIへは書き込みに成功したレコードのみを渡す。AI転送の成功を監査レコードの永続化成功と同一視しない。

| 単体検証 | 結果 |
|---|---|
| バックプレッシャー中の受理済み処理 | PASS |
| 受付キャンセルの計上 | PASS |
| 書き込み障害後も残存処理を継続 | PASS |
| 最終同期・周期同期の失敗検出 | PASS |
| 期限超過・Writer panicと補助タスクの管理 | PASS |
| 書き込み成功時のみAI転送・終了結果共有 | PASS |
| 実ファイルへの受理済み全レコード保存 | PASS |
| ローテーション先オープン失敗 | PASS |

追加対象テスト10件、すべて合格。

## 5. C5c5e3: AI Collector・Analysis Worker

変更ファイル: ai/collector.rs、ai/engine.rs、ai/lifecycle.rs、ai/mod.rs、ai/notify_bridge.rs、evidence/mod.rs。

- 終了開始後に新規provider解析を開始しない。
- 未解決のprovider処理をキャンセルし、未解析イベント・バッチを計上する。
- 取得済み解析結果は通知引き渡しと結果保存を継続する。
- 解析、結果保存、Notification引き渡しの成否を独立して管理する。
- EvidenceからAIへの転送は非ブロッキングを維持する。AIのキュー溢れや未解析によって、元の監査証跡を失わない。
- AI無効時、standalone worker、通常時の動作と既存のキュー溢れ方針を維持する。
- 終了待ちのキャンセルや期限超過を越えてWorkerの完了結果を管理する。

外部AI解析の全件完了を正常終了の前提にしない。未解析のAI入力に専用永続キューを追加しない方針であり、元の監査ログはEvidenceに保存される。
警告修正後のcargo checkとワークスペーステストを合格とする。

## 6. C5c5e4: Notification

変更ファイル: notification/aggregation.rs、deny_event.rs、ipc_client.rs、lifecycle_tests.rs、mod.rs、queue.rs、shutdown_save.rs、tests/notification_phase5_step3.rs。

- 受付停止を一貫した境界として管理し、停止後の通常キュー・緊急キューへの新規公開を防ぐ。
- AI/DENY Senderを独立管理し、DENY集約Sweeperを停止・joinする。
- 未送信通知と未完了の集約ウィンドウを保存する。
- IPC処理のキャンセルでは配信結果が不明な可能性を保持し、通知ID・試行情報を保存する。
- Worker完了、未送信通知の永続化成否、期限超過を区別する。
- 既存のRecoveryStoreと再起動時の回復機構を再利用する。

追加Lifecycleテスト6件、Notificationモジュール42件、いずれも合格。通信を制限するメンテナンス中にSMTP配送完了を必須としない。ただし未配送通知の保存は必須である。不確実なIPC結果は再配送の可能性があり、exactly-once配信は保証しない。

## 7. C5c5e5: 統合回帰検証

### 7.1 対象

追加テスト: src/teald/src/evidence/shutdown_integration_tests.rs。
関連差分: ai/mod.rs、ai/notify_bridge.rs、ai/results.rs、evidence/mod.rs、notification/mod.rs。
6ファイル、513 insertions(+)、3 deletions(-)。

実ファイルによる監査・AI結果保存とRecoveryStore、テスト用AI providerおよびUNIX socketの模擬mailerを用いる。実カーネルやSMTP、外部AIサービスは使用しない。実装済みの各ライフサイクルAPIを組み合わせるテストであり、mainの最終終了シーケンスを直接実行する試験ではない。

### 7.2 結果

| 検証シナリオ | 確認事項 | 結果 |
|---|---|---|
| 取得済みAI結果、遅延EvidenceとDENYの同時終了 | 監査4件、AI解析・結果・通知の保持、未送信通知の回復 | PASS |
| 未解決providerのキャンセル | 解析キャンセルを記録、監査2件を保存、不要な通知なし | PASS |
| Evidence書き込み障害 | 失敗レコードをAIへ渡さず、成功と誤認しない | PASS |
| AI結果保存障害 | 受理された通知は失わず、結果保存障害を明示 | PASS |
| Notificationの早期受付停止 | 通知引き渡しの失敗を検出、AI結果は保存 | PASS |
| Notification保存容量障害 | 通知保存障害を検出、監査・AI結果は保持 | PASS |
| AI無効 | DENY監査と未送信通知を保持 | PASS |

テスト名:
- c5c5e5_acquired_result_late_evidence_and_deny_recover_together
- c5c5e5_unresolved_provider_cancelled_but_audit_is_durable
- c5c5e5_failed_evidence_write_is_not_forwarded_to_ai
- c5c5e5_failed_ai_save_does_not_discard_admitted_notification
- c5c5e5_early_notification_close_is_reported_not_silent_success
- c5c5e5_notification_storage_failure_preserves_audit_and_ai_result
- c5c5e5_ai_disabled_keeps_deny_evidence_and_notification

### 7.3 代表的な回復シナリオ

取得済みAI解析の終了と遅延監査イベントを組み合わせ、AI-SOURCE、LATE-ALLOW、FIRST、SECONDの4件の監査レコードを保持した。解析結果1件とAI通知1件を保持し、終了時の遅延ALLOWを未解析として扱った。

AI通知とDENY系通知を合わせ未配送3件を終了時スナップショットへ保存した。ログには不確実な配信結果2件が記録された。再起動した通知処理と模擬mailerにより3件を回復・配送し、最終終了時の未配送件数が0であることを検証した。

## 8. 回帰検証集計

提示された各VMテストログの test result を集計。ignoredは合格件数に加えず、対象外試験として扱う。

| 工程 | tealdライブラリ成功 | ワークスペース成功 | 失敗 | ignored (全体) |
|---|---:|---:|---:|---:|
| C5c5e2 | 480 | 643 | 0 | 30 |
| C5c5e3（警告修正後） | 492 | 655 | 0 | 30 |
| C5c5e4 | 498 | 661 | 0 | 30 |
| C5c5e5 | 505 | 668 | 0 | 30 |

最終検証コマンド（VM上）:
```bash
cd ~/TEAL/src
set -o pipefail
cargo check --locked -p teald --all-targets --features ai-worker-smoke
cargo test --locked -p teald --lib evidence::shutdown_integration_tests -- --nocapture
cargo test --locked --workspace
```

C5c5e5追加テスト: 7 passed / 0 failed（0.64秒）。
最終tealdライブラリ: 505 passed / 0 failed / 26 ignored（8.59秒）。
git diff --check: 指摘なし。最終ログの warning: 検索結果なし。

参照ログ（VMの ~/teal-build-records/）:
- C5c5e2-cargo-check.log、C5c5e2-unit-test.log、C5c5e2-teald-test.log、C5c5e2-workspace-test.log
- C5c5e3-cargo-check-final.log、C5c5e3-workspace-test-final.log
- C5c5e4-cargo-check.log、C5c5e4-unit-test.log、C5c5e4-notification-test.log、C5c5e4-workspace-test.log
- C5c5e5のcargo check、追加統合テスト、workspaceテストの提示ログ

## 9. 保証範囲と残課題

- 正常終了で受理済み監査レコードを処理し、同期失敗を検出することが目標。SIGKILL、電源断、ストレージ故障、カーネルクラッシュ時の全件保存は保証しない。
- AuditからEvidenceへのキュー受付と、Evidenceの書き込み・最終同期の成功は別々の保証である。
- AI解析は任意の派生処理。未解析の記録と元の監査証跡の保持を優先する。すでに取得した解析結果の保存障害は明示する。
- 通知の外部配送成功は必須でないが、未配送データの保存失敗は正常完了と区別する。再配送の重複可能性が残る。
- 保留通知が多い環境、大量監査・ストレージ障害下、実外部サービスでの終了時間評価は未実施。
- ignoredテスト、実カーネルでの全体終了・再起動、実際のSHUTDOWN MPA認可、シグナルの扱いは後続工程。
- READY v8、カーネル認可、MPA、Self-Baking、SILENT_IOの既存仕様を変更することは本工程の目的ではない。全体実機回帰はC5c6で確認する。

## 10. 運用マニュアルへの反映事項

- メンテナンス時は外部通信を必要最小限に制限し、管理・承認・復旧経路を残す。業務処理を縮小する。
- STOPの正規認可、AUDITモード、Guard READY・digest・Epoch整合を確認した後、独立したSHUTDOWN認可へ進む（実装完了後の手順）。
- SHUTDOWN受理とプロセス終了、監査同期の成功、未配送通知の保存成功を区別する。
- 外部AI・SMTPに到達できないことのみを異常としない。解析中断件数、未送信通知、永続化失敗を確認する。
- 終了時の残存通知・保存先容量を確認し、再起動後の回復・通知状況を確認する。再通知の可能性を説明する。
- 不完全終了・強制終了の場合は通常メンテナンス成功として扱わない。隔離、コンソール復旧、Guard再同期、監査の確認手順を定める。
- 未実装のSHUTDOWNを現行の運用コマンドとして案内しない。

## 11. 後続開発

| 工程 | 内容 |
|---|---|
| C5c5f1 | SHUTDOWN管理操作、専用設定、MPA認可、外部終了経路の保護範囲 |
| C5c5f2 | 全体終了シーケンスの統合、共通期限、終了結果の記録 |
| C5c6 | 全体終了・監査証跡の総合実機検証、復旧・運用確認 |

C5c5eをコンポーネント検証完了とし、C5c5f1へ進む。
