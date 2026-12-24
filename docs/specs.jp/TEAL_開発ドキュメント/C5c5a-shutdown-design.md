# TEAL C5c5a 正常終了処理の設計・終了状態管理

- 作成日: 2026-12-24 (JST)
- Branch: fix/mode-transition-ticket-lifecycle
- 基準コミット: e394b93（C5c4検証報告書登録完了）
- 対象: teald 0.5.0 / Linux 6.8.12-teal-c5b5c / READY v8
- 状態: 設計案と独立した終了状態管理モジュールの追加。実ワーカー・カーネルとの接続は後続工程で実施する。

## 1. 目的・対象範囲

正常終了時に、受け付け済みの認可要求、監査イベント、AI分析イベント、通知要求の処理順序を明確にする。処理可能な証跡は保存し、完了できなかった処理は未完了として報告する。

C5c5aは終了状態を定義する工程である。SIGINT/SIGTERM、Worker、Netlink、監査・通知システムとの接続をここで一括変更しない。C5c5aだけでは実際の終了順序は変わらない。

対象外:
- SIGKILL、停電、カーネルクラッシュ時の全証跡保存
- 既に発生したNetlink drop、意図的なSILENT_IO、既存のAI選別による欠落の復元
- SMTP最終配信の保証
- 新たな認可・ポリシー仕様の変更

## 2. 現状の解析

| ソース | 現行処理・課題 |
|---|---|
| main.rs / run_workers | SIGINT/SIGTERMとtry_join!をselectする。シグナルが先に成立すると各JoinHandleの完了を待たず戻る。spawn済みのタスクは継続し得る |
| main.rs / main | NotificationRuntime::shutdownをEvidenceManager::shutdown_globalより先に実行。通知を発生させるWorkerの完了待機がない |
| worker/decision.rs | Decisionループは受信チャネル閉鎖で終了するが、正常終了時にその閉鎖と完了を協調させていない |
| worker/audit.rs | REQ、INFO、InternalEventごとに個別spawn。JoinHandleを保持していない。両チャネルが閉じたときの明示的な終了分岐もない |
| worker/admin.rs | 管理コネクションごとにspawn。初回readに明示的なタイムアウトがなく、無通信の接続が終了を妨げ得る |
| pam_server.rs | 接続ごとにspawn。PAM入力には期限があるが、接続処理・pidfd監視タスクを区別した終了管理が必要 |
| netlink.rs / init_socket | RX専用OSスレッドとTX非同期WorkerのJoinHandleを返していない。RXはblocking_sendを用いる。受付停止・送信完了・起床の順序が未定義 |
| evidence/mod.rs | shutdown_globalはWriter用Senderを破棄しWriterの完了・force_flushを待つが、イベント生成側の終了が保証されない。定期Flush、SIGHUP、AI Collector/分析Workerは別タスク |
| evidence/storage.rs | force_flushはバッファflushとsync_allを実施。個別write_log失敗はWriter内でログ出力し継続するため、最終flush成功だけでは全レコード保存成功を意味しない |
| ai/collector.rs | Collectorは入力終了時に残存イベントを処理するが、analysis queueはtry_sendであり、分析Workerの完了待機がない |
| notification/mod.rs | shutdownで受付停止、既存の未送信・集約通知の回復用保存を行う。保存前に他の通知生成側が終了しているという保証がない |
| kernel/security/teal/teal_lsm.c | NETLINK_URELEASEでRX/TXいずれの切断もデーモンセッションを失効させる。旧Ticket・Self-Bakingは無効化され、Guard・runtime modeは維持される |

## 3. 認可モードと終了状態の分離

既存のDaemonModeは起動時DRAIN、AUDIT、ENFORCEを表す。終了状態をDaemonModeに追加しない。

不変条件:
1. 正常終了要求はSTART/STOP/POLICY_UPDATE/FLUSHではない。MPAを迂回してSTOPしたり、自動的にAUDITへ移行したりしない。
2. 既に開始した管理操作を中途半端に破棄してEpoch・Guard状態を不整合にしない。実行済みか不明なら既存の検証・復旧方針に従い、完了とは扱わない。
3. 新しい管理要求の受付停止と実行済み操作の完了を区別する。未成立のMPA Draftを承認に変換しない。
4. 旧Epochの監査処理は旧Epochの認可を再有効化しない。
5. 既に確認したカーネルINFOを終了のために起動時DRAIN扱いにして捨てない。
6. 終了状態の変更自体はカーネル、Guard、Epoch、認可モードに影響を与えない。

## 4. 終了状態管理

単一の終了スーパーバイザがShutdownStateを所有する。後続工程ではワーカーに必要なフェーズ・停止通知を伝達するが、グローバル認可フラグに転用しない。

| 状態 | 次へ進む前に確認する項目 |
|---|---|
| Running | 一回目の終了理由を確定 |
| QuiescingIngress | 新規のAdmin/PAM要求およびNetlink REQの受付境界を確立。READY済み認可・既存セッションの挙動を不用意に変更しない |
| DrainingProducers | 既に受け付けたDecision、管理操作、PAM通知、Audit REQのうちTXを必要とする処理を完了。後続の監査イベント登録を完了。必要な長期監視・起動監視を停止 |
| DrainingTransport | 応答・必要なTX処理を排出。カーネルINFOの受信側は必要な間は生かし、確立した受付境界までのイベントを引き渡す。RX/TX終了とセッション切断を管理 |
| DrainingAudit | Auditチャネルの残存INFO・Resolved・管理イベントを処理。Audit子タスクの終了を確認。監査・DENY通知の追加生成が終了 |
| DrainingEvidence | 監査入力を閉じ、Writer完了とwrite/flush結果を確認。AI入力への追加生成を終了 |
| DrainingAi | AI Collector・分析Workerの残存処理を終了、または契約に従い未完了として処理。AI通知の追加生成終了 |
| SavingNotifications | NotificationRuntimeの受付を停止し、処理・未送信通知の回復用保存結果を確認 |
| Finalizing | 残存監視タスク、リソース、各段階の未完了・失敗の報告を確定 |
| Complete | 全段階の完了が確認され、記録された終了問題がない |
| Incomplete | 期限超過・障害・未完了などがある。可能な保存を実施した後に明示して終了 |

これは論理的な完了条件であり、各段階が他Workerを停止して待つという単純な逐次処理ではない。例えばDrainingProducers中もAudit Worker、Writer、TX Workerは稼働していなければならず、DrainingTransport中もINFO処理側は動作可能でなければならない。C5c5c/dではAudit REQを処理する側とINFO/Resolvedの証跡側の完了条件を区別する。

### 4.1 終了理由と期限

- SIGINT、SIGTERM、予期しないWorker終了、初期化失敗を区別する。
- 一回目の終了要求の原因と単調時計による絶対期限を保持し、二回目以降の要求で上書き・延長しない。
- 正常終了には共通の期限を設ける。正確な秒数・systemd停止期限との整合は、既存の管理操作や通知保存、AI分析に必要な時間を調査してC5c5fで決定する。ここでは新たな本番デフォルト値を設定しない。
- 期限超過は未完了の理由として保持し、後で処理完了しても期限内に成功したとは報告しない。可能な保存・後始末は続ける。
- タイムアウトだけでは同期I/O・spawn_blocking・OSスレッドを安全に停止できない。各段階で起床条件、I/O上限、キャンセル安全性を確認し、全体期限を実効的にする。
- 予期しないWorker終了・初期化失敗は残りの処理が終了しても正常終了成功として扱わない。
- 完了・未完了の確定後に状態をRunningへ戻さない。未完了時の終了ステータスのmainへの反映はC5c5fで実装する。

### 4.2 状態管理モジュールの実装範囲

src/teald/src/shutdown.rs:
- ShutdownCause: 最初の終了起因
- ShutdownPhase: 上記の順序付き状態
- ShutdownState: 状態・原因・共通期限・問題記録の一元管理
- begin: 最初の開始要求のみ受け付ける。ゼロ・表現不能な期限は拒否
- complete_phase: 現在の段階が実際に完了したことをスーパーバイザが通知。順序飛ばし・重複を拒否
- record_issue: 段階別の失敗・未完了を保持し、同一段階・同種の観測を集約
- finish_incomplete: 未完了段階を残したまま後始末を終了し、成功に偽装しない
- remaining: 単調時計による残り時間の取得

モジュールは標準ライブラリのみ使用し、Cargo依存関係を変更しない。C5c5aではmain.rs等へ接続しない。complete_phase自体がキュー排出、スレッドのjoin、fsyncを行うわけではない。それらの完了を確認してから呼ぶ責任は後続のスーパーバイザ実装にある。

## 5. Netlink受付境界の設計課題

READY v8の現行コマンド集合には、正常終了のためのREQ受付停止とINFOを含む最終イベント境界を確認する専用QUIESCEコマンドは存在しない。

現行のMODE_SWITCHは管理操作であり、終了の代用にしない。RX/TXいずれかを先に閉じるとセッション全体が失効するため、残存の認可応答を処理する前に切断する設計も避ける。

C5c5cで以下を比較する。

- ユーザー空間が受信・引渡し済みのイベントに保証範囲を限定し、停止時の未受信Netlinkイベントは保証対象外と明示する方法。
- 必要ならカーネル側に認証済みの正常終了受付境界を追加する方法。新規REQの生成停止と既存応答・INFOの排出境界の定義、ACK喪失・切断・管理操作との競合、Guard fallbackを別途設計・検証する。

カーネル側の新機能およびREADYプロトコル変更が必要かはC5c5cで判断する。C5c5aではどちらも実装しない。ソケット空、チャネル長0、一定の待ち時間だけを根拠としてカーネル内の全イベントが保存済みという保証を出さない。

## 6. 保存側の終了条件

- Auditチャネルが空でも、個別spawnタスクが完了していない場合がある。全タスクの追跡と終了確認が必要。
- 監査キュー登録成功はファイル書き込み成功とは区別。Writerのwriteエラーを終了報告に反映し、最後のflush/sync_all結果も確認する。
- ログローテーション用SIGHUPと定期Flushは、最終同期と競合しないよう停止・待機する。
- AI処理は監査ログそのものと区別する。既存の選別・キュー容量制限・分析失敗を消去しない。終了時の未処理件数の報告と、期限内で終えられないAI処理の扱いをC5c5eで決定する。
- 通知を発生させる全処理の出口を確定してから通知受付を停止する。既存の回復用スナップショット・DENY集約の保存を維持する。
- 通知Senderの一方の終了エラーで他方の回復・保存を省略しない設計を検討する。
- SMTP受理・最終配信・回復用保存を混同しない。

## 7. 開発工程

| 工程 | 主な対象 | 完了条件 |
|---|---|---|
| C5c5a | shutdown.rs、lib.rs、設計書 | 独立した終了状態、原因、期限、未完了を表す部品と単体試験 |
| C5c5b | main、Decision、Admin、PAM | 新規受付境界、in-flightタスク追跡、管理操作の安全な終了 |
| C5c5c | Netlink・必要ならカーネル | 受付・送信・INFOの境界、RX/TXの終了管理 |
| C5c5d | Audit Worker | REQと証跡の処理完了条件、子タスク追跡、チャネル閉鎖時の終了 |
| C5c5e | Evidence、AI、通知 | 生産側から停止する順序、ログの失敗・保存結果を反映 |
| C5c5f | 終了スーパーバイザ統合 | 共通期限、障害時の後始末、終了報告・終了ステータス |
| C5c6 | 総合回帰 | 実機での決定的な終了処理と既存認可・監査の回帰 |

C5c5b〜dの実装は相互依存する。中間段階で本番に不完全な停止経路を有効化しない。必要な境界が揃うまで独立部品として実装・テストする。

## 8. C5c5a試験

追加する対象単体試験は以下の8件。

1. 正常な状態遷移の完了
2. 二度目のシグナルによる原因・期限の上書き防止
3. 状態飛ばし・重複完了拒否
4. 期限超過後に全段階を後始末してもIncomplete
5. 失敗記録の保持・同種観測の集約
6. 初期化失敗・予期しないWorker終了が正常成功にならない
7. 未完了段階を残した終了と終端状態の維持
8. 無効期限の拒否とRunning状態の維持

実行コマンド:

```bash
cd ~/TEAL/src
set -o pipefail

cargo test --locked -p teald shutdown::tests -- --nocapture \
    2>&1 | tee ~/teal-build-records/C5c5a-shutdown-unit-test.log

cargo test --locked --workspace \
    2>&1 | tee ~/teal-build-records/C5c5a-workspace-test.log
```

期待値: 対象8件passed、既存ワークスペーステストの失敗0。C5c4基準533件に8件追加して541件passed、27件ignoredの見込み（実測を優先）。C5c5aでは動作経路を変えないため、通常版導入・OS再起動は不要。

本設計書の作成時点ではVM実行結果は未取得。パッチの適用確認とRustコンパイル・実測単体試験を区別して評価する。

## 9. C5c6への検証項目

- AUDIT/ENFORCEの双方でSIGINT/SIGTERM終了。暗黙STOPや認可緩和が発生しない。
- 途中のDecision、Resolved、INFO、管理操作、PAMを決定的に保留し、終了処理の完了条件を実機で確認する。
- 終了要求とSTART/STOP/FLUSH/POLICY_UPDATEが競合してもEpoch・Guard・認可が不整合にならない。
- チャネル空と子タスク完了を区別し、循環待ち・飢餓・無限待機を検証する。
- 監査ファイルへの保存と通知の回復用保存の順序、失敗時のIncompleteを確認する。
- AI有効・無効、遅延・失敗、通知Sender障害、監査I/O障害を分けて検証する。
- 終了・再起動後のGuard同期、旧Ticket無効化、通常認可・MPA・Fast Path・SILENT_IOの既存回帰を実施する。

## 10. C5c5a単体・回帰検証結果

検証日: 2026-12-24

| 検証項目 | 結果 |
|---|---|
| パッチ適用 | PASS |
| 差分チェック | PASS |
| Rustコンパイル | PASS |
| 終了状態管理の単体テスト | 8 passed / 0 failed |
| tealdライブラリテスト | 378 passed / 0 failed / 23 ignored |
| ワークスペース全体 | 541 passed / 0 failed / 27 ignored |

C5c5aの実装・単体検証は合格とする。

本工程は終了状態管理の共通部品の追加であり、
実際の正常終了処理への接続と実機検証は後続工程で実施する。
