# C5c5e1：現行Evidence・AI・Notificationの処理フロー分析・終了設計

- 作成日: 2026-12-25 (JST)
- 対象: TEAL / Kernel-MPA / teald v0.5.0
- ブランチ: fix/mode-transition-ticket-lifecycle
- 基準コミット: 7b7e206 (C5c5d4検証報告書)、実装基準 dd8f9b2
- 文書状態: 後続実装に向けた設計案

## 1. 目的と範囲

C5c5d4で確認したAudit Workerの終了保証は、Evidenceキューへの引き渡しまでである。キュー受付成功は監査証跡の永続化成功を意味しない。本工程では、この先のEvidence、AI、Notificationの処理と終了依存関係を分析し、安全で簡潔な正常終了方式を定める。

分析には、共有ワークスペースの既存ソースとC5c5d4までの適用済みパッチによる再構成ソースを用いた。上記Gitコミットは実機側の提示ログに基づく。本工程で実機リポジトリとの全ファイル一致を独立に確認したわけではない。

本工程は設計のみであり、ソース変更、ビルド、実機検証、SHUTDOWN認可の実装は行わない。

### 1.1 基本方針

- Evidenceは認可と独立した監査永続化機能であり、受付済みの証跡を可能な限り確実に保存する。
- AIは付加的な分析機能であり、分析の停止・遅延により認可・監査を停止させない。
- Notificationは既に生成された通知の保存・引き継ぎを優先し、SMTP送信完了を正常終了の必須条件としない。
- 終了状態は認可モード、Epoch、チケットの有効性とは独立させる。C5c5aのShutdownStateとC5c5b1のWorkerGateを活用する。
- 終了のための新規ネットワーク接続、認可方式や監査スキーマの変更、汎用永続キューの新設は原則行わない。
- 許可された保守作業を前提とする。ネットワーク隔離は運用側で実施し、tealdがその成立を自動的に保証すると仮定しない。

## 2. 現行処理の概観

通常動作の主経路は以下のとおり。

```text
Netlink RX / Decision / Admin
           |
           v
      Audit Worker ------------------> DENY集約
           |                              |
           | Evidenceキュー受付           v
           v                      DENY通知キュー
      Evidence writer                     |
      audit.jsonl                         |
           |                              |
           | AI対象・任意転送              |
           v                              |
      AI event queue                      |
           |                              |
      AiCollector (時間窓・件数)           |
           |                              |
      AI analysis queue                   |
           |                              |
      AI analysis worker                  |
           |       |                      |
           |       +--> AI通知キュー       |
           v              |               |
      AI分析結果保存      v               v
                   Notification sender (AI/DENY)
                           |
                     teal-mailer IPC
                           |
                          SMTP
```

AI通知には通常キューに加え緊急スプール経路があり、送信不能時は既存の復旧ストレージを利用する。DENY通知は通常、Audit WorkerのEvidence引き渡し成功後に生成される。これはディスク同期成功後という意味ではない。

### 2.1 現行mainの終了順序

対象: src/teald/src/main.rs、run_workers。

Ctrl-C / SIGTERM等によりrun_workersが終了した後、現行mainは概ね以下を行う。

1. NotificationRuntime::shutdownで通知を停止・保存。
2. EvidenceManager::shutdown_globalでEvidenceキューとwriterを終了し、最終sync。
3. run_workersの結果を返す。

問題は、NotificationがEvidenceより先に停止することと、AI Collector・分析Worker、定期同期・SIGHUP Taskが明示的なjoin対象になっていないことである。既存run_workersもシグナル選択後に全Workerをjoinする構成ではない。

C5c5b〜dで用意した管理部品と本章以下の管理部品を通常版mainに統合するのはC5c5f2とする。途中の工程で現行の終了順序を部分的に置き換えない。

## 3. Evidenceの現行分析

対象: src/teald/src/evidence/mod.rs、storage.rs、schema.rs。

| 機能 | 現行処理 |
|---|---|
| 初期化 | EvidenceManager::init、グローバルOnceLock、容量1024のキュー（main指定） |
| 受付 | send_entry_checkedがMutex内のSenderをcloneし、sendをawait |
| 書き込み | 単一writerが順次storage::write_logを実行 |
| フォーマット | JSONをメモリ上で構築し改行を付与、BufWriterにwrite_all |
| 定期同期 | 1秒間隔のforce_flush、flushとFile::sync_all |
| ローテーション | SIGHUPでreopen_log、旧writerのflush後に新writerへ交換 |
| AI引き渡し | write_log成功後のみ対象イベントをtry_send |
| 終了 | Sender・writer JoinHandleをtakeし、join後にforce_flush |

### 3.1 問題点

- Senderのcloneと受付済み処理の管理が一体でない。停止以前のcloneが後から送信することがあり、キュー待機中・キャンセルされた処理を明示的に把握できない。
- write_logの失敗はログ出力され、一部のINFOの失敗件数は記録されるが、一般監査レコードの失敗も含む終了結果には反映されない。writerが残りを処理すること自体は維持すべきである。
- write_all成功、BufWriter::flush成功、sync_all成功は別の段階である。
- writer停止後の最終同期と定期同期・SIGHUPの停止が統一管理されていない。
- reopen_logは旧ファイルをflushするがsync_allしない。最終syncだけでは直前に切り替えた旧ファイルの同期まで主張できない。
- 複数shutdownや待機中のキャンセルにより、JoinHandleが消費済みであっても完了と区別できない可能性がある。
- 初期化重複をOnceLockへの登録時に検出するが、その前にTaskを起動する構造である。
- 同期ファイルI/OはTokio上で直接行われる。ディスクの長時間停止を非同期タイムアウトで強制解除できるとは限らない。

## 4. Evidenceの終了設計 (C5c5e2)

### 4.1 受付と処理完了

WorkerGateを利用し、受付閉鎖と受付済み投入の確立を競合なく管理する。受付時にpermitと送信権を確保し、キュー満杯で待機中でも受け付けた処理を数える。閉鎖後の新規投入は拒否する。Mutexを保持したままawaitしない。

send_entry_checkedの成功の意味は従来どおりキューへの受付成功に限定する。認可や監査ハンドラの意味を変えない。

受付済み項目ごとのpermitをwriterまで引き継ぎ、writer側で1回だけ完了・失敗を記録する。送信失敗、キャンセル、panicは未完了のまま成功にしない。監査ID、Epoch、時刻、ログの既存意味を維持する。

### 4.2 writerと補助Taskの所有

- 単一の管理所有者がwriter、定期同期、SIGHUP Taskのハンドルと終了結果を保持する。
- 初期化失敗・重複時に未管理Taskを残さない。既存テスト用のisolated managerも維持する。
- writerは既存の逐次書き込み方式を使う。同期I/Oを非同期実行基盤から分離する場合は、レコードごとのspawn_blockingではなく、寿命全体で1つのblocking writerを優先する。
- 定期同期・ローテーションも、実行中の同期I/Oの完了を管理する。停止時にTaskをabortしただけでは完了としない。
- 通常時の1秒同期とSIGHUP対応を維持し、保守時はlogrotateを停止・待機して競合を避ける。
- 旧ファイルの同期保証はローテーション時に旧writerをflush・sync_allしてから交換することで補強する。同期や新ファイルopenが失敗した場合は旧writerを保持し、失敗を記録する。

### 4.3 永続化完了条件

1. Audit Workerその他のEvidence送信元が完了したことを確認。
2. Evidence受付を閉鎖し、受付済み送信を完了させる。
3. writerがキューを空にし、全記録の書き込み結果を確定。AI送信端を解放する。
4. 定期同期・SIGHUP Taskを停止し、実行中の処理をjoinする。
5. 最終flush + sync_allを実施し、結果を確認する。
6. 全Taskのjoin、未完了0、必要な記録の書き込み・同期結果が正常であることを確認する。

失敗後も、残る記録の保存を可能な限り行う。書き込みが部分的に成功した可能性がある場合、同一レコードの無条件再追加はしない。破損検出・復旧の必要性を記録する。

定期同期・ローテーション失敗を計数し、最終同期の成功だけで過去の未解決失敗を消さない。現ファイルの一時的なsync失敗が後のsyncで回復したことを確実に判断できる場合は区別可能だが、判定のために複雑な永続状態管理を導入しない。初期実装は保守的な失敗保持を優先する。

ここでいう永続化はファイルI/Oの成功とOS同期APIの成功に基づく。ストレージ故障・電源断に対する完全保証ではない。新規作成・リネームのディレクトリエントリまで保証するには親ディレクトリ同期も別途必要となる。既存のlogrotate運用を含むクラッシュ耐性の拡張は本工程の必須範囲外とする。

## 5. AIの現行分析

対象: src/teald/src/ai/mod.rs、collector.rs、engine.rs、notify_bridge.rs、results.rs、およびEvidenceManager::init。

- AI無効時にはevent/analysisキューとAI Taskを生成しない。
- Evidence writerは対象イベントをtry_sendする。満杯の場合は破棄して計数し、監査処理を待たせない。
- AiCollectorは設定された時間窓または件数によりバッチを作成し、analysisキューへtry_sendする。
- EOF時の残存バッチもtry_sendであり、満杯なら破棄される。
- 分析Workerは順次providerを呼び出し、成功時にnotify_bridgeを通じ通知を生成し、分析結果をappend_resultで保存する。保存はspawn_blocking経由でwrite_allとsync_dataを行う。
- AIキュー、分析結果保存、通知引き渡しの終了結果が統合されていない。分析TaskのハンドルはEvidenceManager::initで保持されない。

## 6. AIの終了設計 (C5c5e3)

### 6.1 保守運用に合わせた設計案

AIは監査原本を置き換える機能ではない。ネットワーク隔離した検証・保守環境でも正常終了できることを優先する。

- 許可されたSHUTDOWN開始時にAIの新規provider呼び出しを停止する（DrainingAiまで開始禁止を遅らせない）。
- 終了境界前に開始したprovider呼び出しは、終了予算内で結果確定を待つか、終了によりキャンセルする。初期実装ではネットワーク待機の延長を避けるため、停止シグナルにより未確定の呼び出しをキャンセルする方向を採る。
- 停止境界と結果取得が競合する場合は境界の前に結果を取得したかどうかを明示的に定義する。取得済みの結果は保存・通知引き渡しを最後まで実施する。
- EvidenceからAIへの任意転送は停止後に抑止してよいが、件数を計数する。既に受け付けたevent、Collectorの未確定窓、analysisバッチはローカルで回収・計数し、追加の分析要求として外部へ送信しない。
- AI未分析データを保存する新たなスプールや再実行機構は導入しない。監査原本はEvidenceに保存する。後日分析が必要なら保存済み監査原本から別途行う（現時点で自動再分析を保証しない）。

これは保守時に未分析のAI対象イベントが残り得るという意図的な設計上の選択である。通常稼働中の分析対象・閾値・キュー設定は変更しない。

### 6.2 完了条件

- AI Collectorおよびanalysis Workerの所有・joinを明示する。
- 意図的な分析中止、終了時の未分析件数、通常時のキュー満杯破棄、provider失敗、結果保存失敗、通知提出失敗を区別する。イベント件数とバッチ件数を混同しない。
- 取得済み分析結果の保存と通知提出の処理完了を確認する。現在の通知判定と通知先行・結果保存の順序は変更せず、両者の実際の成否を別々に記録する。
- AI無効時は正常な非稼働状態として扱い、join対象なしとする。
- provider中止は正常終了の意図的スキップとして区別する。ただし、取得済み結果の保存失敗や通知提出失敗は異常として記録する。
- AI結果保存中のspawn_blockingは、join待機を中断しても実行自体が停止したとは限らない。未確定結果を成功扱いしない。

## 7. Notificationの現行分析

対象: src/teald/src/notification/mod.rs、queue.rs、deny_event.rs、aggregation.rs、ipc_client.rs、recovery.rs、shutdown_save.rs。

- AI通知とDENY通知は独立したキューとsender Workerを持つ。
- DENYはAggregationDispatcherで集約され、周期的なsweeperが起動する。submitは集約処理の呼出し成功を返し、SMTP成功を意味しない。集約内のキュー溢れ・通知失敗も観測する必要がある。
- AI緊急経路は既存のemergency writerがディスク保存して再投入する。
- NotificationRuntime::shutdownは受付を停止し、emergency writerを停止・待機した後、AI/DENY senderを停止して残存通知を回収する。
- DENY集約の未確定窓をdrain_aggregation_on_shutdownで通知化し、pending.jsonに保存する。
- RecoveryStoreはpending.jsonとemergency spoolから復旧し、通知IDによる既存の重複排除を利用する。保存は制限付きのatomic write、ファイル同期、ディレクトリ同期を利用する。
- 現行shutdown_saveには保存試行数・猶予の上限がある。通常送信失敗には再試行とundelivered保存がある。

### 7.1 問題点

- stop_acceptingの確認と実際のenqueue/集約更新が原子的な終了境界になっているとは限らない。DENY集約sweeperが独立に動作し続ける可能性もある。
- emergency workerのtimeout/abort後も処理の確定が確認されず、sender join失敗の早期returnで他方の回収・保存を行えない場合がある。
- graceが複数の待機箇所で別々に適用されるため、全体の単一終了期限になっていない。
- IPC呼出し途中で停止した場合は、相手が受理したか不明である。未送信と確定してはならない。
- 保存失敗をログに出すだけの経路が存在する。保存開始と永続化完了を区別する必要がある。
- 通知を受理した結果とSMTP受理、最終受信者への到達は異なる。

## 8. Notificationの終了設計 (C5c5e4)

### 8.1 外部送信より復旧保存を優先する

ネットワーク隔離後にも終了できるように設計する。正常終了のためにネットワークを再開したり、SMTP送信を待ち続けたりしない。Notificationは最後に閉鎖し、少なくともAudit Workerと取得済みAI結果の通知提出完了までは受付を維持する。

停止開始時の送信抑制と、全producer完了後の受付閉鎖は別の境界とする。初期実装では既存sender停止制御を活用する。ただしsenderを先に停止するなら、以後の受付済み通知を残存キューから確実に回収する必要がある。最小構成は最終通知フェーズで送信を停止して残存通知を保存する方式とし、終了途中のネットワーク利用は運用隔離により制限する。新規外部送信抑制を早期に実施する場合は回収経路を同時に成立させる。

### 8.2 手順

1. 全通知送信元（Audit、AI、Adminによる手動通知処理等）の完了を確認する。
2. 外部からの通知受付を閉じる。AI/DENY enqueueとDENY集約submitの競合を短い同期境界で管理し、キュー受付や集約を完了済みと確認する。
3. DENY集約sweeperを停止・joinし、未送信の集約窓を1回だけ取り出す。既に送信済みの初回通知を再生成しない。
4. emergency writerを停止し、受付済み要素を既存スプールへ保存するか、senderへの受付済み引き渡しとして確定する。
5. AI/DENY senderの送信と再試行を停止し、処理中・キュー内の残存要素を回収する。IPCの途中終了は受理不明としてdelivery_uncertainを保持する。通知ID、attempt数、first_attempt_ms等の再試行状態を維持する。
6. 両senderのjoin結果を独立に確認する。一方に失敗しても、可能な限り他方と集約残存分の保存を行う。
7. 回収した通知を既存pending.jsonとemergency spoolの仕組みで保存する。保存完了と、保存失敗・保存結果未確定を区別する。
8. 全管理Taskの終了と保存結果を確定する。SMTP受理済み・未送信保存済み・受理不明保存済み・既存undelivered保存済み・保存失敗を分けて報告する。

既存の設定上限、再試行期間・回数、通知フォーマット、復旧方法を維持する。復旧で期限切れとなる場合は既存のundelivered処理等を利用する。通知IDによる復旧時重複排除はあるが、SMTPへのexactly-once送信は保証しない。

永続保存失敗や回収不能があれば正常完了にしない。保存処理がタイムアウトしても、既に開始したblocking I/Oが停止したとは限らないため、結果未確定を保持する。確実でない保存結果を無条件で成功として扱ったり、同時再試行を重ねたりしない。

## 9. 全体終了シーケンスとの整合

C5c5aの段階に合わせ、以下をC5c5f2で接続する。

| ShutdownPhase | 完了条件の概要 |
|---|---|
| QuiescingIngress | Admin/PAM/REQの新規受付を停止、AI新規分析開始を停止 |
| DrainingProducers | Decision・Audit REQ・Admin等の必要なTX利用者完了 |
| DrainingTransport | TX完了後INFO受付閉鎖、RX完了、Netlink解放 |
| DrainingAudit | INFO・内部イベントの処理、監査引き渡し、監査sweepの終了 |
| DrainingEvidence | 受付済みレコード書き込み、補助Task停止、最終sync |
| DrainingAi | 未分析項目を区別して回収、取得済み分析結果の保存・通知提出 |
| SavingNotifications | 集約、emergency、senderの停止・回収と復旧保存 |
| Finalizing | 結果集約、残存処理確認、最終報告 |
| Complete / Incomplete | 必須処理の完了・失敗・未確定を反映 |

```text
Audit全レーン完了
     |
     v
Evidence受付閉鎖 -> writer drain -> 最終sync
                         |
                         +-> AI event送信端解放
                                 |
                                 v
                       AIの結果保存・通知提出完了
                                 |
                                 v
                    Notification受付閉鎖・回収
                                 |
                                 v
                         ローカル復旧保存
```

AIの新規分析開始停止は先行して行う。NotificationがEvidenceやAIの終了を妨げないよう、通知提出は既存どおり非ブロッキングとする。AuditのREQがTXを必要とする間にTXを停止しないというC5c5dの保証も維持する。

### 9.1 期限・異常管理

- ShutdownStateの単一の単調時計deadlineを共有する。既存の各機能の猶予は残余時間を超過させない。
- 終了を再要求しても期限を延長しない。待機をキャンセルしただけでjoin済みとはしない。
- 管理者認可を欠くシグナルや異常終了時の取り扱いはC5c5f1/f2で定義する。正常終了のためにMPA付きSTOPを内部で代行しない。
- Worker失敗、受付失敗、永続化失敗、未完了、期限超過はC5c5aの終了結果に反映する。未確定のI/OやTaskが存在すればIncompleteとする。
- 同期I/OがOS内で停止し続ける場合のプロセス強制終了は正常終了保証の範囲外。残存作業を明示し、保守手順で扱う。

### 9.2 記録すべき結果（名称は実装時に決定）

| 領域 | 管理すべき区分 |
|---|---|
| Evidence | admitted、written、failed、abandoned、未完了、flush/sync/rotate失敗 |
| AI | accepted events、batches、分析完了、意図的スキップ、通常破棄、provider失敗、保存失敗、通知提出失敗 |
| Notification | 受付・集約、SMTP受理、復旧保存、受理不明、永続化失敗、未回収 |
| 全体 | 各領域のjoin状態・共有期限・Complete/Incomplete |

通常稼働時の既存カウンタを再利用し、必要な終了時集計だけを追加する。イベント件数、バッチ件数、通知件数を単純加算して損失件数にしない。過去の通常破棄やSMTP失敗を消去せず報告しつつ、正常終了時の意図的なAI分析停止や通知の復旧保存とは区別する。

## 10. 後続工程

| 工程 | 開発内容 | 主な対象 |
|---|---|---|
| C5c5e1 | 現行処理フロー分析・終了設計 | 本文書 |
| C5c5e2 | Evidence受付停止・書き込み完了・永続化失敗管理 | evidence/mod.rs、storage.rs |
| C5c5e3 | AI Collector・分析Workerの終了管理 | ai/collector.rs、ai/notify_bridge.rs、Evidenceとの接続 |
| C5c5e4 | Notification受付停止・集約・送信・復旧保存管理 | notification各モジュール |
| C5c5e5 | Evidence・AI・Notification総合回帰検証 | 管理部品の連携試験 |
| C5c5f1 | SHUTDOWN管理操作・MPA認可の実装 | CLI・管理操作・スキーマ |
| C5c5f2 | 全体終了シーケンスへの統合 | main、ShutdownState、管理部品 |
| C5c6 | 終了処理・監査証跡の総合実機検証 | 製品相当の終了・再起動、運用マニュアル |

### 10.1 検証計画

| 工程 | 主要検証 |
|---|---|
| e2 | 容量1のキュー待機中の閉鎖、受付済み記録の保存、閉鎖後拒否、writer失敗後の残存処理、キャンセル、final sync失敗、ローテーションと終了、重複初期化・終了 |
| e3 | AI無効、EOF時の残存イベント・バッチ、停止時に新規provider呼出しなし、provider停止競合、取得済み結果を保存・通知、キュー満杯でもEvidence非停止、保存・通知失敗の区別 |
| e4 | DENY集約の停止競合、未確定窓回収、emergency spool、IPC受理不明、両sender片側失敗、保存失敗、共有期限、復旧通知ID・再試行情報保持 |
| e5 | Auditからの遅延INFO/Resolvedを含むEvidence実ファイル出力、最終同期、AI無効・模擬provider、ネットワーク隔離相当の模擬IPC、通知スナップショット再起動復旧、各領域失敗の独立性 |
| f2/c6 | 通常版tealdで認可付き終了、監査・通知結果、正常再起動、Guard一致、PAM/MPA、既存Fast/Slow Path・SILENT_IO・Epoch回帰 |

テストは可能な限り隔離したストレージ、模擬provider、模擬IPC、明示的な同期点を利用し、実ネットワークや実SMTPを単体試験の必須条件にしない。実機ではC5c5d4の実カーネル連携を再利用し、READY v8を維持する。

## 11. 運用マニュアルへの反映事項

正式なSHUTDOWN操作はC5c5f1/f2の実装後に明文化する。現段階の手順案は以下のとおり。

1. 保守理由、対象、担当者、承認者、通信隔離の方法、復旧計画を確認する。
2. 外部からの通信と不用意な新規処理を制限する。必要な管理コンソールを確保し、管理者と承認者が作業可能であることを確認する。
3. ログローテーション等の競合作業を止め、監査・通知保存領域の空き容量とアクセス権を確認する。
4. 既存MPA付きSTOPと、将来のMPA付きSHUTDOWNは用途が異なる。承認された保守手順に従い、未認可の正常終了を許容する運用を前提にしない。
5. 終了結果を確認し、Evidenceの永続化、未分析AI件数、保留通知の保存、失敗・未完了件数を記録する。
6. Incompleteの場合は、残存Task・保存領域・通知スプールを調査し、何を失った可能性があるかを記録する。無条件に監査ログや保留通知を削除しない。
7. 再起動後はGuardとEpochの整合、監査ログへの追記、AI・通知設定、保留通知の復旧を確認し、承認された手順で通常運用に戻す。

計画停止・保守の通信制限を前提に、外部サービスの可用性を正常終了条件から外す。一方、監査の保存失敗や通知の回収不能を正常終了として隠さない。

## 12. C5c5e1の結論

Evidenceの永続化、AIの任意分析、通知の復旧保存を異なる責務として管理する。必要な監査証跡は保存し、AIは保守開始後の未分析処理を意図的に停止可能とし、既に生成した通知は既存の復旧領域への保存を優先する。

C5c5e1は設計案の提示までである。後続実装の実測結果や実機での正常終了を保証するものではない。次工程C5c5e2では、AI・Notificationの通常動作を維持しながら、まずEvidenceの受付と永続化の完了・失敗管理を実装する。
