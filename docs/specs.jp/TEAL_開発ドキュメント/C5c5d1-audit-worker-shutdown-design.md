# C5c5d1：現行Audit Workerの処理フロー分析・終了設計

- 作成日: 2026-12-25 (JST)
- 対象: TEAL / Kernel-MPA / teald v0.5.0
- 基準ブランチ: fix/mode-transition-ticket-lifecycle
- 基準コミット: 3052221（C5c5c5検証報告書）、4d5fc0c（同テスト実装）
- 状態: 設計提案。実装と検証はC5c5d2以降。

## 1. 目的・前提

C5c5a〜C5c5c5で用意した終了状態管理、WorkerGate、Decision/Admin/PAM Worker、Netlink RX/TXとセッション管理を利用し、Audit Workerが受付済みのイベントを処理してから終了できるようにする。

C5c5c1の運用前提を維持する。通常終了は緊急対応・計画メンテナンス等に限定し、外部からのアクセスを制限した状態で、管理者権限とMPAを要求する。正規のSHUTDOWN操作はC5c5f1で実装する。正常終了の前には既存の正規STOP手順でAUDITに移行する方針とし、Audit Workerが独自にSTOPやMODE_SWITCHを実行することはない。終了状態とDaemonModeは独立であり、DRAINを終了状態として流用しない。

カーネルQuiesce、REQ_END/INFO_ENDの追加、READYプロトコルの変更、監査フォーマットや認可処理の再設計は行わない。既存の保証範囲を維持し、ローカル受付済みデータの完了確認に限定する。

分析には既存の開発用ローカルソース（C5c5c5パッチSHA-256一致）を用いた。リモートの3052221そのものを新規に取得・照合したのではなく、ユーザーのコミット記録とパッチ内容に基づく。C5c5c5の回帰結果（612 passed / 0 failed / 30 ignored、実カーネル試験1 passed）は前工程の実績であり、本設計書の新規実装結果ではない。

## 2. 現行実装の入口・出口

| ソース | 主要関数・責務 |
|---|---|
| src/teald/src/main.rs | run_workers、通常版init_socket、監査・通知の起動と終了 |
| src/teald/src/netlink.rs | init_socket_inner、Netlink RX/TX生成、チャネル作成 |
| src/teald/src/netlink/rx.rs | run_rx、種別別受付、REQ/INFO引渡し |
| src/teald/src/netlink/session.rs | begin_shutdown、close_tx_after_producers_drained、poll、release |
| src/teald/src/worker/audit.rs | audit_worker_loop、handle_audit_req、handle_kernel_info、handle_internal_event |
| 同上 | ticket_audit_sweep_loop、process_audit_log、process_resolved_event |
| src/teald/src/worker/decision.rs | DecisionWorkerLifecycle、Resolvedの引渡し |
| src/teald/src/worker/admin.rs | 管理操作のInternalEvent引渡し |
| src/teald/src/types.rs | InternalEvent、Ticket監査メタデータ、INFO統計 |
| src/teald/src/evidence/mod.rs | EvidenceManager、監査レコード生成、書込みqueue、AI配送 |
| src/teald/src/evidence/storage.rs | write_log、force_flush、reopen_log |
| src/teald/src/notification/deny_event.rs | ResolvedからのDENY通知受付 |
| src/teald/src/notification/aggregation.rs | DENY集約・送信queueへの配送 |
| src/teald/src/shutdown/worker.rs | WorkerGate、WorkPermit、WorkerProgress |

### 2.1 現在のチャネル

| 生産者 | イベント | 宛先・容量 |
|---|---|---|
| Netlink RX | ENFORCE REQ | Decision 1024 |
| Netlink RX | AUDIT REQ | Audit 1024（INFO共有） |
| Netlink RX | INFO | Audit 1024（REQ共有） |
| Decision | Resolved | Internal 5000（Admin共有） |
| Admin | MPA・管理操作等のInternalEvent | Internal 5000（Decision共有） |
| Audit | AuditLogEntry | Evidence 1024 |
| Evidence writer | AI対象イベント | AI collector（設定容量、AI有効時のみ） |
| Audit | 通知対象のResolved DENY | DENY集約器 |
| AI analysis worker | AI通知 | Notification |

PAM WorkerのSESSION_LOGIN/LOGOUT等は、現行コードでは主としてstderrの[TEAL-AUDIT]診断であり、Audit WorkerのInternalEvent送信元ではない。ただしAUDIT REQのポリシー評価はセッション情報を参照するため、PAM監視を早く停止してはならない。

Audit WorkerはEvidenceを直接書き込まない。Evidenceがレコードを生成・queueに受付し、writerが書き込む。通常版のnotification_runtime.shutdown()はrun_workersから復帰後、EvidenceManager::shutdown_global()より先に呼ばれている。これを全体終了順序としないことはC5c5e/f2の設計事項である。

### 2.2 AUDIT REQ

1. audit_worker_loopがrx_auditから受信する。
2. DaemonMode::DrainならREQのみ抑止する。INFOは抑止対象外である。
3. tokio::spawnでhandle_audit_reqを実行する。
4. Requestに変換し、ハッシュcache無効化、同一policy snapshotでEpochを照合する。旧・不明Epochは認可せず、既存の診断を出して終了する。
5. PAMセッション確認、ポリシー評価、必要に応じハッシュ取得を実施する。
6. 条件を満たした場合、任意のTicketをNetlink TXへ引き渡す（ID 0も含む）。送信queueへの投入結果に合わせて監査上のTicket IDとcacheableを設定する。
7. PendingEntryを生成し、spawn_blockingでenrichmentを行い、EvidenceへSlow Pathレコードを渡す。

AUDIT REQはカーネルへAPPROVE/DENY応答を送らないが、任意のTICKET_ADDを生成できるため、TXの生産者である。Evidenceの受付待ちも含めて処理を終える必要がある。

### 2.3 INFO

1. 同じrx_auditから受信し、独立したtokio::spawnでhandle_kernel_infoを実行する。
2. TicketConsumed/TicketExpiredでは、元のEpochとTicket IDを使いTicket監査レコードを照合・更新する。
3. metadataが見つからなくてもカーネル由来の事実を保持し、既存のmetadata_missingの扱いで記録する。
4. EpochMismatchでは現ポリシーによる再評価、Ticket照合、通常のDENY通知を行わない。
5. Evidenceへの受付結果をResultで返す。

INFOはTX生産者ではない。REQ受付を閉じた後も既存の監査処理を継続する。INFOの処理完了をTXの終了前提にしてはならない。

### 2.4 InternalEvent

DecisionのResolvedは認可判断と応答queue結果を既に保持している。Adminは管理操作完了等のイベントを送る。

| イベント | Evidenceへの処理 |
|---|---|
| Resolved | log_resolved_slow_path_static、条件成立時にDENY通知submit |
| MpaApproved | log_ticket_add_static（TicketIssued） |
| EntryApproved | log_slow_path_static（InteractiveDecision） |
| DraftDenied | log_draft_denied_static |
| EntryDenied | log_slow_path_static（InteractiveDecision） |
| CtlApproved | log_mgmt_ctl_static（InteractiveDecision） |
| CtlDenied | log_mgmt_ctl_static（AccessDenied） |

Resolvedは現在のポリシーを引き直さず、C5c1〜C5c4で保存した元Epoch、実操作、判定時刻、MPA要求・実承認情報、応答結果を使用する。通常のDENY通知は、対象となるポリシーDENYのEvidence受付が成功した後にだけsubmitする。送信失敗やEpoch拒否を通常のDENYと混同しない。

InternalEventもTX生産者ではない。Decision/Adminの引渡し完了とAuditでの処理完了は別の段階である。

## 3. 終了処理上の問題

### 3.1 循環待ち

C5c5c4のNetlinkSessionは、すべてのTX生産者が完了するまでTX受付を閉じず、TX join後にINFO受付を閉じる。

現行のAudit WorkerはAUDIT REQとINFOが共有queueであるため、queueのEOFを待つだけではAUDIT REQ側の完了を判定できない。

```text
TX終了待ち
  └─ AUDIT REQ生産者完了待ち
       └─ Audit共有queue EOF待ち
            └─ INFO受付停止待ち
                 └─ TX終了待ち
```

これは実装上の循環依存である。単なるqueue長0、処理中タスク0、瞬間的なidle、固定sleepを境界証明に使うべきではない。RX側requests.is_drained()だけでも不十分であり、全REQ（Decision向けとAudit向け）のhandoffが終わっただけでAudit handlerの終了を証明しない。

### 3.2 子タスクの追跡がない

audit_worker_loopの3種類の処理はspawn後にJoinHandleを保持しない。loopが終了またはキャンセルされても、受付済み子タスクが処理を続ける可能性があり、完了・失敗・放棄を確認できない。

Some(...)パターンだけを指定したtokio::select!も、両入力EOF時の明示的な終了条件がない。入力の終端や空状態だけで子タスクの完了を保証することはできない。

### 3.3 Evidenceへの引渡し結果が一部取得できない

INFOとResolvedのEvidence APIはResultを返すが、その他のSlow Path、Ticket発行・Draft拒否・管理監査のAPIはunitを返し、send_entry内のエラー表示で終わる。process_audit_logのenrichment失敗時もreturnによる終了である。外側のWorkPermitを無条件completeすると、本当は監査レコードが引き渡されていない場合を成功扱いしてしまう。

また、Evidence writerはwrite_log失敗時に診断を出して処理を継続する。INFOだけに専用書込み失敗カウンタがある。現行shutdown_globalはwriter joinとforce_flushを行うが、全レコードの過去のwrite失敗を成功と区別するインタフェースではない。この永続化の問題はC5c5eで扱う。

### 3.4 補助タスク

ticket_audit_sweep_loopはAuditの本体とは別で、mainのselect!から呼ばれている。spawn_blockingによるsweepは外側futureをdropしても実行済みの同期処理が直ちに停止するとは限らない。INFO照合のための監査メタデータを不用意に消去・延命せず、既存のretirement、単調時計grace、容量の意味を維持する。

## 4. 推奨設計：入力の終了境界を分離する

### 4.1 選択肢

| 方法 | 評価 |
|---|---|
| 共有queueのEOF、長さ、idleを使用 | 循環待ちまたは完了誤判定になるため不採用 |
| 共有queueにローカル終端markerを挿入 | 可能。ただしmarkerの順序・満杯時の受付・異常時の扱いが加わる |
| RX/Audit間で受付数を照合する | 可能。ただし種別別handoff数と処理側の照合・同期が追加で必要 |
| 管理対象経路でAUDIT REQとINFOのqueueを分離 | 推奨。既存mpscのEOFをそのまま終了境界にできる |

推奨案は新たなNetlinkソケット・RXスレッド・カーネルプロトコルを追加しない。既存の1本のRXスレッドが入力種別を判別し、ユーザー空間のbounded mpscに振り分けるだけである。

通常版init_socket/mainの接続はC5c5f2まで維持する。管理対象のinit_socket_trackedとRX内部の配線を必要最小限変更し、既存のC5c5c5テストも新しい受信端に合わせる。既存の共有queueを使う互換経路が必要であれば既存分岐を利用するが、別の終了プロトコルは作らない。

容量は初期案として各lane 1024（既存のAudit queueの容量と同じ）、Internal 5000のままとする。従来の共有1024に対し管理対象の受信queue合計上限は増える。INFO/AUDIT REQそれぞれの従来の最大burst容量を保つための提案であり、回帰・性能評価で確認する。通常版の容量は変更しない。

### 4.2 入力レーンと終端

```text
                      +----- Decision -> InternalEvent ---+
Netlink RX -- REQ ----+                                   |
                      +----- AUDIT REQ -> Req lane -------+--> Evidence
           -- INFO --------- INFO -----> Info lane -------+
Admin ---------------------- Internal -> Internal lane ---+
```

- REQ受付を閉じた後、RXは先に確保したREQ permitに対応するhandoffを完了し、Decision向けSenderとAudit REQ向けSenderを破棄する。
- INFO向けSenderはTX join後のINFO受付停止・残存handoff完了まで保持する。
- InternalEventはDecision/Admin等の実在するすべてのSender所有者が処理・引渡しを終えてSenderを破棄した際にEOFとなる。main等に不要なcloneを保持しない。
- 受信側は正常終了のためにReceiver::closeを先行実行しない。受付済みのメッセージを破棄せず、Sender消滅とqueueのdrainを経たrecv()==Noneを終端とする。
- malformed、handoff失敗、overflow、RX threadの異常終了は既存RXレポートから引き継ぐ。EOF単独を上流の正常終了の証明にしない。

単一RXスレッドであるため、あるqueueのbackpressureが一時的に他種別の受信を遅らせる性質は残る。既存の期限付きhandoffを利用し、別スレッド等を追加しない。両受信レーンを終了中も進行させる。

## 5. Audit Workerの終了状態・子タスク管理

### 5.1 基本構造

AuditWorkerLifecycle（仮称）と読み取り専用AuditWorkerMonitorを用意する。既存WorkerGateをAUDIT REQ、INFO、InternalEventの各レーンに使用する。三つの処理ループは構造上の分離であり、三つのOSスレッドを作ることではない。共通のdrain処理を再利用する。

各レーンの処理:

1. イベントをdequeueした時点でWorkerGateからWorkPermitを取得する。
2. Permitを処理タスクに移し、既存ハンドラを実行する。
3. 処理結果に従ってcompleteまたはfailし、キャンセル・panic時の未完了はRAIIによってabandonedとして保持する。
4. 子タスクをJoinSet等の所有された構造で管理し、完了したタスクを通常運用中も回収する。新規タスクを無制限に作り続けないための上限は既存負荷を踏まえて決める。各laneが他laneの終了を待たず進行できるようにする。
5. チャネルEOFでgateを閉じ、すべての子タスクのjoin結果を回収する。
6. laneのEOF、gateのdrain、子タスクのjoin完了を報告する。

終了要求の受信だけでgateを閉じない。受信queueにあるイベントをdequeueしてからWorkerGateに登録する構造では、上流の受付済みqueueを先に閉鎖してしまうからである。上流の受付停止、上流のSender解放、AuditのEOFを区別する。

WorkerGateのclosedかつin_flight=0は受付済み作業のterminal状態であり、正常完了や子タスクjoinを単独では保証しない。counter exhaustion時も既存認可・監査処理を無言で捨てず、会計不能を異常記録とする。

### 5.2 完了の二つの段階

| 状態 | 必要条件 | 用途 |
|---|---|---|
| Audit REQ producer drained | REQ lane EOF、全REQ handlerのterminal状態、全子タスクjoin、以降TXを生成しない | Netlink TX受付停止の前提 |
| Audit all drained | REQ、INFO、Internal laneすべてEOF、全受付済み作業terminal、全子タスクjoin、親Worker join | Evidenceと通知生産側の受付停止の前提 |

cleanはdrainedに加えて、必要なhandoffの失敗、abandoned、join異常、会計異常、期限超過がない場合のみ成立する。各laneの結果を含める。上流が失敗している場合には、Auditがその入力を処理し終えても全体をcleanにしない。

REQ側の終了判定を公開するために、全Audit Workerのjoinを前提にしない。専用の完了状態を監督者から観測できるようにする。監督者は早期に停止済みのREQ laneが再開しないことを確認した上でTXを閉じる。

### 5.3 ハンドラの結果

| 結果 | Audit側の扱い |
|---|---|
| Evidenceへの必要なqueue受付成功 | completed（永続化完了ではない） |
| DRAINによる既存のREQ抑止・旧Epoch REQ抑止 | 意図的なskipとしてcompleted、必要な内訳を記録 |
| ポリシーDENY、MPA拒否、応答異常の監査が受付成功 | 通常の監査記録としてcompleted。元の応答異常は別責任で保持 |
| 任意Ticketの抑止（ID 0を含む） | ログ上のcache情報を既存の送信queue受付結果に合わせ、必要な監査の成功と区別 |
| INFO metadata_missingだが事実を保存用queueに引き渡した | completed、既存の欠落相関統計を維持 |
| 必須enrichmentタスクのjoin失敗・Evidence受付失敗 | failed。後続イベントは処理する |
| ハンドラ中のpanic・cancel | abandonedまたはfailed、JoinErrorも記録 |
| DENY通知submit失敗 | 監査レコードの受付成否と分離して通知引渡し異常を記録 |

通常のenrichmentでプロセスが既に終了していた場合等、既存のbest effortな欠落値（ハッシュ取得失敗等）を一律に処理失敗へ変更しない。既存の表現や診断を維持する。一方、必要な監査イベントそのものを生成できないenrichment taskの失敗は明示的に記録する。

ログに必要なレコードがEvidenceに引き渡されなかったことを検出するため、unitを返す既存Evidence APIにchecked経路を追加・共通化する。既存のログ生成・スキーマを変更したり、重複ログを生成したりしない。Resultの伝播を修正しても、監査に失敗したという理由で許可済み操作を再実行・再拒否することはしない。

現行DENY submitは集約器への投入処理を呼び出し、Okを返す。実際の通知queue受付、集約保存、SMTP成功の証明ではない。C5c5dでは現在のsubmit結果まで追跡し、集約器の下流側のdrop・保存失敗はC5c5eで扱う。通知機能未起動等は既存の診断と分離計数を維持し、最終の通知成功を主張しない。監査処理成功の計数から通知成功を推定しない。

## 6. 予定する全体終了シーケンス

実際の統合はC5c5f2で行う。全体は一つの単調時計の絶対期限で管理する。

| 順序 | 実施内容 | この間維持するもの |
|---|---|---|
| 1 | 正規SHUTDOWN認可・共通期限確立、Admin/PAM等の新規受付制御（詳細はf2） | Netlink、Audit、Evidence、通知 |
| 2 | Netlink REQ受付停止・REQ引渡し完了 | INFO、TX、PAMで必要なセッション情報 |
| 3 | Decision/Admin、AUDIT REQ、起動preload等のTX生産を完了 | INFO、Internal、Evidence、通知 |
| 4 | セッション参照不要の確認後にPAM監視終了 | ― |
| 5 | 全TX生産者停止後、Netlink TX受付停止、残存送信、TX join | INFO、RX/TXソケット |
| 6 | INFO受付停止・handoff完了、RX join、両ソケットの明示的release | Audit INFO/Internal処理、Evidence、通知 |
| 7 | INFO/Internalを含むAudit全体のdrain・join、sweep終了 | Evidence、AI、通知 |
| 8 | Evidenceの受付停止、writer完了と最終同期 | AI collector/analysis、通知 |
| 9 | AI処理を終了、DENY/AI通知の集約・保存・終了 | 必要な下流処理 |
| 10 | 全体終了結果、未完了・失敗・既知の欠落を報告 | ― |

C5c5aのDrainingProducers、DrainingTransport、DrainingAudit、DrainingEvidence、DrainingAi、SavingNotifications等に対応する。直列に各Workerを停止するという意味ではなく、上流が完了するまで下流を並行稼働させる依存順序である。

### 6.1 任意Ticketと既存の認可保証

AUDIT REQの処理中、既存のEpochチェック、PAM確認、TICKET_AUDIT_RECORDS公開順、ID 0、SubjectOnly、SILENT_IOおよびCONNECT scopeを変更しない。終了のために権限範囲を広げない。

任意Ticket発行は既存のTXの終了時抑止を利用する。REQ handlerが終了する前にTX受付を閉じる方法でキャッシュ発行を止めない。終了開始直後からの任意発行抑止を追加する場合はC5c5f2で生産者全体に一貫して適用する。既存のqueue受付とカーネルでのインストールは異なるため、新しいログ意味を仮定しない。

### 6.2 sweepの停止

sweepはTX生産者でもEvidence生産者でもない。INFO照合処理を行う間は既存のretentionポリシーを維持する。その後、定期tickを停止し、開始済みのspawn_blockingの完了を確認してjoinする。停止時に監査メタデータを一律消去したり、既存のgrace期間を延長したりしない。

### 6.3 期限超過・異常終了

共通絶対期限を使用し、laneごとの新しい無制限待機を作らない。監督者の待機がtimeoutしただけで、実際の同期処理やspawn_blockingが停止したとみなさない。正常終了経路では子タスクをabortして完了を偽装しない。

期限超過・異常終了ではIncompleteを保持し、可能な範囲で既存の所有者を維持して回収する。期限超過後のcleanupを成功への格上げとしない。実際の強制プロセス終了の扱い・外部サービス停止期限・最終記録方法はC5c5f2で決定する。上流が異常終了してEOFになっても、その上流の失敗と未完了を保持する。通常処理を途中で破棄しないために根拠なく永遠に停止を待つことも要求しない。

## 7. 開発工程と検証

| 工程 | 実装・検証範囲 |
|---|---|
| C5c5d1 | 本設計書のレビュー、入力・完了境界の決定 |
| C5c5d2 | 管理対象RX配線、REQ/INFO/Internalの独立終端、WorkerGateと子タスク追跡、通常版への未接続維持 |
| C5c5d3 | 全ハンドラ・Evidence queue受付結果の正確な報告、異常・skip・通知の区別、sweep停止・期限超過管理 |
| C5c5d4 | 単体・workspace回帰、Netlinkセッション連携の決定的検証、更新されたC5c5c5実カーネル試験 |
| C5c5e | Evidence writer、最終同期、AI・Notification停止・保存の実装と検証 |
| C5c5f1/f2 | SHUTDOWN認可と全体統合 |
| C5c6 | 正規SHUTDOWNでの監査・通知を含む総合実機検証 |

C5c5d2ではまずEOF・タスク所有・監視の構造を作る。unitを返す既存ハンドラの全成功を保証するという意味のcleanはC5c5d3まで確定しない。

### 7.1 検証項目

| ID | 内容 | 期待結果 |
|---|---|---|
| D01 | 共有queueから独立レーンへの配線 | REQ/INFOの正しい宛先、既存Decision導線維持 |
| D02 | REQ EOF時にINFO・Internalが生存 | REQ側だけ完了可能 |
| D03 | REQがTX/監査queueのbackpressure中 | premature drain/EOF扱いなし |
| D04 | queueに受付済みREQが残存 | 全件処理してEOF・join |
| D05 | INFO・ResolvedがTX終了中に到着 | 下流処理継続、元Epoch等保存 |
| D06 | 一方の入力のみEOF・別入力がidle | busy loop・panic・早期全体終了なし |
| D07 | 子タスクpanic、cancel、処理失敗 | failed/abandonedとjoin結果保持、後続処理継続 |
| D08 | Evidence queue満杯・閉鎖 | 受付済み作業追跡、失敗をcompletedにしない |
| D09 | DRAIN・旧Epoch・metadata_missing・任意cache | 既存意味と抑止・診断を保持 |
| D10 | Resolvedのaudit受付失敗 | 通常DENY通知を生成しない |
| D11 | 通知submit失敗 | Evidence成功と区別した結果 |
| D12 | 共通期限・sweep停止 | 未完了はIncomplete、実行済み同期処理を停止済みとみなさない |
| D13 | RX/TX異常終了とEOF | 正常完了誤判定なし |
| D14 | NetlinkSessionとAudit REQ待ちの連携 | 循環待ちなし、INFO受付はTX joinまで維持 |
| D15 | C5c5c5実Netlink 2サイクル試験 | Guard、READY v8、Epoch、解放・再登録の回帰なし |
| D16 | workspace・既存hook回帰 | C3f/C4e/C5c4、PAM、MPA、SILENT_IO、CONNECT等の既存結果維持 |

決定的な待機試験にはoneshot/barrier等を用い、固定sleepの長短だけで完了境界を判断しない。監査INFOが存在するケースをfixtureで必ず検証する。実カーネル上でのINFOを伴う最終の監査保存と通知整合性は、必要な正規認可を含めC5c6で検証する。

## 8. 保証しない事項と運用文書

- RXのローカル受付前に失われたイベント、カーネルの未送信・遅延送信、INFO送信のbest effort制約まで解消するものではない。
- Auditのcompletedは原則としてEvidence queue受付を意味し、書込み・fsyncや通知到達を意味しない。
- 既存の監査レベル・SILENT_IO・意図的skipを維持し、すべてのイベントを新規に監査対象とする変更は行わない。
- errno、カーネルでのsyscall完了、Ticketインストールをログのqueue受付から推定しない。
- 通常のログ順序は、並行処理と元のイベント時刻・Epochによって判断する。監査を全イベントの時刻順に再整列する機能は追加しない。

運用マニュアルには、隔離・安全な管理接続、正規STOP/SHUTDOWN・MPA、受付停止境界、終了結果、既知の欠落、再起動後のGuard/Epoch/READY確認、OS再起動時のログローテーション、異常時の復旧を記載する。開発専用実機テストは本番で実行しない。

本工程で新しいコードやカーネルをビルドする必要はない。設計レビュー合意後にC5c5d2へ進む。
