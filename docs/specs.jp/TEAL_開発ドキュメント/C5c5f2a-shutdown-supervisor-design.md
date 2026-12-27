# C5c5f2a 全体終了シーケンス・Supervisor設計

作成日: 2026-12-25 (JST)

対象: TEAL / Kernel-MPA

基準: fix/mode-transition-ticket-lifecycle, bdd489a

## 1. 目的・範囲

各工程で検証した終了管理部品を一つのSupervisorに接続するための設計である。
C5c5f2aは設計工程であり、実行コード、カーネル、READY v8、設定スキーマ、
systemd unitは変更しない。C5c5f1dの実機側単体・回帰検証は合格
（685 passed / 0 failed / 30 ignored、警告なし）、コミット・push済みである。

設計原則は「tealdを絶対に停止させない」のではなく、
「tealdを停止させても重要な防御機能は失われない」とする。
TEALはOSの停止・再起動自体を管理しない。
計画保守はネットワーク・業務アクセス隔離、STOPの認可、AUDITへの移行、
独立したSHUTDOWNのMPA認可を前提とする。

本書でいう完了とは、定義された受付境界内の処理を回収し、必須の引き渡し、
永続化、終了処理を確認できたことを意味する。全kernelイベントの収集、
実操作の成功、全通知のSMTP配送、全リソースの保護を意味しない。

## 2. 現行ソースと統合上の差分

main.rsは引き続きinit_socketと旧Workerループを使用している。
run_workersはREADY確認後に管理/PAMを解放し、SIGINT/SIGTERM等で待機を終える。
現在は各Workerを順序付きでjoinする構造ではなく、mainの終了時に
Notificationを先に終了しEvidenceManager::shutdown_globalを呼ぶ。
遅れて到着する証跡、AI通知、保持されたTX処理の完了を保証しない。
MPA最終認可はAppState.authorized_shutdownに保存されるがSupervisorへの接続はない。

| 部品 | 現在の管理API・役割 |
|---|---|
| shutdown.rs | ShutdownState、ShutdownCause、ShutdownPhase、単調時刻と失敗保持 |
| shutdown/worker.rs | WorkerGate、WorkPermit、受付と処理結果の管理 |
| netlink.rs | init_socket_tracked: writer、Decision REQ、Audit REQ、INFO、ManagedNetlinkSession |
| netlink/session.rs | begin_shutdown、poll、close_tx_after_producers_drained、release |
| worker/admin.rs | AdminWorkerLifecycle、AdminWorkerControl、AdminWorkerReport |
| pam_server.rs | PamWorkerLifecycle、PamWorkerControl、PamIngressDrained、finish_session_monitoring |
| worker/decision.rs | DecisionWorkerLifecycle、DecisionWorkerMonitor |
| worker/audit/lifecycle.rs | AuditWorkerLifecycle、AuditWorkerMonitor、独立3レーン |
| worker/audit/sweep.rs | TicketAuditSweepLifecycle、request_stop、join |
| evidence/mod.rs | close_admission、shutdown_until、quiesce_ai、shutdown_ai_until |
| notification/mod.rs | NotificationRuntime::shutdown_until、保存・回収結果 |

旧APIの呼出側互換性は維持するが、実運用mainで旧Workerと新Workerを二重起動しない。
初期同期・Guard digest検証・READY解放順序は変更しない。

## 3. Supervisorの責務

Supervisorは一つだけ設け、既存部品の制御ハンドルと所有権を保持する。
管理・認可を再実装せず、各部品を閉じる順序と完了条件だけを管理する。
独立した追加管理デーモン、新たなKernel mode、特殊Netlinkコマンドは追加しない。

所有対象:
- ShutdownStateと単一の絶対期限。
- ManagedNetlinkSession（RX/TXソケットとスレッド所有者）。
- Admin/PAM/Decision/Audit/チケット監査SweepのJoinHandleと関連control/monitor。
- 起動時DRAIN収束監視、silent directory preload等のTX生成タスク。
- 全InternalEvent Senderの所有箇所。Supervisor自身に不要なSenderを残さない。
- EvidenceManager（既存global経由）と任意のNotificationRuntime。
- 回収済みレポート、終了理由、認可済みの場合はaudit_id等の相関情報。

起動・通常運転中、予期しないWorker終了も監視する。全Workerが終了するまで待つ
try_joinだけを異常検知に使わない。途中までの初期化失敗は取得済み部品のみ回収し、
未取得部品を成功扱いしない。SIGINT/SIGTERMの受信開始点と起動途中の扱いは
C5c5f2b/cで具体化し、起動中にシグナルを無期限に保留しない。

## 4. 終了開始の決定

| 原因 | 認可 | 方針 |
|---|---|---|
| AuthorizedManagement | AUDIT / READY / MPA最終認可済みラッチのみ | 正規終了 |
| Sigint / Sigterm | シグナル自体にはTEAL認可なし | 警告を記録して回収 |
| UnexpectedWorkerExit / StartupFailure | なし | 既知の失敗を保持して回収 |
| SIGKILL、致命的クラッシュ | なし | Supervisorでは処理不能、Kernel Guard・外部監視 |

AppStateの不変ラッチを真実の源とし、通知は起床手段に限定する。
C5c5f2cでは、publish後の通知と状態再検査を組み合わせ、先行通知や
クライアント切断でも起床を失わないようにする。ラッチをtakeして消去しない。
認可済み要求を一度だけ受理する。最初に確定した終了原因と期限は保持し、
後から外部シグナルによってMPA認可を生成したり、外部終了を正規終了に格上げしない。
外部終了の確定とMPA最終確定が競合する場合の扱いは同期境界で直列化する。
新たなSHUTDOWNの最終確定は終了開始後に認めない。
既に受理された管理トランザクションは、認可済みの操作として可能な限り回収する。
終了要求の受付成功とプロセス終了成功は別の事実である。

MPA認可ログ・管理応答の引き渡しに必要なAdminタスクは終了開始後も回収する。
C5c5f2cで実ログへの証跡引き渡しを確認し、不足があれば補う。
シグナル受信は既存TEAL_SHUTDOWN_ALERTへ記録する。攻撃とは断定しない。
SIGHUPは既存のログ再オープンに委ねる。

## 5. 終了フェーズと完了条件

| Phase | 処理 | 次へ進むための証拠 |
|---|---|---|
| QuiescingIngress | Admin/PAM新規受付停止、RX REQ受付停止、起動監視・preloadの停止要求、AI provider quiesce | 閉鎖境界が確定 |
| DrainingProducers | Admin/PAM接続、Decision、Audit REQ、起動・preloadの既受理処理回収。最後の認可セッション読者終了後にPAM監視停止 | 全TX producer停止、RX REQ handoff閉鎖、各joinと結果 |
| DrainingTransport | TX受付停止、予約済み・必須応答のdispatch完了、TX join後にRX INFO閉鎖、RX join、両ソケットrelease | session report、両join、release完了 |
| DrainingAudit | INFO/InternalEventの残存処理、遅延Resolved、Sweep停止・join | 3レーン完了と親join、Evidence/通知への引き渡し結果 |
| DrainingEvidence | Evidence受付停止、書込み・rotation・同期処理終了 | EvidenceShutdownReport、最終sync、AI入力EOF |
| DrainingAi | 取得済みの分析結果・保存・通知を回収、新規分析なし | AiShutdownReportまたは無効設定 |
| SavingNotifications | 受付停止、送信task回収、未送信/配送不確実/集約窓の永続化 | NotificationShutdownReportまたは無効設定 |
| Finalizing | 完了性・期限・全レポート集約、最終状態出力 | CompleteまたはIncomplete |

各Gateの完了状態、join成否、失敗/放棄数を別々に確認する。
空のキューやJoinHandleのdropは完了の証拠ではない。
停止要求のみを出した段階ではフェーズを完了しない。

### 5.1 依存関係・デッドロック回避

- RX REQ閉鎖後、既受理REQをDecision/Audit REQへ引き渡し、Senderを閉じる。
- Audit INFOとInternalEventはTX回収中にも動作させる。
- TXはDecision/Admin/Audit REQ/起動preloadの全生成元が終了するまで閉じない。
- PAM session watcherはPAM接続終了と別管理し、認可処理が参照する間は維持する。
- Sweepは保留INFOとの相関に必要なメタデータを扱う。終了中の回収・停止順序は
  受理済みINFOとの整合性を優先し、少なくともEvidence閉鎖前にjoinする。
- InternalEventの最後のSenderを閉じ、Audit全体のjoinを待つ。
- Evidenceが生きている間はAI入力が存在する。AIは冒頭でquiesceし、
  Evidence終了によるEOF後にjoinする。取得済み分析結果は捨てない。
- NotificationはAuditとAIの両方が終了するまで受付を維持する。
- ログ書込みと配送はネットワーク遮断時にも有界に扱い、配送成功を待ち続けない。

主要順序（各レーンの処理自体は並行継続する）:

1. Ingressを閉鎖、AI quiesce。
2. REQ/認可/応答生成を回収。
3. TX drain → TX join → INFO admission close → RX join → session release。
4. Audit全レーン・Sweep完了 → Evidence close → write/sync → AI EOF/join。
5. Notification close/save → 最終結果。

### 5.2 Netlink・Guard境界

現行Kernelのteal_nl_notifierはRX/TXいずれかの登録ソケット解放で
両portid、READY、current_epochを失効させ、旧Guardとruntime modeは維持する。
ENFORCEで送信失敗/応答timeout時に使われるteal_guard_failure_decisionは、
保護対象および分類不能をDENYし、既知の非保護対象はALLOWする。
現行Guardが全操作を拒否するわけではなく、AUDITではENFORCE保護を保証しない。

正規終了はAUDITで行う。外部終了を理由に暗黙のSTOP、FLUSH、Epoch更新、
Guard置換を実行しない。ENFORCE時の外部終了についてはcurrent session APIの
begin_shutdownが想定していたAUDIT限定境界を見直し、C5c5f2dで安全な回収方針を
確認する。現行プロトコルのままではREQ受付停止から登録ソケット解放までの間に、
既存Fast Path権限やREQ timeoutが残り得る。受付停止とKernel側の失効は同一ではない。
既認可の操作と未処理REQ、境界後の受信数を区別して記録し、速やかにsessionを解放する。
誤ったAPPROVE、架空の応答やepochを生成しない。境界後に届いたINFO、未到着INFO、
Netlink overrunは別の制約として明記し、全kernelイベントの永続化を断言しない。

## 6. 共通期限と失敗時回収

最初の終了原因確定で単調時刻の絶対期限を一度だけ設定する。
各APIには同じdeadlineを渡し、フェーズごとに待ち時間を再付与しない。
期限到達、join失敗、handoff失敗、永続化失敗、未処理を保持する。

失敗した場合も、依存関係を壊さない範囲で残りの回収を試みる。
後段受付を早期に閉じた場合は必要な証跡・通知を失う可能性がありIncomplete。
pollで終了済みNetlink threadだけjoinする。未終了threadの所有権を先に捨てない。
期限切れの待機はタスク停止やI/O中断の証明ではない。
タイムアウト済みAPIの呼出で実際には停止要求が発行されない場合もあるため、
必要なclose/quiesceを早い段階で実行し、期限後はbest effortと明示する。
期限後に通常のasync runtime破棄で無限に待たない終了方法をC5c5f2fで実装・検証する。
blocking syscallやfsyncが完了していないときは成功を返さない。
OS自体の停止を永久に妨げない。カーネル内の割込み不能I/Oまで期限で解決できる保証はない。

期限の秒数とsystemdのTimeoutStopSecは実測を踏まえC5c5f2fで決める。
OS側の停止期限にはSupervisorの処理時間と報告用余裕を含める。
SIGINT/SIGTERMの繰り返しで期限を延長しない。

## 7. 監査・終了結果・systemd

終了認可の証跡、原因と観測Epoch、フェーズ毎の結果、境界後の破棄数、
永続化・未送信通知件数を関連付ける。正規終了はaudit_idで追跡できるようにする。
Evidenceへ記録すべき事実はEvidence受付閉鎖前に引き渡す。
Evidence自身のfinal sync結果および後続AI/Notificationの保存結果を含む
最終集約レポートはEvidenceの再オープンではなくstderr/journalへの出力を基本とする。
これは外部監視用のbest effortであり、ローカル出力だけで配送・永続化を保証しない。
必要なら耐障害性のある最終結果保存をC5c5f2fで検討する。

| 終了種別 | 処理完了 | systemdの扱い（設計案） |
|---|---|---|
| AuthorizedManagement | Complete | 専用成功終了コード、自動再起動抑止 |
| AuthorizedManagement | Incomplete | エラー、正規完了と扱わない |
| 外部signal | Complete | 外部終了を記録、既存OS停止動作維持 |
| 外部signal/異常 | Incomplete | エラーを記録、通常の復旧・監視対象 |

現行Restart=alwaysは維持する方向とし、正規完全終了コードに限って
SuccessExitStatus / RestartPreventExitStatusを設定する。具体的コードは後工程。
systemctl stopやOS shutdown時はsystemd自身の停止処理を優先する。
監査成功、認可成功、OS終了ステータスは独立して扱う。
明示停止では自動再起動されないため、停止/再起動/死活監視を別途必要とする。

AI/Notificationの設定上の無効は明示して扱い、起動失敗を無効設定と混同しない。
AIの通常のキュー満杯等、既存設計上の許容されたskipは失敗と同一視しない。
通知が保存されたが未配送であることや配送不確実であることは保持する。

## 8. 将来TEAL-NET：保守・復旧用ネットワーク制限（提案）

本節はTEAL-NETへの設計要求であり、C5c5f2では実装しない。
通常運転時のOutbound Zero-Trustに加え、tealdが稼働していない／終了開始した
状態における管理用の通信制限を定義する。単にSIGTERM handlerからnftables等の
外部コマンドを起動する方式は信頼境界にしない。

計画保守（更新、設定変更、点検等）も、障害・攻撃の調査や復旧と同じ
制限状態で実施する。保守と復旧を別のネットワーク状態として増設せず、
あらかじめ定義した保守・復旧用の管理経路とログイン条件を共有する。
保守の対象操作は役割・最小権限に従い、既存のMPA境界を緩和しない。
通常運転への復帰条件とローカル管理経路を運用マニュアルに明記する。

### 8.1 保守・復旧制限の状態

- 通常稼働: 適用済みTEAL-NETポリシー。
- 終了準備: 正規保守も含め、定義済みの保守・復旧用通信制限を有効化。
- daemon喪失/異常: SIGKILL・クラッシュ・接続喪失でも生き残るカーネル側
  または独立した信頼できるネットワーク境界で復旧制限を適用。
- 復旧: Guard・Epoch・READY・ネットワークポリシーの整合性を検証し、
  管理者の正規手続に従って制限を解除。単にtealdが再起動しただけで解除しない。

終了原因によらず一貫した制限を検討する。ただし現行AUDIT/ENFORCEと別の
将来の保護状態であり、現在のDaemonModeやREADY v8を拡張しない。
ネットワークによる管理不能を避けるため、ローカルコンソールまたは独立した
管理経路を事前に確保する。検出だけに依存する構成の遅延・死角も評価する。

### 8.2 許可する接続

「決められたドメイン」は単なるDNSドメイン名ではなく、管理ネットワーク
（固定IP/CIDR、管理VPN、踏み台等）と検証可能な管理者認証で定義する。
ネットワーク発信元はユーザー認証の代替ではない。
許可された管理ネットワークからのSSH受信、対応する応答通信、
明示的に必要な保守・復旧用通信のみを許可する設計を基本とする。
通常の外向き通信・非管理受信・転送を制限する。
既存通信も対象とし、connectのみの制御やestablished接続の無条件許可では
制限を実現できない。IPv4/IPv6、必要なネットワーク制御通信、トンネル、
既存SSHセッション、名前空間、出口制御、SSH転送等を設計時に検証する。
SSHでの正規ログイン後も任意データの持出しを許さない設計が必要であり、
SSHを許可するだけでは持出し防止を保証しない。

Inbound制限は従来のTEAL-NETの主対象Outboundより広い。
Netfilter等のパケット境界とLSMのプロセス・操作境界、独立した管理網の責務を
比較し、既存の仕組みを利用できる部分は再実装しない。
root侵害を想定する場合、rootが独力で解除可能なローカル設定だけに依存しない。

### 8.3 保守・復旧時のログインコンテキスト

通常の人間によるコマンド実行は、保守・復旧用として許可された認証済みログイン
コンテキストを要求する。例: 管理網から認証済みSSH、登録された管理者・
役割、loginuid/session、必要な対話TTYと端末条件。
SSH認証だけで全操作を許可せず、操作ごとの最小権限と既存MPA境界を維持する。
他のログイン、既存の非管理セッション、由来が検証できない処理は許可しない。

teald停止中は現行teald内PAM registryを参照できないため、
運用ルールの追加だけで強制できると見なさない。
保守・復旧用コンテキストには独立した信頼できる検証機構（将来設計）が必要。
停止前の古いセッション情報のみで新規コマンドを許可しない。
OSの停止、sshd認証、監査・復旧に必要な非対話サービスは限定された
専用主体・プログラム・操作の許可リストとし、全コマンドへの例外にしない。
許可された保守・復旧セッションからもKernel Guard対象に対する保護は緩和しない。

### 8.4 現工程との境界

現行C5c5f2では機能追加を行わず、Supervisorの終了開始・原因・結果の境界を
明確にすることで後の統合点を確保する。将来の隔離を待つ同期ネットワーク依存や
仮の成功フラグを現行終了処理に導入しない。
現行環境はネットワーク隔離を運用で行い、ENFORCEでの予期しない停止は
既存Kernel Guardと独立した監視を使用する。

## 9. 後続工程と合格条件

| 工程 | 開発内容 | 合格条件 |
|---|---|---|
| C5c5f2b | mainのmanaged Worker接続・所有権 | READY、通常運転互換、監視/起動task所有 |
| C5c5f2c | MPAラッチ・signal統合 | 競合/通知消失/再要求の回帰、原因保持 |
| C5c5f2d | Admin/PAM/Decision/Netlink統合 | 生産側先行、独立INFO、PAM監視維持、socket release |
| C5c5f2e | Audit/Evidence/AI/Notification統合 | late event、永続化、未配送保持、順序回帰 |
| C5c5f2f | deadline・終了結果・systemd | 失敗を隠さない、有限停止、正規完全終了時だけrestart抑止 |
| C5c5f2g | 総合回帰 | 決定的な順序・失敗試験、全workspace、warningなし |
| C5c6 | 実機検証 | 正規/外部/強制終了、Guard、再起動、監査・通知 |

実機は隔離されたQEMU等で行い、ローカルコンソールを確保する。
既認可/未認可、反復シグナル、承認直後のクライアント切断、キューbackpressure、
遅延Resolved/INFO、永続化失敗、AI無効、通知配送不可、deadline超過、
SIGHUP、SIGKILL、Guard digestとEpochを検証する。
Kernel GuardテストはENFORCE時の保護対象・非保護対象を区別し、
結果を全モード・全操作へ外挿しない。

運用マニュアルには準備、隔離、STOP/SHUTDOWN、復旧、監査レポート照合、
外部死活監視・異常通知、OS停止、再起動、障害時の限定的な復旧操作を記載する。
TEAL-NET実装時に復旧網・コンテキスト強制の検証と手順を追加する。

## 10. 参照

- 現行ソース: main.rs、shutdown.rs、netlink/session.rs、netlink/rx.rs、
  worker/audit/lifecycle.rs、evidence/mod.rs、notification/mod.rs、
  kernel/security/teal/teal_lsm.c。
- C5c5f1d-external-shutdown-design.md。
- Kernel-MPA / TEAL / TEAL-NETによる総合防御アーキテクチャ、8章。
- systemd.service(5): https://www.freedesktop.org/software/systemd/man/250/systemd.service.html
- Netfilter hooks: https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks
- Conntrack state: https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation
- sshd_config(5): https://man.openbsd.org/man5/sshd_config.5

## 11. C5c5f2b：管理対象Workerの起動・所有

この工程では、既存の管理対象Netlink Session、Admin、PAM、Decision、
Audit、ticket audit sweepの制御・監視ハンドルと型付きJoinHandleを
Supervisorに集約する。EvidenceとAIは既存EvidenceManagerの所有下に置き、
Notification runtimeはSupervisorが保持する。PAM ingressの戻り値は
後続のセッション監視終了まで保持できるようにする。

- AUDIT REQとINFOは独立した受信経路で処理する。
- 内部監査イベントの送信元はAdminとDecisionに限定する。
- READYの検証前にAdmin/PAM受付、sweep、startup preloadを開始しない。
- 長寿命Workerの予期しない終了は個別に監視する。
- 有限のstartup follow-upの正常終了とpanicを区別する。
- startup follow-upの停止要求を受けた場合、待機を中断できるようにする。
  preload完了前にタスクを強制終了しない。

段階的な統合のため、今回の新経路は検証専用feature
`c5c5f2-managed-startup` でのみコンパイルする。
通常のreleaseでは旧経路を維持する。feature付き実行には明示的な環境変数が
必要だが、終了シーケンスが未接続のため実運用への導入は禁止する。
この段階での試験経路の終了はINCOMPLETEとして記録し、非ゼロ終了する。
SHUTDOWN要求と外部信号の統合、順序付きdrain、永続化結果の集約、
共通期限とsystemd方針の接続は後続工程の責務である。
試験用のAdmin応答期限5秒と監視間隔100msは暫定値であり、
本番運用の終了期限を決めるものではない。

実装段階での単体・回帰検証は別途実施し、検証結果を記録する。

## 12. C5c5f2c：終了契機の統合・確定境界

C5c5f1cの認可済みSHUTDOWNラッチを消去せず、同じAppState Mutexで
Supervisorの終了原因選択を直列化する。最終MPA認可の検証・署名集約・Epoch、
Guard、AUDIT/READYの要件は変更しない。

- MPAの最終認可が先に公開された場合、後続の外部終了・Worker異常の観測でも
  AuthorizedManagementを選択する。元のaudit_id、Epoch、起案者、
  最終承認者および認可時の単調時刻を保持する。
- 非MPA終了の選択が先の場合、その原因と選択時刻を保持する。新規SHUTDOWNの
  受付と後続の最終認可確定を拒否し、認可済みの要求を捏造しない。
- 競合順序はシグナル送信時刻ではなく、AppStateロック内の確定順序とする。
  外部シグナルの観測警告は選択原因とは独立しており、攻撃とは断定しない。
- Notifyは単一Supervisorを起床させるヒントのみ。先行通知、空通知、
  waitのキャンセルでも再検査によりラッチを失わない。
- ShutdownStateをQuiescingIngressへ一度だけ遷移させる。共通期限は
  確定時刻を起点とし、後続の観測で延長しない。
  暫定検証値は30秒。本番期限・systemdとの整合はC5c5f2fで決定する。
- MPAが先行しても観測されたWorker異常は失敗として保持する。
- Adminの受付を閉じ、既受理の管理コマンドの監査キュー引き渡しと応答処理を
  可能な限り回収する。Audit/Netlinkはこの時点で閉じない。起動follow-upにも
  停止を要求する。Adminのjoin結果は保持する。

現段階のmanaged featureでは、管理対象Worker起動前にSIGINT/SIGTERMを登録し、
DAEMON_READY確認までの間も受信する。READY待機中の終了では未確認の結果を
成功と見なさず、管理受付ゲートを解放しない。
Supervisorに引き渡されるより前のmain初期化（同期REGISTER等）の中断と
部分取得リソースの回収は未統合であり、現段階ではOSの既存終了に依存する。
SIGHUPは変更しない。その他の受付停止・join・永続化は未統合なので、
Admin回収が成功してもフェーズ完了とはせず、INCOMPLETE・非ゼロ終了とする。
受信した後続シグナルによる期限延長や原因の再確定は行わない。

今回の新経路は引き続き検証専用featureに限定し、通常releaseを切り替えない。
Adminの監査キュー引き渡しは永続化を保証しない。最終的な監査・通知の保存と
実機評価はC5c5f2d以降およびC5c6で行う。

検証項目: 外部終了先行時の最終MPA拒否、MPA公開先行時の相関情報保持、
認可なしの管理終了拒否、非MPA原因の不変性、通知なしのラッチ検査、
空通知と遅延通知、キャンセル後の再待機。既存のAdmin監査引き渡しテスト、
C5c5f1の署名・最終認可テスト、C5c5f2bの起動テストも回帰対象とする。

## 13. C5c5f2d：受付停止・Producer・Netlink Sessionの順序付き終了

本工程はSupervisorに既存のWorker終了管理APIを接続する。
SHUTDOWNのMPA認可要件を変更せず、SIGINT/SIGTERM等の外部終了でも
同じプロセス内の回収境界を使用する。内部STOP、FLUSH、Epoch更新、
Kernel GuardやREADY v8の変更は行わない。

| 段階 | 完了の証拠 |
| --- | --- |
| QuiescingIngress | Admin/PAMの受付ゲートおよびRX REQ受付の閉鎖 |
| DrainingProducers | Admin、Decision、startup follow-upのjoin、RX REQ引き渡しとAudit REQ子タスク終了、PAM ingressと監視終了 |
| DrainingTransport | Producer完了証拠を得たTX受付閉鎖、TX join後のINFO受付閉鎖、RX join、明示的なSession解放 |
| DrainingAudit以降 | 次工程で接続する |

- 受付停止後も既受理のAdmin、PAM、Decision、AUDIT REQを処理し、
  TX、Audit INFO/InternalEvent、Evidence受付を閉じない。
- startup follow-upには停止を要求し、途中のpreloadを強制中断しない。
- Admin、PAM ingress、Decision、startupおよびREQ境界を並行して待機する。
  全体の単調期限はC5c5f2cで選択済みの期限を使用する。
- Audit REQはRXの引き渡し完了だけでなく、Audit側の受付閉鎖と
  既受理子タスクのjoinを必要とする。Audit親全体のjoinは要求しない。
- PAMのセッション情報・pidfdは、全認可処理とPAM ingressを回収した後に
  廃棄する。PAMの自然失効はそれまで継続する。合成LOGOUTは発行しない。
- AIの新規provider解析には初期段階で停止を要求する。Evidence受付と
  取得済み解析結果の受け渡し、およびNotificationの受付は継続する。
- TX終了後にINFO受付を閉鎖し、RXとTX双方のjoin結果を得た場合だけ
  Sessionを明示解放する。INFO受付閉鎖までのローカル処理を対象とし、
  カーネル上の全INFO生成・配送完了までは証明しない。
- READY確認前の終了では未解放の起動ゲートを実行しない。
  READY未確認・部分起動は正常起動を経た終了と同一視しない。

処理失敗と完了未確認を区別する。失敗しても全処理が終了した場合は
後続の安全な回収を進め、失敗をShutdownStateに保持する。
Producer完了を証明できない場合は成功としてTXを閉鎖しない。
期限超過時には既存Sessionの期限処理に委ね、追加の時間予算を与えない。
PAM監視の回収を開始した場合はJoinHandleを保持し、待機期限だけで
タスクを放棄しない。未joinのSessionは明示解放しない。

本工程では引き続き検証専用featureを維持する。Auditの残存lane、
ticket audit sweep、Evidence永続化、AI結果、Notification保存の
完了確認はまだSupervisorに未接続である。このためプロセス終了は
INCOMPLETE・非ゼロとする。OSによる最終リソース解放は正常終了の証拠に
ならない。実運用への導入と本番systemd方針変更は行わない。

検証対象は全Producerの完了条件、PAM監視の回収境界、Audit REQの
受付閉鎖と子タスクjoin、失敗済み処理と未完了の区別、期限超過時の
JoinHandle保持、Worker panic、共通期限、および既存Netlink/Audit
終了管理の回帰とする。実際の永続化を含む終了実機検証はC5c6で実施する。

## 14. C5c5f2e：Audit・Evidence・AI・Notification終了統合

C5c5f2dのNetlink Session解放に続いて、既存のC5c5d/eの終了APIを
Supervisorへ接続する。管理認可、Kernel Guard、READY v8には変更を加えない。
通常releaseは従来経路を維持し、managed featureのみに適用する。

| 段階 | 完了条件 |
| --- | --- |
| DrainingAudit | Audit親のjoin、REQ/INFO/InternalEvent全laneのEOF・子タスクjoin、Sweep停止・join |
| DrainingEvidence | 受付閉鎖、全レコード終端、writer・周期sync・rotation回収・final sync結果 |
| DrainingAi | Evidence writer終了後の入力EOF、Collector/Analysis回収・保存・通知結果、またはAI未設定/無効 |
| SavingNotifications | AuditとAIの終了後に受付閉鎖、送信task・集約sweeper回収、pending保存結果 |
| Finalizing | 終了原因・全処理結果の集約とOS終了方針はC5c5f2fで実装 |

- Audit INFOの相関処理が完了するまでticket audit sweepを維持する。
  Audit親joinのみ、またはlane snapshotのみで受付終了と判断しない。
- Evidenceの受付閉鎖と書込み完了を区別し、最終sync結果を保持する。
  Evidence writerの終了はAI入力EOFの境界となる。
- AIのquiesceはC5c5f2dの入口で開始済み。新しいprovider解析は要求せず、
  取得済みの結果の保存・通知を回収する。
- Notificationの保存済みpending件数、配送不確実件数を保持する。
  未配送であることだけを保存失敗とはしない。
  現行mainはNotificationを無条件に起動するため、runtimeなしは起動失敗とし、
  設定上無効なAIとは区別する。
- 上流の終端を確認できなければ後段受付を閉鎖しない。終端が確認できた
  失敗（Evidenceのfinal sync失敗、AI結果保存失敗等）では事故を記録したまま
  安全な後続回収を継続する。SweepはEvidence/通知のproducerではないため、
  全Audit laneがdrain済みなら独立したSweep異常があっても後続回収可能。
  前段階が未完了の場合、物理的な回収が可能でもShutdownStateの段階を飛ばさない。
- 同じ単調deadlineをすべての待機へ渡す。期限到達後は新規の永続化段階を
  開始しない。既存Notification内部の期限後best effortは維持するが、
  Supervisor自身の期限を延長せず、完了報告なしに保存成功を宣言しない。
- 最終永続化・通知結果は受付閉鎖済みEvidenceを再オープンせずローカル出力へ
  記録する。これはjournal側の永続化・外部通知を保証しない。

本工程は正常時にFinalizingまで到達できるが、最終終了判定とOS/service管理の
統合は未実装である。引き続き検証専用featureで、終了結果はINCOMPLETE・非ゼロ。
実運用への導入は後続工程の回帰・実機検証後とする。

追加テストでは、実際の永続化呼出順を共通の偽実装で検証する。
Audit未完了、Evidence final sync失敗、Evidence/AI/Notification待機timeout、
AI結果保存失敗、通知runtime不在、通知保存不確実、AI無効、共通期限、
前段階未完了時の段階保持を確認する。実I/Oや実kernelを使う検証は既存回帰と
C5c6の総合実機検証で行う。

## 15. C5c5f2f：最終終了判定・systemd・通常起動への統合

### 完了判定

全段階を通過して Finalizing に到達し、独立した実処理報告（Admin、
PAM ingress・監視、Decision、Netlink、Audit全lane・Sweep、Evidence、
AI、Notification）が正常であり、ShutdownStateに問題が残らず、
最初の終了原因に基づく共通単調期限内である場合のみCompleteとする。
AI無効は完了報告済みの無効状態と未確認状態を区別する。
正規認可には選択済みのimmutable MPA情報が必要であり、
外部signalから認可を合成しない。

| 原因 | 結果 | プロセス終了コード |
| --- | --- | --- |
| AuthorizedManagement（MPA完了） | Complete | 42 |
| SIGINT / SIGTERM | Complete | 0 |
| 任意の原因 | Incomplete | 1 |
| StartupFailure / UnexpectedWorkerExit | Incomplete | 1 |

過去の処理失敗は最終段階でも消去しない。実処理報告が未確認の
場合は段階を飛ばさずIncompleteとし、期限到達後の完了も成功に
しない。認可と終了結果は独立する。通知が未送信でも既存の保存
契約に従って永続化されていれば、未送信だけを終了失敗としない。

### 最終報告とプロセス終了

既存のフェーズ報告・各Worker集約報告に続き、stderr/journalへ
TEAL_SHUTDOWN_ENDを1回出力する。result、cause、mpa_authorized、
audit_id、認可時epoch、initiator_uid、approver_uid、exit_code、
prior_phase、terminal_phase、all_reports_clean、elapsed_ms、
issuesを含める。外部終了では認可情報が存在しないため "-" とする。

Evidenceの受付を再オープンしない。この最終報告は外部監視用の
best effortであり、journalの永続化、SMTP受理や配送、カーネル上で
生成された全INFOの配送完了の証明ではない。外部signalの
TEAL_SHUTDOWN_ALERTとSHUTDOWN認可・選択の証跡は引き続き保持する。
別形式の最終報告ファイルは導入せず、既存の監視経路を使用する。

mainは通常Tokio runtimeを構築し、Supervisorの結果または起動失敗を
終了コードに変換する。明示的なprocess::exitにより、未joinの
blocking処理がruntimeのDropで無期限に待たれることを避ける。
強制停止・割込み不能I/O、stderrの書込み自体が停止する状況、
Supervisor起動前の失敗やsignalについては完全な終了報告を保証しない。
処理途中で終了したことを正常完了とは扱わない。

### systemdと運用

例示unitはRestart=alwaysを維持し、SuccessExitStatus=42と
RestartPreventExitStatus=42を追加する。直接signalで終了した場合、
通常の異常終了と同様にsystemdの再起動制限の範囲で復旧対象となる。
systemctl stopやOS停止をSHUTDOWNに置換せず、既存のOS操作として
維持する。OS側の停止要求・再起動制限・特権者によるサービス設定変更
には専用終了コードによる制御を保証しない。

共通期限30秒とTimeoutStopSec=45s（15秒の余裕）を初期設定とし、
実負荷のC5c6で測定・見直す。Adminクライアント応答期限は既存の5秒。
Kernel Guard、READY v8、Epoch、認可の動作を変更しない。
計画保守と復旧のいずれも独立したネットワーク制限、信頼できる
コンソール、指定ログインコンテキストを前提とする。
TEAL-NETでの自動ネットワーク制限は未実装である。

検証専用featureによる分岐と環境変数の要求を取り除き、通常buildを
Supervisor経由に一本化する。旧feature名は過去のテスト手順との
互換性のため空のaliasとして残す。旧非管理Worker起動経路はmainから
削除する。その他の試験用featureは変更しない。
SHUTDOWNの設定は引き続き任意とし、既存management.jsonを自動変更しない。
運用ガイドとビルドガイドに正規停止、外部停止、監視、起動時確認を追記する。

### 検証計画

単体テストで正規終了の42、外部signalの0、MPA情報不一致・段階未完了・
報告不足・永続化失敗・期限到達・異常causeの1、二重完了の拒否、
全Downstream完了報告の必要性を検証する。通常buildと旧feature alias、
全workspace回帰の後、C5c6で実機・systemd・Guard・永続化・通知再取得・
再起動動作を確認する。実機検証に合格するまで本番へ導入しない。

参考: https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
