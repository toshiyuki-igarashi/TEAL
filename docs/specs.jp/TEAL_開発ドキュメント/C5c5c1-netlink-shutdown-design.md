# C5c5c1: Netlink終了処理の現状分析・設計と運用前提

作成・改訂日: 2026-12-24 (JST)

対象: TEAL / Kernel-MPA、Linux 6.8.12、READY protocol v8

基準: fix/mode-transition-ticket-lifecycle / 20e8860 (C5c5b4完了時点)

状態: 設計方針合意済み。実装・実機検証は後続工程で実施する。

## 1. 目的と決定事項

C5c5aで定義した終了状態管理をNetlinkと接続する。正常終了は通常運用ではなく、承認されたメンテナンス環境で行う特別な管理操作と定義する。
終了中にも通常運用時と同じ認可機能を維持するための新しいカーネル状態・通信プロトコルは追加しない。
初版で提案したカーネルQuiesce、QUIESCE_BEGIN、REQ_END、QUIESCE_FINISH、INFO_END、READY v9は本工程では採用しない。READY v8を維持する。
C5c5aのQuiescingIngress等の名称はユーザー空間の終了フェーズを指し、新しいカーネル状態を意味しない。

合意した方針:
- メンテナンス前に外部通信を制限し、業務サービスと不要なセッションを停止する。必要な管理経路を確保する。
- 管理者とMPAによってSTOPを実行し、AUDITへの遷移完了を確認してから正規の終了を行う。内部で暗黙にSTOPを実行しない。
- SHUTDOWNを独立した管理操作として追加し、管理者権限とMPAで保護する。通常のSTOP承認を無条件にSHUTDOWNへ転用しない。
- 既存のEpoch、ログインコンテキスト、MPA、Guard、Ticket、Self-Bakingの認可仕様を維持する。
- 受信受付境界までにtealdが受け付けた処理、必要な送信、および監査証跡の保存を管理し、未処理・失敗を正常完了としない。
- v8ではカーネル生成済み全イベントの終端や個別のACKなし応答の認可コミットを証明できない。終了報告の保証範囲を明示する。
- 新しいFast Path同期機構を追加せず、通常運用の動作・性能を維持する。
- 運用マニュアルの整備とマニュアルに沿った実機検証をC5c6の完了条件とする。

本工程は静的レビュー。C5b5以降に作成した作業用ソースにC5c5b4までのパッチを適用したローカルコピーを対象としている。
ユーザーVMの最新コミットは提供されたgitログで確認済みだが、VM上の全ファイルとのバイト単位照合や今回の実機試験は行っていない。
C5c5b4のベースライン実績は589 passed / 0 failed / 27 ignored。

## 2. 現行ソースの主要参照箇所

行番号はレビュー時点の目安。関数名を基準に参照する。

| ファイル | 関数・箇所 | 意味 |
|---|---|---|
| src/teald/src/main.rs | run_workers (130行付近) | Worker起動、READY、シグナルselect、終了 |
| 同上 | main (527行付近) | 通知・Evidenceの終了処理 |
| src/teald/src/netlink.rs | init_socket (1071行付近) | RX/TXの登録、独立したソケットとWorker作成 |
| 同上 | RX thread::spawn (1291行付近) | REQ/INFO parse、blocking_send |
| 同上 | NlWriter (618行付近) | TX queue、ticket publicationとEpochゲート |
| 同上 | netlink_send_worker_loop (1659行付近) | コマンドの逐次送信、ACK待機 |
| 同上 | wait_netlink_command_ack / wait_guard_status | ACK・STATUSの受信、タイムアウト |
| 同上 | compile_guard_manifest (3444行付近) | need_approvalルールからGuardを生成 |
| src/teald/src/worker/decision.rs | DecisionWorkerLifecycle::run | 上流チャネルの終端までDecision処理 |
| src/teald/src/worker/audit.rs | audit_worker_loop / handle_audit_req | AUDIT REQとINFO・内部イベント、REQからTicket送信 |
| kernel/security/teal/teal_lsm.c | teal_req_enqueue / teal_req_wait_and_detach | REQ受付、待機、タイムアウト |
| 同上 | handle_approve_deny / handle_ticket_add | 応答コミット、キャッシュ登録 |
| 同上 | teal_nl_notifier / teal_daemon_disconnect_workfn | ソケット切断、セッション失効、後処理 |
| 同上 | teal_guard_failure_decision | Guard fallback |
| 同上 | teal_genl_send_req / teal_genl_send_info / teal_genl_send_epoch_mismatch | カーネルからの通知 |
| 同上 | teal_commit_matched_ticket / teal_baked_allows / GC | Fast Path確定・Self-Baking・期限切れINFO |

## 3. 現状分析

### 3.1 tealdの起動・終了

init_socketはRXソケットをカーネルport 0へ接続し、RX REGISTER、TX REGISTERを行う。
RXは専用OSスレッド、TXはTokioタスク。両者のJoinHandleは呼び出し側に返されない。
run_workersはシグナル、監査スイープ、Workerのtry_joinのいずれかでselectを抜ける。
残されたJoinHandleのdropはタスクのjoinやキャンセルを意味しない。
そのまま通知保存とEvidence終了に移るため、上流Workerがなおイベントを生成し得る。
本番のmain.rsはC5c5b1〜b4の終了管理部品へ未接続である。

### 3.2 RXの課題

RXスレッドはrecvとparseを繰り返し、次のチャネルに同期的に引き渡す。

| 種類 | 引渡し先 | 容量 |
|---|---|---:|
| ENFORCE REQ | Decision queue | 1024 |
| AUDIT REQ | Audit queue | 1024 (INFOと共有) |
| INFO | Audit queue | 同上 |

blocking_sendが満杯のチャネルで停止すると、後続INFOも受信できない。
REQの引渡し失敗は現在戻り値を捨てている。INFOは既存の失敗カウンタを更新する。
recvの待機・チャネル満杯・エラー繰返しのいずれにも終了用の明示的な起床経路がない。
RXのsocket dropを受付停止に利用すると、カーネルのTX認可も失効するため不可。
neli内部に複数メッセージが残っている可能性も考慮し、fdの単発pollや現在のキュー長だけを完了証明にしない。

### 3.3 TXの課題

TX queueの容量は10240。NlWriterのcloneは同じSenderを持つ。
Decision、Admin、Audit REQ、初期起動時のSILENT_IO preload等が生産者である。
単にDecision/Adminをjoinしても、Audit REQや起動時タスクが残ればTXを閉じられない。

送信種類と現行保証:

| 種類 | 現行の結果 |
|---|---|
| APPROVE / DENY | queue登録、TXのsocket.send。成功ACK要求なし |
| TICKET_ADD | queue登録、準備、送信結果を監査メタデータに反映。成功ACK要求なし |
| MODE_SWITCH / POLICY_UPDATE系 / GUARD_BEGIN/ADD/ABORT / DAEMON_READY | ACK付きコマンド、一部はSTATUSによる確認 |
| GUARD_STATUS | seqと送信元を確認した応答。ENOBUFS時は読み取り専用再試行 |

C5c3で記録するResolvedResponseのQueuedは、TX queueへの登録成功であり、カーネル認可確定ではない。
APPROVEが古いEpochならカーネルでDENYされ得る。既にタイムアウトした要求への返信も元の要求を復活させない。
TX send成功、ACK成功、実際の認可コミット、syscallの最終成功、監査ファイル保存は区別する。
TICKET_ADDのSent/Observed等の状態や、失敗時の保守的な送信結果の扱いを維持する。

TXはTokioタスク内で同期I/Oを実行する。SO_RCVTIMEO (1秒) は個々の受信待ちの制限であり、
seq不一致、EINTR、複数回のrecvを含むコマンド全体の上限ではない。呼び出し側の5秒oneshot timeoutも
TX側の同期I/Oや送信済みコマンドを停止するものではない。
TXの送信時間制限、絶対期限、異常終了時のキュー残数、join管理を改善する必要がある。
wait_netlink_command_ackはseq中心の生recvであり、GUARD_STATUSが行うrecvmsg送信元検証と異なる。
既存ACK経路の送信元・seq検証と絶対期限をC5c5c3で確認する。新しい終了専用ACKやmarkerは追加しない。

### 3.4 カーネルREQの確定と切断

- ENFORCE REQはteal_ctl_listへ登録し、最大3秒待機する。APPROVE/DENYのコミットとdetachは同じctl_lockで直列化される。
- AUDIT REQはsend後に待機せず、ポリシー判断結果によって当該syscallを拒否しない（遷移拒否など既存の別条件を除く）。
- 送信失敗、ENFORCE待機タイムアウト、未READYにはGuard fallback経路が存在する。
- RXまたはTXのportidにNETLINK_URELEASEが到着すると、両portid、owner、READY、current_epochが即座に失効する。
- runtime_mode、last_epoch、確定済みGuardは保持される。Fast PathとSelf-BakingはREADY/Epoch条件によって失効する。
- 後続workqueueがstaged Guardを破棄し、未決定待機REQに-EACCESを書いて起床させ、Ticket cacheを削除する。
- 実際にcommit済みの判断はこのflushで上書きしない。再REGISTERは既存の再起動手順で新Epochを確立する。

したがって、RX、TXのどちらかを先に切断すると、残りの認可応答・管理コマンドをカーネルに受理させられない。

### 3.5 Guardの保証範囲

compile_guard_manifestはneed_approvalのルールを対象に保守的なGuardを生成する。
teal_guard_failure_decisionはPROTECTED/UNKNOWNを拒否、UNPROTECTEDを許可する。
Epoch変更やmode transitionとの競合は別途拒否する。

これは現行の障害時運用であり、通常ポリシーの全allow/denyと同じではない。
例えば、Guardに含まれない通常のDENYルール対象について、Guard fallbackは通常ENFORCEと異なる判断をし得る。
したがってENFORCEのままREQ受付を停止する方式を正規の正常終了として採用しない。
正常終了後のデーモン不在期間は、現行のGuard fallback契約が適用される。通常ポリシーを全面的に維持するには別設計が必要である。

### 3.6 INFO生成・送信

INFOにはTICKET_CONSUMED、TICKET_EXPIRED、EPOCH_MISMATCHがある。
Ticket使用の認可commitとINFO送信は別であり、commit後に通知が遅延し得る。
GCはロック内で期限切れ観測を作成し、ロック解除後に送信する。
EPOCH_MISMATCHもDENY確定後に別途通知する。
現行のINFO送信はbest effortで、割当失敗やunicast失敗は通知欠落になり得る。
現在のnl_seqは生成順の補助情報であり、複数CPUの送信順、欠落なし、最終イベントを保証するものではない。
ID 0、SILENT_IO、監査レベルによって設計上通知を生成しないアクセスは損失件数に含めない。

## 4. 運用前提と正規のSHUTDOWN

### 4.1 計画的なメンテナンス

正常終了はTEAL自身の更新、カーネル更新、計画的なOS停止・再起動などを想定する。
日常のポリシー変更やTicket無効化のためにtealdを終了しない。

| 順序 | 運用 |
|---|---|
| 1 | 管理者とsecurity_officerがメンテナンスの内容、対象、時間、連絡方法を確認する |
| 2 | 外部通信を必要最小限に制限する。管理用通信・承認経路と復旧用コンソールを確保する |
| 3 | 業務サービス・不要なユーザーセッションを停止し、処理負荷を下げる |
| 4 | 正規のSTOP要求とMPA承認を行う |
| 5 | status、guard-verifyでAUDIT、Epoch同期、Guard READY、digest一致を確認。保留管理要求・キュー等の状態も確認する |
| 6 | 正規のSHUTDOWN要求を発行し、別途MPA承認を行う |
| 7 | 終了処理と監査・通知保存結果を確認してから更新やOS停止へ進む |
| 8 | 再起動・再REGISTER、Guard同期、ログイン・ポリシー確認、必要に応じ監査ログの世代分離を行う |
| 9 | 所定の検証後、STARTとENFORCEの確認を行い、業務サービスとネットワークを復旧する |

ネットワーク制限は運用上の前提であり、現行TEALがそれを自動検証・実施するとは仮定しない。制限だけで攻撃がなくなるわけではない。
キュー長ゼロはその時点の観測であり、カーネルからのイベント生成終了を示さない。
メンテナンス中も必要な認可・監査機構や管理者の本人確認を迂回しない。緊急時には事前に定めた隔離・復旧手順を優先し、通常の承認済み終了と区別する。

### 4.2 SHUTDOWN管理操作 (C5c5f1)

- 管理者による要求と、設定された独立した承認者によるMPAを必須とする。
- AUDITを正規の実行条件とする。要求作成時から承認・実行までのEpoch整合性、役割、ログインコンテキスト、承認の有効期限を既存の機構で検証し、実行時にも条件を再確認する。
- 承認完了後の終了受付とSTART等の状態遷移を直列化し、終了中にENFORCEへ変更されないようにする。承認前の新規管理操作停止は行わない。
- SHUTDOWN自体が暗黙のSTOP、FLUSH、Epoch変更、Guard変更を起こさない。
- 要求、承認、受理、終了結果の監査を保持し、承認済みの受理応答と終了そのものの完了を区別する。管理接続への応答とAdmin Workerのdrainが循環待ちにならないようにする。
- CLI名（shutdown）、管理schema、MPA要求識別子、既存CLIとの整合はC5c5f1で確定する。現時点では実装済みコマンドではない。
- 正常終了要求のMPA保護だけでは外部からの強制終了を防げるとは限らない。SIGINT/SIGTERM、systemd/OS停止経路、tealdを対象とする既存カーネル側保護の適用範囲をC5c5f1で確認する。
  未承認シグナルを正常終了の承認として扱わない。避けられない異常終了・強制終了と復旧を正規の終了と区別する。
  強制終了そのものの追加防御が必要と判明した場合は別途課題化する。通常終了プロトコル拡張とは分け、組み込み済みと仮定しない。
- 正規の終了をENFORCE中に要求した場合、新規SHUTDOWNは拒否する方針とする。拒否理由と操作の監査を残す。

将来、STOPとSHUTDOWNを一つのメンテナンス承認へ統合する場合は、承認対象・権限範囲を明示した別の設計とする。本工程での実装は対象外。

## 5. 保証範囲と終了境界

| 段階 | 確認する内容 |
|---|---|
| socket received | tealdがメッセージを受信した |
| parsed | 属性を検証して処理対象を得た |
| queue admitted | 対応するWorkerへ引き渡した |
| worker processed | Worker固有の処理と必要なhandoffが完了した |
| TX dispatched | 必要な応答の送信試行が完了した |
| kernel confirmed | ACKまたは適切なカーネル証拠で結果を確認した（確認可能な種類のみ） |
| evidence persisted | Evidence側の書き込み・最終同期が完了した |

RXの受付停止境界を種別ごとに明示し、境界前に受信・受付済みとなったメッセージを追跡する。
受信と受付停止が競合しても、処理対象か境界後の未受付かが曖昧にならないようにする。
ユーザー空間の受信処理とキューの状態だけでは、カーネルで生成された全REQ/INFO、未読のソケットデータまたは遅延送信の不存在を証明できない。
受付境界以降は監査の連続性を保証しない。既知のparse失敗、queue失敗、受信drop、書き込み失敗、未完了を隠さない。
正常終了の結果は定義したローカル受付範囲内での完了を意味し、全カーネルイベントの無欠落を意味しない。
通常DENYは処理失敗ではない。監査レベル、SILENT_IO、ID 0等による意図的抑止は異常な欠落と区別する。
C4のmetadata_missing、C5cの元Epoch・実操作・時刻・応答結果の保存を維持する。
ログの保存完了をカーネル認可成功やsyscall成功と混同しない。

## 6. RX/TX Workerの設計

### C5c5c2: RX

- OSスレッドの所有者、JoinHandle、受付停止と起床制御、種別別の受付・引渡し・失敗レポートを導入する。
- REQ受付停止とINFO受付停止を別々に扱う。AUDIT REQとINFOの共有チャネルとAudit Workerの終了連携をC5c5dで整理する。
- 受信待機と満杯queueの引渡し待ちを有限時間で起床・終了できる構造にする。受信済みデータやneli内部に残るメッセージも境界の扱いを明確にする。
- eventfd/poll等または期限付きI/Oから、既存実装と性能に合う最小の方法を選択する。別スレッドからraw fdを直接closeしない。
- RXスレッドの停止とソケット解放のタイミングを分離し、残存TXが必要な間はカーネル登録を維持する。
- 既知のparseエラー、queue閉鎖、ENOBUFS、恒久受信エラーを記録する。EINTR/EAGAINと区別し無制限のbusy loopを避ける。
- 単体テストで受付停止、残存受信、backpressure、起床、失敗、joinを確認する。本番の接続・認可動作は統合工程まで変更しない。

### C5c5c3: TX

- TXの所有者、JoinHandle、受付停止、予約済みpermit、送信中、終了結果を管理する。
- NlWriter cloneからの新規受付とqueue閉鎖を一貫させる。生Sender公開を必要に応じ制限する。
- 既存の必須応答と任意キャッシュ発行を区別する。通常運用中のキャッシュ挙動を変更せず、終了時のみ任意発行の抑止を行う方針とする。
- 既に受付済みの任意Ticketを送らない場合はNotSent等の既存の監査状態を正しく更新する。必須応答は黙って破棄しない。
- 送信試行、ACK/STATUS、未送信、不確定結果、oneshot待機の終了を管理し、ACKなしコマンドをカーネル認可確認済みとは扱わない。
- 共通単調時計の絶対期限をsend、ACK待機、中断再試行に適用する。状態変更コマンドをACK喪失時に盲目的に再送しない。
- 同期I/Oタスクの停止とfutureのdropを混同しない。既存のTGID認証、socket認証、Epochゲート、Ticket metadata publication、wire expiry、ID 0を維持する。
- 終了制御専用の新規カーネルコマンドは不要。通常queueの閉鎖・drainとソケット解放を分ける。

## 7. 終了順序とWorker間依存関係 (C5c5c4以降)

C5c5f2で接続する予定の順序。実際には受信・送信・監査を並行して進める。

1. 正規のSHUTDOWN承認・実行条件を確認し、共通終了期限を確立する。
2. Admin新規受付を停止し、承認済みSHUTDOWNへの応答を含む残存管理処理、起動preload等の生産者を完了させる。RX/TXと監査は維持する。
3. RXのREQ受付を閉じる。受信・受付済みREQを引き渡してDecisionおよびAudit REQ側の生産を終了へ向かわせる。INFOの受付は続ける。
4. Decision、Admin、Audit REQの処理と必要なTX・内部監査へのhandoffを完了させる。既存の古いEpochの扱いを変更しない。
5. 認可がセッション情報を参照しなくなった後、PAM受付およびセッション監視を終了する。PAMの正確な受付・監視順序はC5c5f2で確定する。
6. 全TX生産者が停止してからTX受付を閉じ、予約済みpermit・送信中・queue内の処理を完了する。RXソケットを維持し、INFOを引き続き処理する。
7. TXの処理が終わった後、ローカルのINFO受付を閉じる。受付済みINFOの引渡しを完了し、RX/TXをjoinして両ソケットを解放する。
   INFO終端のカーネル保証はない。有限の終了期限を超える待機は行わない。
8. AuditのINFO/Resolved/Admin等の受付済みイベントをdrainし、子タスクをjoinする。
9. Evidence、AI、通知の依存関係に従い、必要な保存と終了を完了する。
10. 最終結果と保証範囲、失敗・未完了を記録する。

Audit REQとINFO・内部監査イベントの全体終了を一つのチャネル終端だけで判定すると、TXとAudit間で循環待ちになる。C5c5dで必要最小限の責務分離を実装する。
PAM監視を早く停止し過ぎて既存の認可処理が必要とするログインコンテキストを失わないようにする。
C5c5aで定義した共通終了フェーズを使用する。既存文書のSIGINT/SIGTERM正常終了の記述などと相違する部分は本書の合意方針を優先し、C5c5fで関連文書を整合させる。

期限超過、途中断線、Worker異常、書き込み失敗はIncomplete等の適切な結果で記録する。
実際の切断では既存カーネルの断線処理・Guard fallbackに従う。全監査保存や通常ENFORCE維持を主張しない。
再起動後は既存REGISTER/Guard/READY同期を通す。

## 8. 合意済みの開発工程

| 工程 | 開発内容 | 完了条件 |
|---|---|---|
| C5c5c1 | 現行Netlink終了処理の分析・設計、運用前提の明確化 | 本書の設計方針合意 |
| C5c5c2 | Netlink RX Workerの終了管理 | 受付・引渡し・起床・joinの単体試験 |
| C5c5c3 | Netlink TX Workerの終了管理 | 受付・予約・送信・ACK・失敗・期限の単体試験 |
| C5c5c4 | RX/TX終了順序・既存Netlinkセッション管理 | ローカル受付境界・セッション維持の確認 |
| C5c5c5 | Netlink終了処理の総合回帰検証 | RX/TX連携、異常系、既存機能回帰 |
| C5c5d | Audit Workerの終了管理 | Audit REQとINFO/内部イベントの依存整理、子タスクjoin |
| C5c5e | Evidence・AI・Notificationの終了管理 | 必要な保存・失敗記録 |
| C5c5f1 | SHUTDOWN管理操作・MPA認可の実装 | 権限・MPA・Epoch・モード確認、外部終了経路の保護範囲確認 |
| C5c5f2 | 全体終了シーケンスへの統合 | 共通期限、終了報告、既存Worker連携、関連設計書・マニュアルの改訂 |
| C5c6 | 終了処理・監査証跡の総合実機検証 | 実機回帰、運用マニュアルに沿った終了・復旧確認 |

C5c5c2/3では本番経路を切り替えず、既存v8の挙動を維持する。
C5c5c4は既存セッションの管理に限定し、終了専用プロトコルを追加しない。

## 9. 検証計画

- RXのidle待機、満杯queue、受付停止競合、受信失敗、queue閉鎖、複数メッセージ、JoinHandleの回収。
- TX sender cloneと予約permitの競合、必須応答の完了、任意cache抑止、遅延ACK、絶対期限、送信不確定。
- RX受付停止後もセッションを維持し、残存TX送信と受付済みINFOを処理する。途中切断と未完了が成功扱いされないこと。
- SHUTDOWNの管理者権限・MPA、未承認・古い承認・異なるUID/ログインコンテキスト、ENFORCE中の拒否、後続START等との競合。
- 承認済み正常終了と未承認外部シグナル、Worker異常、強制終了の区別。現行保護範囲および残る制約を報告する。
- MPA承認済みSTOP、Guard/Epochと旧Ticket/Self-Baking無効化、再REGISTER、次Epochの整合。
- 遅延Resolved/INFO、既存監査レベル、SILENT_IO、ID 0、通知・Evidence保存、通常リリースとテストhookの分離。
- 全ワークスペース回帰および通常稼働時の性能影響を確認する。
- 運用マニュアルを使った計画的なメンテナンス開始から終了、再起動、ENFORCE復帰までの通し検証。

## 10. 運用マニュアル整備 (必須の成果物)

設計書は開発者向けであり、これだけでは実運用の手順書にはならない。
既存docs/operational-guide-poc.md、docs/build-teal-system.md、および日本語の運用・管理関連文書を確認し、適切な文書へ実際の実装仕様に即して反映する。
必要に応じ専用のメンテナンス・終了・復旧マニュアルを新設する。既存の記述と矛盾する手順を残さない。

| 整備項目 | 必須内容 |
|---|---|
| 運用区分 | 通常運用、計画保守、緊急対応、強制終了・障害の区別 |
| 事前準備 | 管理者・承認者、ネットワーク隔離、管理経路確保、サービス停止、セッション整理、バックアップ |
| 正規停止手順 | STOP/MPA、AUDIT・Guard・Epochの確認、SHUTDOWN/MPA、終了結果の見方 |
| システム管理 | systemdからの停止・再起動、設定された終了期限、自動再起動方針、未承認経路の扱い |
| 監査証跡 | 受付境界、保存成否、既知の欠落、ローテーション・世代分離・保存・確認方法 |
| 異常時 | 承認不可、通信途絶、タイムアウト、未完了、復旧コンソール、事故時の記録と隔離維持 |
| 再開 | 再REGISTER、Guard/digest/Epoch確認、セッション再登録、AUDIT確認、START/ENFORCE確認、ネットワークとサービス復旧 |
| 適用限界 | v8のカーネルイベント終端保証なし、現行のGuard保護範囲、強制終了防御の確認済み範囲 |

C5c5f1/f2でCLI・systemd・終了結果に関する文書を実装に合わせて作成する。C5c6でマニュアルから作業を再現できることを実機で確認し、問題があれば手順と実装を修正する。
使用可能なコマンド、権限、承認対象、成功条件、失敗時に作業を継続してよいかを明記する。
未実装のSHUTDOWNコマンドを現行運用手順として掲載しない。
基本操作の確認を含め、運用担当者が設計書やソースを読み解かなければ終了できない構成にしない。
マニュアル整備は将来の任意作業ではなくC5c6の終了判定に含める。

## 11. 未確定事項と今回の完了範囲

- SHUTDOWNの具体的な管理schema・コマンド、外部シグナル・OS停止経路に対する既存保護の確認はC5c5f1で行う。
- 全体期限およびsystemd停止期限、終了応答と監査保存の順序はC5c5f2で決定する。既存の3秒REQ待機や5秒管理応答を全体期限に流用しない。
- RX起床・TX I/Oの実装手段は各工程で現行ソースを確認し、最小限の変更を選択する。
- 関連するC5c5a設計書・開発バックログ・運用ガイドとの整合は統合工程とマニュアル整備に含める。

C5c5c1は設計方針の合意までを完了範囲とする。本改訂ではコード変更、ビルド、再インストール、再起動、実機検証は行っていない。
次工程はC5c5c2: Netlink RX Workerの終了管理である。
