# C6a3c3c1：現行監査経路の分析・RIM最終判定イベント設計

作成日：2027-01-02
基準コミット：`55bf30a`（Kernel）、`d87d949`（teald RIM統合検証）
ブランチ：`fix/mode-transition-ticket-lifecycle`
段階：設計レビュー（実装・有効化前）

## 1. 目的と対象範囲

C6aでは管理UNIXソケットについて、ポリシー上の明示的な認可と実際に解決された
リスナーの実体同一性を二段階で検証する。現状、前段の認可監査は存在するが、
後段のKernel判定を独立して記録する仕組みがない。本工程ではこれを設計する。

対象はAF_UNIX SOCK_STREAMの次の管理対象である。

| Role | 正規パス |
|---|---|
| ADMIN | /run/teal/teald.sock |
| PAM | /run/teal/teal_pam.sock |
| NOTIFY | /run/teal/teal-notify.sock |

正規の要求名が対象である場合、および実際のリスナーが管理対象と判明した場合を
扱う。最終ゲートが実体不明として拒否する場合も記録対象に含める。
一般ソケットやファイルREAD/WRITE等のFast Pathには新しい監査処理を追加しない。

今回は文書のみ。RIM有効化定数は0のままとし、認可条件・既存ポリシー・
READY v8・INFO_STATUS v1・Linuxコアを変更しない。

## 2. 分析の基準と証拠

対象VMの報告と、各工程の保存ソースを照合した。VM上での新規実行・
リポジトリ全体の最新取得は本工程では行っていない。

| 対象 | 確認資料 |
|---|---|
| Kernel | C6a3c3bの teal_lsm.c |
| 呼出し範囲 | teal_rim_scope.h、Linux 6.8.12の af_unix.c（0001〜0003適用後） |
| Decision / Audit | C6a3b2cの worker/decision/rim.rs、worker/audit.rs |
| RX / wire | C6a3b2bの netlink.rs、netlink/rim.rs、netlink/rx.rs |
| Evidence / 統計 | C5eの evidence/lifecycle.rs、evidence/info.rs、netlink/info_status.rs、info_health.rs、report.rs、Evidence schemaの保存ソース |

基準ハッシュ（SHA-256）：

- teal_lsm.c: `270bd043bfe71a784195ea88658752ce0148640c7e5a635e0d3b6a537d3fbda5`
- teal_rim_scope.h: `c2230bfbbc4b17be22f0f8ef9b00f8bdc856a2968ef97e10f277a464e1248e23`
- af_unix.c: `97d2e71cf362a340a5a931f2cbc7a37281a57527094d64e80146d559b75466e8`

次工程で対象VMの現行版との一致を再確認する。
C6a3c3bではKernel object/full build、既存RETHUNK警告メッセージの一致を確認済み
だが、KUnit実行・有効化後の実機検証は未実施である。

## 3. 現行監査経路

### 3.1 teald側の専用認可

```text
Kernel scoped REQ
  -> Netlink RX (RIM wire validation)
  -> Decision Worker (policy / MPA)
  -> RIM_APPROVE または DENY の TX キュー投入
  -> InternalEvent::Resolved
  -> Audit Worker
  -> Evidence queue -> JSONL write -> synchronization
```

`finish_rim_message_with` は stamp、Request、RIM outcome、監査用ポリシーを取得し、
`respond_to_rim_with` の応答投入結果を含む Resolved を送る。
stamp/outcome は現状 req_line の文字列にも含まれるが、Audit Workerは
`req_line: _` として読み捨てている。通常のEvidenceにはKernel transaction_idを
格納する仕組みが存在する一方、RIM専用の完全な相関情報は構造化して保存されない。

`prepare_resolved_audit` は応答の失敗を RESPONSE_ERROR、MPA世代拒否を
MPA_EPOCH_REJECTED、policy denialの投入成功を ACCESS_DENIED、
その他の正常な認可応答を ACCESS_ALLOWED とする。
これらはポリシー判定と応答投入の記録であり、Kernelの応答受信・Proofの
arm・実体一致・消費の確認ではない。ALLOWでも後段の拒否はあり得る。

現行DENY通知は Evidence投入が成功した、非AUDITのpolicy denialを対象にする。
通知受理とEvidenceの永続化も別である。専用REQのadmission rejection等は
必ずしもこの通常の監査経路に達しない。

### 3.2 Kernel側の最終判定

```text
security_socket_connect (正規RIM対象は専用経路へ委譲)
  -> unix_stream_connect wrapper (stack-local scope)
     -> scope_begin (BPF前、sleepable)
        admission / identity capture / RIM_APPROVE / arm
        または登録済みtealdのNOTIFY専用owner arm
     -> AF_UNIXの既存処理 (BPF / peer lookup / retry 等)
     -> security_unix_stream_connect (標準LSM)
     -> scope_commit (client + listenerのstate lock保持)
        live identity / role / credentials / runtime / proof consume
     -> Linux接続処理
  -> scope_end (state lock解放済み、全return経路)
```

現行の `teal_rim_commit_peer` は BYPASS / ALLOW / DENY_UNKNOWN /
DENY_RUNTIME / DENY_ROLE / DENY_PROOF / DENY_IDENTITY を返す。
`teal_rim_scope_commit_live` はこれを errno に変換するのみで、
独立したKernel監査イベントを発行しない。
`teal_rim_scope_end` はProofを解放するが、判定情報を外部へ残さない。

特に次の場合、teald側の記録だけでは最終結果を確認できない。

- ポリシーALLOW後に実体・runtime・Proof検証が不成立。
- 実体判定で保護対象と判明したが専用Proofが存在しない。
- 登録済みtealdによる正当なNOTIFY（専用REQを発行しない）。
- 専用REQ作成・admission・応答待ち・armの段階で失敗。
- 専用認可は成立したが標準Linuxの処理で最終ゲートに到達しない。

### 3.3 C5eの既存INFOと欠落計測

現行INFOは以下の3種類である。

| INFO_EVT | イベント |
|---|---|
| 0 | TICKET_CONSUMED |
| 1 | TICKET_EXPIRED |
| 2 | EPOCH_MISMATCH |

Kernelは各種類についてeligible、sent_ok、context_alloc_failed、
no_receiver、skb_alloc_failed、encode_failed、unicast_failedを計測する。
tealdはRX、Audit、Evidenceの各段階で独立した計測を行う。
INFO_STATUSはread-only、統計はKernel起動期間・daemon登録期間の境界を尊重する。

既存INFOのticket metadata correlationは、RIMには直接適用できない。
RIMはCONNECT用の再利用可能チケットを生成しないためである。
また、INFOの受信や送信成功を認可成功・永続化成功として扱ってはならない。

## 4. 設計方針：ポリシー判定とKernel最終判定を分離

二つの記録を独立させる。名称は設計案であり後続実装で固定する。

| 記録 | 発生元 | 意味 |
|---|---|---|
| RIM_POLICY_DECISION | teald Decision Worker | ポリシー/MPA判定と応答投入結果 |
| RIM_FINAL | Kernel | RIM admission終了または最終ゲートの観測結果 |

RIM_POLICY_DECISIONには従来のrule、policy effect、MPA証跡、primary/fallback
のキュー結果等を保持する。RIM_FINALのみをKernelによる最終ゲート結果とする。
RIM_FINALのALLOWは「RIM最終ゲートを通過した」の意味に限定し、
connect syscallの成功、管理コマンドの認証成功、サービス処理の成功を意味しない。
最終ゲート不達はKernel RIM拒否にも許可にも分類しない。

既存の非RIMのACCESS_ALLOWED、ACCESS_DENIED、RESPONSE_ERROR等の意味、
既存監査・通知条件・通常の認可順序は維持する。

## 5. RIM_FINALの発生条件と結果

有効化後（TEALが機能している条件）に、次の範囲で1呼出しにつき最大1件。
正規管理要求をscope admissionで選択した場合は終了まで追跡し、
他の要求は最終ゲートで管理対象または拒否対象の不明実体と判明した時点で選択する。
非管理・一般SOCK_STREAMが正常に既存経路を通る場合は対象外。
無効化中に開始・終了する通常呼出しを新たに監査対象としない。

| stage / outcome | 意味 |
|---|---|
| ADMISSION / DENY | 前段のRIM処理で拒否・失敗し、そのエラーで終了 |
| COMMIT / ALLOW | 実際のリスナーと単回Proofを検証し消費した |
| COMMIT / DENY | 実際のリスナーについて最終ゲートが拒否した |
| COMMIT / BYPASS_AUDIT | 非遷移AUDITによる非強制、認可成功ではない |
| COMMIT / BYPASS_DISABLED | 既に選択したscopeの処理中に明示的無効化を観測 |
| END / NOT_REACHED | 選択したscopeが上記の終端判定を持たず終了 |

現行BYPASSはAUDITとdisableを同じ内部結果にしているため、監査ではその場の
runtime情報を使って区別する。判定条件や優先順位は変更しない。
選択済みscopeの結果は途中のdisableや登録変更で破棄しない。
AUDIT中の実体不明のみ（正規管理要求でも実体管理対象でもない）は新規選択しない。
ENFORCE/遷移等で最終ゲートが実際に不明実体を拒否した場合は選択する。

DENY_REASONは少なくとも下記の分類を持つ。実際に区別できる箇所で記録し、
取得できない詳細は UNKNOWN/UNSPECIFIED にする。errnoから原因を推測しない。

- 前段：ROUTE_DENIED、IDENTITY_CAPTURE_FAILED、REQUEST_BUILD_FAILED、
  REQUEST_ADMISSION_FAILED、RESPONSE_DENIED_OR_UNAVAILABLE、
  RESPONSE_INTERRUPTED、PROOF_ARM_FAILED、OWNER_ARM_FAILED。
  応答・通信・timeoutが既存内部情報で区別できる場合は別のreasonにする。
- 最終：UNKNOWN_PEER、RUNTIME_INVALID、ROLE_MISMATCH、PROOF_INVALID、
  IDENTITY_MISMATCH（現行commit enumの分類に対応）。
- ALLOW：EXPLICIT_PROOF_CONSUMED、OWNER_NOTIFY_PROOF_CONSUMED。
- BYPASS / NOT_REACHED：理由とstageを別々に保持する。

注意：不正sockaddr等でscope_begin前に終了した場合、一般経路で先に拒否され
実体判定に到達しなかった場合等はRIM_FINALでの捕捉を保証しない。
標準LSM・BPF・DAC・peer lookup等のどこで失敗したかを現在のscope_endからは
判別できない。NOT_REACHEDはそれらの特定原因を示さない。

## 6. Kernel設計

### 6.1 取得点とロック境界

- scope内に小さい固定長の監査用scalar snapshotを追加する。
  Proofの所有権・認可stateとは独立させ、監査用stateが認可を決定しない。
- 前段の終端でDENYと取得可能な原因を記録する。専用REQが実際に束縛された
  時点でimmutable request stampをコピーし、以後の失敗でも保持する。
- commit内では既存runtime snapshot、判定結果、借用中のinodeからscalar値を得る。
  owner proofか否かは消費前に取得する。pointerを記録・外部送信しない。
- commit中にNetlink送信、VFS lookup、追加のsleep、メモリ割当、
  参照解放、文字列整形、ログI/Oを行わない。
- scope_endで終端結果を確定（未到達ならNOT_REACHED）し、
  既存Proof参照の解放・scope閉鎖を必ず実施した上で、snapshotのみから
  非待機のINFO送信を1回行う。二重endでは送信・解放とも再実行しない。
- INFOの失敗でconnectの戻り値、Proof状態、既存認可判断を変更しない。

Linuxコアは既存0001〜0003のbegin/commit/endを利用する。
scope_endへsyscall戻り値を追加する必要はなく、第4のcore patchを予定しない。
scope structはwrapperのローカルであり、task/socket等の共通構造体は拡張しない。
stack使用量・ロック順序は後続実装時に評価する。

### 6.2 記録項目（論理スキーマ）

| 項目 | 意味 |
|---|---|
| event_version | RIM_FINAL payload version（初版1） |
| event_id | Kernel起動内のRIM_FINAL識別子。REQ IDとは別 |
| event_time_ns | 終端観測時のCLOCK_REALTIME。送信/書込み時刻とは別 |
| stage, outcome, reason | 上記の終端分類 |
| mode, kernel_epoch, generation | 終端観測時のruntime。未知は明示 |
| admission_mode/epoch/generation | 取得済みの場合のみ。終端値で上書きしない |
| route / proof_origin | ordinary-candidate / audit / dedicated / owner / deny 等、実際の取得範囲 |
| requested_role, peer_role | NONE/ADMIN/PAM/NOTIFY/UNKNOWNと未観測を区別 |
| candidate_dev/ino, peer_dev/ino | 取得できた実体の記録。認可は既存pointer同一性のまま |
| request stamp (optional) | trans_id, req_epoch, req_generation, req_role |
| pid/tgid, uid/euid | Kernel観測時のscalar ID（既存UID名前空間契約を確認） |
| stage_errno (optional) | RIM stageのerrno。Linux syscallの最終結果ではない |

event_idは対象イベントのみで生成し、0を無効値とする。
wrap時の衝突を許さず、計測異常として通知可能にする。連番の欠落だけでは
配送ロスを推定しない（順序逆転・別登録・並列scopeにより連続とは限らない）。
Kernel boot IDはtealdで取得済みの起動識別子を付与する。
生のポインタ、無制限のsockaddr、コマンドライン、認証秘密を保存しない。
パス表示はroleの正規名を導出し、元の入力パスとは区別する。
実行ファイルやTTYが未取得ならunknown/省略とし、後からPID検索して断定しない。

### 6.3 配送と登録境界

専用の非待機INFO送信を使用し、REQ/APPROVE/TICKET_ADDやGuardに接続しない。
送信先はscopeの選択時の有効な登録（alias等の遅い選択はcommit時）に紐付ける。
有効な受信先が存在しなかった場合や登録が変わった場合はno_receiverと計測し、
別登録へ意図的に転送しない。送信直前に既存daemon state lockでgenerationと
RX portを確認し、lock解放後にunicastする。
lock解放後の登録変更・port再利用を完全に排除できるとは主張しない。
受信側もwireのgenerationを保持し、実際の登録と一致を確認できない場合は
foreign/unverifiedとして保存ないし明示的な処理失敗に分類し、誤相関を防ぐ。
同期確認のためRXをブロックしない。確認に必要なregistration identityは
INFO_STATUSなどの既存診断経路を再利用する方針で、導入時に確定する。

## 7. Wire protocolとINFO_STATUS

新しいイベントは既存のTEAL_CMD_INFOに `INFO_EVT=3 (RIM_FINAL)` を追加する案。
TICKET_*とEPOCH_MISMATCHのwire layout/enumを変えない。
RIM専用decoderで必須・任意・組合せを型検証し、通常INFO/REQへfallbackしない。

基準版では属性89=RIM_ROLE、90=RIM_GENERATIONである。
新しい属性IDの割当は既存0〜90を保持し、以下を予約案とする。

| ID | 用途 |
|---|---|
| 91〜97 | RIM_FINAL用の7種類のINFO_STATUS u64 counter（既存順） |
| 98以降 | RIM_FINAL固有のpayload属性（次工程で固定） |

既存のTRANS_ID、REQ_EPOCH、KERNEL_EPOCH、EVENT_TIME_NS、RIM_ROLE、
RIM_GENERATION等を、既存型と意味を保持できる場合にのみ再利用する。
request stampはall-or-noneで、実際のREQ束縛がないowner等は省略する。
実体観測、要求/終端generation、routeの意味の異なる属性を多重利用しない。
不明version、重複、欠落、幅不正、予約値、矛盾する組合せはmalformed扱い。

INFO_STATUSは4種類目のcounter追加でschema v2とする。
既存の `teal_info_put_counters` は68〜88が連続している前提と
TEAL_INFO_EVT_COUNTを使うBUILD_BUG_ONを持つため、単純なループ拡張は不可。
既存3種類の配置を固定し、4種類目を別の明示的なID範囲にencodeする。
新tealdはv1/v2を厳密にdecodeし、旧Kernelのv1ではRIM統計はunavailable
（null等）とする。ゼロ件とは表示しない。旧tealdはv2を未対応と判断する。
最初のv2取得でRIMのbaselineを確立し、異なるschema間のRIM差分を作らない。
カウンタは認可能力のnegotiationとして使用しない。

導入段階はRIM inactiveのままREADY v8を保持する。
有効化前にはRIM専用認可・監査対応の明示的な互換性確認が必要。
READY v8のまま非対応daemonをENFORCE可能にする設計にはしない。
有効化工程ではREADY v9等のcapability境界を設計・検証し、旧daemonの
非対応登録で新RIMを有効化しないことを受入条件にする。
現時点でREADYの定数や登録経路は変更しない。

## 8. teald、Evidence、相関

```text
RIM_FINAL INFO -> RX INFO gate/counters -> Audit Worker
               -> Evidence queue/counters -> JSONL -> sync
RIM_POLICY_DECISION -> Decision/Audit/Evidence (既存ゲートを継承)
```

RIM_FINALはticket registryを参照せず、新しい型付きEvidenceを生成する。
RIM専用の構造化情報（rim等）を追加し、既存AuthInfoのSlowPath/FastPath/
KernelRejection契約への影響を確認する。Kernel finalを架空のticket_contextや
policy_evalに変換しない。既存JSONLを読む機能を維持し、型付きschema、
deserializer、teal-logview表示/抽出、AI/通知消費側を一緒にレビューする。
新しいログ種別に非対応の旧ツールでは表示できない可能性があるため、
運用前に対応版を揃える。

相関キー：

- RIM_POLICY_DECISIONと有効なrequest stampを持つRIM_FINAL：
  `(boot_id, req_generation, req_epoch, trans_id, req_role)`
- RIM_FINALの固有キー：`(boot_id, event_id)`
- owner proof、request未束縛、AUDIT観測等は相関対象外とし、架空REQ/Ticketを作らない。

両記録は独立して保存する。TX投入の直後にKernelが最終判定するため、
RIM_FINALがpolicy recordより先に書き込まれることも正常である。
常駐する無制限の相関map、対になるレコードを待つ処理は導入しない。
Evidenceを基にオフラインで照合し、matched、missing/未観測、
duplicate、inconsistent、not_applicable を区別する。
欠落・不一致は認可成功/失敗と同義ではない。相関不能でも原本を保存し、
最終イベントの記録を失わない。受信generationが未確認の場合は
別登録のポリシー判定に機械的に結合しない。

## 9. ログ閲覧・通知・ポリシー生成

- teal-logviewではRIM stage、outcome、reason、roles、REQとKernel epochを区別する。
  --epochの既存意味を壊さず、RIM_FINALのepochは終端runtimeを用いる。
  --deny-onlyではRIMの前段/最終の実拒否とpolicy denialを判別して表示し、
  BYPASS/NOT_REACHEDを拒否として数えない。path filterは正規role名と入力名を混同しない。
- 同じCONNECTについてpolicy decisionとKernel finalが2件存在する。
  操作件数として単純合計しない。proof-originがownerの場合も最終記録は1件。
- 自動ポリシー案生成にRIM_FINALをそのまま投入しない。実体拒否や
  owner local proofを新しいpolicy allowルールの根拠にしない。
- 既存policy DENY通知条件を維持する。RIM_FINALのDENYは独立した監査結果
  として可視化するが、本工程はSMTP通知ルールの変更を対象外とする。
  最終ゲート拒否だけのケースも将来の通知対象になり得る。実機有効化前に
  通知要否・重複抑制（同一REQのpolicy DENYとの関係）を決定する。
  ownerのALLOWやNOT_REACHEDからDENY通知を出さない。
- 通知失敗・監査キュー失敗・Kernel送信失敗は分けて記録する。

## 10. C5e統計との整合

Kernel: RIM_FINAL選択につきeligibleを1回加算し、送信の終端を既存7項目の
該当項目へ一度だけ加算する。scope内固定長snapshotで追加context allocationを
必要としない設計ならcontext_alloc_failedは構造上発生しない。
認可側のProof割当失敗はRIM_FINALのDENY理由であって監査用context不足ではない。
途中snapshotでは処理中の差があり、静止後に以下が収束する。

```text
eligible = sent_ok + context_alloc_failed + no_receiver
         + skb_alloc_failed + encode_failed + unicast_failed
```

RX、Audit、EvidenceではRIM_FINALを4番目の独立したclassとして計測する。
既存WorkerGate、送信・受信admission境界、queue backpressure、drain、
final synchronizationを再利用し、新しいworkerを作らない。
不正payloadや未対応versionはmalformedとし、正しいclassの成功数に混ぜない。
既存ticket correlation countersをRIM相関に誤用せず、onlineではnot_applicable
（適用対象なし）として扱う。オフライン照合結果は別統計である。

同一boot/daemon registration内の静止区間に失敗がなければ、
sent_ok = RX observed = RX completed = Audit evidence_queued = Evidence written
を確認できる。差分はC5eどおり未確認配送差と確定失敗を区別し、
signed residual/pendingを考慮する。書込み完了はdurability保証ではない。
INFOを送れない期間はKernel boot-lifetime counterで把握し、
daemon restartをまたいで旧RXの件数と比較しない。
対象外の通常操作には追加counter incrementを行わない。
C5eのINFO health公開経路に統合し、新しい周期問い合わせを追加しない。
RIM inactive時の新しい統計が0件であることと、旧schemaで計測不能なことを区別する。

## 11. 後続実装・受入条件

以下は本設計で提案する工程分割（番号は後続レビューで調整可）。

| 工程 | 内容 |
|---|---|
| C6a3c3c2 | Kernel snapshot、発生点、単回送信、INFO_STATUS v2、KUnit |
| C6a3c3c3 | teald decode・RX/Audit/Evidence、RIM policy stampの型付き保存 |
| C6a3c3c4 | info-health、teal-logview、相関/互換性、C5回帰、文書 |
| C6a3c3d | 有効化前の互換性・通知・導入/復旧手順確認、段階的な有効化 |
| C6a4 | 管理ソケット保護と正常運用を実機回帰検証 |

受入試験：

1. 明示ALLOWと有効MPA：最終ALLOWと相関、CONNECT ticketなし。
2. ポリシーDENY、NotManaged、AuditOnly：前段拒否と対応記録。
3. 正規のowner NOTIFY：最終ALLOWのみ、request stampなし、通知の正常動作。
4. 実体・役割・Proof・runtime不一致：前段のALLOW/最終DENYの混同を防止。
5. 終端未到達・途中のmode/epoch/daemon変更、二重end：単回記録と参照の解放。
6. AUDIT・inactive・一般ソケット：既存認可の維持、不要記録や余分なREQなし。
7. INFO送信不能、malformed、RX/Audit/Evidence失敗、backpressure、shutdown：
   適切なcounter、静止後の収束、認可結果の不変。
8. schema v1/v2、未知version、応答属性異常、旧JSONL、相関順序逆転、
   owner等の相関対象外、別boot/registration、duplicate/missingを検証。
9. C6a1のNo.7全18ケース再試験（管理対象への未認可接続18件すべて拒否を
   期待）。正規CLI/PAM/通知の正常運用とは別に判定し、アプリ認証の成功とは区別。
10. 既存C5のSTART/STOP、Guard READY、MPA、shutdown、daemon recovery、
    INFO統計、Fast Path/Slow Path、CPU・memoryを回帰確認。

Kernel object/full build、変更箇所の警告、既存RETHUNK警告の比較を記録する。
KUnitの実行は現行configでは未実施であるため、専用検証環境を用意する。
host-side mock/sanitizerのみを実機KUnitの代替合格とはしない。
Workspace回帰、warning-free Rust release、実機の証跡・統計の確認を行う。
認可有効化前には旧起動可能Kernel、正規管理経路、復旧コンソール、
互換teald/CLIとログ閲覧ツールを揃える。

## 12. 本工程の結論

現行の認可応答監査とKernel最終ゲートの観測を分離し、
C5eで確立したINFOの測定・Worker lifecycle・Evidenceに統合する。
Kernelの監査は非同期配送の観測であり、完全配送・永続化やsyscall成功を
保証しない。監査失敗は認可判断を変えない。

本書は設計提案であり、ソースへの実装、対象VMでの適用、
KUnit・実機試験、RIM有効化はまだ行っていない。
後続工程でwireの厳密な属性定義、登録互換性、Evidence schemaの拡張方法を
基準ソースに対して確定する。
