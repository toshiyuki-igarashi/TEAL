# C5e1：Kernel INFOイベントの生成・送信・受信フロー分析と欠落計測設計

- 作成日：2026-12-28
- 対象ブランチ：`fix/mode-transition-ticket-lifecycle`
- 基準コミット（対象VMの報告）：`3dbd510`
- 関連課題：Development Backlog B18（INFO欠落計測）、B04（監査相関）、B21（Kernel単体・障害注入・境界追加検証）、B22（boot間相関）
- 状態：設計案。実装・対象VMでの動作検証は後続工程で行う。

## 1. 目的

C4ではチケットのEpoch/IDに基づく監査相関、退役済みメタデータの保持、相関不能の明示を実装した。C5ではSlow Pathの監査情報と終了時の処理・永続化を改善した。しかし、受理された監査イベントの正確性と、生成されるべきイベントの欠落を把握できることは異なる。

C5eでは、Kernel INFOがどの境界で失われたかを可能な範囲で計測し、監査証跡の評価および運用上の異常検知に利用する。すべてのシステムコールを監査する機能や、INFOの配送を保証する再送プロトコルを実装することは目的としない。

### 1.1 設計原則

- 認可、MPA、Epoch、Kernel Guard、チケット消費・失効条件を変更しない。
- 監査レベルによる意図的な非記録を欠落として扱わない。
- Fast Pathに待機、追加のメモリ確保、ロック、ACK待ち、再送を追加しない。
- KernelからEvidenceまで、各段階で観測された事実と未確認状態を区別する。
- 既存の診断カウンタ、WorkerGate、Supervisorを活用する。
- 異常時の個別イベント再構築は行わず、定期的な集計により管理者に状況を示す。

## 2. 分析対象と現行フロー

対象は現在のTEAL Generic Netlink INFO（READY protocol v8）である。解析には保存済みのC5c5f2f実装ツリー、C5c6の修正差分、C5d2改訂文書および対象VMの報告を使用した。対象VMの最新コミット全体を直接取得したものではないため、C5e2開始時に現行ソースとの一致を確認する。

| INFOサブタイプ（wire値） | 意味 | 主な入口 |
|---|---|---|
| TICKET_CONSUMED (0) | 監査対象とされたチケット消費 | inode照合・abstract UNIX CONNECT照合 |
| TICKET_EXPIRED (1) | GCによる期限切れ観測 | teal_gc_worker |
| EPOCH_MISMATCH (2) | 旧EpochのAPPROVEを実際にDENYとして確定 | handle_approve_deny |

内部のチケットイベントenum値とwire値を混同しない。REQ、Netlink制御応答、Slow Path Resolved、PAM、管理操作はこのINFO集計の母集団に含めない。

```text
Kernel LSM / GC / APPROVE処理
    │ ① INFO生成対象の選定（既存の認可・監査条件）
    │ ② 監査用log / request copyの確保
    │ ③ RX port確認
    │ ④ skb確保・Netlinkエンコード
    │ ⑤ genlmsg_unicast
    ▼
Netlink RX socket
    │ ⑥ 受信・INFO識別・parse
    │ ⑦ INFO laneへの引き渡し
    ▼
Audit Worker（INFO lane）
    │ ⑧ メタデータ相関・Evidence構築
    │ ⑨ Evidence queueへの引き渡し
    ▼
Evidence Writer
    │ ⑩ JSONL書き込み
    │ ⑪ 同期・永続化結果
    ▼
監査証跡（AI・Notificationは下流の別処理）
```

## 3. Kernel INFOの生成条件

### 3.1 TICKET_CONSUMED

対象：`kernel/security/teal/teal_lsm.c` の `__check_ticket_for_inode`、`teal_check_socket_ticket_match`、`teal_commit_matched_ticket`、`teal_ticket_consumption_logged`、`teal_fill_ticket_info`。

チケットの条件照合後、消費確定時にはEpoch、READY、有効期限、残り回数等の既存条件が評価される。消費が確定した場合でも、INFOの生成は次の監査条件に限られる。

| 条件 | CONSUMED INFO |
|---|---|
| STRICT（audit_flags=2）、非ゼロID | 消費成功ごと |
| STANDARD（audit_flags=0）、非ゼロID | 残り回数が0になった場合のみ |
| SILENT（audit_flags=1） | なし |
| 予約ID 0（NotManaged） | なし（非消費） |
| 照合・消費確定に失敗 | なし |

Self-Bakingや既存のbypass等、上記のチケット消費観測を経ない許可もこのINFOの母集団外である。Named UNIXソケットの宛先指定CONNECTはSlow Pathで認可し、IP接続をabstract UNIX用キャッシュに含めないというC5b5の境界を維持する。

生成対象となった後、両入口で `kmalloc(sizeof(*log), GFP_ATOMIC)` によりlogを確保し、チケット情報を埋めて `teal_genl_send_info` を呼ぶ。現行実装では確保失敗時は通知せず、送信関数の戻り値も使用しない。認可結果や消費結果は監査用の確保・送信の成否によって変わらない。

INFOのEpochはチケットのEpoch、時刻は消費確定時の値、UIDはチケットに保存されたUIDであり、実行主体の全情報を証明するものではない。残り回数は消費時の値を保存する。INFOはカーネルの認可点における観測であり、ユーザーのシステムコールが最終的に成功したことを証明するものではない。

### 3.2 TICKET_EXPIRED

`teal_gc_worker` はチケット更新mutex下でリストを走査し、現行Epochと一致する期限切れ、未消費終了（残り回数が0でない）、非ゼロID、非SILENTのチケットについてEXPIRED用logを確保する。処理後は約60秒の遅延を設定して次回GCを予約する。

logは一時リストに保持し、mutex解放後に `teal_genl_send_info` で送信する。log確保失敗および送信失敗は現在計数されない。Epoch変更・FLUSHによる無効化や残り回数0の回収をEXPIRED欠落として扱わない。観測時刻はGCでの処理時刻であり、TTL満了の厳密な時刻ではない。

**別途注意すべき現行挙動：** EXPIRED logをリストに追加した後に `rhltable_remove` が失敗すると、チケットが残ったままlogが送信され、次回GCでも観測され得る。C5eの母集団は「選定された観測回数」とし、一意なチケットの失効件数を保証しない。この経路は既存のエラーログおよび回帰試験で確認し、削除順序・GCの仕様変更が必要なら別の修正として扱う。

### 3.3 EPOCH_MISMATCH

`handle_approve_deny` は登録済み送信元を確認し、処理待ちリクエストに対するAPPROVEのEpochが現行Epochと不一致（-ESTALE）の場合にDENYを確定する。その際、状態ロックとpending listのロック下でRX port・時刻を保存し、`kmemdup(..., GFP_ATOMIC)` でrequestを複製する。ロック解放・待機側のwake後、`teal_genl_send_epoch_mismatch` を用いてbest effortで通知する。

既に次のカウンタが存在する。

- `teal_approve_epoch_mismatch_count`：実際に確定したEpoch不一致DENY。
- `teal_epoch_mismatch_notify_dropped`：複製失敗または通知送信失敗。

両者はrate-limitedな診断ログに用いられるが、送信失敗段階の分類および統一的な取得インタフェースがない。通常のDENY、EPOCH_INVALID、NOT_READY、存在しないrequestはこのINFOの母集団外である。

## 4. Kernel送信境界の欠落

`teal_genl_send_info` と `teal_genl_send_epoch_mismatch` の各段階を区別する。

| 欠落・結果の位置 | 現行の結果 | C5e2での分類 |
|---|---|---|
| INFO用log/request複製の確保失敗 | CONSUMED/EXPIREDは無記録、MISMATCHは集約欠落 | context_alloc_failed |
| RX port不在 | -ESRCHまたは-ENOTCONN | no_receiver |
| skb確保失敗 | -ENOMEM | skb_alloc_failed |
| Netlink header/attribute構築失敗 | -EMSGSIZE | encode_failed |
| unicast失敗 | genlmsg_unicastのエラー | unicast_failed |
| unicast成功 | 送信関数成功、受信側処理は未確認 | sent_ok |

エラーコードだけから原因を分類しない。同一errnoが異なる段階で返る可能性があるため、実際の発生箇所で分類する。

CONSUMED/EXPIREDは送信時にRX portを取得し、MISMATCHは判定時に保存する。daemon再登録と並行する場合、生成時と送信時のセッションが異なり得る。イベントに含まれる元のEpochは維持するが、現行INFOを厳密な宛先セッション識別子付きイベントとはみなさない。

`teal_nl_seq` はREQ/INFOで共有され、割り当て前の欠落も存在し、並行処理による順序の変化もあり得る。sequenceの穴をINFOの欠落数とは判定しない。

## 5. tealdの受信・監査処理

| 段階 | 現行実装の主な参照先 | 現行の計測・結果 |
|---|---|---|
| Netlink受信 | netlink.rs / receive_tracked_rx、netlink/rx.rs | RxProgress、overrun、受信障害 |
| INFOデコード | netlink.rs / parse_info_msg | INFO_PARSE_FAILED（認識・受理された不正INFO） |
| INFO lane引き渡し | netlink/rx.rs / run_rx | INFO_AUDIT_QUEUE_FAILED、WorkerGate |
| INFO相関 | worker/audit.rs / handle_kernel_info・handle_ticket_info | TICKET_INFO_METADATA_MISSING |
| Audit→Evidence | worker/audit.rs、worker/audit/lifecycle.rs | INFO_PROCESS_FAILED、AuditOutcome |
| Evidence書き込み | evidence/mod.rs、evidence/lifecycle.rs、evidence/storage.rs | INFO_WRITE_FAILED、write/sync/終了結果 |
| 定期診断 | worker/audit/sweep.rs / info_health_counters | INFO_AUDIT_HEALTH（変化時に集約ログ） |

監査のEpochは受信時の現行Epochで置き換えない。チケット相関はEpochとticket IDで行い、メタデータが得られない場合にもKernel INFOの証跡を可能な範囲で保存する。`TICKET_INFO_METADATA_MISSING` は相関品質の問題であり、INFOそのものの欠落とは別である。

RXは受理済みメッセージをbackpressure下でも引き渡す管理機能を持つ。しかし受信前に消失したイベントや、終了時にsocketに残った未読メッセージまでは保証しない。受付停止後に実際に観測したメッセージと、未読メッセージを区別する。

Evidence queueへの受理、ファイルへのwrite成功、同期成功は異なる。同期失敗を無視して永続化完了と判定しない。AI分析・Notification送信は監査保存とは独立した結果を持つ。

## 6. 現行Netlink計測の限界

`get_netlink_socket_metrics` は /proc/net/netlink のGeneric Netlink（16）かつRX portに対応する行を参照し、Rmem、Dropsを取得する。現行のbuffer usageは固定の32 MiBを用いた目安であり、行が見つからない場合の0返却を「欠落なし」とはみなせない。

Dropsは同一socketのREQ/INFOを区別しない。ENOBUFSやNLMSG_OVERRUN等の観測回数も失われたINFOの個数ではない。Kernel unicast失敗と同一障害を二重に示す可能性があるため合算しない。

既存STATUS/NETLINK_STATUSの値や周期は変更せず、INFO用の絶対カウンタ・取得時刻・可用性を別に定義する。既存のrecv_rate_per_secやキュー値の未計測・暫定値を完全性の根拠にしない。

## 7. C5e2：Kernel欠落計測設計

### 7.1 カウンタ構造

サブタイプごとに以下の累積u64カウンタを持つ。計測範囲はカーネル稼働期間（初期化以降）で、Epoch変更、START、STOP、FLUSH、daemon再登録でリセットしない。

| フィールド | 加算条件 |
|---|---|
| eligible_total | 既存監査条件を満たした観測を選定し、最初の失敗し得る監査用確保に進む直前 |
| sent_ok_total | unicast成功を確認 |
| context_alloc_failed_total | logまたはrequest copyの確保失敗 |
| no_receiver_total | 送信対象RX port不在 |
| skb_alloc_failed_total | skb確保失敗 |
| encode_failed_total | Netlink header/attribute構築失敗 |
| unicast_failed_total | unicastのエラー |

一観測に対し eligible を1回、上記の終端結果のいずれかを1回加算する。途中失敗時に後段失敗も加算しない。カーネル側は当面atomic64カウンタを使用する。既存のMISMATCHカウンタは診断互換性を保持しつつ、新カウンタの同じイベントを重複して欠落合計に含めない。加算整合性は単体テストで固定する。

SILENT、ID 0、STANDARDの非終端消費、その他未選定の操作には新しい計数処理を追加しない。選定済み観測では原則2回のカウンタ加算を追加する（既存のMISMATCH診断を除く）。新規の動的確保や認可ロックを必要としない。競合による性能影響は後続計測で評価し、per-CPU化は必要と判明した場合に限り検討する。

### 7.2 保存則

処理中の観測がなく、カウンタ取得中にも更新がない検証条件では、サブタイプごとに成立する。

```text
kernel_failed = context_alloc_failed + no_receiver
              + skb_alloc_failed + encode_failed + unicast_failed

eligible = sent_ok + kernel_failed
```

稼働中のsnapshotは複数のatomic64読出しであり、全フィールドを同時に固定するものではない。途中の観測や読出し間の進行を欠落と誤認しない。計数用にFast Pathを停止・直列化しない。

### 7.3 取得インタフェース

既存の登録済みTX経路を利用するread-onlyのGeneric Netlink制御コマンド（仮称 TEAL_CMD_INFO_STATUS）を追加する案とする。番号・属性定義はC5e2で現行定義と照合して確定する。

- 既存INFOメッセージは変更しない。新しい統計schemaのversionを独立して管理する。
- READY v8、認可、Guard digest、Epoch同期の意味を変更しない。
- 登録済み管理daemonの認証（既存の `teal_nl_check_authorized_locked` 相当）を使用する。
- 3サブタイプのu64カウンタ、観測時点のEpoch/READY/RX port等を返す。必要な範囲で既存の短時間ロックを使用し、ロック中の送信や長い走査を追加しない。
- INFO laneを統計応答に流用しない。TX応答の送信元・family・sequence・属性を検証する。
- 計数リセット操作は追加しない。未対応カーネル・取得失敗は明示的に unavailable/unsupported とする。数値0を代用しない。

現時点では互換的な診断拡張とし、旧カーネルとのREADY v8接続をこの機能だけで拒否しない。必須プロトコルへの昇格が必要となった場合は別途バージョン更新を設計する。

## 8. C5e3：RX・監査受信側計測設計

既存のRX、Audit、Evidenceの失敗カウンタとWorkerGateを再利用し、足りない成功数と母集団だけを追加する。

| 境界 | 計測対象 |
|---|---|
| RX受信 | 正規送信元と確認できたINFOを、受付判定前に識別した件数（valid/malformedを区別） |
| INFO識別 | validを3サブタイプ別、識別不能なmalformedは別枠 |
| RX受付 | 受付後のhandoff成功・失敗・abandoned、受付停止後に観測した件数 |
| Audit | INFOの処理成功（Evidence受理）、既存の処理失敗、相関不能 |
| Evidence | INFOのwrite成功、既存のwrite失敗、独立した同期結果 |
| Transport | socket Drops、overrun回数、受信障害（INFO欠落数とは別） |

既存の `receive_tracked_rx` のneli受信経路について、送信元・family・truncationの判別がどこまで可能かを実装時に確認する。識別不能なフレームを正規Kernel INFOの件数に加えない。不正送信元の観測は別枠とする。

WorkerGateのfailed/abandonedと個別失敗カウンタは同一イベントを表すことがある。診断上併記しても合算しない。既存AuditOutcomeの意図的skipがあれば、失敗とは区別する。

### 8.1 カウンタ比較の境界

```text
Kernel eligible
  = Kernel sent_ok + Kernel known_failed  （静止した検証時）

Kernel sent_ok - 確認できたRX INFO
  = 受信未確認差分（運用中は欠落確定数ではない）
```

同一カーネルboot、同一daemonセッション、同一計測区間でのみ差分を比較する。識別不能・未処理・受信済み未引き渡し・GC遅延・snapshot時刻差を考慮する。既存wireには一意の全INFO連番がないため、同数でも個別の完全配送を証明できない。

厳密な差分確認は、検証環境において対象イベントの生成終了、処理中イベントの排除、RX/Audit/Evidence drain、関係カウンタの安定を確認して実施する。カウンタの安定だけをバリアの代用にしない。

Kernel統計はboot内の全セッションを含むため、daemon再登録を跨いだRXとの単純な差分を計算しない。新daemonではbaselineを取り直す。送信先の変更と重なる区間は比較不能と表示する。

## 9. C5e4：管理者への提示と運用

### 9.1 取得・表示

既存STATUSに任意の集約項目（仮称 info_health）を追加することを第一案とする。既存read-onlyの認可範囲内で、パス・チケット識別子等の情報を増やさず、CLIおよび既存JSON利用者の互換性を検証する。

- boot識別子、daemon instance識別子、RX port、snapshot Epoch。
- Kernel統計の有効性、取得時刻・経過時間、前回取得失敗（古い値はstale）。
- サブタイプ別累積値、同一baselineの区間差分。
- RX、Audit、Evidenceの集計、既知失敗と相関品質を分離した表示。
- socket Dropsやoverrunは参考情報として別表示。
- 比較不能・未対応・初回取得前は0で表現しない。

Kernel統計の低頻度取得（初期案10秒程度）はSupervisor管理下で行い、同時に複数問い合わせを発行しない。既存TX経路の管理・認可処理を遅延させないよう、短い単調時刻deadlineを設定し、混雑・受付停止時は取得を見送る。任意の診断取得の失敗のみで正常終了を失敗扱いしない。ただし既存のtransport自体の失敗検出は維持する。

終了処理との順序は、任意の統計取得をTX受付停止前に終了させる。終了直前の最終取得はbest effortであり、監査永続化完了を保証するバリアではない。新たな未管理タスクや終了依存関係を増やさない。

### 9.2 警告・通知

既存INFO_AUDIT_HEALTHを基礎とし、既知のKernel送信前・送信失敗やtealdの処理失敗が増加した場合に構造化された集約警告を出す。通常のDENY通知を流用しない。相関不能のみの増加、受信未確認差分、統計の未取得も区別する。

管理者向けNotificationを追加する場合は、集約・頻度制限付きの監査健全性異常として既存Notification基盤へ連携する（異常ごとのメール送信や通信待機は追加しない）。通知が送れないことと証跡が保存されていないことを混同しない。運用時はjournald等の独立監視も併用する。

daemonが停止している間、ユーザー空間での計測・通知はできない。再起動後のKernel countersにより既知の失敗増加を確認できる場合はあるが、失われたイベントの内容の復元は保証しない。また、カーネル再起動、信頼境界の侵害、ストレージ故障を跨ぐ完全性保証ではない。

## 10. C5e開発工程案

| 工程 | 内容 |
|---|---|
| C5e1 | 現行Kernel INFOイベントの生成・送信・受信フロー分析と欠落計測設計（本書） |
| C5e2 | Kernel INFO生成対象・送信結果の計数と統計取得 |
| C5e3 | teald RX・Audit・Evidenceの受信・引き渡し・書き込み計測 |
| C5e4 | 統計表示・監査健全性警告・運用連携 |
| C5e5 | 決定的な欠落・異常経路の検証 |
| C5e6 | 総合実機回帰検証・報告書・仕様／運用文書更新 |

B18を中心対象とする。B21のうちINFO欠落に関係するKernel単体・障害注入・境界検証を本工程で扱い、その他のB21項目とB22の永続的なboot間相関、本格的な負荷評価は別課題として残す。C5eでは計測の境界を決定し、Fast Pathへの追加負荷が許容できることを確認するための比較計測を行う。

## 11. 検証計画

| ID | 検証 | 合格基準 |
|---|---|---|
| E01 | STRICT、STANDARD、SILENT、ID 0 | 既存生成条件と一致。意図的非生成を欠落計数しない |
| E02 | inode、abstract UNIX CONNECT、GC | 選定された観測の分類・回数が一致 |
| E03 | 実際のEPOCH_MISMATCH | 既存DENY、カウンタ、元Epochを保持。通常DENYは対象外 |
| E04 | 監査用context確保失敗 | eligible +1、context_alloc_failed +1、認可結果不変 |
| E05 | RX port不在、skb、encode、unicast失敗 | 対応する結果だけ+1。後段への架空加算なし |
| E06 | 正常送信・並行送信 | 静止条件でKernel保存則が成立 |
| E07 | 受信不正、queue閉鎖、backpressure | valid/malformed、受理・引渡し失敗を区別 |
| E08 | 相関不能、Evidence write/sync障害 | 相関不能を欠落合計に入れない。write・sync区別 |
| E09 | START/STOP/FLUSH、Policy更新 | Kernel countersは累積、元EpochのINFO証跡を保持 |
| E10 | daemon再登録・旧kernel・OS再起動 | baseline識別、unsupported、比較不能を正しく表示 |
| E11 | 正常終了・SIGTERM・再起動 | C5c6の終了順序、Guard、監査、通知回復を維持 |
| E12 | 統計取得タイムアウト・TX混雑 | 認可応答に影響しない。欠測を0で表さない |
| E13 | 通常READ Fast PathとSTRICT負荷 | 既存経路と比較し、追加計測負荷を定量評価 |
| E14 | workspace / 実機回帰 | 既存認可・MPA・CONNECT・Epoch・Guard・Evidenceの回帰なし |

異常注入は検証用ビルドの限定されたテストフックまたはテスト用抽象化で実施し、本番環境で無条件に障害を発生させる仕組みを追加しない。KUnitが使用可能な場合は分類・保存則の単体検証を追加する（従来の検証VMでは未有効のため、実施状況を区別して記録する）。実機は隔離したQEMU/KVM検証環境を使用し、既存のメンテナンス・復旧手順に従う。

## 12. C5e1の結論と残課題

現行実装で最も大きい計測上の空白は、CONSUMED/EXPIREDの生成対象選定からKernel送信までである。既存の受信後診断だけではここでの欠落は認識できない。一方、EPOCH_MISMATCHの既存カウンタ、C5の各Workerの処理完了管理は有効な計測基盤である。

まず意図的な非記録と実際の失敗を厳密に分離する。Kernel送信前・送信失敗は明示的に数え、送信成功後は受信・処理・永続化を別に扱う。INFOごとのACK、再送、永続ジャーナル、全操作の追跡、TEAL-NETの新規認可機構は本工程の対象外である。

本書はソースの静的分析と設計案であり、コード変更、ビルド、故障注入、性能評価、対象VM試験は行っていない。C5e2で対象VMのソースとの照合を行い、計測の実装と単体検証に進む。

## 13. C5e5d実装・検証追補（2026-12-30）

第1〜12節は設計時点の分析・方針を保存する。実装後の正本は [C5e総合検証報告書](C5e-verification-report.md) および実装コードとする。

- TEAL_CMD_INFO_STATUS (16) / schema v1を実装。固定カウンタを使用し、READY v8を変更しない。
- 第9節のSTATUSへの追加案に代え、独立したread-only管理コマンド `teal-cli info-health` を採用した。既存guard_verify認可を使用し、Supervisorの10秒周期のキャッシュを参照する。取得状態と20秒の鮮度上限を公開する。
- 専用メール通知の新設は行わず、既存診断・サンプリング状態変化ログおよび運用上の監視を利用する。
- 実装工程はC5e3a〜c、C5e4a〜c2、C5e5a〜dに細分化し、第10節のC5e6相当の総括をC5e5dに含めた。
- 実kernel正常系・userspace異常系・backpressure・短時間負荷は検証済み。KUnit実行、実kernel障害注入、長時間実飽和、全hook/条件の網羅は未実施または追加検証。B18の計測機能は対象範囲完了とし、残件をB19/B20/B21等へ引き継ぐ。
