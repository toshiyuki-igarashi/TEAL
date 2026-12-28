# TEAL モード遷移時のチケットライフサイクル管理仕様書（C5d2追補・旧設計記録）

| 項目 | 内容 |
|---|---|
| 版数 | Draft 0.4 |
| 日付 | 2026-12-13 |
| 開発ブランチ | `fix/mode-transition-ticket-lifecycle` |
| 起点 | `790e56d`（B05.4完了コミット） |
| 関連資料 | `docs/specs.jp/TEALシステム実装構成仕様書.md` §2.2、§4.2.1、§4.10、§7.10、§11.9、`docs/specs.jp/B05.4-verification-report.md` §6 |
| 状態 | 認可のEpoch束縛・カーネルでの最終照合・不一致時DENY・運用方針は合意済み。C1の簡略化方針を反映。遷移プロトコル詳細は設計中。未実装・未検証 |
| 関連課題 | B03（epoch-bound decision barrier）、B04（ticket-consumed evidence）、B07（flush semantics）、B06（audit shutdown order） |

## 0. C5時点の現行仕様（2026-12-28）

以下の§1以降と旧版の表は2026-12-13時点の設計経緯を残したものであり、本節と [システム実装構成仕様書](../TEALシステム実装構成仕様書.md) が現行仕様として優先する。

| 項目 | 現行の契約 |
|---|---|
| START/STOP | 実変更時E+1、同一modeは検証済みno-op。管理認可、MODE_SWITCHの比較・確定、READYの閉鎖・再成立を順序付ける。 |
| READY | v8必須。旧版を混在配備しない。Guard digest/epoch/modeの照合。ACK不確定の場合は状態照会し、無条件再試行しない。 |
| REQ | 受理時REQ_EPOCH必須。未READYは0。旧REQを新Epochに読み替えない。 |
| APPROVE/DENY | APPROVEは評価Epochを保持しカーネル確定時に照合。DENYはtransaction ID。応答queue受理はsyscall完了やkernel ACKではない。 |
| 一時認可 | Draft、未決承認、未実体化承認、Ticket、Self-Bakingを旧世代から再利用しない。PAMログイン台帳は維持。 |
| FLUSH | modeを維持して世代を進める。一時認可を無効化するが、全操作停止・既存FDの取消・ネットワーク封鎖ではない。 |
| POLICY_UPDATE | AUDIT限定。ENFORCE中の任意更新は未実装・禁止維持。 |
| Ticket audit | TX公開前にメタデータを登録し、旧EpochとIDを保持。退役と回収を分け、欠落時は現存情報を残す。 |
| Slow Path audit | 評価時のルール属性、実操作、判定時刻、MPA要求・実際の承認を保存。最新ポリシーの再照合で変更しない。 |
| CONNECT | 名前付きUNIX接続先特定はSlow Path。抽象UNIXの明示的主体権限のみ限定Fast Path。 |
| SHUTDOWN | STOPとは別のMPA管理操作。AUDITで認可後Supervisorへ。外部信号と区別し、全処理完了・永続化結果を確認する。 |

実証範囲はC1〜C4の各検証報告書、C5b5、C5c4、C5c6報告書を参照。C4のINFO相関保持は有限であり、送信前の欠落・任意クラッシュの証跡保存は残課題。同一Epoch内のAPPROVE不成立とキャッシュ発行、ENFORCE中のpolicy updateは現行の境界を緩めず別途判断する。Backlog B03/B04/B18/B23を参照。

---

## 1. 目的と範囲

START（AUDIT→ENFORCE）およびSTOP（ENFORCE→AUDIT）を承認状態の境界として定義し、遷移前に成立した一時的な実行権限を遷移後に再利用させない。同時に、カーネルから遅延して到着する監査イベントの相関情報を保持する。

B05.4で確立したPAM登録、pidfd監視、管理操作の認証境界、通常／MPAチケットの発行時認証は維持する。PAMログアウトによる既発行チケットの即時失効は本課題に含めない。通常運用のモード定義、Guardの保護内容、ロール／MPAの要件も変更しない。

本書の「要求」は承認を得た後の実装目標であり、現行コードの保証ではない。特にB03に関係する判定競合については本課題に必要な境界を先に実現し、ENFORCE中の任意のポリシー置換を可能にすることとは区別する。

## 2. 現行実装と再現事実

### 2.1 再現済みの現象

2026-12-13、QEMUゲスト、Linux 6.8.12-teal-b054、Epoch 5。試験ルール `test-b054-mpa-verified`、TTL 120秒、最大使用回数100、audit_level strict。以下の時刻はUTC。

| 観測 | 記録 |
|---|---|
| 07:47:49.993 | MPA事前承認 T-000000121（TICKET_ISSUED） |
| 07:48:18 | 2回のREAD成功。2回目にTICKET_CONSUMED |
| STOP | 正規MPA承認後AUDIT。Epoch 5維持 |
| START | ENFORCE、Epoch 5維持 |
| 07:49:12 | 再承認なしでREAD成功（初回READから約54秒） |
| START ACK +19.764ms | 同じIDのunknown ticket WARN |
| 後続 | 同IDのunknown WARN再発（通知種類は未確認） |

先行試験では、STOP後にunknown ticket WARNが異なる16件のチケットで発生。14件が管理UNIXソケットCONNECT、2件がsudoers.d READ。いずれも発行記録が存在する。

### 2.2 原因

- `execute_start/stop()` は `clear_ephemeral_state_for_enforce()` を呼び、`ACTIVE_TICKETS`、Draft、pending requests/controlを削除する。`state.fast.approved` はこの共通関数では削除されない。
- `teal_nl_recv_mode_switch()` はモード値を変更するが、Epochを更新せず、チケットキャッシュを破棄しない。Rust側 `teal_update_config()` もモードフラグを更新するのみ。
- Fast PathはEpoch・期限等を照合するため、Epoch不変なら旧チケットを排除できない。
- `handle_kernel_info()` は対応する `ACTIVE_TICKETS` がない場合にWARNを出し、相関済み監査ログを生成できない。
- `teal_bake_ticket_flags()` は `teal_task_meta.privilege_state` の上位32bitにEpoch、下位32bitに権限フラグを保存する。元チケットのTTL・残回数をこの状態に保持しない。Self-Bakingの残存はコード上の懸念であり、実機再現は未実施。
- `teal_flush_all_queues_locked()` はキャッシュの物理削除と待機REQの拒否・wake upを行うが、削除失敗時にはエントリを残す経路がある。物理削除だけを失効の根拠としない。

## 3. 基本仕様案

### 3.1 モード遷移とEpoch

| 操作 | 遷移後のMode | Epoch | 備考 |
|---|---|---|---|
| START（AUDITから） | ENFORCE | E+1 | Guard READYを確認し、旧権限を無効化 |
| STOP（ENFORCEから） | AUDIT | E+1 | 現行MPAの承認が成立してから実行 |
| START（既にENFORCE） | ENFORCE | E | 認証・認可後のno-op案 |
| STOP（既にAUDIT） | AUDIT | E | 認証・認可後のno-op案。既存のMPA要件を迂回しない |
| FLUSH | 現在のMode | E+1 | 既存の意味を維持し、共通処理候補とする |
| POLICY_UPDATE | 現行制約に従う | E+1 | ENFORCE中の置換許可は本課題の対象外 |

Epoch 0は未同期状態として予約し、加算はchecked arithmeticで行う。wraparoundによる過去Epoch再利用は禁止する。Epochはポリシー内容だけでなく、認可状態の世代として扱う。旧承認要求は世代変更後に実行できない。同一モードのno-opと `is_flushed` の意味はレビューで確定する（FLUSHの代替にSTART/STOPを用いない）。

### 3.2 無効化と維持

| 状態 | 遷移成立時 |
|---|---|
| Kernel ticket（通常、MPA、silent、ticket_id=0を含む） | 旧Epochを論理失効。物理削除は既存の同期・RCU規約に従う |
| Self-Baking（SILENT_IO、NAMELESS_IPC、INHERIT） | 旧Epochを無効化。親子タスクも対象 |
| `state.fast.drafts` / `state.fast.approved` | 旧Epochの状態を消去。消去前に必要な監査記録を保持 |
| pending REQ / pending control | REQ自体は世代非依存。旧認可は拒否し、必要に応じ遷移時に未決要求をDENYで解放する。旧管理要求の再利用を防ぐ。遷移要求自体の完了証跡は保持 |
| `ACTIVE_TICKETS` 相関情報 | 権限の有効性とは分離して保持（§6） |
| Guard | 保護対象・操作・内容の連続性を維持し、新Epochと整合 |
| PAM台帳・session watch・pidfd | 維持。並行LOGOUT/Peer exitを阻害・復活させない |
| 公開鍵・ロール・ポリシー内容 | 維持 |

STOP要求がPENDINGの間はENFORCEを維持する。MPA拒否・タイムアウト・認証失敗ではEpochも承認状態も変更しない。

### 3.3 Self-Bakingの寿命

Self-BakingはTicketの派生機能であり、独立した認可機構ではない。LinuxのUIDやCapabilityの変更ではない。チケット利用時に限定されたTEALフラグをタスクへ保存する。個々のチケットの期限切れとSelf-Bakingの失効は同義ではない。

本課題ではEpoch境界における論理失効を保証する。すべての参照・付与・継承経路（fork、exec、ファイル、IPC、CONNECT等の実装該当箇所）で、現在のEpoch、READY状態、対象操作の条件を適切に検証する。INHERITが旧Epochの権限を新Epochとして再記録することを禁止する。既存のGuard・管理ソケット保護の優先順位を弱めない。

元チケットのTTLにSelf-Bakingの寿命を連動させる変更は本課題で確定しない。現行の運用要件と性能影響を別途評価する。

## 4. 遷移プロトコル（設計要求）

### 4.1 安全性の不変条件

1. 旧Epochで評価・承認された要求を、新Epochの権限として実行・発行しない。
2. 遷移の完了をCLIに返す時点で、カーネルModeとteald Mode、カーネルEpochとpolicy snapshot、Guard Epoch/digest、READYが整合する。
3. 切替中もGuardの強制保護を解除しない。ENFORCEから意図せずAUDITへ降格しない。
4. モード遷移中に新たな管理操作を並行コミットしない。正規の認可とB05.4の最終再検証を維持する。
5. 遷移中の処理中REQを無期限に待たせない。すでに承認点を通過した操作を遡及的に取り消す保証はしない。線形化点（新旧世代を区別する確定点）をコードと試験で明確化する。
6. 監査情報の欠落をWARN抑止で隠さない。Netlink dropや記録失敗を区別し、観測可能にする。

### 4.2 共通化候補と実装順序

既存 `execute_flush()` の `begin_ticket_transition()`、`reuse_guard_verified()`、`advance_epoch()`、`daemon_ready_verified()` を再利用する方針を第一候補とする。ただし、現行のticket transition gateが制御するのは主にTICKET_ADDであり、評価済みALLOW/APPROVEの世代競合まで解決したとはいえない。現行 `execute_start/stop()` の呼び出しにFLUSHを前置・後置するだけでは合格としない。

候補となる論理的な遷移手順（関数の具体的な呼び出し順序は次のソースレビューで確定する）：

1. 管理操作の直列化を取得。現在のmode/epoch/Guardを取得し、要求とMPA承認の世代・権限・peerを検証。
2. 遷移開始を記録。新規承認・発行・旧世代の認可応答を制御する境界を閉じ、送信中の応答との競合を解消する。認可の最終再検証は副作用の開始前に実行。
3. カーネル側で旧世代のFast PathとSelf-Bakingを使用不能にし、必要に応じ未決REQをDENYで解放する。Guardの保護内容を保持してE+1へ移行。旧世代の肯定応答・TICKET_ADDの遅延到着を拒否する。
4. tealdのpolicy snapshotをE+1に進め、旧承認状態を廃棄する。監査メタデータは権限を持たない履歴へ移行するか、同等の保持機構で管理する。
5. MODE_SWITCHとREADYの更新を安全な順序で成立させ、ACKおよび独立した状態確認で最終mode、epoch、Guardを検証する。START時のsilent preloadは新世代・新モードに限る。
6. 送信境界を再開し、完了の監査ログとCLI応答を返す。

### 4.3 START／STOP固有の順序制約

STARTでは、旧AUDIT時の認可・抑制情報でENFORCEを通過させない。新世代への失効とREADY・Modeの整合を確認した後に通常のENFORCE処理を再開する。AUDITイベントは既に実行された操作の観測であり、ENFORCEの判定待ちREQと区別する。旧評価結果を新EpochのTicketに変換してはならない。遷移境界をまたぐAUDITイベントからの新規キャッシュ発行の可否・識別方法は詳細設計で確定する（安全側の候補は発行抑止）。REQの発生Epochを必須属性とすることは前提としない。

STOPでは、正規MPA成立前にENFORCEを解除しない。承認成立後も旧権限の無効化と状態整合を確認する。ENFORCEのままREADYが閉じる中間状態のGuard fallbackと可用性を検証する。

現行の `send_mode_switch()` はoneshotを介してACKを待つ（送信キュー投入後に5秒の待機タイムアウト）。ただし `GuardStatus` にruntime modeがないため、ACK喪失時の独立したmode照合は現行インターフェースではできない。複数コマンドに分かれた遷移で不変条件を満たせなければ、カーネル側で遷移を原子的に扱う拡張、または独立した世代識別子を設計候補とする。カーネル変更不要とは現段階で断定しない。

### 4.4 B03との境界

既存の `TicketTransitionGuard` と送信ワーカーのEpoch検査だけでは、旧世代のAPPROVEがEpoch更新後に確定しないことを保証できない。REQは操作の事実情報であり、認可判断を評価時のEpochへ束縛する。カーネル受理時の比較と認可確定をEpoch更新と直列化する。Transaction IDの寿命、遅延送信、ACK喪失を含める。詳細は§11。

B03の部分実装が必要なら先に独立コミットとして実施し、一般のENFORCE中POLICY_UPDATEは既存の制約を維持する。

## 5. 障害時の動作

| 障害 | 要求 |
|---|---|
| 副作用前の認証拒否・Epoch上限 | 元の状態を維持してERR |
| Netlink送信／ACK失敗 | 成否不明と単純な失敗を区別。状態照会で照合し、不明なら成功を返さない |
| Kernel Epoch更新後のsnapshot更新失敗 | 旧Epochへ巻き戻して旧権限を復活させない。既存の安全な不確定状態処理・復旧経路を適用 |
| READYまたはMODE_SWITCH確認失敗 | 通常の発行再開を禁止。Guard保護とカーネル所有modeを維持して復旧へ |
| teald終了・再起動 | REGISTER時の実カーネルmode/epoch、Guard同期、PAM再登録要件を維持。旧認可を復活させない |
| 同時START/STOP/FLUSH/POLICY_UPDATE | 直列化または明確なbusy拒否 |
| INFO遅延・drop・GC失敗 | アクセス権限の有効性と区別し、監査欠落を明示。旧Epochの論理失効を維持 |

障害によって自動的にAUDITへ切り替える設計は採用しない。承認済みSTOPが既にカーネルで成立していた場合の状態不明は別扱いとし、実modeを確認して復旧する。RAII guardのdropだけで通常処理を再開してよいのは、安全な状態が確定した場合に限る。

## 6. 監査情報のライフサイクル

### 6.1 権限と相関情報の分離

カーネルチケットを無効化した時点で監査用メタデータまで消去しない。候補は `ACTIVE_TICKETS` を監査専用の索引として維持する方式、またはactive/retiredの2状態を持つ索引。どちらでも廃止済み情報をJIT Hydrationや認可に利用してはならない。全参照箇所を確認してから選定する。

相関情報には発行時Epoch、ticket ID、対象・主体識別情報、rule ID、必要な承認情報を保存する。遅延INFOは発行時のEpochと対応させ、現在のEpochで上書きしない。ticket IDの一意性の範囲（同一teald incarnation内、再起動、再登録）および現行INFOの属性を確認する。衝突を防げない場合は世代・incarnationなどの識別情報をプロトコルに追加する。

### 6.2 安全な回収

- `CONSUMED` の最終使用、`EXPIRED`、遷移による失効を区別する。最終イベントより前に生成された通知の遅延・並べ替えも考慮する。
- Epoch失効やSilentチケットではEXPIRED通知が来ない場合があるため、通知待ちだけで無期限に保持しない。
- ACKは制御操作の完了であり、独立したINFO受信・監査キューのdrainを保証しない。
- 回収方法は、受信境界／drainの確証と、上限付きメモリ保持、永続化された相関記録への参照を比較して選定する。保持期間・件数上限は実測・負荷試験前に確定しない。
- 相関情報を失った場合にも、可能な限り生のINFO（ticket ID、UID、inode/dev、種別など取得可能な属性）を記録し、相関不能と明示する。正常イベントを単に捨てない。
- 監査欠落数・退役メタデータ件数・回収数・上限超過・重複等を観測可能にする。B04と共通の回帰試験を設ける。

### 6.3 ログ種別の意味

現行の `TICKET_ISSUED` はMPA承認完了を示す場合があり、カーネルへの登録成功を単独では示さない。今回の修正で承認完了、発行キュー登録、カーネル利用、期限切れ、モード遷移による失効を区別して記録することを要求する。既存ログスキーマの変更要否・名前はB04と整合させ、未実装のイベント名を確定仕様にしない。生イベントや既存監査レコードを消さない。

## 7. 検証計画

B05.4の試験用 `90-test-b054.json`、`/opt/teal-test/b054-*.txt` を隔離VMで使用する。strictログを利用する。STOP/START間に試験ファイルを読み出さず、旧チケットTTL内で再利用の有無を検証する。時刻、mode、Epoch、Guard、アクセス結果、ticket IDを記録する。

| ID | 試験 | 合格条件 |
|---|---|---|
| MT-01 | START、STOP | 各実遷移でE+1、mode・Guard・READY一致、MPA待機中不変 |
| MT-02 | 同一modeへの再要求 | 認可を迂回せず仕様どおりno-op（案） |
| MT-03 | 旧MPAチケット（再現試験） | TTL内のSTOP→START後、再承認なしREAD拒否、旧ID消費なし。再承認後は成功 |
| MT-04 | 承認済み未実体化Draft | 旧事前承認でJIT Hydrationできない |
| MT-05 | pending Draft/control | 旧世代の承認不能。現在の遷移自体は完了記録あり |
| MT-06 | 通常チケット | Allowでも旧ID利用なし、新世代で評価・再発行。未登録の発行抑止維持 |
| MT-07 | AUDIT時キャッシュ | START後に旧AUDITキャッシュを利用せず、新規認可が必要 |
| MT-08 | Self-Baking | 旧SILENT_IO/NAMELESS_IPC/INHERITを持つ生存タスクおよび子で失効を確認。元の対象フラグが本当に付与済みであることを事前確認 |
| MT-09 | In-flight REQ/APPROVE/TICKET_ADD | 旧認可の適用・発行なし。不一致は明示的DENY、再評価なし。未決REQは解放される。遅延REQを現在のsnapshotで初回評価すること自体は禁止しない |
| MT-10 | 遅延INFO | CONSUMED/EXPIREDが遷移後到着しても旧Epochで相関でき、欠落しない |
| MT-11 | メタデータ回収 | silent、欠落、重複、順序逆転、保持上限、GC失敗で無制限に増えない。欠落は明示 |
| MT-12 | 障害注入 | 各境界のACK不明、snapshot失敗、READY失敗、teald再起動で成功誤報なし、旧権限復活なし |
| MT-13 | 同時管理要求 | START/STOP/FLUSH/POLICY_UPDATEの直列化、deadlockなし |
| MT-14 | PAM回帰 | 既存登録・pidfd維持、並行LOGOUT/Peer exitで失効、管理認証維持 |
| MT-15 | Guard／通常運用 | digest一致、管理ソケットと選定した保護対象の実効制御、復旧手段維持 |
| MT-16 | 回帰・性能 | workspace全体および該当ignored試験、遷移時間とCPU、監査量、Fast Path性能を測定 |

MT-03では最初のJIT Hydration時のTTL起点と再アクセス時間を確認する。期限切れによる拒否は合格根拠にしない。unknown ticket WARNが消えただけでは合格としない。MT-08は専用の安全な試験リソースを用意し、他の許可経路で結果を誤認しないようにする。

## 8. 開発工程

| 工程 | 作業 | 完了条件 |
|---|---|---|
| A | 現行ソース調査 | 最新のMode/Guard/REQ/INFO/権限参照経路、lock order、IDの寿命を確定 |
| B | 遷移設計確定 | §4の順序・確定点、no-op、障害時契約、B03との切り分けをレビュー |
| C | 権限の失効と監査相関の実装 | 旧世代の利用防止と相関保持を独立した変更として実装・単体試験 |
| D | START/STOP統合 | ACK確認、PAM維持、エラー処理、必要ならカーネル変更 |
| E | 回帰・障害注入・実機試験 | §7合格、未検証項目と性能を記録 |
| F | ドキュメント・完了処理 | 仕様書本体の§2.2等を実測に合わせて改訂し、報告書更新、試験ポリシー撤去、コミット |

現時点は工程Aの8ファイル調査完了、工程Bの方式選択・詳細設計段階。B05.4の確定コミットを変更せず、本ブランチ上で作業する。B04/B03/B07の全体完了を本件だけで宣言しない。運用向けリリース判定は別途行う。

## 9. 確認資料と未確定事項

- 原記録: `貼り付けたテキスト（1）(20261213-074310).txt`、`貼り付けたテキスト（1）(20261213-075239).txt`。後者の端末A/C/D/E、`execute_flush`、`execute_start`、GC、Self-Bakingの抜粋。
- B05.4報告書 §6および実装構成仕様書 §2.2の既知問題を出発点とした。
- 8ファイルのソースを調査した（§10）。全workspaceのビルド・実行は未実施。全参照箇所、共有Cヘッダ、bundle snapshot、監査schema・永続化、`is_flushed`、監査保持上限の最終確認が必要。
- Epochを両方向の遷移で更新すること、旧approvedも廃棄すること、同一modeをno-opとすることは新仕様の提案。ユーザーの設計レビュー前に実装上の決定とはしない。
- 最新のVM状態は新ブランチのGitログからは確認できない。コード変更前に正規の管理経路でAUDITへの復帰、Guard整合、復旧手段を確認する。


## 10. 工程A：ソース調査結果（Draft 0.2追補）

### 10.1 調査対象

`mode-transition-source.tar.gz`（SHA256: `a5d0c482dc0ce55ac86332a21c029ce22757836da26cfecec7586ca1ae029d2c`）。`790e56d` から開始したブランチのソースとして提供された8ファイル、合計16,010行を調査。以下の行番号はこのアーカイブに対応する。Gitオブジェクトとの同一性、他ファイルの全参照、動的動作は未確認。コード変更なし。

### 10.2 ソースにより確認した事項

| ID | 箇所 | 確認結果・設計への反映 |
|---|---|---|
| A-01 | admin.rs:2701–2778,3020–3080 | START/STOPはMODE_SWITCH後にACTIVE_TICKETS等を消去、Epoch不変、fast.approvedは維持。FLUSHはREUSE→advance_epoch→状態消去→READY。 |
| A-02 | netlink.rs:394–448,514–555,1401–1425,1808–1828; types.rs:88–173 | REQ/Request/APPROVEに発生時Epochなし。TICKET_ADDのみ送信時の遷移・Epochチェックあり。 |
| A-03 | decision.rs:118–134; audit.rs:240–290,442–463 | 評価開始時snapshotを取得。REQ発生時の世代は通知されないが、それ自体は不具合ではない。AUDIT NotManagedのticket生成は別途snapshotを再取得するため、評価と異なるEpochを付け得る。 |
| A-04 | teal_lsm.c:1231–1268,1290–1310,2549–2587,2916以降 | READY検査と待機リスト登録の間に競合窓。APPROVEはIDと未決状態のみ照合。待機登録と認可確定を遷移境界と整合させる必要がある。REQ自体の世代束縛は必須ではない。 |
| A-05 | decision.rs:298–367 | approved検索はrule_idのみで、payloadにcurrent_epochを付け直す。旧approvedを消すだけでなく、取り出し時に承認世代と要求世代を照合。主体・対象の束縛条件は別途確認する。 |
| A-06 | netlink.rs:538–551,1298付近,297–312; teal_lsm.c:2143以降 | MODE_SWITCHはACKを待つ。GUARD_STATUSにruntime modeがない。REGISTERで取得するmodeのキャッシュは独立した現在値の照会ではない。 |
| A-07 | teal_lsm.c:2759–2904,1727以降 | REUSEは既存Guard内容を複製し、新Epochを公開、READY=0、待機REQ拒否とキャッシュ消去。READY閉鎖中の通常ENFORCE fallbackはUNPROTECTEDを許可する。意図的な遷移での保護要件と障害時fallbackを混同しない。 |
| A-08 | teal_lsm.c:928–1050,3115以降,3483–3564,3755以降,4057以降 | 通常チケットはREADYとEpoch照合。Self-Baking参照・継承はEpoch照合があるがREADY照合なし。管理UNIXソケットはbaked権限・CONNECTチケットのバイパス対象外。 |
| A-09 | types.rs:38–47; audit.rs:465–535 | ACTIVE_TICKETSは少なくとも調査範囲では監査相関用。INFOにEpochなし、IDはtealdプロセス内連番。再起動・遅延通知の相関にはIDの世代識別が必要。 |
| A-10 | audit.rs:32–65,538以降; decision.rs:76–103,518–595 | INFOを個別spawnするため処理順の逆転が可能。最終消費で先に削除され得る。Resolvedログは現在のrule snapshotと世代が異なるとERR。送信後に失敗した場合の判定ログも実結果と区別が必要。通常チケットは送信キュー登録後に相関情報をinsertするため先行INFOとの競合があり得る。 |

なお、A-03〜A-10に記載した競合や障害の全てを実機で再現したわけではない。A-01の旧チケット再利用と相関欠落のみ、既存の統合試験で実証済み。

### 10.3 方式選択の提案

既存FLUSHの共通化は有用だが、単純な `FLUSH → MODE_SWITCH` またはその逆は採用しない。以下を設計上の第一候補とする。

- REQは操作の事実情報として扱い、発生時Epochへの束縛を必須としない。待機中の有効なREQを現在のsnapshotで初回評価することは可能とする。
- 評価は単一のsnapshotで行い、APPROVE、Ticket、MPA承認に評価・承認時のEpochを保持する。APPROVE受理時にはカーネルの現在Epoch、未決Transaction ID等を確認し、世代不一致はDENYで確定する。自動再評価・再実行は行わない。
- mode/epochの確定点を共有する。第一候補は認証済みMODE_SWITCHに期待旧mode/epoch、新epoch、Guard digest等の検証を組み込み、カーネルの既存Guard REUSE機構を使って一つの遷移としてコミットする方式。通信ABIの変更、旧クライアントの扱い、lock order、READY、カーネルRustのmode参照は詳細設計で決定する。既存の連続コマンドで同等の不変条件を証明できる場合は比較対象とする。
- 遷移開始前の準備失敗では変更しない。不可逆なコミット後は旧Epochに戻さない。ACK不明はカーネル実状態と突合する。GUARD_STATUSに既存の `TEAL_ATTR_RUNTIME_MODE` を追加する案を評価する。
- kernelとsnapshotが不一致の間は認可を成立させない。意図的遷移中のENFORCE要求に通常のUNPROTECTED fallbackを無条件に適用しない。不一致はDENYとし、デッドロック・可用性・既存の障害時方針との整合を確認する。既に確定した操作を遡及的に取り消す保証はしない。
- Self-BakingはEpochの論理失効を基本とし、READY/遷移時の参照・付与・継承を確認。Fast PathでのPAM照会は再導入しない。
- ACTIVE_TICKETSは承認台帳 `state.fast.approved` と独立。調査対象外の全参照を確認後、監査専用の相関索引に整理することを第一候補とする。退役状態を別mapにするか同一mapにするかは未決。INFOの世代属性、登録順序、終端イベントの並べ替え、永続化/回収を設計する。単にclearを消して無制限保持しない。

### 10.4 実装の分割案

| 順序 | 内容 | 最低限の検証 |
|---|---|---|
| C1 | 評価EpochをAPPROVEで非同期送信、カーネル側で照合・確定。評価snapshotとNotManaged生成の整合、pending競合・拒否監査 | 現在snapshotでの遅延REQ初回評価、旧APPROVE拒否、REQ登録とepoch更新の競合、欠損属性、従来モード・MPA回帰 |
| C2 | Ticket・MPA Draftの世代チェック | 旧approved拒否、旧承認の新Epochへの再ラベル防止 |
| C3 | mode/epoch/Guard/READY遷移境界の実装、START/STOP統合 | MT-01〜09、MT-12〜15。Self-Baking参照・継承、MPA承認前の状態維持 |
| C4 | 監査用Ticket相関情報の登録/保持/回収 | 遅延/逆順INFO、drop、silent、再起動、ログ欠落の可視化 |
| C5 | 全体回帰、遷移時間と性能測定、文書更新 | MT-10〜16を含む全試験。B03/B04の全範囲とは区別 |

追加試験: AUDIT NotManagedが旧評価を新Epochで発行しない、MPA approvedを新Epochで再ラベルしない、INFO終端先行でも消費情報を失わない、Slow Path監査が遅延しても評価時の情報を保持する、MODE_SWITCH ACK喪失でmodeを独立照合できること。必要なABI・テストの影響を明確化してからC1に進む。

### 10.5 次の入力と未確定事項

このアーカイブには `src/teald/src/bundle.rs`、`main.rs`、`common.rs`、`ticket.rs`、`evidence/`、関連policy-engine、全テスト、共有ヘッダが含まれていない（ファイル構成名はリポジトリで確認）。全参照とテストの影響を追うため、HEADのtracked sourceを `git archive` で取得するよう依頼し、後続の `teal-mode-transition-full-source.tar.gz` を受領済み。全体の追加解析・ビルドは本改訂では行っていない。未追跡の秘密鍵・稼働中の監査ログ・実運用設定は不要。

本書の遷移方式は設計段階であり、カーネルを含むコードの変更、ビルド、実機検証、Git操作は未実施。0.1・0.2・0.3を保存する。Epoch不一致時DENYは合意済み。原子的MODE_SWITCHの実装方法、INFOの保持上限、同一mode no-op、is_flushedの詳細はレビュー後に決める。


## 11. 認可のEpoch整合性（Draft 0.4・合意事項）

### 11.1 意味と判定基準

REQはLSMが捕捉した操作の事実情報であり、それ自体は認可ではない。EpochはTEALが与える認可の世代である。PolicyResult、APPROVE、MPA承認、TicketおよびTicketから派生するSelf-Bakingを世代管理する。監査情報はEpoch失効の対象ではない。

Kernel Epochは認可を最終的に受理する際の基準である。teald Epochは現在公開されているポリシーsnapshotの世代、Decision Epochは個別の評価に実際に用いたsnapshotの世代である。非同期通信および並行処理により一時的に不一致が生じ得る。最新Epochで旧評価結果を付け直すことは禁止する。

### 11.2 不一致時の制御

- tealdは評価snapshotのEpochを変更せずAPPROVEに付与する。APPROVE返信直前の追加Epoch照合、カーネル現在Epochの問い合わせ、APPROVE単位の同期ACK待機は要求しない。現行の非同期送信を維持する。既存のMPA認可の再検証、TICKET_ADDの遷移gate・Epoch検査、管理操作のACKは維持する。
- APPROVEには評価時のEpochを含め、カーネル側で現在Epochと照合する。照合、未決REQ確認、認可確定はEpoch更新と競合しないよう同期する。欠損・無効Epochは許可しない。
- 不一致のAPPROVEを黙って破棄してタイムアウト時の許可経路に委ねない。対象REQが未決なら明示的にDENYで確定し、待機者を解放する。既に終了したREQに副作用を加えない。
- 旧認可に基づくTicket・Self-Bakingの有効化は禁止する。同一の評価Epochを保持したAPPROVEとTicketは、カーネル側でそれぞれ現在Epochと照合する。旧Epochへの巻戻しは禁止する。Epoch不一致によるAPPROVE拒否と旧Ticket登録拒否をこの機構で保証する。個別APPROVEが同一Epoch内の別の理由で不成立となった場合のキャッシュ発行仕様は別途検討する。送信キュー投入をカーネルでの認可確定と同一視しない。
- TEALは不一致となった認可の自動再評価・操作の自動再実行を行わない。まだ評価していない有効なREQを現在のsnapshotで初回評価することはこれと区別する。
- AUDITイベントは既に行われた操作の観測であり、認可失効によって実行結果を遡及的にDENYへ変更しない。

### 11.3 監査と運用

Epoch不一致による拒否はポリシー自体のDENYと区別する。理由（例: EPOCH_MISMATCH）、評価時Epoch、確認した現在Epochとその取得元、Transaction ID、時刻、主体・対象・操作、関連管理操作（相関できる場合）を記録する。評価結果と実際の拒否結果を区別し、カーネルの受理結果を確認できない場合に実際の結果を断定しない。ログ種別・wire形式・通知分類は詳細設計で確定する。

正規の世代変更に伴う拒否は、それだけで攻撃またはポリシー異常とはみなさない。対応は運用者・アプリケーションに委ねる。管理操作のない時間帯で不一致が継続する場合は同期障害等を調査する。

業務上重要な処理の実行中は計画的なポリシー切替・FLUSH・START/STOPを避ける。必要な切替は業務影響を評価し、保守時間帯・業務の停止点等で実施する。緊急の封じ込めや防御強化を遅らせる要求ではない。拒否された処理を再実行する場合は、切替完了とGuard/Mode/Epochの整合、最新ポリシー上の許可、先行処理の副作用や再実行の安全性を確認する。安易なAUDIT切替や拒否回避のためのポリシー緩和は行わない。

運用マニュアル追記案: `epoch-transition-operations.md`。本節は将来実装の要求であり、現行ビルドに既に具備されると主張しない。


### 11.4 C1の簡略化方針（2026-12-13）

詳細設計は `C1-approve-epoch-design-v0.2.md` を参照する。旧詳細設計Draft 0.1の返信前teald Epoch照合とAPPROVE単位の同期ACK待機を必須とする案は採用しない。管理操作のACKと既存の発行制御は変更しない。認可確定とEpoch更新の直列化、およびカーネル起源の拒否監査は維持する。C1では既存FLUSHを使用し、START/STOPの遷移プロトコル自体はC3で検討する。実装・試験は未実施。
