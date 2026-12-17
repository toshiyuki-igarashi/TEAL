# TEAL C4a 監査相関情報のライフサイクル解析・設計

- 作成日: 2026-12-17
- 基準: `2216b2ac835e5b19cdde7beb21f9b744b757d329`（C3の検証報告書コミット）
- 入力: ユーザー提供の `TEAL-C3-source.tar.gz`（git archiveヘッダーのcommit IDを確認、SHA256: e32db4f8344620da09cb005637163fa174deb9c59e3070b788f5c89bf391d89d）
- 関連: C1/C2/C3実装・検証報告書、B05.4実装構成仕様書 7.3〜7.6、B04
- 状態: C4a設計方針確定。C4bパッチ適用・Rust単体/回帰試験完了。カーネルビルド、KUnit、実機統合試験は未確認。C4c以降は未実装。

### 改訂履歴

| 版 | 日付 | 内容 |
|---|---|---|
| 初版 | 2026-12-17 | C3完了時点の静的解析と設計案 |
| 改訂1 | 2026-12-17 | Boot ID不採用、OS再起動時のログ分離、SILENT_IOの目的と通常Ticketの具体的パス、監査用メタデータ分離を明文化。C4bの実装・Rust試験結果を追記 |

## 1. 目的・非目的

C3で確立したモード切替時の認可世代境界を維持しながら、Fast Pathのカーネル認可確定事実（INFO）を、元のポリシー評価・MPA承認の証跡へ正しく結合する。認可データの無効化と監査用の読み取り専用メタデータ保持を分離する。旧世代INFOを現時点のポリシーで再評価したり、旧承認やTicketを復活させたりしない。

監査メタデータは認可権限ではない。期限・回数・Epoch・READY・PAM検査、APPROVEを先に出すC2の契約、C3のTICKET_ADD遷移gateは弱めない。ログ障害で可用性を変えない。既存のsilent / standard / strict監査レベルに起因する意図的なイベント省略は維持する。欠落・異常を隠すためにWARNを消すだけの変更を行わない。

INFOが表すのはLSMのアクセス認可確定・Ticket消費または期限切れであり、後続syscall全体の成功やデータ転送完了ではない。C4は全イベントの永続配信、耐クラッシュ完全性、全システムコールの追跡を保証する工程ではない。SILENT_IOに対する個別ファイル・利用者・PIDの追跡や通知増加は非目的とする。OS再起動時の監査ログローテーションは運用管理の別工程とし、C4ではBoot IDを導入しない。

## 2. C3完了時点の処理フロー（実ソース照合）

以下は基準コミットの実装を分析した記録であり、C4b適用後の現状を表すものではない。

| 処理 | ファイル・識別子 | 現状 |
|---|---|---|
| 採番 | src/teald/src/types.rs:38, `TICKET_SEQ` | daemonプロセス内AtomicU64、初期値1。プロセス再起動で再採番 |
| 台帳 | types.rs:47,713, `ACTIVE_TICKETS`, `ApprovedTicket` | DashMap&lt;String, ApprovedTicket&gt;。epoch、uid、rule、発行元情報、TTL、回数等を保持。キーはticket_idのみ |
| 通常ALLOW / Lazy Binding | worker/decision.rs:580–670, `reply_to_kernel` | APPROVEが先、キャッシュ要求をキューへ投入し、成功後にpublish |
| AUDIT | worker/audit.rs:180–240, `handle_audit_req` | REQ epoch照合、評価、TICKET_ADD投入後にpublish |
| 個別REQ MPA | worker/admin.rs:2144–2174, `queue_prepared_entry_cache` | 元REQ・元Epochを検証し、キュー投入後にpublish |
| 予約ID0 / preload | worker/audit.rs, worker/decision.rs, ticket.rs:217–320 | NotManaged・silent directory preloadはID0。通常相関情報なし。ID0はCONSUMED/EXPIRED通知対象外 |
| 投入 | netlink.rs:655–722, `with_current_ticket_epoch`, `send_ticket_add`, `publish_active_ticket` | 現Epochと遷移gateをロック下で確認。ただしキュー投入とmetadata登録は別処理 |
| 送信 | netlink.rs:1702–1758, `build_ticket_add` (2166–2302) | TX workerで再度gate/Epoch確認。パケット構築、送信。Requestのみ、同期ACKなし。送信前に破棄する場合あり |
| カーネル登録 | kernel/security/teal/teal_lsm.c:3059,1439, `teal_nl_recv_ticket_add`, `handle_ticket_add` | READY/Epoch検査後rhltable登録。登録エラー・拒否はあり得る |
| 消費 | teal_lsm.c:3684,3806,4509, `teal_commit_matched_ticket` | C3状態ロックで認可確定。通知はロック解除後、RCU下で実行（ファイル系・CONNECT系） |
| 期限切れ | teal_lsm.c:3890, `teal_gc_worker` | 60秒周期で掃除。旧Epoch、期限切れ、消費済みを削除。同一Epoch期限切れ未消費残存のみ非silent・非ID0ならEXPIRED。旧世代削除に終端INFOは保証されない |
| INFO送信 | teal_lsm.c:629,3571, `teal_log_entry`, `teal_genl_send_info` | ID、UID、uses_left、org/obj/new_objのdev/ino。Epoch・実PID/action・イベント時刻は伝送されない |
| INFO受信 | netlink.rs:550,1429–1485, `TicketInfo`, `parse_ticket_info` | IDのみ必須。その他の未指定値はdefault 0になり得る。EPOCH_MISMATCHは別型で厳密parse済み |
| INFO処理 | worker/audit.rs:36–75,500–581, `audit_worker_loop`, `handle_ticket_info` | DRAINではREQ/INFOとも破棄。通常はINFOごとにspawnし、IDで相関。EXPIRED / uses_left=0で即remove。不明IDはstderr WARNのみ |
| 相関ログ | evidence/mod.rs:225–302, `enqueue_fast_path` | timestamp=Utc::now()、epoch=ticket.epoch、発行メタデータのpath/hash、pid=0/action=-、policy_rule=cached |
| Epoch切替 | worker/admin.rs:2874,3137,3172,3197, `invalidate_ephemeral_approvals_locked` | START/STOP、POLICY_UPDATE、FLUSHでpending・approved・ACTIVE_TICKETSを全消去。ID登録・PAM状態などは維持 |
| Draft拒否 | worker/admin.rs:2424 | ACTIVE_TICKETS.remove(id)。Draft状態と監査台帳削除の分離を再検討 |
| ログ解析 | src/teal-logview/src/main.rs:78,105,1256, `TicketIndex`, `resolve_target_path` | IDのみで親ログを検索。EXPIREDで削除。消費ログ自身のobject.pathより親ログのpathを優先 |

C2/C3の「キュー投入成功」はカーネル登録成功と同義ではない。現実にカーネル登録拒否が発生したことを本解析で再現したわけではない。

## 3. C3完了時点からの課題と優先順位

### C4-01: INFOに世代識別がない（高）

C3完了時点のTicketInfoにはEpochが存在しない。例えばdaemon再起動でID1が再使用された場合、遅延INFOのIDだけでは新EpochのID1と旧EpochのID1を判別できない。単にACTIVE_TICKETSの保持時間を延ばしても誤相関を解決できない。同一OS稼働期間ではEpochとTicket IDの組み合わせを相関キーとする。teald単独の再起動はカーネルが割り当てる新Epochで区別する。OS再起動はログローテーションによって稼働期間を分離する運用境界であり、Boot IDは追加しない。

### C4-02: 投入・登録順序競合（高）

`send_ticket_add().await` → `publish_active_ticket()` の間にTX・カーネル登録・消費・INFO処理が完了し得る。metadataが後で登録された場合、早着INFOを失う。逆にTX側で破棄、構築/送信失敗、カーネル拒否となれば、metadataだけが残る場合がある。またpublishのboolを呼出元が使用しないケースがある。C2のAPPROVE先行を維持しつつ、相関情報の先行登録と送信キュー投入を一つの世代保護された操作にする。

### C4-03: Epoch切替後と終端後の遅延INFO（高）

カーネル認可確定からINFO送信までの間、ネットリンク受信後spawnの実行順などで逆転が成立する。最後の消費(uses_left=0)やEXPIREDが他のCONSUMEDより先に処理される場合、現在は先に相関情報を削除するため後着INFOが失われる。C2/C3で観測したunknown ticketの全件がこの競合によるとは断定しない。遷移時の一括clearも同種の相関消失を起こす。

### C4-04: 発行時の具体的パス・監査メタデータの不整合（高）

通常Ticketはprefix/glob等のポリシー条件をREQで評価し、具体的な対象のdev/inoに束縛して発行する。ルール上のパス指定と、発行に使用したREQの具体的パスを混同してはならない。現行の `ApprovedTicket::from_result_with_req` はルールのパスを優先し得るため、監査メタデータにはREQの具体的な対象パス・RENAME先パスを保存する。logviewも実ログ自身が保持する具体的情報を無条件に親ログで置き換えない。

CONSUMEDのUID・dev/ino等は従来Ticketが保持する情報であり、実行時に改めて取得した情報とは限らない。発行時のパスやhashは後続のrename、hardlink、実行時改変などを追跡・再検証したものではない。policy_ruleはcached固定、時刻はteald処理時刻である（C3時点）。前者の情報源の明示と後者のイベント時刻取得を改善する。

SILENT_IOはクリティカルではない大量アクセスの監査ログを抑制する仕組みであり、包括Ticket配下の個別パスや利用者を特定する必要はない。包括範囲や認可条件そのものは変更しない。通常Ticketに対しても実PID・実action等の新規Netlink送信はC4の必須要件としない。

### C4-05: 回収・欠落・異常記録（中〜高）

通常台帳には期限時刻・終了状態・独立sweeper/容量上限がない。EXPIRED/CONSUMED通知なし、silent、旧世代、TX拒否、INFO遺失等でentryを残し得る。kernel INFOのメモリ確保失敗、nla_putエラー、genlmsg_unicastエラーの扱いが弱い。DRAINはINFOも廃棄。EvidenceManagerのchannel投入失敗とディスク書込成功を区別する必要あり。意図的監査省略と通知失敗を混同しない。

## 4. 推奨する設計

### 4.1 相関キー・wire形式（先行実装）

daemon内および単一ホスト・同一OS稼働期間のlogview: `(ticket_epoch, ticket_id)`。C4bのカーネルwireはu32/u64、tealdとlogview内部の実装は `(u32, String)` とし、既存のT-形式を維持する。通常IDは非ゼロで同一世代内に再使用しない。ID0は特殊経路のまま。ID解析失敗を0へ置き換える既存fallbackは別途拒否へ変更する候補とする。

teald単独の再起動ではカーネルのEpochが進む。OS再起動ではカーネル・tealdの状態が初期化されるため、監査ログをローテーションして稼働期間を分離する。再起動時のローテーションは別の運用管理工程で実装・検証する。ローテーション前や複数稼働期間が混在した既存ログについてEpochとIDだけで一意の相関を保証しない。異なるOS稼働期間・ホストのログを無条件に一つの相関台帳へ結合しない。

INFO(CONSUMED/EXPIRED)に既存TLV `TEAL_ATTR_EPOCH` をticket_epochとして、`TEAL_ATTR_EVENT_TIME_NS` をイベント実時刻として使用する。CONSUMEDはC3認可確定時にcaptured immutableなepoch/time、EXPIREDはGCの期限切れ検出時刻（実際のTTL経過時刻と区別）。送信時点の現Epochで上書きしない。両wire必須属性の欠落・重複・不正長・ゼロepochをreject。既存のEPOCH_MISMATCHとREQの意味を変更しない。カーネル/teald共通でREADYプロトコルv7を使用する。新tealdはv7を要求するためカーネルとセットで更新する。一定の情報量を追加するがパス・引数・環境変数を全件Netlinkへ送信しない。

監査対象の通常Ticketについては、発行時REQの具体的パス・プログラム等を監査用メタデータに保持し、カーネルINFOに含まれるEpoch・Ticket ID・時刻・回数等と相関する。発行時情報は実行時に再取得した情報と断定しない。INFOはアクセス認可確定・Ticket消費またはGC期限切れ検出を表す。SILENT_IO、ID0、standardの意図的な通知省略を維持し、新たな時刻取得も既存の通知対象に限定する。追加の実UID・PID・action、子ファイルのパス等の収集をC4には含めない。

### 4.2 先行相関・キュー投入の原子化

現行の `ACTIVE_TICKETS` は主としてINFOを監査ログへ変換する情報を保持する。C4cでは認可用 `ApprovedTicket` と監査専用メタデータを別型・別APIに分離する（`TicketCorrelationStore` は候補名）。認可用署名・承認状態等は監査ログ生成に不要ならコピーしない。ただし保持・回収に必要な時刻や状態は監査側にも持たせてよい。

通常Ticketのメタデータはマッチしたルールのprefix/glob表現ではなく、発行時REQの具体的な対象パスを保存する。RENAMEの移動先、発行時プログラム・hash、Rule ID等も監査の必要性に応じて保持する。Lazy Bindingは承認Draftの条件ではなく実際のTicket発行時のREQに結び付ける。SILENT_IOの包括対象は従来どおりとし、配下の個別ファイルの記録は要求しない。

公開操作では、PAM/Rule/Epoch検査と送信キューのpermit予約を先に行い、C3の `with_current_ticket_epoch` 下でpayloadとmetadataの整合、重複キー不在、容量を確認して相関entryを先に登録し、予約済みpermitでTICKET_ADDを投入する。awaitをpublication lock下に置かない。取消可能な段階でfailureとなれば新規entryを残さない。ID0など相関不要経路を分離する。

APPROVEの先行投入は維持する。相関できない通常Ticketについては新規キャッシュをskipし、認可APPROVEを変更しない。発行側・TX側の状態を一貫させ、既知の未送信失敗だけをnot_sentとする。送信成功のみをInstalledと呼ばない。受信した正当なCONSUMED/EXPIRED（または明示的に追跡したACK）をカーネル側存在確認の根拠とする。カーネル登録の非同期ACK追跡は検討するが、通常Fast Path生成のたびに同期ACKを待つ設計は採用しない。既存の管理コマンドACKとの衝突を防ぐ必要がある。ACK未確認を不成立と断定しない。

MPAのLazy Binding前の承認証跡（現行TICKET_ISSUED）を実際のKernel Ticket登録とは区別する。親ログがCONSUMEDより後にファイルへ書かれても、イベント相関情報が正しく残るようにし、logviewの親ログ処理も対応する。

### 4.3 状態・保持・回収

| 状態（監査専用） | 意味 |
|---|---|
| Queued | 相関情報とTICKET_ADDキュー投入が成立、カーネル登録未確認 |
| SentUnconfirmed | TX送信成功、カーネル登録未確認 |
| Observed | カーネルINFOまたは相関済み肯定ACKで存在確認 |
| Retired | Epoch変更、期限到来または終端観測。遅延INFO用の履歴、認可には使用不可 |
| NotSent | TX側で明確な破棄・構築失敗等を確認。既知の未送信 |
| Rejected | 明示的なカーネル否定応答を追跡できた場合だけ |
| Evicted | 保持期間・容量により回収（永久状態ではなくカウンタ/証跡） |

旧世代の状態遷移は単調：Queued/SentUnconfirmed/Observed→Retiredとし、旧INFOによりActiveへ戻さない。Retired状態にも実INFOを追記できる。最終回数0/EXPIREDは即消去ではなく終端履歴化。EXPIREDとCONSUMEDの逆転、親ログの後着、INFO重複を許容する。重複識別は同じ世代・ID・subtypeと消費回数snapshot（有限通常Ticketで一意に減算されるもの）を候補とする。必要ならカーネル発行イベントIDを導入。異なる内容で同キーが届いた場合は不整合として扱う。strict以外の意図的通知省略、GC/遷移削除の無通知ではgapを機械的に欠落と断定しない。

期限は発行metadataのTTLだけでなく、実送信payloadに含めた有効期限と整合させる（TX構築時に絶対期限が決まるため）。壁時計変更と単調時計で測る保持期間を区別。現在世代の有効Ticketを単なる固定保持時間で回収しない。確定した終端・Epoch切替・期限到来後は有限graceを設定する。初期案120秒（GC周期60秒の2倍、無限に遅延したINFOの完全相関は保証しない）。未確認・不成立entryの状態別TTLと容量制限を持つ。初期容量値は既存環境の負荷測定で決定し、固定値をここで確定しない。保持期限の更新で永久残存させない。容量超過時は退役済み履歴の期限切れを優先し、現世代entryの無制限増加を抑制（新規相関必須キャッシュをskip、正当な認可は維持）。退避時は必ずカウンタ・理由・記録を残す。

プロセス内相関はdaemon再起動で失われる。起動時DRAINではREQの既存抑止を維持しつつ、INFOを通常REQと区別して事実記録または明示的drop計数する。過去のOS稼働期間・daemonの完全なメモリ相関復元はC4の必達要件ではない。永続親ログとの後処理はlogviewで可能な範囲、あるいは後工程として判断する。

### 4.4 証跡とlogview

- 未知・期限切れ相関を単なるstderr WARNで消さず、受信したwire上の事実（epoch、ID、実時刻、回数・実体ID等）とcorrelation statusを監査記録する。存在しないpath・rule・UIDを推測補完しない。INFO欠落で実操作そのものを再構成することはできない。
- Fast Pathのhashは発行時由来と実行時検証済みを区別する。現行コードは発行時hashをコピーしているため実行時改変検証済みとはいえない。
- logviewでは単一ホスト・同一OS稼働期間内でEpoch/IDにより親ログを結合し、実行ログが保持する具体的なパスや事実を無条件に上書きしない。親ログが欠落してもログ自身の具体的パスが有効であれば利用する。過去の1.5ログとの互換性を維持し、必要な場合に限りoptional fieldまたはversion付きスキーマを採用する。曖昧な結合では無関係な親を選ばない。旧ログにない情報は復元できない。
- 欠落INFOの可視化: kernelの確保/pack/send失敗、teald parse/queue/永続化失敗、相関なし・重複・追放・DRAIN破棄の理由別カウンタを設ける。全配送保証とは区別。
- タイムスタンプは認可確定/GC観測時刻とteald受信/永続化時刻を区別する。logviewのsince/epoch等の意味を明示。保存順を時刻順・実行順と仮定しない。
- ログ互換とセキュリティ通知の意味を維持する。未知INFOは新規policy DENY通知ではない。

## 5. 実装工程案（改訂方針）

| 工程 | 対象 | 完了条件 |
|---|---|---|
| C4a | 本解析・設計 | ユーザーによる方針確認（完了） |
| C4b | kernel→teald INFOのepoch/time必須化、wire/parse整合、teald/logview相関キーの世代化 | 旧INFOを現Epochの同IDへ結合しない。正常INFO、欠落・重複・不正長を試験 |
| C4c | 認可用Ticketと監査型の分離、REQ具体的パスの保存、先行登録とqueue permit統合、遷移時のretire化 | 監査情報が認可に使われない。REQ具体的パスを保存。登録前INFO競合を無くす。C2の認可先行/C3のEpoch gate維持。旧INFOを履歴として処理 |
| C4d | 寿命・回収・順序逆転・欠落・情報源の明示・logview | 終端後の遅延、曖昧/未確認、飽和・再起動などを明示。履歴の有界化 |
| C4e | 自動/実機結合試験・故障注入 | 下記試験表の判定、正常環境復元。性能の正式比較はC5 |

C4bではwireでの世代識別を先行させる。C4bのカーネルとtealdを同一対応版で導入し、C4c/C4dで保持・遅延相関を完成させる。OS再起動時ログローテーションは別工程とする。

## 6. 検証計画

| ID | 確認内容 |
|---|---|
| C4-W01 | CONSUMED/EXPIREDのepoch/time保持、送信時現Epochで再ラベルしない。既存EPOCH_MISMATCH/REQは不変 |
| C4-W02 | missing/duplicate/invalid attrs、未知subtype、ゼロepoch、READY v7受理・旧版拒否。Rust試験とKUnit対応ビルドで検証 |
| C4-K01 | 同じticket IDでも別Epochを混同しない。teald再起動による世代変更を含む |
| C4-Q01 | queue投入直後のINFO（publish後・TX前が保証されるか） |
| C4-Q02 | queue閉鎖、遷移gate、epoch不一致、TX破棄、登録拒否、ACK未知：正常APPROVE維持 |
| C4-R01 | 旧Epochで実際に確定したINFOをSTART/STOP/FLUSH/POLICY_UPDATE完了後に処理し、旧Epochに記録 |
| C4-R02 | 最終CONSUMED先着、EXPIRED先着、重複・逆順、期限後INFO。新しい認可状態を作らない |
| C4-R03 | grace期限・容量圧力・silent・INFO無し・長TTL・wall clock変化・GC間隔を含む回収 |
| C4-E01 | 通常TicketのREQ具体的パス（prefix/glob、RENAME先、CONNECTの既存表現）と発行メタデータの対応。SILENT_IOの個別通知抑制・包括範囲は不変 |
| C4-E02 | 未知INFOでも受信事実は残る。予期しないドロップのreason counter、DRAINでの区別 |
| C4-L01 | logview新旧JSONL、Epoch跨ぎID再利用、親ログ後着・欠落・EXPIRED後着、具体的パスの優先 |
| C4-X01 | C1〜C3回帰（通常ALLOW/MPA、旧MPA拒否、Self-Baking、遅延AUDIT skip） |
| C4-X02 | 隔離VMで決定的なINFO保留フック等。認可確定済みCONSUMEDだけを遷移後に再開。旧認可が新世代に許可されることと区別 |

本書のC4c/C4dにおける保持時間・状態名・ACK方式・容量上限は検討案であり、各工程で確定させる。C4bのwire versionと属性は実装済み。

## 7. 仕様との整合

B05.4の7.3/7.6はFast Path通信を軽量化し、発行時Intentへの参照により監査チェーンを構成する思想である。C4はこの思想を維持しつつ、相関キーをEpochとTicket IDへ拡張し、Realityの情報源を明示する。既存の旧モード切替に伴うログ用キャッシュ全削除記述はC3/C4の実装に合わせて将来更新する。本書はC4の開発設計書であり、正式なシステム実装構成仕様書の本文は変更していない。


## 8. C4b実装・検証の進捗（2026-12-17）

### 8.1 実装済みの範囲

- パッチ: `C4b-ticket-info-epoch-time.patch`（基準コミット2216b2a、8ファイル、386行追加・180行削除）。
- CONSUMED/EXPIREDのINFOにTicket自身のEpochとカーネルイベント時刻（CLOCK_REALTIME、ns）を追加。既存のEPOCH_MISMATCH/REQの意味は維持。
- 必須TLVを検査し、READYプロトコルv7を要求する。INFO送信時の属性構築失敗で不完全な通知を送らない。
- ACTIVE_TICKETSとlogviewのTicketIndexをEpoch/IDの複合キーへ変更。監査ログの時刻・EpochはINFOを使用。既存JSONスキーマ1.5を維持。
- 既存監査レベル、SILENT_IO、ID0の通知抑止を維持する設計。認可条件の変更なし。
- C4bではACTIVE_TICKETSの型はまだApprovedTicket。遷移時clear、終端時削除、未知INFOのWARN、発行時の具体的パスの保存、logviewの親ログ優先に関する残課題はC4c/C4dで扱う。旧世代の正当な遅延INFOを必ず保存できる段階ではない。

### 8.2 ユーザー提供の実行結果

| 確認 | 結果 |
|---|---|
| git apply --check / git apply / git diff --check | 正常。8ファイル、386行追加・180行削除 |
| cargo test -p teald c4b_ -- --nocapture | 4成功、0失敗 |
| cargo test -p teal-logview c4b_ -- --nocapture | 1成功、0失敗 |
| cargo test --workspace | 458成功、0失敗、27 ignored（上記5件を含む。二重加算しない） |
| カーネルビルド・KUnit | 未確認 |
| 新カーネル・teald・logviewの実機統合試験 | 未確認 |

ignoredは既存のroot/PAM環境、プロセス全体へ影響する資源制限変更、性能計測等の個別実行用試験であり、成功として数えない。Rust試験はユーザーの隔離VMの実行ログによる確認であり、本書の改訂時に独立再実行したものではない。

C4bの完了判定はカーネルビルドと同一対応版の実機試験後に行う。
