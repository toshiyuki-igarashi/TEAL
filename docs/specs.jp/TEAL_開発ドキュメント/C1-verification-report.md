# TEAL C1 実装・検証報告書

- 作成日: 2026-12-15
- 対象: APPROVEのEpoch整合性保証（C1a、C1b、C1c1、C1c2、C1d）
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `790e56d`（B05.4）
- 状態: 実装・予定実環境試験完了、コミット候補（未コミット）
- 判定範囲: 隔離QEMU VMでの検証。TEAL全体のリリース判定ではない。

## 1. 目的と責任分界

B05.4で確認したモード遷移時の旧承認残存問題に対する段階的修正のうち、C1ではSlow PathのAPPROVEを評価時Epochに束縛し、カーネルが現在Epochと照合して認可を確定する。旧評価結果の再ラベル、再評価・再送、毎REQの同期ACK待機は追加しない。C2（MPA・Ticketの世代管理）、C3（START/STOPのEpoch更新）、C4（監査相関情報の寿命管理）、C5（回帰・負荷評価）は後続工程である。

## 2. 実装概要

| 工程 | 実装 |
|---|---|
| C1a | 正規送信元、未決REQ、非ゼロEpoch一致、READYを認可確定時に検証。state_lock → ctl_lock。待機終了・送信失敗・FLUSHで既決結果を保持。 |
| C1b | `PolicyResult.current_epoch` / `entry.policy_epoch` をAPPROVEに伝播。READY protocol v4で版整合性を確認。 |
| C1c1 | AUDIT NotManagedのTicket生成に評価時Epochを引き渡す。 |
| C1c2 | INFOの型を区別し、実際にEpoch不一致で確定したDENYを非同期監査。 |
| C1d | 回帰、実環境故障注入、KUnit、Lockdep、性能評価。 |

正規送信元の未決REQに対するAPPROVEの判定:

| 状態 | REQ結果 | handler errno |
|---|---|---|
| 非ゼロEpoch一致・READY | ALLOW | 0 |
| Epoch不一致 | DENY | -ESTALE |
| Epoch欠損・0 | DENY | -EINVAL |
| 一致するEpochだがREADYなし | DENY | -EAGAIN |
| 不存在・既決 | 変更なし | -ENOENT |
| 不正送信元 | 変更なし | 認証エラー |

不正TLVがGeneric Netlink層で拒否される場合はhandlerに到達しない。未決REQは既存の待機終了・Guard障害時処理に委ねられる。DENY自体にEpoch照合は追加しない。

`req->decision` 書込みを認可確定点とする。Epoch/READY/ownerの公開との直列化により、更新後の旧APPROVEは新たな認可を確定できない。既決結果は取消さない。待機終了はctl_lock内でdecisionを読み出してリストから削除し、既決結果を優先する。未決TIMEOUTはGuard判定、未決Signalは-EINTR、未決送信失敗は既存障害処理へ進む。REQのEpoch属性追加は行わない。

EPOCH_MISMATCHはINFO_EVT=2、EPOCH(26)=評価Epoch、KERNEL_EPOCH(60)=確定時Kernel Epoch、EVENT_TIME_NS(61)=確定時CLOCK_REALTIME ns。TRANS_IDと取得済み主体・対象・操作も通知する。INFO_EVT=0/1は従来のTicket消費/失効。REGISTER応答READY_VERSION(59)=4。監査ログver 1.6のJSON `type`（Rustの`log_type`）はEPOCH_MISMATCH、`epoch`は評価Epoch、`transaction_id`と`kernel_rejection`（reason, decision_epoch, kernel_epoch, verdict）を保持し、架空のポリシー判定・Ticket情報は付与しない。通知はbest effortであり、失敗時は内部カウンタとrate-limited診断を使用する。通知失敗は確定DENYを変更しない。通常のACCESS_ALLOWEDは評価結果であり、カーネルでの認可確定を単独では証明しない。

## 3. 構成と再現性

- Ubuntu 24.04系隔離VM、2 vCPU、約3.8 GiB RAM、Linux 6.8.12。
- 正式C1: `6.8.12-teal-c1 #7`、KUnit無効、LLVM/Clang 17.0.6、kernel Rust 1.74.1。
- 初回KUnit: `6.8.12-teal-c1-test #6`。終端状態試験: `6.8.12-teal-c1-terminal-test #8`（試験専用パッチ、KUnit・Lockdep有効）。
- 比較基準: `6.8.12-teal-b054 #5`。Rust Workspace最終試験: rustc/cargo 1.100.0、release、locked。
- 既存objtool RETHUNK警告1,548件は独立課題。Secure Boot等を含む本番信頼境界の包括的検証は対象外。

| 正式生成物・差分 | SHA256 |
|---|---|
| C1実装差分（kernel/src、12ファイル、836追加/145削除） | `17893662b0462065f2c91f151295f035647c69a937b1bd80e49e71ec8929b1fe` |
| teal_lsm.c | `33475d5792dea8b2f8e4a3beb5645d0ef0546e4b0486bab73cde2719d127714f` |
| C1 kernel | `00bce81a8bc245bbf7d6c358b8c62a8437ab0fe8ef65be4b3d14f60b2c92d414` |
| teald | `0a3cd1797b074805633dd12d63db40d060c2b4e11ec146028f07bb1fcdcc1326` |
| teal-cli | `5c4c55522bbbfd874a445239fa34daade3cb33e489fe93e1574f023008534bdb` |
| teal-logview | `07ce2c75a6fb8888b1c726039c0483e849dadaaf8a5ada5591187735ef06da52` |
| teal-bench | `3e67399a5b45e12585646b1819ecbbe8497253237b124aaa90c57c7be4ba5e51` |
| terminal-test kernel | `7f20ea7caace3c48a4c0fbce894638c8f25a4df546dec233272de85c5ed3eaec` |

正式実装差分は検証前・Workspace回帰後・最終動作確認後で一致。試験専用パッチは正式リポジトリに適用していない。

## 4. 自動試験・回帰試験

| 対象 | 合格 | 失敗 | 未実施ignored |
|---|---:|---:|---:|
| Rust Workspace通常実行 | 402 | 0 | 27 |
| 上記ignoredから選択した3試験 | 3 | 0 | — |
| Rust合計（重複なし） | 405 | 0 | 24 |
| KUnit: teal-approve-epoch | 1 | 0 | 0 |
| KUnit: teal-guard-staging | 5 | 0 | 0 |
| KUnit: teal-c1-terminal-state（試験専用） | 4 | 0 | 0 |

最終Workspace試験は16.049秒、既存生成物を再利用。追加ignoredは `pam_live_c5e_authorization_boundaries`（0.23秒）、`guard_staging_live_integration`（0.03秒）、`guard_commit_live_integration`（0.02秒）。Guard試験は正式teald停止・VM再起動後に実施し、終了後に再起動して正式Guardを復元した。重複BEGIN/ADD/ABORT、範囲外ADD、不正COMMIT/REUSEの拒否、正常COMMIT/REUSEとEpoch更新を確認した。PAM試験は実pidfdと試験用Netlinkチャネルを使用した。

終端状態KUnitは分離した処理関数と独立リストに決定的な状態を与える。実際のCPU間競合やNetlink送信障害を発生させる試験とは区別する。未決Signalの-EINTR、既決ALLOW/DENYの優先、送信失敗時の既決維持、FLUSH時の未決のみDENY化を確認した。

## 5. C1-T01〜T15評価

「部分」は試験・レビューで確認した範囲のみ合格し、残存条件があることを示す。

| ID | 評価 | 確認範囲・残存事項 |
|---|---|---|
| T01 | 合格 | 正常Epoch、通常Slow Path認可。 |
| T02 | 合格 | 旧/未来EpochのAPPROVEを明示DENY、-ESTALE。 |
| T03 | 部分 | Epoch公開と認可確定の同一state_lock規約をレビュー、未決FLUSH・既決保持KUnit合格。公開直後の厳密な実競合は未再現。 |
| T04 | 部分 | 欠損/0で拒否を実証。不正形式TLVの実パケット試験未実施。 |
| T05 | 部分 | APPROVE→FLUSH、FLUSH→遅延APPROVEの外部順序を実証。既決保持KUnit合格。内部線形化点の厳密な競合は未再現。 |
| T06 | 部分 | 登録・切断・再登録・READY同期とGuard回帰試験、送信元検証のレビュー。待機登録・不正送信元・切断同時競合は未検証。 |
| T07 | 機能合格 | TIMEOUT・SIGTERM後の遅延APPROVE拒否（-ENOENT）と後続回復を実証。既決優先/EINTR/送信失敗はKUnit。実際の送信障害・CPU間競合は未注入。 |
| T08 | 主要経路合格 | 通常認可・MPA・NoCache、PAM境界。全10正式APPROVE送信経路のEpoch伝播をレビュー。全分岐の実環境網羅は未実施。 |
| T09 | 合格 | 旧TICKET_ADDを保持してFLUSH後に送信、-ESTALE。新Epoch Ticketは正常。 |
| T10 | 単体合格 | AUDIT NotManaged評価Epoch保持。実FLUSHとの厳密な競合未再現。 |
| T11 | 部分 | 実EPOCH_MISMATCH DENY証跡2件、両Epoch、deny-only、wire/schema単体試験。通知欠落・遅延の故障注入未実施。 |
| T12 | 単体・レビュー合格 | READY version v4厳密検証。新旧混在起動の実環境試験未実施。版を対で配備する。 |
| T13 | 合格 | MPA FLUSH、Guard整合性、PAM・管理操作の回帰、TTL内旧MPA無効化。 |
| T14 | 部分 | 90秒2ワーカー、11,200成功、FLUSH並行、Lockdep健全、後続Slow/Fast回復。意図的な受信飽和・長時間試験は未実施。 |
| T15 | 評価完了 | A-B-A比較で大幅な性能悪化なし。統計的同等性・本番負荷性能は未証明。 |

故障注入では試験専用tealdを別配置し、正式tealdのSHA256を維持した。旧評価Epochは改変せず送信する順序試験と、故意の不正Epoch属性を送る試験は区別する。T07のTIMEOUTではUNPROTECTEDに対する既存Guard ALLOWを確認し、SIGTERMでは待機関数を確認して約19msでプロセス終了。後者はsyscallのユーザー空間EINTR返却そのものを観測した試験ではない。

## 6. 性能評価（T15）

同一VM・同一ポリシー・Guard 46件、KUnit無効の正式C1/B05.4/C1の順で各4セットを測定。Slow Path 100 loops×20 repeats、Fast Path 1000 loops×20 repeats。以下は各runの統計量を平均した値（μs/op、バッチ平均に対する統計量であり個々のsyscallのpercentileではない）。

| Path | 指標 | C1 A1 | B05.4 B | C1 A2 | C1 8run平均 | 対B変化 |
|---|---|---:|---:|---:|---:|---:|
| Slow | median | 719.462 | 721.658 | 676.500 | 697.981 | -3.28% |
| Slow | p95 | 1046.683 | 1369.204 | 1199.777 | 1123.230 | -17.96% |
| Slow | p99 | 1288.801 | 1530.201 | 1455.039 | 1371.920 | -10.34% |
| Fast | median | 15.659 | 15.794 | 15.309 | 15.484 | -1.97% |
| Fast | p95 | 23.714 | 21.885 | 20.630 | 22.172 | +1.31% |
| Fast | p99 | 28.790 | 25.327 | 22.054 | 25.422 | +0.38% |

run medianの中央値で比較するとSlowは約+1.5%、Fastは約+3.1%。平均と中央値の違い・測定揺らぎを考慮し、性能向上を断定しない。各環境の監査記録はSlow 8,100、Fast初回評価1＋消費81,000。カーネル異常は提示記録で検出なし。RSS短時間増加を観測したがリークの有無は未証明。C1で正常APPROVEの同期ACK待機は追加されず、Fast Pathの追加通信もない。性能評価時のGuard 46件と最終環境の50件は区別する。

## 7. Lockdep並行認可試験

terminal-test #8、正式teald、2ワーカー各280バッチ×20 open、90秒間で11,200成功、失敗0。MPA FLUSHは06:33:08.844775〜06:33:08.994863 UTC（コマンド実行区間）。Epoch 1→2、Guard REUSE 50件、後続Slow/Fast正常。debug_locks=1、chain hlocks lost=0、循環依存等の異常なし。厳密な競合の発生は保証しない。

前後の対照20回を加えたSlow open 11,220に対しteal-benchのACCESS_ALLOWEDは11,200（Epoch 1:1,730、Epoch 2:9,470）。Worker 1の44番目のバッチ（06:33:08.916790091、20回、70.494 μs/op）は通常より著しく高速。Guardマニフェストには当該READに該当する保護エントリなし。RECOVERING/UNPROTECTED/ALLOWのカーネル診断も観測。20件がGuardフォールバックだったという説明は時刻・性能・件数・マニフェストと整合するが、個別証跡がないため推定に留める。rate-limited診断のみでは個別操作の追跡を保証できない。C4関連の課題とする。

## 8. 正式環境の最終動作確認（2026-12-15 UTC）

正式C1 #7、正式teald、Guard 50件で実施。PAMログイン・公開鍵登録、START、Slow/Fast、MPA、FLUSH、再認可、STOP、整合性確認の8項目は対象範囲で合格。

| 時刻 | 結果 |
|---|---|
| 07:48:47 | ENFORCE、Epoch 1 |
| 07:49:31.925 | MPA未承認READ拒否、exit 1 |
| 07:50:01.426 | MPA承認 T-000000019、TTL120秒・100回 |
| 07:50:15頃 | 承認後READ 3回成功、消費2件 |
| 07:51:01 | MPA FLUSH、Epoch 2、Guard REUSE、DAEMON_READY |
| 07:51:21.297 | 再承認なしREAD拒否、exit 1 |
| 07:51:39〜40 | Epoch 2のSlow/Fast正常 |
| 07:52:36 | MPA STOP、AUDIT、Epoch 2 |

TICKET_ISSUEDからFLUSH後の拒否まで79.871秒（120秒未満）。利用回数も3回。TTL満了や回数枯渇ではなくFLUSHによる旧承認の無効化と整合する。TICKET_ISSUEDはLazy Bindingの承認完了を表し、単独ではカーネル登録成功を証明しない。

| 試験対象監査ログ | Epoch 1 | Epoch 2 |
|---|---:|---:|
| teal-bench Slow ACCESS_ALLOWED | 10 | 10 |
| teal-bench Fast ACCESS_ALLOWED | 1 | 1 |
| teal-bench Fast TICKET_CONSUMED | 10（T-000000013） | 10（T-000000048） |
| cat MPA ACCESS_DENIED | 1 | 1 |
| cat MPA TICKET_ISSUED | 1 | 0 |
| cat MPA TICKET_CONSUMED | 2 | 0 |

対象パスで抽出したSlowログには別途bashのTICKET_CONSUMEDが11件（Epoch 1:5、2:6）。実アクセスの対象と発行時メタデータの相関を確認する必要があり、bashによる当該ファイルREAD成功の証明とはしない。旧Epoch Ticketが新Epochで利用された証拠は今回の対象ログにはない。

最終状態: AUDIT、is_flushed=true、Policy/Kernel/Guard Epoch=2、READY、verified=true、staged=false、50件、Netlink drops=0、各キュー0、is_storming=false。Guard digest `2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c`。実装差分は検証開始前と一致。START/STOPはEpochを変更しない現行実装のままであり、STOP→STARTによる無効化を保証しない。

## 9. 継続課題と制約

| 課題 | 引継ぎ |
|---|---|
| APPROVE不成立と同一EpochのTicket発行、発行gate失敗後の余分なDENY送信 | C2/B04。個々のsyscall成功をTicket発行条件とする仕様変更は別途判断。 |
| MPA承認済みDraft、個別承認、Ticketの世代管理 | C2 |
| START/STOP時のEpoch更新、旧Self-Baking、READY切替 | C3/B03/B07 |
| unknown ticket、遅延INFO、発行時/実アクセス情報の混同、Guard fallback監査 | C4/B04 |
| 不正Netlink属性、送信元・切断競合、INFO欠落、実キュー飽和、長時間運転、新旧混在起動 | 追加検証計画（C5または関連工程）。未実施を合格扱いにしない。 |
| objtool RETHUNK警告、B05.4からの独立課題 | 別管理 |
| 起動ファイル保護ルール、テスト用ポリシー・ダミーファイル | 隔離VMで維持。本番には混入させない。 |

C1のコミットは限定された実装のチェックポイントとする。全境界条件の実証完了や実運用リリースを意味しない。特に新旧混在試験は設計上のリリース条件に対する残存検証である。

## 10. 証跡

端末の `~/teal-build-records/`、tealadminの `~/teal-benchmark-results/` および開発チャットの原記録。原ログの全量はこの報告書に含めない。リポジトリには機密情報を除いた記録・ハッシュを保存する。

| 主な記録 | 内容 |
|---|---|
| 20261214-052046, 055104, 064404, 065158, 074000 の端末ログ | Epoch故障注入、通常FLUSH、両順序、旧Ticket拒否 |
| 20261214-092105, 132325, 134222 の端末ログ | A-B-A性能比較 |
| 20261215-043139, 044451 の端末ログ | TIMEOUT、Signal |
| C1-terminal-test-kunit.log / boot.log | KUnit 10件 |
| C1-lockdep-{before,after,runtime,slow-audit,fast-audit}.log、worker1.log、worker2.log | 並行試験・監査相関 |
| C1-final-workspace-test.log、C1-final-ignored-tests.log | 最終Rust回帰 |
| C1-final-c5e-boundary-test.log、C1-final-guard-{staging-test,commit-test,kernel}.log | 選択ignored |
| C1-final-regression-sha256.txt | 上記回帰記録のハッシュ |
| C1-final-smoke-{kernel,slow-audit,fast-audit,mpa-audit}.log、C1-final-smoke-guard.json | 最終実環境確認 |
| C1-final-implementation.patch / C1-final-implementation-after-smoke.patch | 正式実装差分の一致 |

試験専用パッチ（正式ソースに混入させない）: C1d-epoch-fault-test-only.patch、C1d-epoch-order-test-only.patch、C1d-t09-ticket-epoch-test-only.patch、C1d-t07-timeout-test-only.patch、C1d-terminal-state-kunit-test-only.patch。保存した証跡と再現用パッチは後続試験に利用する。

## 11. 完了処理

正式C1環境への復元と最終回帰は完了。ビルド先のソース・configは正式版へ復元済みだが、ビルド生成物はterminal-test #8のままの可能性があるため、次回インストール前に必ず再ビルド・release名・ハッシュを確認する。今回の実装コミットにはkernel/srcの12ファイルのみを含め、仕様・検証文書は別コミットで管理する方針。コミットIDとpush結果は実行後に記録する。

**結論:** C1の主要目的に関する機能試験、回帰、性能評価、正式環境の最終確認は対象範囲で合格。未検証境界条件と後続課題を明示した上で、C1実装のコミットを推奨する。TEAL全体のリリース判定は保留する。
