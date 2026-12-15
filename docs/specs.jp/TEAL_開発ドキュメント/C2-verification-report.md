# TEAL C2 実装・検証報告書

- 作成日: 2026-12-16（試験記録: 2026-12-15 UTC）
- 対象: MPA承認・Ticketの世代整合性と認可／キャッシュ分離（C2a〜C2e）
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `32f4c20`（C1文書）、`34ab9b4`（C1実装）
- 状態: 予定実装・検証完了、コミット候補（未コミット）
- 判定範囲: 隔離QEMU VMでの検証。TEAL全体のリリース判定ではない。

## 1. 目的と責任分界

C1のカーネル認可確定時のEpoch検査を前提とし、tealdのMPA承認元、Draft、認可評価、Ticketの世代を整合させる。旧承認を状態消去に失敗しても新世代に再利用させない。正当な認可応答と任意の再利用キャッシュを区別し、キャッシュ投入失敗によって認可結果を変更しない。不要なTicket生成・相関情報登録を抑止する。

C2はtealdの6ファイルのみ変更する。カーネル、Netlink wire形式、READY protocol v4、BLS署名メッセージ形式、PAM発行時検証の既存要件は変更しない。通常APPROVEの同期ACK待機や再評価・再送は追加しない。START/STOP自体のEpoch更新はC3、監査相関情報の寿命管理はC4、全体回帰・負荷評価はC5とする。

## 2. 実装概要

| 工程 | 実装 | 追加通常試験 |
|---|---|---:|
| C2a | `FastState::take_approved_for_epoch()`。非ゼロ評価Epoch・snapshot Epoch・承認元Epoch・Rule IDが整合する承認だけを消費。不一致エントリは選択しない | 5 |
| C2b | APPROVEを先に投入し、TICKET_ADDを任意処理に分離。キャッシュ失敗は`Ok(false)`。成功時のみ監査相関情報を登録 | 6 |
| C2c | MPA承認元検査とpayload検査を分離、ゼロEpoch・ゼロ利用回数のキャッシュ拒否、通常AllowのNoCache、AUDITの準備／登録分離 | 7 |
| C2d | 署名集約時に全承認者Epochを検査。Draft登録・公開のID/Epoch検査。個別REQの`prepare_cache()`と投入後のメタデータ登録 | 8 |
| 合計 | 6ファイル、731追加／97削除（試験含む） | 26 |

### 2.1 認可とキャッシュの結果

| 条件 | 認可応答 | キャッシュ |
|---|---|---|
| 正当なAllow/NotManaged/Approved、発行条件成立 | 元の評価EpochでAPPROVEを投入 | 任意のTICKET_ADDを後から投入 |
| Approvedの承認元Epochが0または評価Epoch不一致 | DENY | なし |
| 正当な認可、payloadのEpoch不一致・ゼロ回数等 | 元の評価EpochでAPPROVEを投入 | なし。再ラベルしない |
| 正当な認可、メタデータ生成失敗・PAM発行条件不成立・gate/キュー投入失敗 | APPROVEを維持 | なし。通常相関情報を登録しない |
| 認可応答キュー投入失敗 | エラー | 後続キャッシュ処理へ進まない |
| NeedApprovalで適格な事前承認なし | DENY | なし。既に拒否したREQをpending_requestsに登録しない |

`reply_to_kernel()` のboolはキャッシュ投入の成否を示し、認可結果ではない。DENYも正常に投入できれば`Ok(false)`となる。APPROVE投入後にキャッシュ投入が失敗しても`Err`に昇格させず、追加DENYを誘発しない。承認の自動復元は行わない。ローカルキュー投入はカーネル確定ではないため、同一EpochでAPPROVE不成立でもTICKET_ADDが成立し得る問題は別途仕様判断を要する。

通常Allowは正のTTLと正のmax_uses（または既存SILENT_IO生成分岐）が必要で、最終payloadのuses_left=0は除外する。SILENT_IO Prefixディレクトリの包括化・u32::MAXへの既存変換は維持する。通常のmax_uses=0ではID採番・payload生成・相関情報生成・TICKET_ADDを省略する。MPAのゼロ回数は正当な承認による一回の認可を妨げない。AUDIT MatchedはAllow/AuditOnly、非ゼロflags、正のTTL、正のmax_uses、非ゼロEpochをすべて要求する。NotManaged予約IDは既存特殊動作を維持する。

### 2.2 MPAの世代整合性

Draftは `state.fast.drafts`、承認済み未実体化Ticketは `state.fast.approved`、実体化後の相関情報は `ACTIVE_TICKETS` で管理する。`insert_approver()` と `try_aggregate_for_epoch()` は既存署名のEpoch混在を拒否する。Draft、個別REQ、管理操作の確定で同一非ゼロ世代の集約を要求する。`publish_approved_draft_locked()` では承認元EpochとDraft IDを確認する。個別REQの `prepare_cache()` はRule ID・entry/rule/snapshot Epochと既存発行条件を検証し、payloadとメタデータを準備するのみ。元REQのPAM情報を用いて送信し、投入成功後に登録する。既存のMGMT_EXEC_LOCKを維持する。個別REQ経路を新たに通常NeedApprovalから利用する変更ではない。

## 3. 構成と再現性

- Ubuntu 24.04.5隔離VM、2 vCPU、約3.8 GiB RAM、正式C1カーネル `6.8.12-teal-c1 #7`。C2ではカーネル変更なし。
- Rust 1.100.0、Cargo 1.100.0。Workspace release/locked、正式teald release/locked（試験専用featureなし）。
- Guard 50件、Digest `2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c`。
- 性能評価および最終確認でポリシーJSON 8ファイルのSHA256が元の値と一致。試験用ポリシー変更はAUDITのみで実施し復元済み。
- C1/C2バイナリ保存先（VM）: `/root/teal-pre-C2.UuJW6N/teald`、`teald-C2`。

| 正式生成物・差分 | SHA256 |
|---|---|
| C2実装差分（kernel/src） | `f168eb8cc3f61853e5ff78784075d8d8c52b6c8cab5650e22b206dce4e2ec063` |
| C2 teald | `da751044c46694eddcc6510c179763d9d9c993529e5417f609912ca5c0a67449` |
| C1 teald | `0a3cd1797b074805633dd12d63db40d060c2b4e11ec146028f07bb1fcdcc1326` |
| 共通teal-bench | `3e67399a5b45e12585646b1819ecbbe8497253237b124aaa90c57c7be4ba5e51` |
| C1 kernel（C1報告書の記録値。C2で再計算していない） | `00bce81a8bc245bbf7d6c358b8c62a8437ab0fe8ef65be4b3d14f60b2c92d414` |

正式ソース6ファイルのハッシュ:

```text
0ca3e3c404bdd067c1f499859c6401ce8875d0094dc14da5e823e1e896234b22  src/teald/src/netlink.rs
7eae926e7747825f8875837a7ee53974dcf4b92e57a7b15a8e421facd84eacc4  src/teald/src/ticket.rs
60b4a1a60b0634375be584f9668c04322b092c1489a86431eaddbff581b2282a  src/teald/src/types.rs
da5d33f45730b6064c81fac85925218cca08172ec845ffc866f88d750897360a  src/teald/src/worker/admin.rs
1f0a951786252cd85f8fb5f2d16b5884dd81b9b07b2be041896c521658e4b923  src/teald/src/worker/audit.rs
2d725db9f7e8ed94966bdfdd637006799f0c11b1c38ac505b83d5a24239df086  src/teald/src/worker/decision.rs
```

C1およびC2正式パッチを元ソースから再適用して再構成した実装差分のSHA256もVMの値と一致。試験専用パッチは逆適用済み。C2e-09で差分全体cmp、6ファイルのSHA256、git status比較、ポリシーSHA256、git diff --checkがすべて成功した。

## 4. 自動試験・回帰試験

| 段階 | Workspace合格 | 失敗 | ignored |
|---|---:|---:|---:|
| C1 | 402 | 0 | 27 |
| C2a | 407 | 0 | 27 |
| C2b | 413 | 0 | 27 |
| C2c | 420 | 0 | 27 |
| C2dおよびC2e-09 | 428 | 0 | 27 |

最終Workspace: pam_teal 10、CLI 22、logview 19、mailer 38、notify-protocol 7、policy-engine 32、teald lib 280、teald統合20。通常試験428件は最終実装で再実行済み。C2e-01で選択したignored `pam_live_c5e_authorization_boundaries` 1件（0.25秒）も合格。C2で実施した重複なしRust試験は429件、失敗0、未実施ignored 26件。C1で実施済みKUnitとGuard専用試験をC2では再実行していない。

追加26試験の対象は、旧承認・旧評価・Rule ID不一致・Epoch 0・一回消費、APPROVE前後のキュー閉鎖・gate抑止・不正flags・正常順序、payload再ラベル禁止・古いMPA拒否・ゼロ利用回数・メタデータ不成立・AUDIT準備、署名Epoch混在・Draft不正ID/世代・個別MPAキャッシュ順序/未登録等。選択ignoredでは実pidfdを使用するがNetlinkは模擬キュー。カーネル認可確定の実証は実環境試験と区別する。

## 5. 実環境試験（C2e-02〜06）

| ID | 実測結果 | 判定 |
|---|---|---|
| C2e-02 | 正式C2起動 Epoch 3、Guard 50、READY、AUDIT | PASS |
| C2e-03 | Slow Path 20件（Epoch 3/6各10）許可・Ticketなし。通常Fast PathはEpoch 3/5/6で別ID、各10回消費 | PASS |
| C2e-04 | MPA承認後Lazy Binding、各3回アクセス成功、各2回CONSUMED | PASS |
| C2e-05a | T-000000008承認待ちでFLUSH 3→4、旧Draft承認拒否・アクセス拒否 | PASS |
| C2e-05b | T-000000036承認済み未使用でFLUSH 4→5、アクセス拒否（承認操作から約71.1秒） | PASS |
| C2e-05c | T-000000060を3回利用後FLUSH 5→6、アクセス拒否（承認操作から約64.3秒、設定TTL120秒・100回） | PASS |
| C2e-05d | 新承認T-000000081による3回成功、STOPでAUDIT復帰 | PASS |
| AUD-01 | AUDIT状態でFLUSH 6→7 | PASS |
| AUD-02/03 | max_uses=0のAllow 10回、flags=0のAllow 11回、Ticketなし | PASS |
| AUD-04 | NeedApproval対象3回成功、ACCESS_ALLOWED/NEEDAPPROVAL、Ticketなし、Draftなし | PASS |
| AUD-05 | Epoch 7 NotManaged、11回成功、初回READに予約ID T-000000000、後続10回の通常監査通知なし | PASS |
| AUD-06 | Epoch 8、試験用Fastルールのallow_nameless_ipc=true、初回T-000000098、10回CONSUMED | PASS |
| AUD-07/08 | Epoch 9、ポリシー復元、8 JSONハッシュ一致、Guard 50、READY | PASS |

未使用Draftの経過時間は承認時点からの時間で、カーネルTicketのTTL測定ではない。アクセス拒否とログ、承認からの経過時間、回数を合わせて判断する。通常FLUSHの成功は状態消去の確認であり、残存時の世代検査は次節で別途確認した。

監査結果（対象プログラム限定）:

| ログ種別 | Epoch 3 | Epoch 4 | Epoch 5 | Epoch 6 |
|---|---:|---:|---:|---:|
| Slow ACCESS_ALLOWED | 10 | 0 | 0 | 10 |
| Slow Ticket ID付与 | 0 | 0 | 0 | 0 |
| Fast ACCESS_ALLOWED | 1 | 0 | 1 | 1 |
| Fast TICKET_CONSUMED | 10 | 0 | 10 | 10 |
| MPA ACCESS_DENIED | 1 | 1 | 1 | 1 |
| MPA TICKET_ISSUED | 0 | 1 | 1 | 1 |
| MPA TICKET_CONSUMED | 0 | 0 | 2 | 2 |

AUDIT基本試験はEpoch 7で24 ACCESS_ALLOWED、通常Ticket ID付与0、CONSUMED 0。ポリシー復元後の結合ハッシュは `3a3e077f22581a2a74098e809ec5e65e0691fd60c6ebfc3942b707b70a35849a`。Guard Digestは不変。FLUSHで1件、2回のPOLICY_UPDATEで各2件、合計5件のAUDIT TICKET_ADD遷移gate抑止を観測した（同じログの重複掲載を除く）。対象IDや評価Epochは警告から特定できない。

## 6. 障害注入試験（C2e-07）

`C2e07-fault-test-only.patch`、feature `c2e07-test` を使用した隔離VM専用バイナリ。正式の世代チェックを維持して、FLUSH後の旧承認1件残存と、正常AllowのAPPROVE後の既存Ticket遷移gate閉鎖を1回ずつ注入した。正式実装には含めない。

### 6.1 FI-01: 旧承認の残存

- Epoch 10の承認済みT-000000005をFLUSH後のEpoch 11へ意図的に残す。実際のPAM管理認証とBLS承認を使用。
- REQ 74673: stale_epoch=10、evaluation_epoch=snapshot_epoch=11、selected=None、stale_remains=true。アクセス拒否（exit 1）。
- REQ 74704: 新承認T-000000026（Epoch 11）のみ選択、stale_remains=true。3アクセス成功、2 CONSUMED。
- 旧承認は実際に残ったまま選択を拒否しており、状態消去だけに依存しない世代検査を実証。旧Ticketの消費記録は0。

### 6.2 FI-02: APPROVE後のキャッシュ投入失敗

- REQ 74725、T-000000033、Epoch 11でgate_acquired=true。実send_ticket_addの遷移gateによる投入エラーを確認。
- `reply=Ok(false) metadata_present=false`、対象ファイルアクセス成功（exit 0）。監査ACCESS_ALLOWED・Ticketなし1件。
- 復帰時T-000000036を発行、後続10回CONSUMED。通常経路への復帰を確認。
- 追加DENYの不発行は正常戻り値と呼び出し元コードから確認。全Netlink送信パケットの直接採取による証明ではない。共有gateの短時間閉鎖により他のキャッシュも抑止され得る。実ソケット障害やカーネルACK欠落の再現ではない。

試験後の正式C2再起動でEpoch 12、AUDIT、Guard 50、READY、drops/キュー滞留0。パッチ逆適用後のハッシュ一致を確認し、後続性能評価前および最終検証で差分全体の一致を再確認した。

## 7. 性能評価（C2e-08）

C2(A1)→C1(B)→C2(A2)のA-B-A。各測定前にVM再起動し、同一カーネル、元のポリシー、同一teal-benchを用いた。各測定はSlow 100アクセス×20バッチ×4セット、Fast 1000アクセス×20バッチ×4セット。Slow warmup100、Fast prime1・warmup1000。Slowルールはmax_uses=0、Fastルールはmax_uses=100000・TTL600秒、strict監査。各89,101アクセス（warmup含む）。

### 7.1 各セットの結果

単位µs/op。各セットのmedian、p95、p99はバッチ内の1アクセス当たり平均時間に対する統計値であり、個々のsyscall遅延のパーセンタイルではない。

| 測定 | Path | Run | Median | P95 | P99 |
|---|---|---:|---:|---:|---:|
| A1 C2 | slow | 1 | 693.230 | 843.902 | 917.128 |
| A1 C2 | slow | 2 | 845.223 | 1454.740 | 1717.847 |
| A1 C2 | slow | 3 | 829.050 | 1236.477 | 1449.067 |
| A1 C2 | slow | 4 | 702.594 | 1484.371 | 1538.662 |
| A1 C2 | fast | 1 | 15.327 | 21.509 | 24.506 |
| A1 C2 | fast | 2 | 17.851 | 30.744 | 48.899 |
| A1 C2 | fast | 3 | 13.832 | 25.064 | 29.319 |
| A1 C2 | fast | 4 | 17.551 | 21.820 | 24.616 |
| B C1 | slow | 1 | 645.855 | 855.116 | 954.504 |
| B C1 | slow | 2 | 903.142 | 1420.299 | 2218.169 |
| B C1 | slow | 3 | 695.146 | 879.056 | 1590.984 |
| B C1 | slow | 4 | 672.779 | 1091.580 | 1498.921 |
| B C1 | fast | 1 | 21.480 | 31.882 | 40.812 |
| B C1 | fast | 2 | 14.394 | 24.013 | 25.179 |
| B C1 | fast | 3 | 14.287 | 23.638 | 27.564 |
| B C1 | fast | 4 | 14.753 | 21.112 | 24.177 |
| A2 C2 | slow | 1 | 649.713 | 764.091 | 968.049 |
| A2 C2 | slow | 2 | 872.241 | 1639.706 | 1682.723 |
| A2 C2 | slow | 3 | 737.814 | 914.138 | 936.477 |
| A2 C2 | slow | 4 | 693.022 | 1405.111 | 1912.788 |
| A2 C2 | fast | 1 | 19.214 | 34.519 | 38.969 |
| A2 C2 | fast | 2 | 12.881 | 20.294 | 28.270 |
| A2 C2 | fast | 3 | 15.505 | 22.153 | 27.167 |
| A2 C2 | fast | 4 | 15.371 | 16.325 | 18.084 |

### 7.2 集計・評価

各セット統計値の算術平均。C2は8セット、C1は4セット。変化率は丸め前の数値で計算。

| 指標 | A1 C2 | B C1 | A2 C2 | C2平均 | C1比時間増減 |
|---|---:|---:|---:|---:|---:|
| slow Median | 767.524 | 729.231 | 738.198 | 752.861 | +3.24% |
| slow P95 | 1254.873 | 1061.513 | 1180.762 | 1217.817 | +14.72% |
| slow P99 | 1405.676 | 1565.645 | 1375.009 | 1390.343 | -11.20% |
| fast Median | 16.140 | 16.229 | 15.743 | 15.942 | -1.77% |
| fast P95 | 24.784 | 25.161 | 23.323 | 24.054 | -4.40% |
| fast P99 | 31.835 | 29.433 | 28.123 | 29.979 | +1.85% |

Slow Medianは3.24%増加、P95は14.72%増加、P99は11.20%減少。Fast Medianは1.77%減少。Slow高速化は実証されなかったが、今回の条件では代表値は概ね同等の範囲であり、Fast Pathの性能水準を維持したと評価する。事前の定量的合否閾値は設定しておらず、統計的同等性を証明したものではない。セット間ばらつきとSlow P95の増加を記録し、C2の追加修正は不要との工程上の判断とする。

### 7.3 RSS・CPU

| 指標 | A1 C2 | B C1 | A2 C2 |
|---|---:|---:|---:|
| 監視開始時RSS (KiB) | 15644 | 16652 | 15820 |
| 負荷直前RSS (KiB) | 15400 | 18308 | 16544 |
| 最大観測RSS (KiB) | 44240 | 42076 | 35472 |
| 監視終了時RSS (KiB) | 24832 | 42076 | 35472 |
| 監視開始時から増加 (KiB) | 9188 | 25424 | 19652 |
| ベンチマーク終了から6秒後RSS (KiB) | 24976 | 42076 | 35472 |
| 終了後観測時間（秒、秒単位ログによる） | 16 | 24 | 6 |
| 最大観測CPU使用率 | 153% | 152% | 166% |

監視終了時のC2平均は29.45 MiB、C1は41.09 MiB（28.34%減）。監視開始時との差分はC2平均14.08 MiB、C1は24.83 MiB（43.28%減）。ベンチマーク終了6秒後の共通観測点でもC2平均29.52 MiB、C1 41.09 MiB（約28.2%減）。両C2測定で終了後RSSの低下方向が一致した。ただし最大観測RSSはA1でC1より高く、ピーク削減を保証しない。C2cによる不要な相関情報生成抑止は有力な寄与要因だが、アロケータ・監査バッファ・バックグラウンド処理等を分離計測していない。長時間メモリ安定性やCPU総消費量の改善は未証明。

### 7.4 監査・比較条件

| 項目 | A1 C2 | B C1 | A2 C2 |
|---|---:|---:|---:|
| Slow ACCESS_ALLOWED | 8100 | 8100 | 8100 |
| Slow Ticket ID付与 | 0 | 8100 | 0 |
| Fast ACCESS_ALLOWED | 1 | 1 | 1 |
| Fast TICKET_CONSUMED | 81000 | 81000 | 81000 |
| 試験対象イベント数 | 89101 | 89101 | 89101 |
| Netlink drops（status） | 0 | 0 | 0 |

3測定合計267,303アクセスと対象プログラムの監査件数が一致。C2での16,200回の通常NoCache許可にTicket ID付与なし。ソースの生成条件と合わせ、不要な生成抑止の再現性を確認した。すべてのアクセスを直接Netlinkパケットで追跡したわけではない。全システム監査の欠落なしを保証するものでもない。

A1では端末DのSSHログイン・管理者登録が負荷終了後、B/A2では開始前であった。VMの起動後経過時間、負荷、監視期間も厳密には同一でない。単一VM・短時間・少数セットであることを考慮し、性能改善率を一般化しない。NoCacheの処理量自体がC1とC2で異なるのは意図した最適化である。

## 8. 最終回帰・環境復元（C2e-09）

- Workspace通常428件合格、0 failed、27 ignored。コマンド所要5m34.801s。
- 正式release再生成2m3.653s。`target/release/teald` と `/usr/local/sbin/teald` のcmp成功、SHA256はともに `da751044c46694eddcc6510c179763d9d9c993529e5417f609912ca5c0a67449`。障害注入用のbuild成果物も正式版に復元済み。
- ソースは検証前の正式差分と完全一致。変更対象は6ファイルのみ。試験専用featureと注入コードの混入なし。
- 最終環境: 正式C1カーネル #7、正式C2 teald、AUDIT、Policy/Kernel/Guard Epoch 1/1/1、READY、verified=true、50 entries、staged=false、drops 0、全キュー滞留0、is_storming=false。
- `is_flushed=false` を確認。現行STOPで全キャッシュの失効を保証しないことと整合する。STOP→STARTの世代境界はC3。現段階でC2の不合格とは扱わない。

## 9. 継続課題と保証の限界

| 課題 | 引継ぎ |
|---|---|
| START/STOPでのEpoch更新、旧承認・旧キャッシュ・Self-Baking参照/継承、READYとGuardの境界 | C3/B03/B07。C2は旧Epoch利用を拒否するが、同一Epochの残存を解決しない |
| APPROVE後のキャッシュ失敗と追加DENY | C2で修正・試験済み。実ソケット送信障害・ACK欠落は未試験 |
| 同一EpochでAPPROVEが不成立でもキャッシュが登録される可能性 | 未解決、仕様判断が必要。C1/C2の独立した認可・キャッシュ契約を維持するか、別の登録条件を設けるか検討 |
| 投入後のACTIVE_TICKETS登録より早いINFO、カーネル側登録拒否、遅延/逆順/欠落INFO、STOP/FLUSH後の相関情報消去 | C4/B04。キュー成功≠カーネル確定。登録順序改善だけで全相関を保証しない |
| STOP後のunknown ticket WARN | C4。機能試験でT-000000081、障害試験後T-000000035/026を観測。TTL満了等との関係は推定でありINFO種別は未確定 |
| bashのTICKET_CONSUMEDに試験対象パスが現れる監査相関問題 | C4。実アクセス主体・対象と発行時の相関情報を区別。試験集計はteal-bench/catに限定 |
| FLUSH中のRECOVERING/UNPROTECTED ALLOW、遷移gate抑止の対象追跡 | C4等。既存Guard方針と整合する1件のALLOWを確認したが全競合経路の実証ではない |
| 実Netlink飽和、同時遷移負荷、長時間運転、カーネル・daemon異版混在、Secure Boot等 | C5または別工程。今回未実施を合格扱いしない |
| 個別REQの後承認経路・複数承認者の異世代混在 | 追加単体試験で確認、実環境では通常Lazy Bindingと管理操作のMPAを確認。個別REQ経路の実運用試験や混在署名の実環境注入は未実施 |

C1の未解決境界条件・既存objtool警告等は引き続き `C1-verification-report.md` に従う。旧世代の残存注入は1承認・1ルールでの試験であり、任意の並行実行や信頼境界侵害への包括的保証ではない。

## 10. 証跡と再現用パッチ

原ログはVMの `~/teal-build-records/` とtealadminの `~/teal-benchmark-results/` および開発チャットに保存。原記録の全量は報告書に含めない。各日付はチャット添付名の識別子（実際のイベントは記録内UTC時刻を使用）。

| 記録識別子（20261215-） | 内容 |
|---|---|
| 083339 / 092847 / 113054 / 114624 | C2a/b/c/d追加試験・Workspace回帰 |
| 115744 | PAM境界ignored、C2 release、導入・Epoch 3 |
| 121456 | ENFORCE、MPA、3回FLUSH、監査ログ |
| 122436 / 123904 | AUDIT基本認可、NotManaged/Matched、ポリシー更新・復元 |
| 132010 | FI-01/FI-02、正式ソース・バイナリ復元 |
| 133430 / 134724 / 135912 | A1/B/A2性能比較・pidstat・監査集計 |
| 234630 | 最終差分・Workspace回帰・Release再生成・Guard |

主なVM保存ファイル: `C2-pre-integration.patch`、`C2-final-implementation.patch`、`C2-pre-integration-source-sha256.txt`、`C2-final-workspace-test.log`、`C2-final-release-build.log`、`C2-final-release-sha256.txt`、`C2-final-guard.json`、`C2-final-status.json`、`C2e-pam-boundary-test.log`、`C2e-functional-*-audit.log`、`C2e-audit-*.log`、`C2e07-*-audit.log`、`C2-ABA-{A1,B,A2}-resource.log` と対応するbenchmark/監査ログ。

正式パッチと試験専用パッチのSHA256（再現用）:


```text
7d8de3af8066d8243abee398f907a6460658d8a6a4a96e59dba2b6f1c02f2762  C2a-mpa-approved-epoch.patch
4fb0a2565fee375f04a2185382625aa999dfbd364773ada6afeb6dc3ff14587a  C2b-separate-approval-cache-result.patch
05fe811ecd393df60b94c307476f1e49af88f36b1d92f384f61d9584c98c07c8  C2c-ticket-epoch-cache-eligibility.patch
8565d5a077ee05855badeb8a2dad39a4488db379630e8f9c497fbe9961eb135c  C2d-mpa-finalization-epoch.patch
4908f8cb524766367195c5755883d4c7b3459fd5523ec267a950f5c76bbe883d  C2e07-fault-test-only.patch
```

C2e07は試験専用であり正式実装へ混入させない。

## 11. 完了処理

実装・検証工程は対象範囲で完了。C2実装コミットには6ファイルのみを含め、仕様・検証報告書は別コミットで管理する。正式C2のソース・ビルド生成物・稼働バイナリ・ポリシーは復元確認済みであるため、再インストール・カーネル再ビルド・再起動は不要。コミットIDとpush結果は実行後に確認する。

**結論:** C2の認可とキャッシュの分離、MPA承認およびTicketの世代整合性、通常NoCache、回帰、予定実環境・障害注入・性能評価は対象範囲で完了。残存課題を明記した上でC2のコミットを推奨する。TEAL全体のリリース判定は保留する。
