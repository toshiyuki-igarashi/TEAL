# TEAL C4 実装・検証報告書

- 作成日: 2026-12-18
- 対象: Ticket INFOのEpoch・時刻、監査相関、監査メタデータのライフサイクル管理（C4a〜C4e）
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準: `2216b2a`（C3検証報告書）
- 最終実装・試験機構コミット: `220746c`
- 関連文書: `C4a-audit-correlation-design.md`、`C4b-verification-report.md`、`C3-verification-report.md`
- 判定: **C4の予定した実機結合・回帰試験は合格。通常featureのWorkspace試験510件成功、0件失敗、27件ignored。試験用ポリシー撤去と元のbundleへの復元を確認。**
- 確認方法: 開発時のソース・パッチ、ユーザー提供のビルド・Git・VM実行ログ。報告書作成時に独立してVM上で再試験したものではない。
- 時刻: 実機ログの時刻はUTC。角括弧内のdaemonログ時刻は起動後経過時刻。

## 1. 目的・設計原則

C1〜C3で整備した認可のEpoch境界を維持しながら、カーネルから受信したFast Path INFOを、そのTicketの発行世代と元の監査メタデータに相関する。認可状態と監査証跡の寿命を分離し、古いINFOの受信を理由に旧TicketまたはMPA承認が復活することを防ぐ。

- 認可: カーネルが現Epoch、READY、Ticketの期限・使用回数等に従って最終確定。旧認可は世代変更後に再利用しない。
- 監査: INFOが保持する元Epochとイベント時刻を保存。旧世代メタデータを猶予期間中だけ参照可能とする。メタデータを現在の認可状態として参照しない。
- 通常Ticket: ポリシーのprefix/glob等のマッチ式ではなく、発行時REQの具体的なパス・元のプログラム情報を監査用に保存する。
- SILENT_IO: 非クリティカルな大量アクセスに対する監査ログ抑制を維持する。包括Ticket配下の個別パス・利用者を全件特定することは目的としない。
- 監査相関キー: 同一ホスト・同一OS稼働期間内で `(ticket_epoch, ticket_id)`。teald単独の再起動はカーネルが発行する新Epochで区別する。OS再起動時はログを運用上分離し、Boot IDは追加しない。

INFOはLSMによる認可確定に伴うTicket消費、または期限切れの検出を表す。後続syscall全体の成功や実データ転送完了の証明ではない。発行時のパス・hashは後続のrenameや実行時改変の再検証結果ではない。

## 2. 実装と変更履歴

| 工程 | コミット | 主な変更 |
|---|---|---|
| C4a | dc59c46（C4b文書と同時） | 設計・運用方針の確定 |
| C4b | 48c8b7a | INFOにTicket Epoch・カーネル時刻を追加、READY v7、複合キーによる相関 |
| C4c1 | f27a548 | TicketAuditMetadataとApprovedTicketの分離、Draft拒否証跡の独立化 |
| C4c2 | afeca83 | REQ具体パス・hash・applet保持、logviewの具体パス優先 |
| C4c3 | dee5ced | TX容量確保後、世代gate下でmetadataを先行公開してキュー投入 |
| C4c4 | e3bd5e0 | TICKET_AUDIT_RECORDSへの改名、旧世代・終端記録をretire |
| C4d1 | 2e2d42b | TX時のwire expires_atを一度だけ計算・保存 |
| C4d2 | dd9d6f8 | 定期回収、容量上限、猶予期間、集約統計 |
| C4d3 | b7783b8 | dispatch状態追跡、未送信・放置キュー記録の回収 |
| C4d4 | b19533a | 相関不能INFOの証跡保存、DRAIN時のINFO処理、健全性統計 |
| C4e1 | 220746c | 非default featureによる決定的遅延INFO試験 |
| C4e2〜5 | 上記バイナリ | ビルド・導入・実機結合／回帰検証、試験用設定撤去 |

上記コミットのpushはユーザーのGit実行記録で確認。C4bまでのカーネル変更・詳細ビルド記録は個別報告書を参照。C4c以降はユーザー空間側の変更であり、本試験は同じC4bカーネルを継続使用した。

### 2.1 INFOプロトコルと相関

- READY protocol v7を必須とする。カーネルとtealdは対応版をセットで使用する。
- INFOに `TEAL_ATTR_EPOCH`（Ticket自身の世代）と `TEAL_ATTR_EVENT_TIME_NS`（CLOCK_REALTIME、ナノ秒）を含める。CONSUMEDは認可確定時、EXPIREDはGCで期限切れを検出した時刻。送信時点のEpochやteald処理時刻で上書きしない。
- 必須属性の欠落、重複、不正長、ゼロEpoch、予約ID 0のINFOを拒否する。既存REQ admission epochおよびEPOCH_MISMATCH通知の意味は維持する。
- 通常Ticketの監査情報は `TicketAuditMetadata` として保持。MPAの `ApprovedTicket` と分離する。監査情報を認可判断に使わない。
- logviewもEpoch/ID複合キーを使用し、具体的なFast Pathパスを旧ログで無条件に上書きしない。旧形式のログとの互換fallbackは世代内に限定し、明示的なmetadata_missingは補完しない。

### 2.2 登録順序・ライフサイクル

通常のキャッシュ発行では、APPROVE先行というC2の契約を維持する。TXキュー容量を予約した後、現Epoch・遷移gate・ID・相関整合性・容量を確認し、監査メタデータを公開してからTICKET_ADDをキューへ渡す。キュー待機中の世代変更やキャンセル、閉鎖による不整合を防ぐ。重複キーや不正なIDは拒否する。

`TICKET_AUDIT_RECORDS` の記録は発行情報、dispatch状態、正確なwire有効期限、退役時刻等を保持する。旧世代化や終端通知では即時削除せずretireする。退役時刻は最初の値を保持し、単調時計で猶予を計測する。旧記録を再活性化しない。

| 状態 | 意味 |
|---|---|
| Queued | TXキューに公開済み、送信準備前 |
| Prepared | TX側で送信準備済み |
| SentUnconfirmed | 送信呼出し成功。カーネル登録ACKではない |
| SendOutcomeUnknown | 送信結果不確定。登録の成否を断定しない |
| Observed | INFOを受信し、カーネル側での観測がある |
| NotSent | 送信前に破棄されたことを確認 |

早着INFOによるObservedをTX完了処理で格下げしない。送信前破棄はretireし、放置されたQueued記録を回収した後のTX準備は拒否する。カーネル登録成功とユーザー空間送信成功を同一視しない。

| 回収設定 | 現在値 |
|---|---:|
| 最大記録数 | 65,536 |
| retire後保持猶予 | 120秒 |
| sweep周期 | 10秒 |
| Queuedの未準備タイムアウト | 300秒 |

有限TTLはTX dispatch時にwire期限を算出する。無期限のsentinelと有限期限のoverflowを区別する。終端INFOがない場合はwire期限超過を観測してから単調時計の猶予後に回収し、壁時計の巻き戻りで期限超過の未確定観測を解除する。回収は監査上の保守的な保持終了であり、カーネル内Ticket削除の証明ではない。

容量上限はentry数であり、可変長メタデータの厳密なbyte上限ではない。容量不足時には任意のキャッシュ発行を見送るが、そのアクセスのAPPROVEをDENYに変更しない。ID 0（NotManaged、silent directory preload）には通常の監査メタデータ登録を要求しない。

### 2.3 相関不能時の証跡

INFOを受信した場合、相関情報がなくても元のEpoch、イベント時刻、Ticket ID、UID、残回数、カーネルから送信されたprogram/object identityを保存する。相関ステータスを `matched` または `metadata_missing` として明記する。旧schema 1.5ログでこの属性がない場合も閲覧可能とする。

メタデータがない場合、パス・hash・ポリシールールを推測で生成しない。logviewは `UNKNOWN (Metadata Missing)`、`FAST PATH (METADATA MISSING)` を表示し、自動ポリシー生成の対象から相関不能INFOを除く。カーネルINFOのdev/ino等はTicket由来の識別情報であって、消費時の現パスを再解決した結果ではない。

DRAIN中もINFOを処理対象とし、REQの吸収と区別する。受信後の解析失敗、監査キュー失敗、metadata miss、処理失敗、書込失敗を集約統計にする。カーネルでの送信前消失を検出できることまでは保証しない。

## 3. 自動試験とビルド

### 3.1 Rust自動試験

| 工程 | Workspace成功 | 失敗 | ignored |
|---|---:|---:|---:|
| C3最終 | 454 | 0 | 27 |
| C4b | 458 | 0 | 27 |
| C4c1 | 461 | 0 | 27 |
| C4c2 | 467 | 0 | 27 |
| C4c3 | 475 | 0 | 27 |
| C4c4 | 480 | 0 | 27 |
| C4d1 | 486 | 0 | 27 |
| C4d2 | 494 | 0 | 27 |
| C4d3 | 501 | 0 | 27 |
| C4d4 | 510 | 0 | 27 |
| C4e1（通常feature） | 510 | 0 | 27 |

最終内訳: pam_teal 10、teal-cli 23、teal-logview 25、mailer 38、notify-protocol 7、policy-engine 35、teald lib 352、teald統合20。合計510件。ignoredはpam_teal 4、teald lib 23。

非default `c4e-test-hold` の抽出試験5件（対象選択・取得順・retire、実際のSTART完了条件等）は別途成功した。通常Workspace合計に重複加算しない。C4b抽出試験5件は個別報告書参照。自動試験数は各段階の実行結果集計であり、差分がそのまま追加テスト件数を表すとは限らない。

検証対象: wire属性と時刻、世代違い同一ID、実REQパス、監査型分離、queue cancellation/closure、容量競合、退役時刻保持、wire expiry overflow、壁時計rollback、dispatch完了と早着INFO、未送信回収、metadata_missing、旧ログ互換・自動ポリシー生成除外。これらのうち容量飽和や送信失敗、壁時計変更等は単体試験であり、すべて実機で故障注入したわけではない。

### 3.2 実機構成

- QEMU隔離VM `teal-uefi-test`、Ubuntu 24.04.5 LTS x86_64。
- カーネル: 6.8.12-teal-c4b、LLVM 17。C4bビルド成功。既存objtool警告1,547件はC3fとの差分なし（C4b個別報告書）。KUnitは未実行。
- 役割: tealadmin UID1001、security_officer (toshiyuki) UID1000、tealuser UID1002、sysadmin UID1003。
- Guard: 50件、canonical 1811 bytes、SHA256 `2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c`。試験用ルールの変更でdigestが一定なのはGuard保護対象に変更がないことと整合する。全ポリシー同一を保証するdigestではない。

| 最終生成物 | SHA-256 |
|---|---|
| 通常teald | 52778872640a3754b95e03849607cf3d8bc0691b2aa6f488577cda3b1c1c780a |
| teal-logview | c723844011adb2386860259cea21ea7311b1b84541456c8e599fa3f1daffd8bc |
| 試験専用teald | 1969c8c084aaddcff821c9b332a592215ab4eefbe16c0103880bd3102a84c5dc |

通常releaseビルド2m17.286s、試験用releaseビルド5m38.682s。試験版は別target directoryから `/usr/local/sbin/teald-c4e-test` に配置（root:root、0700）、通常版を上書きしない。通常版とlogviewは生成物・導入先hash一致、試験後にも通常版hash一致を確認。旧バイナリはバックアップを保持。

C4b導入時に新OS起動でEpoch 1となる前に旧稼働期間のaudit.jsonlを手動退避し、新規ログと分離した。以後同一OS稼働期間でteald単独再起動し、Epochを引き継いだ。自動boot時rotationは未実装。

## 4. 実機試験: C4bおよび通常版初期確認

C4b個別報告書の7項目合格（REGISTER/READY v7、Guard、通常Ticket発行/消費、Epoch・イベント時刻、GC期限切れ、TTL内のモード遷移、logview）。Epoch 4のT-000000027は発行・消費・EXPIREDで同一Epoch/IDを維持した。EXPIREDは発行ログから約163秒、TTL120秒、GC周期60秒と整合する。

C4d4/C4e導入後、通常版をREGISTER（Epoch 8）、START（9）、通常READ3回（rc=0）で確認。Epoch 9のT-000000005についてACCESS_ALLOWEDとCONSUMED2件を観測した。

## 5. C4e3・C4e4: 決定的遅延INFO試験

### 5.1 試験方法

非default feature `c4e-test-hold` を有効化した専用バイナリのみで、環境変数 `TEAL_C4E_TEST_HOLD=1` を指定する。UID1001、/usr/bin/cat、READ、/opt/teal-test/b054-normal.txt、test-b054-normal、現Epoch、非ゼロIDかつ残回数ありの実CONSUMED INFOに限定する。

同一Ticketの連続2件を通常の相関処理前に一時保留する。最初をMatched、次をEvictedとし、後者は残回数がちょうど1減っていることを要求する。元のINFOは変更しない。共有mapのguardをawait中に保持しない。STOP・START後の元Epoch+2、START完了が確認できてからMatchedを再開。Evictedは実際のretireを観測し、通常Sweepによる回収・metadata消失まで待つ。360秒timeoutやINVALIDは試験不成立であり、元INFOは通常処理へ戻す。

起動例（隔離VMのみ）:

```bash
sudo env TEAL_C4E_TEST_HOLD=1 /usr/local/sbin/teald-c4e-test
```

### 5.2 実測結果（2026-12-18 UTC）

通常版STOP10 → 試験版REGISTER11 (AUDIT) → START12 (ENFORCE)。対象3回READすべて成功。初回Slow PathでT-000000004を発行。

| 項目 | Matched | Evicted |
|---|---|---|
| HOLD (経過秒) | 54943.212612 | 54961.960677 |
| INFO epoch | 12 | 12 |
| Ticket ID | T-000000004 | T-000000004 |
| event_time_ns | 1797567809930756609 | 1797567828678710580 |
| uses_left | 99 | 98 |
| RESUME (経過秒) | 55014.521073 | 55127.912987 |
| RESUME時の現Epoch | 14 | 14 |
| HOLD→RESUME | 約71.31秒 | 約165.95秒 |
| 最終JSONのts (UTC) | 04:23:29.930756609Z | 04:23:48.678710580Z |
| correlation_status | matched | metadata_missing |
| subject.path | /usr/bin/cat | - |
| subject.hash | SHA256保存 | HASH_NOT_CALCULATED |
| kernel_program dev/ino | 264241152 / 524 | 264241152 / 524 |
| object.path | /opt/teal-test/b054-normal.txt | - |
| object dev/ino | 264241152 / 1092584 | 264241152 / 1092584 |
| policy_rule | cached | - |
| uid | 1001 | 1001 |

STOP13 ACKは55002.313847、START14 READY ACKは55014.517860。MatchedはSTART直後に再開。Evictedは55127.869643の実Sweepの直後に再開し、元のSTOP ACKから約125.60秒後である。120秒猶予と10秒周期Sweepに整合する。HOLDと最終JSONの時刻は双方ともns単位一致。INVALID/TIMEOUTは観測されず、両INFOが通常証跡処理を通過した。

logviewでは同じepoch=12/T-000000004の発行ログとCONSUMED2件を表示し、EvictedのTARGETはUNKNOWN (Metadata Missing)、RESULTはFAST PATH (METADATA MISSING)。元の発行ログが残っていても相関不能を隠す補完は行わなかった。

INFO_AUDIT_HEALTH (55137.869410):

| 項目 | 値 |
|---|---:|
| parse_failed_total | 0 |
| audit_queue_failed_total | 0 |
| ticket_metadata_missing_total | 1 |
| processing_failed_total | 0 |
| write_failed_total | 0 |

意図したmetadata missの1件を確認。統計は受信後の処理に関する観測であり、未受信INFOがないことの証明ではない。

Epoch 14で同じファイルに2回READ成功。04:33:23.455918124 ACCESS_ALLOWED、04:33:25.488493146 TICKET_CONSUMED、新Ticket T-000000046。旧INFOの監査相関が新世代のアクセス許可の再利用につながらないことと整合する。

STOP15、AUDITで生JSONを確認後、試験版を終了。通常版への切替時に両daemonが同時起動していないことを確認。

## 6. C4e5: 通常版での回帰試験

### 6.1 起動・通常Ticket（C4e5-1/2）

通常版hash確認後REGISTER16、Guard同期50件、DRAIN→AUDIT、SSH再ログイン・管理者再登録、START17。Guard検証成功。C4E_TEST_HOLDは出力されていない。

Epoch17: test-b054-normalによる2回READはいずれもrc=0。
04:41:17.587936815 ACCESS_ALLOWED、04:41:19.624088780 TICKET_CONSUMED。同一T-000000003、具体パス一致。

### 6.2 MPA（C4e5-3/4/5）

既存B05.4ルール（UID1001、/usr/bin/cat、TTL120秒、max_uses100、security_officer 1名）を使用。

| ケース | 実測 | 判定 |
|---|---|---|
| 承認済Draft | Epoch17 T-000000016承認・2回READ成功 | PASS |
| 未承認Draft | T-000000019未承認のままREAD拒否 | PASS |
| 旧Ticket失効 | STOP18/START19後、両対象READ拒否 | PASS |
| 旧Draft再承認 | no such pending ticket、list空 | PASS |
| 新世代で再承認 | T-000000057承認、2回READ成功 | PASS |

Epoch17の発行ログ04:46:22.615379107、消費04:46:48.086272797、Epoch19拒否04:47:45.303209938。発行ログから拒否まで約82.69秒で設定TTL120秒未満、100回の上限にも達していない。単なる期限切れ・回数枯渇ではなく、世代境界による無効化に整合する。新世代では04:49:04.603189365 TICKET_ISSUED、04:49:16.394508290 TICKET_CONSUMEDを観測。

### 6.3 Self-Baking（C4e5-6）

STOP20、C3cと同じ92-test-c3c-self-baking.jsonを承認適用（Epoch21）、START22。tmpfs上のprobeを再作成。UID1002、c3c-self-baking-test、anchor READ許可（SILENT_IO/INHERIT=true、NAMELESS_IPC=false、TTL600秒、100回、strict）、probeは明示deny。

親PID38702、永続子PID38704を同一プロセスのまま保持。

| 段階 | 親 | 永続子 | 新規fork子 |
|---|---|---|---|
| Epoch22 anchor前 | EACCES | — | — |
| Epoch22 anchor2回READ後 | 成功 | 成功 | 成功 |
| STOP23/START24後、anchor再取得前 | EACCES | EACCES | EACCES |
| Epoch24 anchor2回READ後 | 成功 | EACCES | 成功 |

anchorのACCESS_ALLOWED/CONSUMEDはEpoch22 T-000000083、Epoch24 T-000000094。probeのACCESS_DENIEDはそれぞれ1件・4件。Self-Bakingで成功したprobeの許可ログはなし。旧権限を再利用できず、親の新権限取得によって旧永続子の権限も復活しない。新規forkは新世代の有効権限を継承した。

この試験はSelf-Baking用の隔離VM例外の検証で、一般的なDENY回避を正当化するものではない。NAMELESS_IPC単独やREADY開閉直前の並行forkは未試験。

### 6.4 SILENT_IOディレクトリTicket（C4e5-7）

STOP25、C3c試験用92を撤去し93-test-c4e-silent-io.jsonに置換してEpoch26に適用。/usr/bin/catのREAD、prefix:/opt/teal-test/c4e-silent/、allow、silent_io=true、audit_level=silent。テスト用ファイルはext4上（tmpfsバイパスとの区別）。preloadのログは親directory dev=264241152/ino=1088021、1件。START27後も同じディレクトリを1件preload。

| 項目 | 実測 | 判定 |
|---|---|---|
| a.txt / b.txt / subdir/c.txt 初回READ | 3件成功 | PASS |
| 連続READ（100回×3） | 300回成功、失敗0 | PASS |
| 対象3パスのepoch27ログ | 0件 | PASS |
| 対象外c4e-silent-outside.txt | rc=1、ACCESS_DENIED | PASS |
| 通常b054-normal.txt | ACCESS_ALLOWED・TICKET_CONSUMED、T-000000157 | PASS |

対象外DENYは08:15:06.434993065、通常Ticket発行08:15:17.175193205、消費08:15:19.206175712。preloadログ自体は送信要求のキュー投入であってカーネル登録ACKではないが、対象内アクセス成功・ログ抑制と対象外拒否は実装の包括Ticket動作に整合する。UIDのマッチを例外扱いする既存SILENT_IO仕様は変更していないため、UID単位の分離試験とはしない。

旧包括Ticket無効化: STOP28 → 93の対象ルールをallowからdeny、audit_levelをsilentからstrictへ変更し承認適用29 → START30。preloadは29、30とも0件。3ファイル全てrc=1で拒否され、具体パス別にACCESS_DENIEDを3件記録した（UTC 08:24:30.322049521、08:24:30.360749788、08:24:30.385078165）。無期限の旧包括Ticketによる認可もログ抑制も、上記の複合運用手順後には再利用されなかった。POLICY_UPDATE単独や同時実行中における境界試験とは区別する。

## 7. ポリシー復元・最終状態

STOP31、ステージングで93をbundleとファイルから撤去し、元のポリシー構成へ復元。teal-cli diffでは93の2件のdenyルールの削除のみ、既存ルールはUNCHANGED。復元したStaged Policy Hashは検証前の値と一致:

```
e259e2d27ddbe2d892391a0087b4535c1bb983bcf4242fbca6bc6afb914e545b
```

承認後POLICY_UPDATE、GUARD_COMMIT/DAEMON_READY ACK、epoch32 Guard検証成功。bundleのpolicy_filesは次の8件。

- 00-teal-core.json
- 10-platform-trust.json
- 20-audit-evidence.json
- 30-management-sockets.json
- 31-enforce-prerequisites.json
- 40-security-notification.json
- 90-test-b054.json
- 91-test-c1-benchmark.json

| 最終観測 | 値 |
|---|---|
| 動作版 | 通常teald |
| カーネル | 6.8.12-teal-c4b |
| current / guard / last / policy epoch | 32 / 32 / 32 / 32 |
| runtime_mode / is_enforce | 0 / false (AUDIT) |
| daemon_ready / guard_state | true / READY |
| staged / is_flushed | false / false |
| Guard verified | true |
| Guard canonical entry / bytes | 50 / 1811 |
| Netlink drops / buffer_usage_pct | 0 / 0.0 |
| decision / audit / pending queues | 0 / 0 / 0 |
| is_storming | false |
| 管理承認待ち | No pending requests |
| silent directory preload | 0件 |

最終Sweep観測69817.168482ではentries=0、retired_evicted_total=207、expiry_unconfirmed_evicted_total=0、capacity_skipped_total=0、not_sent_evicted_total=0、queue_timeout_evicted_total=0（通常版プロセス起動からの統計）。ここでの0はテスト時点の観測であり、常時0を保証しない。

試験用の92、93は稼働bundleに含まれない。既存B05.4/C1の試験ルールは試験前の構成として維持。試験プログラムや試験ファイル・別名のテスト版バイナリは将来の試験用に残してよいが、通常運用で試験featureを有効化しない。

## 8. 残存課題・試験の限界

| 項目 | 現状・扱い |
|---|---|
| INFOのカーネル側喪失 | メモリ確保、属性構築、Netlink送信失敗等を含めた送信前消失の集約計測は未完。teald統計は受信後のみ |
| 耐クラッシュ・永続配信 | daemon/OSの異常終了時のINFO完全保存や電源断時のdurabilityは保証しない |
| OS再起動時ログ管理 | C4bでは手動分離。自動boot時rotation、複数稼働期間のログ管理は別の運用工程。Boot ID不採用 |
| 時刻・識別情報の限界 | kernel event ts保存済み。受信時刻・永続化時刻の個別保存や時計補正の追跡は未実装。発行パス/hashと消費時の実パス/hashを同一とみなさない |
| KUnit・カーネル警告 | C4b KUnit未実行、既存objtool警告未解消 |
| 負荷計測・容量調整 | 65,536件・120秒・10秒・300秒は初期設定。実機容量飽和、長時間負荷、メモリ・性能評価はC5以降 |
| 故障注入 | 実機でTX失敗・壁時計rollback・DRAIN中の意図的INFO・キュー飽和・ディスク失敗等の決定的再現は未実施。関連する一部はRust単体試験で確認 |
| 他操作・監査レベル | 実機はREAD中心。CONNECT/RENAME、standardの終端通知、並行終端/逆順INFO、NAMELESS_IPC単独などの全組合せは未実施 |
| 既存運用全体 | ignored 27件、全C1〜C3の全実機試験を再実施したわけではない。全システムのリリース可否判定は別途行う |
| 仕様書・運用文書 | C4設計と本報告書を記録し、実装構成仕様書や運用ガイドへの統合は別途要否を確認する |

## 9. 結論

C4の主要目的である、認可世代と独立した監査メタデータ管理、元のEpoch・イベント発生時刻の保持、遅延INFOの相関、相関不能時の証跡保存を実装し、隔離VMで計画した実機試験に合格した。通常Ticket、MPA、Self-Baking、SILENT_IOの回帰試験で退行は観測されなかった。

C4の実装・予定検証を完了とする。試験用ポリシーは元の構成に復元済み。最終観測は通常teald、Epoch32、AUDIT、Guard READY/verified=true。上記の残存課題は未解消・未試験として引き継ぐ。次工程はC5の全体回帰・長時間負荷・比較性能評価の計画および残存課題の優先順位整理とする。

本報告書をGit管理に追加すること。報告書作成時点では本書自身のコミット・pushは未実施。

## 付録: 根拠ログの対応

日時部分は提供された添付テキストのファイル名（UTC）。各ログはユーザーが隔離VMで実行した記録。

| 根拠 | 対応 |
|---|---|
| 20261217-124221 | C4b Rust試験 |
| 20261217-224244 / 230140 | C4c1/2 |
| 20261218-000545 / 002057 | C4c3/4 |
| 20261218-023340 / 025013 / 030350 / 032050 | C4d1〜4 |
| 20261218-035610 | C4e1抽出5件、通常Workspace510件 |
| 20261218-040926 / 041800 | Git、ビルド、導入、通常初期確認 |
| 20261218-042825、次のチャット貼付結果 | Matched/EvictedのHOLD/RESUMEとJSONL最終確認 |
| 20261218-044325 | 通常版復帰・通常Ticket |
| 20261218-045119 | MPA回帰 |
| 20261218-050907 | Self-Baking回帰 |
| 20261218-081807 / 082621 | SILENT_IO回帰と無効化 |
| 20261218-083309 | 試験用ポリシー撤去、Epoch32 |
