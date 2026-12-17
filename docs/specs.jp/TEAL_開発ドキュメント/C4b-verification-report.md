# TEAL C4b 実装・検証報告書

- 作成日: 2026-12-17
- 対象: Fast Path Ticket INFOの世代・イベント時刻保証と監査ログ相関の世代化
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `2216b2ac835e5b19cdde7beb21f9b744b757d329`（C3検証報告）
- 設計: `C4a-audit-correlation-design.md` 改訂1
- パッチ: `C4b-ticket-info-epoch-time.patch`
- パッチSHA-256: `fe1d43428ab041eef5f51cb24b57e8f0fb9854adec0f01fac2e4e346ad7660fa`
- 判定: **C4bの予定した実機確認7項目合格。Rust単体・全体回帰試験合格。KUnit、追加の故障注入・未試験経路は残存。コミット・push前。**
- 確認方法: ユーザー提供の隔離VMの実行ログ、ビルドログ、適用パッチのソース確認。報告書作成者がVM上で再実行した結果ではない。
- 時刻表記: 実測ログはUTC。

## 1. 目的と範囲

C3で確立したモード切替とEpochの認可境界を維持しつつ、カーネルで確定したTicketの消費またはGCによる期限切れの観測を元のTicket世代に結び付ける。INFO受信時点の現Epochやteald処理時の時計で上書きしない。

同一OS稼働期間内の監査相関キーをEpochとTicket IDの組み合わせとする。teald単独の再起動による世代変更はカーネルのEpochで区別する。OS再起動時の監査ログ分離は別途運用工程で行い、Boot IDは追加しない。SILENT_IOの包括範囲や通知省略は変更しない。

INFOはLSM認可確定に伴うTicket消費または期限切れ検知の証跡であり、syscall全体の完了や実データ転送を証明するものではない。C4bはINFOの識別・時刻保証を扱い、古いINFOの完全な保持・永続配信を保証しない。

## 2. 実装仕様

| 項目 | C4b変更 |
|---|---|
| カーネルINFO | CONSUMED/EXPIREDに既存TLVの `TEAL_ATTR_EPOCH`（u32）と `TEAL_ATTR_EVENT_TIME_NS`（u64、CLOCK_REALTIME、ns）を追加 |
| Epoch | 当該Ticket自身のEpochを採用。送信時の現Epochで再ラベルしない |
| CONSUMED時刻 | ファイル系・CONNECT系Fast PathのTicket消費・認可確定時に状態ロック下で取得 |
| EXPIRED時刻 | GCが期限切れを検出した時点。厳密なTTL到達時刻とは異なる |
| 通知範囲 | strictは既存の毎回通知、standardは既存の終端等の通知、silentおよび予約ID0の省略を維持。通知しない消費に新規時計取得を追加しない |
| Netlink解析 | Ticket INFOの必須属性、重複・不正長、ゼロEpoch/予約ID0を検査。不完全な属性構築時は送信を中止 |
| READY | REGISTERの必須READYプロトコルをv6からv7へ更新。新tealdはv7を要求。旧カーネルと混在させない |
| ACTIVE_TICKETS | `DashMap<(u32, String), ApprovedTicket>` に変更。既存T-形式を保持。終端処理も該当Epoch/IDのみ |
| 監査ログ | INFOとメタデータのEpoch/ID一致を要求。JSONL schema 1.5を維持、INFOのEpoch・時刻で記録 |
| teal-logview | TicketIndexをEpoch/ID複合キーに変更。別世代同IDの親ログを選択・削除しない |

認可条件、MODE_SWITCH、REQ admission epoch、既存EPOCH_MISMATCH通知の意味、C3のテスト専用feature（非defaultのc3f-test-hold）は変更しない。

修正ファイル: 8件、386行追加・180行削除（ユーザーのgit diff --statと一致）。

- kernel/security/teal/teal_lsm.c
- src/teald/src/netlink.rs
- src/teald/src/types.rs
- src/teald/src/worker/audit.rs
- src/teald/src/worker/admin.rs
- src/teald/src/worker/decision.rs
- src/teald/src/evidence/mod.rs
- src/teal-logview/src/main.rs

## 3. ビルド、単体試験、インストール

### 3.1 Rust試験

| コマンド | 成功 | 失敗 | ignored |
|---|---:|---:|---:|
| cargo test -p teald c4b_ -- --nocapture | 4 | 0 | 0 |
| cargo test -p teal-logview c4b_ -- --nocapture | 1 | 0 | 0 |
| cargo test --workspace | 458 | 0 | 27 |

全体試験458件には上記のC4b固有試験5件を含む。ignoredは未実行の既存個別実行用試験であり、成功に加算しない。

C4b固有試験:

- c4b_info_ticket_wire_preserves_generation_and_time
- c4b_info_rejects_invalid_epoch_and_time
- c4b_same_id_different_epoch_never_cross_correlates
- c4b_fast_path_log_uses_kernel_epoch_and_time_not_processing_time
- c4b_logview_never_uses_same_id_from_another_epoch

既存READYプロトコル受理・拒否試験もv7に更新し、workspace試験で確認。C1〜C3関連のRust試験も成功したが、各工程の実機試験をすべて再実施したわけではない。

### 3.2 カーネルおよびリリースビルド

- カーネル: Linux 6.8.12-teal-c4b、Clang/LLVM 17、既存のカーネルビルド環境。
- C4b-kernel-build.log: teal_lsm.o、teal_rs.o、vmlinux、modules、bzImage生成成功（#16）。コンパイルエラー0。
- objtool RETHUNK関連警告1,547件。C3f-kernel-build.logと警告行の集合が完全一致、新規警告0。既存警告は未解消。
- カーネルKUnit試験 `teal_c4b_ticket_info_snapshot_kunit` は追加済みだが、今回の実行証跡はなく未検証。
- cargo build --release -p teald -p teal-logview: 成功、2m56.491s（real）。
- ビルド・インストール後のSHA-256一致:

| バイナリ | SHA-256 |
|---|---|
| teald | a7b23dd7c853e03fb00533655bc1fec06d820884cab20e16d1c2c3fe24d7e92c |
| teal-logview | 004d62e98b7241d51eb9b74ca34a9bc0cfd87dccf1c60ab724fc0693bc8e59e1 |

### 3.3 VMでのインストールと起動

Ubuntu 24.04.5 LTSの隔離VM。新カーネル・initramfs・モジュール・GRUB更新成功。uname -rは6.8.12-teal-c4b、LSM一覧はcapability,lockdown,yama,apparmor,bpf,teal。旧C3カーネル6.8.12-teal-c3b3bおよび旧teald/logviewのバックアップを保持。変更対象のユーザー空間バイナリ2件のみ入替。

再起動前のtealdはAUDIT/Epoch 21。停止と再起動後、新カーネルのREGISTERはEpoch 1。teald起動前に既存audit.jsonl（917MB）を `audit.jsonl.pre-C4b-20261217-131319` に手動退避し、属性を引き継いだ0行のaudit.jsonlで開始。ログの削除は行っていない。自動ローテーションは未実装であり、旧OS稼働期間と現ログの混在を避けるための手動運用。

## 4. 実機確認

### 4.1 初期化・モード遷移（C4b-01、02）

新tealdはREGISTER/Guard同期/DAEMON_READYを成功し、Epoch 1でAUDIT・DRAINから通常AUDITへ移行。v7必須解析を通って起動したことにより、新版同士のプロトコル互換を確認した。旧版の実機組合せによる起動拒否は未試験。

初期Guard 50件、canonical digestは次のとおり。試験中ポリシー変更なし、各guard-verifyのmanifestとkernel digestが一致。

```
2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c
```

PAM経由のSSHログインと管理者登録（tealadmin UID 1001、security_officer UID 1000）も成功した。

| 操作 | Epoch | Mode | 観測 |
|---|---:|---|---|
| 新OS起動後REGISTER | 1 | AUDIT | Guard/READY確認、verified=true |
| START | 2 | ENFORCE | MODE_SWITCH/READY ACK、verified=true |
| STOP（MPA承認） | 3 | AUDIT | MODE_SWITCH/READY ACK、verified=true |
| START | 4 | ENFORCE | MODE_SWITCH/READY ACK、verified=true |
| STOP（MPA承認） | 5 | AUDIT | statusでis_enforce=false、Epoch 5 |
| START | 6 | ENFORCE | MODE_SWITCH/READY ACK、verified=true |

最後に確認したGuard状態: Epoch 6でcurrent/guard/last/policy epochが一致、Guard READY、daemon_ready=true、staged=false、runtime_mode=1。提供されたstatusではNetlink drops=0。Epoch 5の完全なguard-verifyは未取得。

### 4.2 通常ALLOW、CONSUMED、表示（C4b-03、04、07）

既存test-b054-normalを使用。UID 1001、/usr/bin/cat、/opt/teal-test/b054-normal.txt、READ、effect allow、strict、max_uses=100、pre_approval enabled TTL 120秒、全ticket_profile flag false。

Epoch 2: cat 2回ともrc=0、以下を観測。

| UTC | Log type | Epoch | Ticket ID |
|---|---|---:|---|
| 13:20:30.878857186 | ACCESS_ALLOWED | 2 | T-000000005 |
| 13:20:33.929069837 | TICKET_CONSUMED | 2 | T-000000005 |

2回目READを囲むdateの時刻は13:20:33.916255761と13:20:33.937789267。CONSUMEDのtsはその区間内、開始から12.814076ms後。JSONL直接確認でepoch=2、ticket_context.ticket_id=T-000000005、uses_left=99、policy_rule=cached、対象path、inode=1092584、device_id=264241152、subject hashが発行ログと一致した。1回目のJSONLではticket_context=nullだが、teal-logviewの発行証跡側から同じTicket IDが表示された。

Fast Pathで記録するtsがカーネル時刻由来であることはソース・単体試験で確認している。実機の手動時刻挟み込みだけではteald処理時刻との厳密な識別はできない（故障注入・意図的遅延は別途）。

ENFORCE中のsudo jqによるaudit.jsonl直接閲覧はPermission denied、sudo teal-logviewは閲覧可能。STOP後にはjq閲覧が成功した。管理ポリシーの既存動作と整合する観測であり、原因ルールの個別追跡やroot保護全般の再検証ではない。

### 4.3 GC期限切れ（C4b-05）

Epoch 4で同じファイルへ2回アクセス、rc=0/0。STOPせず対象への追加アクセスなしで190秒待機した後もENFORCE/Epoch 4。

| UTC | Log type | Epoch | Ticket ID |
|---|---|---:|---|
| 13:26:34.930962515 | ACCESS_ALLOWED | 4 | T-000000027 |
| 13:26:37.963362747 | TICKET_CONSUMED | 4 | T-000000027 |
| 13:29:18.067108314 | TICKET_EXPIRED | 4 | T-000000027 |

3ログのTicket ID、Epoch、対象パスが一致。発行ログからEXPIREDまで163.136145799秒、設定TTL120秒との差は約43.14秒。GC周期60秒に整合する。発行ログ時刻はカーネル登録の正確な時刻ではないため、この差は目安である。GCによる期限切れ検出時刻はTTL到達時刻と同義ではない。期限切れ後の再アクセスは4.4で新規Ticket発行を観測。

### 4.4 TTL内のSTART/STOP回帰（C4b-06）

Epoch 4の期限切れ済みTicketとは別に再アクセスして新規Ticketを発行。TTL120秒以内にSTOP（MPA承認）とSTARTを行い、Epoch 6の2回のアクセスは再度成功した。

| UTC | Log type | Epoch | Ticket ID |
|---|---|---:|---|
| 13:34:01.066132313 | ACCESS_ALLOWED | 4 | T-000000036 |
| 13:34:01.070332895 | TICKET_CONSUMED | 4 | T-000000036 |
| 13:35:05.662560856 | ACCESS_ALLOWED | 6 | T-000000049 |
| 13:35:05.665403198 | TICKET_CONSUMED | 6 | T-000000049 |

旧Ticket発行ログから新Ticket発行ログまで64.596428543秒（TTL120秒より短い）。Epoch 5へ移行後、STARTによりEpoch 6でGuard/READY整合を確認。Epoch 6の1回目READは旧TicketによるFAST PATHではなく新規評価・発行、2回目は新TicketのFAST PATHとなった。旧Ticketの再利用は観測されず、同一パスのログもEpoch 4と6で区別できている。

これは通常Ticketのモード切替回帰である。C3の全MPA/Self-Baking/遅延REQ実機試験を再実行したことや、同じTicket IDを跨世代で実機生成したことは意味しない。

## 5. 判定一覧

| 実機確認ID | 内容 | 判定 |
|---|---|---|
| C4b-01 | 新版REGISTER/READY v7 | PASS |
| C4b-02 | 初期Epoch/Guard同期 | PASS |
| C4b-03 | 通常Ticket発行・消費 | PASS |
| C4b-04 | CONSUMED Epoch・時刻 | PASS（時刻の由来は単体試験・ソースで確認） |
| C4b-05 | EXPIRED Epoch・時刻 | PASS |
| C4b-06 | TTL内START/STOP回帰（通常Ticket） | PASS |
| C4b-07 | teal-logview表示・世代フィルタ | PASS |

世代を跨ぐ同一Ticket IDの隔離、不正INFO属性拒否、時刻の由来については追加したRust試験・既存READY試験の合格も根拠とする。実機確認は通常ファイルREAD・strict監査レベルが中心。

## 6. 残存課題と次工程

- C4bではACTIVE_TICKETSの値型がApprovedTicketのまま。C4cで認可型と監査型を分離し、通常TicketにREQの具体的パス（RENAME先等も含む）を保存する。
- キュー投入とメタデータ登録はまだ別処理。先行登録と世代gate付きqueue permit統合、未送信失敗の処理をC4cで実施。
- Epoch変更時clear、終端INFO時削除、未知INFOのWARNだけの扱いは残る。遅延・逆順・終端後INFOの保持、適切な回収、欠落等の可視化はC4c/C4d。C4bは誤相関を防ぐが完全相関を保証しない。
- 同一ID異Epochの実機故障注入、INFO遅延/重複/欠落等の試験、CONNECT/RENAME等の別操作系、SILENT_IO/standard/ID0の新旧通知量の実測、KUnit実行は今回の実機証跡に含まれない。既存の監査レベル契約はソース上維持する設計。
- OS再起動時の自動ログローテーション、監査ログ世代の運用管理は独立課題。Boot IDは導入しない。
- objtool警告、ignored試験、全C1〜C3実機回帰・負荷性能等は未解決または未実施の範囲を維持する。

C4bの実装・主要検証を完了とし、本体と本報告書をgit管理に追加する。次はC4c（監査メタデータ構造分離、具体的パス保存、登録順序整合、retire化）へ進む。試験時点の最後の観測はEpoch 6、ENFORCE。後続の作業でポリシーや実装ファイルを変更する場合は通常の管理手順でAUDITへ切り替えること。
