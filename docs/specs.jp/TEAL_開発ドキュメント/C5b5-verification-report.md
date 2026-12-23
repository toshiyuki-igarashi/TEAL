# TEAL C5b5 実装・検証報告書

- 作成日: 2026-12-23 (JST)
- 対象: RENAME / UNLINK / DELETE (RMDIR) / CONNECT の認可・MPA・キャッシュ境界と監査表示
- Branch: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `74fc0b7`（C5a総点検・検証計画）
- 最終実装コミット: `dac50d3`
- 検証期間: 2026-12-19〜2026-12-23
- 判定: **今回実施した対象操作の実機試験とC5b5cの回帰試験は合格。発見したUNLINKおよびCONNECTの不具合は修正後に再検証済み。残存事項は第10節に記録する。**
- 根拠: 開発時の差分・ユーザー提供のVM実行ログ、ビルドログ、Gitログ。報告書作成時にVM上で新規試験を実行したものではない。
- 以下の実機時刻はUTC。EpochとTicket IDは同一OS稼働期間内で解釈する。

## 1. 目的と試験の位置付け

C1〜C4で整備したEpoch境界、MPA承認、Ticketライフサイクル、監査相関を前提に、READ以外の操作に対しても、認可範囲がポリシーの指定を越えないことを実機で確認する。

C5aの総合検証計画のうちC5bの対象操作別回帰の一部であり、TEAL全体の安全性・性能・リリース適格性を保証する報告ではない。

- AUDITでは実操作を妨げず、ポリシー評価の結果を記録する。
- ENFORCEでは未承認の対象を拒否し、正規MPA承認後に認可範囲内の操作を許可する。
- MPA承認済みの対象と未承認の別対象を区別する。
- Fast Pathはカーネル側で認可対象を適切に識別できる範囲に限定する。
- 既存の通常ファイルキャッシュ、Self-Baking、SILENT_IOの意図した機能を維持する。

## 2. 環境と変更履歴

### 2.1 実機環境

| 項目 | 内容 |
|---|---|
| VM | teal-uefi-test、QEMU/KVM |
| OS | Ubuntu 24.04.5 LTS、x86_64 |
| Kernel | Linux 6.8.12-teal-c4b → 6.8.12-teal-c5b5 → 6.8.12-teal-c5b5c |
| teald | v0.5.0、通常releaseビルド |
| teal-logview | v0.5.0、通常releaseビルド |
| Kernel build | LLVM=-17、LIBCLANG_PATH=/usr/lib/llvm-17/lib、O=../kernel_build_v6.8 |
| 操作主体 | tealadmin (UID 1001) |
| MPA承認者 | toshiyuki (UID 1000)、security_officer |
| OS管理・監査閲覧 | sysadmin (UID 1003) |
| 試験プログラム | /usr/bin/python3.12、/usr/local/bin/c5b5c-ipc-test、/usr/bin/cat |
| 試験対象 | /opt/teal-test 以下の専用ファイル・UNIXソケット、およびloopbackの試験サービス |

試験ポリシーは通常のステージング・MPA承認経由で更新した。カーネル再起動時には旧監査ログを分離保全し、Epochが1から始まる新しい稼働期間と区別した。

### 2.2 コミット

| コミット | 内容 | 変更量 |
|---|---|---|
| ca1a0e0 | fix(kernel): distinguish UNLINK from DELETE in event mapping | 1 file、+1/-1 |
| ceb5f2d | fix(connect): restrict cached authorization to abstract UNIX sockets | 6 files、+283/-27 |
| dac50d3 | fix(logview): preserve matched pathless CONNECT audit targets | 1 file、+113/-3 |

各コミットのpush成功とworking tree cleanをユーザーの端末出力で確認した。最終pushは `ca1a0e0..dac50d3`。

C5b5cの認可修正は kernel/security/teal/teal_lsm.c、tealdのnetlink.rs、ticket.rs、types.rs、worker/audit.rs、worker/decision.rs。表示修正は teal-logview/src/main.rs に分離した。

## 3. RENAME

### 3.1 試験条件

- 試験ルール: test-c5b5-rename
- 操作: Python os.rename()
- ソース: /opt/teal-test/c5b5/rename-src.txt
- 許可対象の移動先: rename-dst.txt
- 承認対象外の移動先: rename-other.txt
- TTL 120秒、max_uses=1、security_officer 1名承認
- Guardのmanifestにsrc/dstのEXACT、RENAME (op_mask=32)、target_mask=3を確認

### 3.2 結果

| モード / Epoch | 操作 | 実測 |
|---|---|---|
| AUDIT / 46 | src → dst、元に戻す | 成功 |
| ENFORCE / 47 | 未承認 src → dst | EACCES |
| ENFORCE / 47 | 承認後 src → other | EACCES |
| ENFORCE / 47 | 承認後 src → dst | 成功 |

承認Ticketは T-000000709。01:06:51の別移動先への操作は拒否され、01:07:23までに承認対象への移動は成功した。inode 1092433が維持され、実際のファイル名変更も確認した。

監査ログはAUDIT時に ACCESS_ALLOWED / NEEDAPPROVAL、ENFORCE未承認時に ACCESS_DENIED、承認時に TICKET_ISSUED、別移動先への拒否時に ACCESS_DENIED を記録した。提供された抽出ログには成功時のTICKET_CONSUMEDは現れていない。ここでは実操作の結果を合格根拠とし、消費INFOの完全性や、同一オブジェクト再作成によるmax_usesの独立検証までは主張しない。

## 4. UNLINKとDELETE (RMDIR)

### 4.1 発見された不具合と修正

修正前のEpoch 49/50（2026-12-19）では、os.unlink()のイベントがDELETEと記録された。UNLINKルールでMPA承認した T-000000738 が発行されたものの、承認対象のUNLINKもEACCESになった。

原因は kernel/security/teal/teal_rs.rs の action_name_for_event() におけるイベント名称の対応誤り。

```rust
EVENT_DELETE => Some("DELETE"), // rmdir用
EVENT_UNLINK => Some("UNLINK"), // unlink用（修正前はDELETE）
```

UNLINKとディレクトリ削除用DELETEを分離した。コミット ca1a0e0。既存のDELETEポリシーがUNLINKにも有効であるとは見なさない。運用ポリシーは実際の操作に対応するアクションの指定を確認する必要がある。

### 4.2 UNLINK再検証

カーネル6.8.12-teal-c5b5、新しいOS稼働期間のEpoch 1/2。試験ルール test-c5b5-unlink-target / test-c5b5-unlink-other。

| モード / Epoch | 操作 | 実測 |
|---|---|---|
| AUDIT / 1 | target UNLINK | 成功、NEEDAPPROVAL |
| ENFORCE / 2 | 未承認 target | EACCES |
| ENFORCE / 2 | 未承認 other | EACCES |
| ENFORCE / 2 | target承認後のother | EACCES |
| ENFORCE / 2 | 承認対象target | 成功、ファイル消失 |
| ENFORCE / 2 | 承認対象操作後のother | EACCES、ファイル残存 |

Ticket T-000000010、TTL 120秒、max_uses=1。監査ログのACTIONはUNLINKとなり、対象別ルールIDも正しく記録された。2026-12-22 02:58:03のTICKET_ISSUEDと02:58:15の実操作結果を照合した。

### 4.3 RMDIR回帰

試験ルール test-c5b5-rmdir、対象 /opt/teal-test/c5b5/rmdir-target、Python os.rmdir()、TTL 120秒、max_uses=1。

| モード / Epoch | 操作 | 実測 |
|---|---|---|
| AUDIT / 5 | RMDIR | 成功、ACTION=DELETE、NEEDAPPROVAL |
| ENFORCE / 6 | 未承認RMDIR | EACCES、ディレクトリ残存 |
| ENFORCE / 6 | MPA承認後RMDIR | 成功、ディレクトリ消失 |

Ticket T-000000037。2026-12-22 04:28:20発行、04:28:31の操作成功を確認。UNLINKの修正によってRMDIRのDELETEマッピングが変化していないことを確認した。

UNLINK/RMDIRともに成功時のCONSUMEDは提供されたパス抽出ログには現れていない。別途、全監査レベルのINFO出力条件と証跡の完全性を評価する。

## 5. CONNECTの認可境界

### 5.1 修正前の問題（2026-12-23）

カーネル6.8.12-teal-c5b5、Epoch 2 (AUDIT) / 3 (ENFORCE)。2個のファイル名付きAF_UNIX SOCK_STREAMリスナーに対し、それぞれ独立したMPA対象ルールを設定した。

- connect-target.sock: test-c5b5-connect-target
- connect-other.sock: test-c5b5-connect-other

未承認時は両方ともEACCES。targetのみに T-000000010 (TTL 120秒、max_uses=1) を承認したところ、targetに続いて未承認のotherも接続成功した。サーバーのaccept記録でも実接続を確認した。

01:57:47のTICKET_CONSUMEDは承認対象targetの監査メタデータに相関していた。一方で同時期の実操作はotherへの接続である。この時点では、監査表示だけの問題ではなく、接続先の認可範囲が広がる実際の不具合であった。

原因: 既存CONNECTキャッシュが使用する対象dev/ino=0のキーは、接続先を区別できない。ファイル用Ticketの表現をそのまま接続先指定CONNECTに用いると、異なる接続先を識別する保証がない。

### 5.2 合意した設計方針

1. UNIXドメインソケットへの接続制御はTEALの基本機能として維持する。
2. 接続先を指定したCONNECTは当面Slow Pathで正確に認可する。MPA承認の期限・回数・世代等を維持する。
3. SubjectOnly、SILENT_IO、NAMELESS_IPCの既存の高速化は、認可範囲を確認して維持する。ただしキャッシュによるCONNECT許可は実アドレスがabstract AF_UNIXである場合に限定する。
4. IPアドレス・ポート番号・UNIXソケットを含む統一的な接続先の識別とFast PathはTEAL-NET設計時に検討する。

ファイル名付きUNIXソケットを管理デーモン等のIPCアクセス制御対象にできることと、そのパスが示すサーバーの実体同一性を保証することは別である。本修正は前者の認可境界を修正するもので、後者や全IPC経路の保護を完成させるものではない。

### 5.3 実装

カーネル:

- READY protocol v8（v7までのEpoch・INFO等の契約を維持）を広告する。
- 明示的な内部フラグ TEAL_TICKET_FLG_UNIX_ABSTRACT_CONNECT (1 << 7) を追加する。
- teal_is_abstract_unix_connect() はAF_UNIX、長さの上下限、sun_path[0]のNULを検査する。空のabstractアドレスは対象外。絶対・相対パス名、AF_INET/AF_INET6は対象外。
- CONNECT TicketはCONNECT単独、上記内部フラグおよびSILENT_IOまたはNAMELESS_IPC、非ゼロTicket ID、対象・新対象dev/inoがすべて0であることを要求する。
- socket_connectのキャッシュ照合およびCONNECTにおけるSelf-Bakingを実際のabstract AF_UNIXアドレスに限定する。既存管理ソケット除外も維持する。

teald:

- READY v8を要求し、旧版との不整合を許容しない。
- cache_op_mask()でキャッシュ可能な操作を選択する。CONNECTはSubjectOnlyかつObject指定なし、ALLOW、SILENT_IOまたはNAMELESS_IPC、パスなしの観測に限定する。script/applet/login_context/time_constraintsを持つルールからはこのCONNECTキャッシュを発行しない。
- 通常のファイル操作からの発行、複合操作mask、ID 0の対象外アクセスキャッシュ、SILENT_IOディレクトリpreloadからCONNECTを除く。
- Named CONNECTのMPA承認済み要求はSlow PathでAPPROVEする。カーネルキャッシュを発行しない。成功判定の監査はACCESS_ALLOWEDとする。
- Netlink送信側でも不正なCONNECT Ticketを拒否する。監査メタデータの対象パスなし、Epoch/ID等の既存整合条件を維持する。

ここでパスなしという観測だけはアドレスファミリの証明にならない。実際の適用可否はカーネル側のアドレス検査により限定する。パスなしのIP要求は既存のポリシー評価経路で処理し、abstract IPCのキャッシュ権限で認可しない。

## 6. C5b5c 実機回帰結果

新カーネル6.8.12-teal-c5b5cと対応tealdを同時導入。以下のEpochはこのOS稼働期間内の値。

### 6.1 Named CONNECT / MPA

| 試験 | Epoch | 観測 |
|---|---|---|
| AUDIT / 未承認 | 1/2 | AUDITでは両リスナーへ接続可能。ENFORCEでは両方拒否 |
| target承認、targetを先に実行 | 2 | T-000000006、target成功、other拒否、target再実行拒否 |
| target再承認、otherを先に実行 | 2 | T-000000028、other拒否、target成功、target再実行拒否 |

max_uses=1、TTL=120秒。06:43:23.912863のtarget側acceptも確認。未承認の別対象は承認済みtargetの使用回数を消費せず、同じtargetの繰り返しによる承認回数超過も拒否した。通常READのFast Pathは同EpochのT-000000032で消費を確認。

### 6.2 Abstract UNIX IPCとNamed UNIXの分離

同一プロセスでNamed試験接続、abstract試験接続3回、Named再試行の順に実施。Named接続は明示的な許可のない別対象であり、abstract側を許可するSubjectOnlyルールから権限が広がらないことを確認した。

| 設定 | AUDIT Epoch / Ticket | ENFORCE Epoch / Ticket | ENFORCEの結果 |
|---|---|---|---|
| NAMELESS_IPCのみ | 4 / T-000000044 | 5 / T-000000047 | Named前後拒否、abstract 3回成功 |
| SILENT_IOのみ | 7 / T-000000074 | 8 / T-000000077 | Named前後拒否、abstract 3回成功 |

AUDITではNamedを含む全接続が成功。ENFORCE時はNamed前後がEACCES、abstractは全3回成功。反復接続時のTICKET_CONSUMEDを確認し、以降のINFO抑止はSelf-Bakingの既存動作と整合する。サーバー側のaccept実績も照合した。

### 6.3 IPv4/IPv6へのキャッシュ権限の波及防止

Named拒否の確認に加え、IPv4 127.0.0.1:18443、IPv6 [::1]:18444の試験リスナーへの接続をabstract接続の前後に各3回ずつ行った。

| 設定 | AUDIT / ENFORCE Epoch | abstract Ticket (AUDIT / ENFORCE) |
|---|---|---|
| SILENT_IOのみ | 9 / 10 | T-000000091 / T-000000094 |
| NAMELESS_IPCのみ | 12 / 13 | T-000000107 / T-000000110 |

両設定でENFORCEのNamed前後は拒否、abstractは3回成功。IPv4/IPv6は許可された既存ポリシーのSlow Pathで各3回成功し、個別のACCESS_ALLOWEDを確認した。IP要求でCONNECTキャッシュ消費が生じないことと、サーバーのaccept記録による実接続成功を照合した。

この試験はabstract IPCキャッシュの適用境界の検証であり、IP接続の拒否ポリシーやIPアドレス・ポート単位の認可を検証したものではない。

### 6.4 SILENT_IOディレクトリ・通常READ回帰

AUDIT Epoch 15 / ENFORCE Epoch 16。ext4上の試験ディレクトリに対して予約ID 0のsilent directory Ticketが1件preloadされたことを確認。

- a.txt、b.txt、subdir/c.txt: 初回の各READが成功。
- 3ファイルに対する反復READ: 300回、失敗0回。
- これらの個別パスで不要な監査ログが出力されないことを確認。
- 指定範囲外の試験対象: EACCES。
- 通常の /opt/teal-test/b054-normal.txt: 2回ともREAD成功。
- 通常READはT-000000126、ACCESS_ALLOWED (13:13:03)、TICKET_CONSUMED (13:13:03.946224139)、TICKET_EXPIRED (13:15:49.367814035) を確認。

CONNECTの除外で通常のファイル用SILENT_IO preload、ログストーム抑制、通常Ticketの監査相関が壊れていないことを確認した。300回の試験は機能回帰であり、性能・最大負荷の測定ではない。

## 7. teal-logviewのパスなしCONNECT表示

### 7.1 問題の発見

abstract UNIX IPCのTICKET_CONSUMED / TICKET_EXPIREDでTARGETが UNKNOWN (Expired or Lost) と表示された。しかし生JSONでは correlation_status=matched、object.kind=CONNECT、object.path="-"、objectのdevice_id/inode=0で、プログラム情報も保持されていた。

このケースは監査メタデータ喪失ではなく、ファイルパスを持たないCONNECTの正常な相関である。表示処理がパスなしの値を欠落として扱っていた。

### 7.2 修正と再検証

コミット dac50d3。view向けのパス解決処理を分離し、相関済みのパスなしCONNECT INFOを明示的に "-" と表示する。CONSUMED/EXPIRED、matched、CONNECT、対象・新対象にパスや実体IDがない条件を限定して適用する。

旧ログfallback、相関不能のmetadata_missing、具体パスのあるファイル操作、自動ポリシー生成向けの従来のパス解決は変更しない。存在しない接続先パスやポリシールールを捏造しない。

導入後、同じ監査ログを再閲覧した。

| Epoch / Ticket | イベント | 修正後TARGET |
|---|---|---|
| 13 / T-000000110 | ACCESS_ALLOWED | - |
| 13 / T-000000110 | TICKET_CONSUMED | - |
| 13 / T-000000110 | TICKET_EXPIRED | - |
| 16 / T-000000126 | ACCESS_ALLOWED | /opt/teal-test/b054-normal.txt |
| 16 / T-000000126 | TICKET_CONSUMED | /opt/teal-test/b054-normal.txt |
| 16 / T-000000126 | TICKET_EXPIRED | /opt/teal-test/b054-normal.txt |

新しい監査ログを生成させ直すことなく、過去の正常な相関済みCONNECTを正しく表示できることを確認した。通常READ表示も維持した。

## 8. ビルド・自動試験

| 試験 / ビルド | 結果 |
|---|---|
| C5b5c CONNECT関連抽出Rust試験 | 3件成功、失敗0 |
| READY version関連抽出Rust試験 | 1件成功、失敗0 |
| cargo test --locked --workspace（CONNECT修正後・logview修正前） | 513 passed、0 failed、27 ignored |
| 上記のteald lib内訳 | 355 passed、23 ignored |
| logview修正後の個別試験 | 28 passed、0 failed（旧25件＋新3件） |
| teald release build | 成功、2m24.534s |
| c5b5c kernel build | 成功、bzImage #18、1m33.898s |
| logview release build | 成功、1m7.402s |
| Git差分のwhitespaceチェック | 2件とも指摘なし |

CONNECT関連にはcache mask/flags制限、MPA時APPROVEのみ、送信側の不正キャッシュ拒否、READY version交渉を含む。カーネル側にabstractアドレス境界のKUnitテストを追加したが、今回の稼働カーネルではKUnitを実行していない。objtoolのRETHUNK関連警告がビルドログに残っている。

最終logview修正以後のworkspace全体再実行は、この報告の証拠には含まれない。上表は実際に実施した段階別の試験件数である。

バイナリSHA-256:

- teald: bbce68bfed24323d7492fe4102f37e4dd224da5db0a9be0549a351bef7aaee0c
- teal-logview: 4384561ceb51404300f907c0c006525e6d750f847c5f62ec14677c7d49f22ffe

関連ビルド記録: C5b5-kernel-build.log、C5b5c-kernel-build.log、C5b5c-release-build.log（VMのteal-build-records等で保存）。

## 9. 後始末と最終状態

Epoch 17 (AUDIT) からstage-initで14ファイルを作成し、次のテスト専用設定を撤去した。

- 92-test-c5b5c-ipc.json とbundle.jsonの参照。
- 93-test-c4e-silent-io.json とbundle.jsonの参照。
- 90-test-b054.json内の test-c5b5-connect-target、test-c5b5-connect-other。

diffで意図した6ルールの削除のみを確認。POLICY_UPDATEはsecurity_officerの承認を経て反映した。既存B054の5ルールおよび他の通常ポリシーを維持した。

| 項目 | 最終観測 |
|---|---|
| Epoch / モード | 18 / AUDIT |
| Guard | READY、daemon_ready=true、staged=false |
| kernel / guard / policy Epoch | 18 / 18 / 18 |
| Guard entries / bytes | 50 / 1811 |
| Guard verified | true |
| Netlink drops | 0 |
| Decision / Audit / Pending queues | 0 / 0 / 0 |
| is_flushed / is_storming | false / false |
| Pending management requests | なし |

復元されたポリシーbundle hash:
`e259e2d27ddbe2d892391a0087b4535c1bb983bcf4242fbca6bc6afb914e545b`

Guard digest（kernelとteald compiled manifest一致）:
`2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c`

GUARD_COMMIT ACK seq=1427、DAEMON_READY ACK seq=1430、silent directory preload=0。更新後のstaging不存在は本番反映による消費と整合する。Guard検証はcompiled digestとの一致確認であり、カーネルの個別entry dumpではない。

テスト用ポリシーの撤去は確認した。試験プログラム・ファイル・リスナーの全物理的撤去までは本報告で確認していない。残置する場合は隔離VMの今後の試験資材として扱う。

## 10. 残課題と次工程

| 項目 | 取扱い |
|---|---|
| KUnit | 別途KUnit有効カーネルでabstractアドレス境界・既存Epoch/Guard試験を実施 |
| READY v8の異版接続 | Rustにおける交渉拒否を確認済み。カーネル/teald混在導入の実機故障系は別途 |
| 破壊系操作の監査完全性 | RENAME/UNLINK/DELETEの成功時に提供された抽出ログでCONSUMEDが確認できなかった点を監査レベル・INFO生成/送信条件と照合。ここでは欠落原因未確定 |
| UNIXソケット同一性 | 名前の別名、相対パス、名前空間、ソケット置換や管理チャネル実体と主体の結合等を個別検討 |
| CONNECTの全経路 | 今回の対象は実施したSOCK_STREAM connect。datagram、sendmsg、継承FD等の全IPC経路をカバーする保証は未検証 |
| TEAL-NET | IP/port/protocol/UNIX識別・アドレスファミリ・名前空間を含む認可キー設計、接続先指定Fast Path、高速化と監査を統一検討 |
| SILENT_IO / NAMELESS_IPC | 非クリティカルな高頻度IPCに対してのみ意図的に指定。全abstractサービスの個別の接続先認可とは区別する |
| 性能 | 今回は機能確認のみ。同一条件でのSlow/Fast Path比較、資源・負荷試験はC5の後続工程 |
| 既存運用ポリシー | UNLINK/DELETEの使い分け、CONNECTで従来の広範なキャッシュを期待していたルールの適用条件を確認 |
| C5a残課題 | 解決済みSlow Path証跡、終了順序、INFO送信失敗の計測等は別工程 |

今回の結果をもってC5b5の対象操作別試験を一区切りとする。C5全体についてはC5a計画に従い残りの回帰項目と故障・負荷・性能試験を順次行う。意図した範囲の認可と実際のsyscall結果を区別し、監査上の許可やTicket発行を実操作の完了そのものとはみなさない。
