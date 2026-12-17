# TEAL C3 実装・検証報告書

- 作成日: 2026-12-17（実機試験・コミット: 2026-12-17 UTC）
- 対象: Runtime Mode / Epoch切替・Guard/READY・Fast Path / Self-Baking・MPA・REQの世代境界（C3a〜C3f）
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `5882b05`（C2文書）、`71d2e88`（C2実装）
- C3本体: `1826cba9f702b46e9d0d818fa6d97f7aa353baf8`
- C3試験専用機構: `8fecdcc`
- 状態: 本体・試験専用機構のコミットおよびGitHubへのpush完了。主要実機結合試験完了、残存検証あり。
- 判定範囲: 隔離QEMU VM。TEAL全体のリリース判定ではない。

## 1. 目的と責任分界

C1のカーネルAPPROVE認可確定時のEpoch検査、C2のMPA承認・Ticket世代整合性と認可／キャッシュ分離を前提とし、START/STOPによる実行モード変更そのものを認可世代の境界とする。モード変更の前後で旧認可、Ticket、Self-Baking状態、未承認・承認済みMPA、遅延REQが新世代に再利用されないようにする。単に管理側の状態を消去するだけではなく、認可確定、投入、継承、評価において世代とREADYを検査する。

カーネルをRuntime Modeの権威とする。Guardの最後の完全なスナップショットを保持しつつ、意図的MODE_SWITCH中と通常のdaemon切断・回復中を区別する。旧世代において既に認可確定した処理の完了を取り消すものではない。開かれたFDの全面的な失効、過去に読み出されたデータの回収、全syscallの強制停止を保証するものではない。

C3dではREADY protocol v5を導入し、C3fではREQ admission epochを必須化するため最終的に **READY protocol v6** とした。v5のMODE_SWITCH契約はv6でも維持する。カーネルとtealdを対応する版の組合せで導入すること。BLS署名形式そのものの変更は本工程の目的ではない。INFOの監査相関寿命管理はC4、全体回帰・比較性能・長時間負荷評価はC5へ引き継ぐ。

## 2. 実装概要

| 工程 | 実装 |
|---|---|
| C3a | REGISTER/GUARD_STATUSからカーネルRuntime Modeを取得。不明モードをAUDITと仮定しない |
| C3a2 | 管理ポリシーに任意の `guard_verify` を追加。未設定は拒否、独自のinitiator roles、UID 0の認可禁止、MPA enabled設定の拒否。管理Diffへ反映 |
| C3b1 | C側Runtime Mode latchを権威とし、REQ admissionでAUDIT/ENFORCE経路を一度確定。Rust側の独立モード状態を除去 |
| C3b2 | Epoch-bound MODE_SWITCH。期待旧mode・EpochとGuard digestを検証し、新Epoch・modeを発行してREADYを閉じる。真の同一mode操作は世代更新なし |
| C3b3a | Fast PathのTicket利用回数消費・認可確定をmode/Epoch/READYの公開と直列化。候補探索を認可確定とみなさない |
| C3b3b | 意図的MODE_SWITCH中のREQ admission拒否・Guard fallback確定時の遷移／Epoch検査。通常切断時の既存Guard方針と区別 |
| C3c | Self-Bakingフラグ参照・付与・fork継承を非ゼロ現Epoch、READY、遷移なしに限定。旧フラグを新世代へ再タグ付けしない |
| C3d | tealdのMODE_SWITCH v5、状態照合・ACK不確定時の照合、正しい世代・mode・digestのDAEMON_READY、Ticket遷移gate |
| C3e | START/STOPで旧MPA pending/Draft/approved状態を無効化し、APPROVE/TICKET_ADDの投入・メタデータ登録時にも世代を再検査 |
| C3f | REQ admission epochの取得・Netlink伝送・評価snapshotとの照合。AUDIT旧観測を評価前にskip、ENFORCE旧REQはDENY。READY v6 |
| C3f試験専用 | 非default feature `c3f-test-hold`。1件の特定AUDIT REQをSTART完了まで一時保留する決定的試験 |

本体12ファイル、1,957行追加／573行削除。テスト専用6ファイル、217行追加。合計15ファイル、2,174行追加／573行削除（重複ファイルあり）。

### 2.1 モード切替の契約

| 条件 | 認可・状態の扱い |
|---|---|
| START（AUDIT→ENFORCE）または承認済STOP（ENFORCE→AUDIT） | 期待旧mode/Epoch/digestを照合、新Epochへ更新、READYを閉じ、旧認可の再利用を阻止 |
| 同一modeのMODE_SWITCH | 期待状態の照合を前提にEpoch・READYを維持するno-op |
| 意図的遷移中 | 新規REQ admissionは拒否。Fast PathとSelf-Bakingの認可確定不可。旧ENFORCE REQのGuard fallbackによる許可も阻止 |
| 遷移前に認可確定済み | 完了が切替後となる場合を含め、既に確定した認可を遡及取消ししない |
| MODE_SWITCH後のREADY | 同一Epoch・mode・digestで同期を確認し、遷移gateを解除 |
| ACK喪失等で結果不確定 | tealdは状態照合により確認。無条件なMODE_SWITCH再送・既知でない世代への公開を行わない |

Guardは既存のMPA保護対象エントリーのcanonical digestで確認する。GuardがREADYであることと、全ポリシールールの列挙・検証は同義ではない。

### 2.2 Self-Baking

`privilege_state` の上位32bitは認可Epoch、下位32bitは権限フラグ。 `teal_baked_flags()` はREADYが偽、遷移中、Epoch 0、不一致の場合に有効フラグを0とする。`teal_baked_allows()` の最終認可確定と `teal_baked_inherit_state()` の子への継承をカーネル状態ロックと整合させる。フラグ合成も同一世代のみ。対象フラグはSILENT_IO、NAMELESS_IPC、INHERIT。実機ではSILENT_IO/INHERITの組合せを検証した。

### 2.3 MPAとREQ

C3eでは一時的な承認状態を世代切替時に消去する一方で、管理者登録等のID状態は維持する。`send_mpa_approve()`、`with_current_ticket_epoch()`、`publish_active_ticket()` 等において、キュー待ちを含め世代・gateを確認する。旧承認に新Epochを設定し直さない。

C3fではカーネルがREQ admission時にREADY epochを確定する。READYでない、遷移中、非整合またはゼロ世代の場合のREQ epochは0。送信時の現Epochで代用しない。Netlinkの `TEAL_ATTR_REQ_EPOCH = 62` (u32) をREQの必須属性とし、欠落・重複・不正長を拒否する。INFOにREQ専用の必須条件を持ち込まない。

tealdは同一のimmutable snapshotで世代照合とポリシー評価を行う。AUDITの場合、旧観測のキャッシュ無効化など保守的処理は保持するが、旧観測による認可評価・Ticket発行・承認状態参照を行わない。ENFORCEでは旧REQを拒否する。評価後に世代が変更されたTicketも新世代に再ラベルしない。古いAUDIT観測の通常アクセスログが出ないことは、今回のskip契約の結果であり、観測されたアクセス自体が発生しなかったことを意味しない。

## 3. 構成・ビルドと再現性

- QEMU隔離VM: `teal-uefi-test`、Ubuntu 24.04.5 LTS、x86_64。
- カーネル: Linux 6.8.12、LLVM 17、`O=../kernel_build_v6.8`。C3b〜C3fのビルド記録あり。
- 最終起動カーネル: `6.8.12-teal-c3b3b #15 SMP PREEMPT_DYNAMIC Thu Dec 17 04:09:11 UTC 2026`。release名はC3b3bのままだがC3f実装後のビルドである。
- 通常teald: `/usr/local/sbin/teald`。初回導入時、release生成物とのSHA256一致を確認。
- 試験専用teald: `/usr/local/sbin/teald-c3f-test`、通常版と別の生成・配置先。root:root、0700。通常版を上書きしない。
- 役割: tealadmin=UID1001、security_officer (toshiyuki)=UID1000、tealuser=UID1002、sysadmin=UID1003。
- Guard: 50件、canonical 1811 bytes、digest `2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c`。

| 生成物 | SHA256（実測値） |
|---|---|
| 通常teald（生成物・導入先一致） | `e9ac6c091f15782ec848579175e2eaa1aff6308e06323b0bf27013614c515b50` |
| 試験専用teald（生成物・導入先一致） | `a5e2626276a6903879cb123cd988805e6ee18ff867b3da4b37bddad173905849` |

本報告書ではコミット後の再ビルドやカーネル実体のSHA256再計算を実施していない。ビルドログ、VMのハッシュ照合、コミット差分・ステージングの記録を根拠とする。

## 4. 自動試験・回帰試験

| 段階 | 合格 | 失敗 | ignored |
|---|---:|---:|---:|
| C2最終Workspace（C2報告書） | 428 | 0 | 27 |
| C3e追加前Workspace | 446 | 0 | 27 |
| C3e追加試験（最終） | 7 | 0 | 0 |
| C3e fixture修正後Workspace | 447 | 0 | 27 |
| C3f追加試験 | 7 | 0 | 0 |
| C3f最終Workspace | 454 | 0 | 27 |
| 試験フック追加後、通常featureでC3f抽出 | 7 | 0 | 0 |
| 試験フック追加後、c3f-test-hold有効のC3f抽出 | 9 | 0 | 0 |

Workspaceの最終内訳: pam_teal 10、CLI 23、logview 19、mailer 38、notify-protocol 7、policy-engine 35、teald lib 302、teald統合20。抽出試験はWorkspace合計への重複加算を行わない。C3e直後には既存C1/C2の境界試験2件が失敗したが、試験fixtureを現Epochへ整合させて再試験で解消。修正後の本体は旧世代のチェックを維持した。コミット後のWorkspace全体の再試験は未実施。

C3dはmode/Epoch/no-op契約、v5属性、ACK喪失時の照合、曖昧状態拒否、READY整合性の単体試験。C3eはキュー待ち後の旧APPROVE／TICKET_ADD拒否、メタデータ再公開拒否、未確定切替の世代維持、承認状態消去・ID維持、遅延個別承認等の7件。C3fはREQ伝送属性・変換、INFO互換、AUDIT skip・評価済みTicketの再ラベル禁止、旧ENFORCE REQが現MPA／キャッシュを利用しないことの7件。試験フック追加2件は対象選択の一回性とSTART完了世代照合を検証。

カーネルではC3b1/b2/b3a/b3b、C3c (3件)、C3f (1件) のKUnitケースを追加・維持した。ただし実機カーネルの `# CONFIG_KUNIT is not set` を確認したため、これらのランタイム実行は未検証であり合格件数に含めない。

## 5. 実環境試験（通常teald）

### 5.1 START/STOPとGuard

REGISTER後Epoch 1、Guard 50、DAEMON_READY、AUDIT。DRAINからAUDITへの遷移を確認。STARTの未登録ユーザー拒否後、管理者を登録してSTART成功。

| 操作 | Epoch | mode | 確認 |
|---|---|---|---|
| 初回READY | 1 | AUDIT | 初期Guard同期 |
| START | 2 | ENFORCE | MODE_SWITCH/READY ACK、Guard検証成功 |
| 承認済STOP | 3 | AUDIT | 同上 |
| C3c試験ポリシー承認・適用 | 4 | AUDIT | GUARD_COMMIT/READY ACK |
| START | 5 | ENFORCE | C3c試験開始 |
| STOP / START | 6 / 7 | AUDIT / ENFORCE | Self-Baking旧世代権限検証 |
| STOP / START | 8 / 9 | AUDIT / ENFORCE | 旧MPA未承認・承認済み未使用検証 |
| STOP / START | 10 / 11 | AUDIT / ENFORCE | 旧MPA実体化済みTicket検証 |
| STOP / START | 12 / 13 | AUDIT / ENFORCE | 通常負荷試験 |

各状態の記録でカーネルEpoch・Guard Epoch・teald policy Epochの同期、READY、期待mode、同一digestを確認。Guard entryはすべての対象状態で50件。これは同じMPA Guardスナップショットを使用できることの確認であり、追加したallow/denyの全ルールがGuardに含まれるという意味ではない。

### 5.2 C3c: Self-Bakingとfork継承

試験ポリシー `92-test-c3c-self-baking.json`、UID1002、プログラム `/usr/local/bin/c3c-self-baking-test`。anchor `/opt/teal-test/c3c-anchor.txt` READ許可（SILENT_IO=true、INHERIT=true、NAMELESS_IPC=false、TTL600秒、100回、strict）。probe `/dev/shm/teal-c3c-probe.txt` READ明示拒否。probeはtmpfs上。実行中の親・永続子をモード切替前後で維持。

| 試験 | 親PID2206 | 永続子PID2214 | 新規fork子 | 判定 |
|---|---|---|---|---|
| Epoch 5、anchor前 | EACCES | — | — | PASS |
| Epoch 5、anchorを2回READ後 | READ成功 | READ成功 | READ成功（2216） | PASS |
| STOP6→START7、anchor再取得前 | EACCES | EACCES | EACCES（2265） | PASS |
| Epoch 7、anchorを2回READ後 | READ成功 | EACCES | READ成功（2267） | PASS |

Epoch 5のanchor監査: ACCESS_ALLOWED `test-c3c-bake-anchor` / T-000000046、次のanchorはTICKET_CONSUMED。Epoch 7もT-000000064で同様。probeは初回・旧権限失効時・旧永続子のアクセスがACCESS_DENIED `test-c3c-probe-deny`。Self-Bakingによる例外の利用で通常Slow Pathのprobe許可ログが出ないことと一致する。

親に新しい権限を付与しても以前から生存する子の旧権限を復活させない。新規forkの子にだけ新Epochの有効権限を継承した。本試験はprobeアクセスが意図的に許可される実験用例外であり、任意のファイルに対する一般的なDENY回避の正当化ではない。NAMELESS_IPC単独・READY直前の並行forkの実機試験は未実施。

### 5.3 C3e: 旧MPA承認とTicket

B05.4試験ルール: UID1001、/usr/bin/cat、`test-b054-mpa-verified` / `test-b054-mpa-unverified`、need_approval、security_officer 1名、TTL120秒、max_uses100。ファイル名のverified/unverifiedは試験識別子であって、その時点の実際の承認状態を自動的に意味しない。

| ケース | 試験と実測 | 判定 |
|---|---|---|
| 未承認Draft | Epoch7 T-000000084 pending → STOP8でlist空 → START9で旧ID承認拒否（no such pending ticket）、READ拒否 | PASS |
| 承認済み未使用Draft | Epoch7 T-000000081承認済Lazy Binding → STOP8/START9後READ拒否 | PASS |
| 新世代で再承認 | Epoch9 T-000000106発行、承認後2回READ成功、TICKET_ISSUEDおよびTICKET_CONSUMED | PASS |
| 有効期限内・利用回数残の実体化Ticket | Epoch9 T-000000153承認、2回READ成功 → STOP10/START11でREAD拒否 | PASS |

最後のケースのUTC監査: 09:35:10.456087220 TICKET_ISSUED、09:35:25.904775890 TICKET_CONSUMED、09:36:34.868247706 Epoch11 ACCESS_DENIED。発行から拒否まで約84.41秒で設定TTL120秒未満。100回中2回の成功アクセスであり、回数切れによる拒否とも整合しない。世代変更による失効を確認した。

旧Draft承認失敗のCLI表示 `ERR ERR no such pending ticket` は拒否動作自体は正しいが、表示の重複を改善候補とする。実機で意図的な承認処理／MODE_SWITCHの同時実行は行っていない。

### 5.4 C3f: 通常負荷

teal-benchによるSlow Path対象 `/opt/teal-test/c1-bench-slow.txt` のopen試験（100回/バッチ×69バッチ=6,900回）。Epoch12 AUDITからSTART13 ENFORCE、試験後Netlink drops 0、キュー滞留0、stormなし。通常負荷では `AUDIT_REQ_EPOCH_SKIPPED` が観測されなかったため、自然発生の遅延試験のみではC3fの該当分岐を検証できない。次節の決定的試験を実施した。この負荷試験は遅延分岐の発生保証、比較性能試験、飽和保証ではない。

## 6. C3fの決定的遅延試験

### 6.1 試験専用機構

feature `c3f-test-hold` は通常ビルドでは無効。試験環境で `TEAL_C3F_TEST_HOLD=1` を明示した場合のみ有効化。現世代AUDIT READ、UID1001、/usr/bin/cat、/opt/teal-test/b054-normal.txt の完全一致1件を、hash-cache無効化後・評価snapshot取得前に非同期保留する。保留中は共有ロックを保持しない。STARTの検証済みREADY、gate解除、preload処理後の完了通知を待ち、元のREQを変更せずに処理を再開する。180秒タイムアウトでは対象観測を破棄し、当該試験は不成立。通常コードの世代比較を迂回する試験ではない。

ビルド例（隔離VMのみ。通常版のインストール先へ上書きしない）:

```bash
cd ~/TEAL/src
cargo test -p teald c3f_ -- --nocapture
cargo test -p teald --features c3f-test-hold c3f_ -- --nocapture
cargo build --release --locked -p teald --features c3f-test-hold \
    --target-dir "$HOME/teal-c3f-test-build"
```

### 6.2 実測

通常tealdでSTOP14、試験専用tealdを起動しEpoch15 AUDIT、管理者再登録・PAMログインを確認した。対象AUDITアクセスを1回発生させ、START16を実行。

| カーネル起動後時刻（秒） | ログ | 世代・相関 |
|---:|---|---|
| 19037.931781 | C3F_TEST_HOLD | trans_id=98281、pid=10745、request_epoch=15、expected_start_epoch=16 |
| 19070.271274 | MODE_SWITCH ACK | seq=1061 |
| 19070.271500 | DAEMON_READY ACK | seq=1064 |
| 19070.271561 | silent directory preload完了 | 0件 |
| 19070.271682 | C3F_TEST_RESUME | 同98281、request_epoch=15、current_epoch=16 |
| 19070.271898 | AUDIT_REQ_EPOCH_SKIPPED | 同98281/10745、request_epoch=15、current_epoch=16 |
| 19070.292602 | GUARD_VERIFY success=true | Epoch16 |

保留時間は約32.34秒。元のREQ epoch=15を保持し、Epoch16のSTART完了後に旧観測としてskipされた。Epoch15/16双方の `teal-logview view --epoch N --path /opt/teal-test/b054-normal.txt --mode debug` はヘッダのみで、対象通常監査イベント・Ticket記録なし。これは分岐ログと組合せて、遅延した観測の新世代評価・Ticket生成が行われなかったことを支持する（全Netlinkパケットの直接捕捉ではない）。

### 6.3 試験フックの非干渉・通常経路の再確認

同じ試験専用daemonでSTOP17、対象AUDIT READ成功・通常ALLOW記録・Ticketなし。START18、対象の通常READ2回成功、Epoch18のT-000000026 ACCESS_ALLOWEDとTICKET_CONSUMED。試験フックは一度だけ起動し再保留しない。新世代の正常Fast Path動作を確認した。

## 7. 最終環境復元

- STOP19を承認しAUDITに復帰。試験専用daemonを終了して通常の `/usr/local/sbin/teald` を起動。REGISTER next Epoch20、Guard同期、READY、DRAIN→AUDIT。
- 管理者・security_officerをSSH再ログイン・再登録、sysadminも再ログイン。再起動後の旧PAMセッションに対する `TICKET_ADD skipped (unverified login context)` 警告を観測。再ログインにより現daemonへPAM通知を再送した。起動後にすべての既存セッションが自動復元されることを示す試験ではない。
- Epoch20のGuard検証成功。C3c試験用ポリシーをstage-init、bundleから除外、2ルールの削除だけをDiff確認し、通常の署名付きPOLICY_UPDATEを実行。適用後Epoch21の状態を確認。
- ポリシー結合ハッシュは追加前の値 `e259e2d27ddbe2d892391a0087b4535c1bb983bcf4242fbca6bc6afb914e545b` に復帰（試験中 `43fa0bae2a4e29ab777c6180835fef0672f2fcbd11739b0caf04a24eddb91dc9`）。他のルールはDiffでUNCHANGED。全JSONの個別ファイルハッシュ比較は今回の最終記録にはない。
- 試験専用バイナリ・試験用ファイルの物理削除は要件とせず、削除確認はしていない。通常daemon稼働・試験ポリシー除外を復元条件とする。

| 最終確認 | 実測値 |
|---|---|
| モード | AUDIT (runtime_mode=0, is_enforce=false) |
| current_epoch / guard_epoch / last_epoch / policy_epoch | 21 / 21 / 21 / 21 |
| Guard state / daemon_ready / staged | READY / true / false |
| Guard entries / bytes | 50 / 1811 |
| Guard digest | 初期値と一致 |
| Guard verified | true |
| Netlink drops / buffer usage | 0 / 0% |
| decision / audit / pending queues | 0 / 0 / 0 |
| is_storming / is_flushed | false / false |

## 8. 継続課題と保証の限界

| 課題 | 判定・引継ぎ |
|---|---|
| C3カーネルKUnit | CONFIG_KUNIT無効のため未実行。対応configで別ビルドして全ケース実行 |
| NAMELESS_IPC単独、READY境界でのSelf-Baking参照・fork継承 | C3cの組合せ実機試験のみPASS、独立・競合試験は未実施 |
| READY閉鎖中のあらゆる操作・ACK損失・異版混在・異常切断 | 一部は単体試験のみ。実環境で障害注入および同時実行を追加 |
| MODE_SWITCH中の旧MPA承認の競合、旧ENFORCE REQの実機遅延 | Rust単体試験あり。決定的な実機遅延試験はAUDITのみ |
| ACTIVE_TICKETS、遅延/逆順/欠落INFO、ログ相関・相関情報の寿命 | C4/B04。キュー投入成功とカーネル確定の違いは残る |
| 遷移中のAUDIT TICKET_ADD警告 | POLICY_UPDATE時に遷移gate抑止を観測。大量警告の集約・可観測性改善候補 |
| 同一EpochでAPPROVE不成立でもキャッシュが成立する可能性 | C2報告書の継続仕様課題。本工程で包括的に解決したとみなさない |
| 性能・飽和・長時間運転・網羅的回帰 | C5。6,900 open試験は今回の負荷条件での確認のみ、性能比較ではない |
| 現カーネル・initrd自体のGuard保護 | 現在の `vmlinuz-6.8.12-teal-c3b3b` と対応initrdのGuardルールを追加検討。Guard verified=trueは当該bootファイルが保護済みであることを保証しない |
| 実運用導入・Secure Boot/TPM等 | 本報告書の実機統合試験とは別途検証 |

C1/C2報告書に記載された未解決事項は、C3で明示的に解決・確認したものを除き引き継ぐ。

## 9. 証跡・再現用パッチ

原ログはVMの `~/teal-build-records/` と開発チャットの提出ログに分散。以下は主な記録識別子（20261217-、添付名の識別子。実時刻はログ内のUTCまたはmonotonic時刻を参照）。

| 記録 | 内容 |
|---|---|
| 025126 / 035100 / 035553 | C3d/e自動試験、既存fixture失敗と修正後の回帰 |
| 041100 | C3f抽出試験、最終Workspaceテスト・release準備 |
| 050236 / 051117 / 061145 | カーネル・teald導入、起動・Guard検証 |
| 094910 | Epoch12/13、通常負荷、C3f抽出 |
| 101101 | 試験専用featureの通常7件・有効9件、試験専用build |
| 105435 | C3f保留・再開・skipの同一trans_id、Epoch17/18回帰 |
| 開発チャット端末a〜e | C3c PID別試験、C3e MPA、Epoch19〜21復元、Gitコミット/push |

パッチ・試験資産の保管コピーのSHA256（ここで再計算、VM上の全ファイル再照合ではない）:

```text
d9f2d184c0cb480569163a4165f4a9e662cd435a03ada31c53da9c407ff5941f  C3a-runtime-mode-status.patch
85c853fe9a0c9ac84a29104d039c027f7a01ffa0b7362a5ff13572621ebdb3d9  C3a2-guard-verify-cli-diff.patch
3e60842623ed6dd021adc1e5d943546987c4ac256a3361a29724fb4dc1f2ae8a  C3a2-guard-verify-role-authorization.patch
3e072fdcb254cc6f8d052e36e1daf8a0fc278e12feb2eb30f5a12349a5ca7dc1  C3b1-kernel-runtime-mode-authority.patch
65784ab0014a9b9b2f7fd2a1013423b4f5951f934fd678f5ecf474019376e0f9  C3b2-kernel-epoch-bound-mode-switch.patch
66078b2c94ea36eb0acd46f6af873ec21bd801cf59fb2ad5bfbc7e6173f3c2c9  C3b3a-fast-path-commit-boundary.patch
dc235d36b76b2fa5f8f75edc0b09778d797929e6112f644f6422d4f16736baec  C3b3b-intentional-mode-transition-gate.patch
fe99c3e5e3f4397491714c9cb15862c28a4a59586518a76964cdb9f68e21a9ef  C3c-self-baking-epoch-ready-protection.patch
17cccff06bcae06b7ff0b6d47ec9726e9726152236cb6bb09ed63232fb15b96c  C3d-teald-mode-switch-ready-v5.patch
a413f916fcef816c3fc809ec1d17adf71d2c45f9363c0423e120b069248fe22a  C3e-fix-test-epoch-fixture.patch
6412c2fef8faa2b65c7fd2edcecc7daea29e98f4087be3b5cca96b0de511a1e8  C3e-invalidate-old-mpa-approvals.patch
782a524cb29cfb680b725b4a40c932f31e3be9034e372162f72c9c9bca8315df  C3f-req-admission-epoch-protection.patch
04d9e395a22dcd4546ba26a370750e622cfffabb162a92ce01d89d08f13e217d  C3f-test-delayed-audit-hook.patch
3986ace533b4a8d902233748cd9f4a01910e1dbf37e2be611fdb772816272ffd  92-test-c3c-self-baking.json
0748bd66812bce1db408a110b9f275797280a8ef2f9a4c49b26a9c894563e60b  c3c-self-baking-test.c
```

## 10. コミットと完了判定

| コミット | 内容 | 状態 |
|---|---|---|
| 1826cba | fix(epoch): enforce epoch consistency across mode transitions | 12 files、+1957/-573 |
| 8fecdcc | test(epoch): add deterministic delayed AUDIT request test hook | 6 files、+217 |
| 本報告書 | C3実装・検証結果と未検証項目 | 文書コミット予定 |

2コミットの切り分けは試験専用パッチをステージング領域にのみ逆適用して行った。作業ツリーのソースを変更せず、差分件数と `git diff --cached --check` を確認した。両コミット後 `nothing to commit, working tree clean`。GitHubへのpushは `5882b05..8fecdcc fix/mode-transition-ticket-lifecycle -> fix/mode-transition-ticket-lifecycle` として成功した（VMのコマンド出力による）。

**結論:** C3a〜C3fの本体実装・主要結合試験、決定的な遅延AUDIT試験、通常環境復帰および実装のコミット・pushは完了した。実機KUnit、並行実行・異常系・全体性能評価等を未検証として明示し、C4の監査相関寿命管理および残存試験へ引き継ぐ。TEAL全体のリリース判定は保留する。
