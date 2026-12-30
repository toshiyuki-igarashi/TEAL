# C5a: システム総点検と総合検証計画

作成日: 2026-12-18 (JST)
対象: TEAL / Kernel-MPA
状態: 2026-12-18時点の計画・静的レビュー（歴史的記録）。C5d2時点の進捗は末尾追補を参照。

## 1. 基準ソースと検証の前提

- Branch: `fix/mode-transition-ticket-lifecycle`
- Commit: `12fe4475a8780753210b5347b8015d136e6a2eac`
- Archive: `TEAL-C4-source.tar.gz`
- SHA-256: `d8005906cf56c08031f0298dc58520aa10a571a637cc984cbb585782869b370e`

提供アーカイブのSHA-256とgit archive内のコミットIDは上記と一致。ユーザーの提示したGit状態はclean、remoteと同期済み。本レビューはアーカイブの静的調査であり、コード変更・新規ビルド・新規実機試験は実施していない。

参照する既存資料（docs/specs.jp/TEAL_開発ドキュメント/ 以下）:

- development-backlog.md（2026-12-06時点の課題台帳）
- C1-verification-report.md、C2-verification-report.md、C3-verification-report.md
- C4a-audit-correlation-design.md、C4b-verification-report.md、C4-verification-report.md
- mode-transition-ticket-lifecycle-spec.md（歴史的な設計資料。実装状態を示す最新版とは限らない）
- B05.4-verification-report.md、sshd-service-regression-test.md、teal-deployment-validation.md

既存の検証結果と今回のソースからの所見は区別する。C5は新機能の無条件な追加ではなく、既存保証の回帰、運用健全性、負荷時の限界の把握を目的とする。

## 2. C4終了時の基準

| 項目 | C4報告での状態 |
|---|---|
| Rust workspace試験 | 510 passed / 0 failed / 27 ignored |
| C4eテスト専用機能の抽出試験 | 5 passed |
| Kernel | 6.8.12-teal-c4b |
| READY protocol | v7 |
| 最終モード / Epoch | AUDIT / 32 |
| Guard | READY、verified=true、50 entries、1811 bytes |
| Guard digest | 2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c |
| 本番bundle hash（試験環境の稼働構成） | e259e2d27ddbe2d892391a0087b4535c1bb983bcf4242fbca6bc6afb914e545b |
| 最終観測 | Netlink drops=0、処理キュー=0、storming=false |
| 試験ポリシー | 92、93は撤去済み、既存90/91は維持 |
| KUnit | C4bで未実施 |

通常teald SHA-256（C4報告）:
`52778872640a3754b95e03849607cf3d8bc0691b2aa6f488577cda3b1c1c780a`

teal-logview SHA-256（C4報告）:
`c723844011adb2386860259cea21ea7311b1b84541456c8e599fa3f1daffd8bc`

これは過去の観測値であり、C5開始時に現在状態を再取得する。Epochの増加や再起動による初期化は想定内。ハッシュ値が異なる場合は導入済みビルドと出所を確認する。再ビルドのバイナリが常に同じハッシュになることは前提としない。

## 3. 静的レビューで確認した重点課題

### 3.1 終了処理と監査証跡（B06、優先度: 高）

- `src/teald/src/main.rs`: run_workers() はWorkerをspawnし、SIGINT/SIGTERM等をselectで待つ。シグナル受信時に明示的な全producer停止・drain・joinを経ずに関数が戻る経路がある。
- `src/teald/src/worker/audit.rs`: Audit Worker内部にも非同期spawnがあり、上位Workerだけの停止では全作業完了を保証できない。
- `src/teald/src/evidence/mod.rs`: shutdown_global()は送信側を閉じwriter完了を待つ。終了後に生成されたイベントはエラーになる。

既存台帳の `Audit event produced after logger shutdown` と整合する競合候補である。C5での再現はまだ行っていない。

検証方針: キューに入った監査イベントを識別し、SIGTERM/SIGINT直前に確実に処理中となる条件を作る。終了時の新規受付停止・進行中処理・ログwriter完了・通知保存の境界を定義し、取り込み済みイベントの喪失や無制限待機がないことを確認する。カーネルへの応答を無期限に止めない。通常終了と強制終了・電源断は別の保証範囲とする。

### 3.2 Slow Pathの解決済みイベントとEpoch（新規所見、優先度: 高）

- `src/teald/src/worker/decision.rs:100-126`: 応答処理後、InternalEvent::ResolvedをAudit Workerへ送る。
- `src/teald/src/worker/audit.rs:627-678`: process_resolved_event()は現行ポリシーでfind_ruleを実行し、解決時Epochと異なるとエラーを返す。ルール不存在時もエラーとなる。いずれも証跡出力・DENY通知より前に終了しうる。

C3の「古い未処理REQを新Epochの権限として処理しない」保証と、既に決定処理されたイベントの証跡を保存する要求は異なる。C4の遅延INFO対応ではこのSlow Path経路は対象外。

検証方針: テスト専用機能で対象の解決済みイベントを一件だけ保留し、正規のモード遷移またはポリシー更新後に再開する。元Epoch・実要求・判定に使用したルール情報の保存を確認する。旧REQの再認可や旧Ticketの再発行は行わない。また、応答キュー投入はカーネルでの許可確定と同義ではないため、カーネルの観測と照合し、確定していない結果を「実アクセス成功」と捏造しない。

静的に失敗経路は確認できるが、実機での欠落頻度・通知欠落の有無は未検証。

### 3.3 カーネルINFOの送信前消失（C4残存、優先度: 高）

`kernel/security/teal/teal_lsm.c:3632-3675` のteal_genl_send_info()はportなし、skb確保失敗、属性構築失敗、unicast失敗を返す。一方、ファイル・CONNECT・GCの呼出側（3892、4041、4573）は戻り値を利用せず、log構造体の確保失敗も集約計測されない。

C4のteald側健康統計は受信後の失敗を可視化する。これだけからカーネルで生成すべきINFOの完全性は判定できない。

検証方針: 意図的な監査抑止（ID 0、SILENT_IO、監査レベル）と実際の生成・送信失敗を区別し、カーネル側の集約カウンタを検討する。正常系および隔離環境での限定的な故障注入を行い、tealdのparse/queue/missing/processing/write統計と比較する。失敗毎の大量printkを避ける。送信成功は永続化の証明ではない。

### 3.4 ENFORCE中のポリシー置換とFLUSH（B03、B07）

- `worker/admin.rs:2903` のexecute_policy_update()はENFORCE中のGuard置換を明示的に拒否する。C1〜C3の世代保護の成果と区別し、この制限をC5で安易に解除しない。
- AUDIT中の正規MPA付き更新、ENFORCE中の更新拒否、FLUSH後のEpoch・Guard・mode・旧承認無効化を回帰対象とする。
- `evidence/mod.rs:614-615` にはFLUSHの旧表現（flush caches and lockdown / system:network/lockdown）が残る。B07/B17の表示・意味の整理は別途行う。

### 3.5 通常キャッシュとpre_approval（B08）

ポリシーコンパイラの警告とCompiledRuleに保持するTTL、通常ALLOWのTicket条件を照合すると、pre_approval.enabled=falseは一律に通常キャッシュ禁止を意味しない。C1のSlow Pathベンチ用ルール（max_uses=0、silent_io=false）とFast Path用ルールを基準とする。仕様と明示的な無キャッシュ条件を確認し、既存意味を無断で変更しない。

### 3.6 意図して未解決の範囲

- RIM/B02: 管理UNIXソケットのパス名保護と実体同一性は別。別名・登録寿命等は独立した設計・試験。root侵害耐性全般の保証をC1〜C4から推定しない。
- OS再起動時ログ管理: OS再起動は運用上の新しい稼働期間として扱い、起動前に旧ログを保全・分離する。Boot IDの追加を今回の解決策にしない。daemonのみの再起動との区別、ローテーション自動化は別途検討。
- SILENT_IO: クリティカルでない高頻度アクセスのログストーム抑止。Prefixの配下個別パスを補完してログ化する変更は行わない。
- 永続配信・異常終了時の完全保存、全操作・全監査レベルの組合せ、objtool警告の評価は未完。

## 4. 既存バックログの整理案

| ID | 現時点の整理 | C5での扱い |
|---|---|---|
| B01 | 管理ログイン認証の実装・既存試験あり | 正/負の操作回帰 |
| B02 | RIM未完 | 別工程、対象境界を明記 |
| B03 | C1〜C3で世代保護を進展、ENFORCE置換は禁止 | 制限を含めた回帰 |
| B04 | C4主要目的・計画済み実機試験完了 | 遅延INFOおよび負荷・異常系 |
| B05 | B05.4/PAMの実装と既存試験あり | 再ログイン、セッション寿命、例外条件 |
| B06 | 終了順序の懸念が残る | 決定的再現、修正・回帰 |
| B07/B08 | 意味・表示の整理が必要 | 個別仕様確認 |
| B09/B10 | C3で関連コード変更あり、全対象の解決は未判定 | 変更前後の意味的diff/MPAレビュー試験 |
| B11 | Workstationは別の実運用形態 | サーバー試験と分離 |
| B12 | ホストVM動作問題 | 従来どおり延期 |
| B13 | 仕様・導入文書同期 | 検証完了後に更新 |
| B14/B15 | 長期代表運用・全体更新が未試験 | 隔離VMで実施 |
| B16 | WRITE事前承認後の回帰が未試験 | 専用テストファイルで実施 |
| B17 | 操作・ルール・決定の表示を区別 | 個別回帰 |

これは台帳更新案であり、本レビューだけで既存項目を完了扱いにしない。

## 5. C5工程案

| 工程 | 内容 | 完了判定 |
|---|---|---|
| C5a | 静的レビュー、基準固定、残存課題整理 | 本計画の確認、VM開始状態と回帰試験の取得 |
| C5b | 全体機能回帰 | 対象操作の期待結果・ログ・Guard整合を確認 |
| C5c | 解決済みSlow Path証跡と停止順序 | 決定的な競合試験、問題の修正・再試験 |
| C5d | INFO送信失敗・故障系の計測 | 正常抑止と異常欠落を区別、復旧確認 |
| C5e | 容量・並行性・長期間の負荷 | 挙動・資源推移・上限・回収の根拠 |
| C5f | 比較性能評価 | 同一条件の比較・統計・制約を記録 |
| C5g | 代表運用、文書・台帳の同期 | 未解決事項と運用範囲を明記 |
| C5h | 総合評価 | 次工程またはリリース可否を判断 |

C5c/dで重大な欠落が判明した場合は負荷計測の本番に進む前に修正する。修正前の性能は予備測定として分離する。各修正は別コミット、テスト専用機能は非デフォルト・通常版と分離する。

## 6. 回帰・負荷試験マトリクス

| 区分 | 期待条件 |
|---|---|
| 初期READY / Guard | kernel/tealdのEpoch・digest一致、READY確認 |
| START / STOP / FLUSH | mode・Epoch・Guard整合、旧権限の無効化 |
| Policy update | AUDITでMPA付き更新成功、ENFORCEで明示拒否 |
| 通常READ/WRITE/EXEC等 | ルールに応じた実syscall結果。scopeは実装済みhookに限定 |
| MPA | 未承認拒否、正規承認後に許可、別対象拒否、失効後拒否（WRITE含む） |
| Fast/Slow Path | 発行/消費/失効、世代分離、回数・期限、実パスの記録 |
| Self-Baking / NAMELESS_IPC | 設定された範囲に限定、遷移前権限の再利用不可 |
| SILENT_IO | 意図した抑止、通常監査への副作用なし |
| INFO | 遅延・逆順、metadata_missing、終端イベント、監査レベル別 |
| Slow Path証跡 | 解決済み旧世代イベントを現行ルールで再評価しない |
| PAM/管理 | 正常ログイン、未登録、role外、logout、既存試験の条件 |
| logview | epoch/ticket/path等、旧ログ互換、相関不能を自動ルール生成しない |
| 終了・復旧 | 正常終了、daemon再起動、OS再起動、ログ保全、Guard回復 |
| 通常運用 | SSH/SCP、cron、systemd、sudo、実際の更新・サービス再起動 |

全項目を同じ一回の試験に混在させず、初期状態・期待値・実測・ログの根拠・cleanupを記録する。非テスト用保護ルールは緩和しない。作業は隔離VM限定、ホストや運用機では実施しない。

## 7. 負荷・容量・性能計画

1. 短時間の軽負荷で予備測定、並行度を段階的に上げる。その後、長時間の代表負荷を実施する。初回は短時間、正常確認後に数時間〜数日の範囲へ広げる。
2. Ticket監査レコードの現在件数、65,536件上限、容量によるskip、回収・未送信・タイムアウト、INFO健康統計、Netlink drops、キュー長、RSS/CPU、audit.jsonlサイズ、ディスク空きを測定する。
3. 最大容量の検証はテスト版の小さな上限による決定的試験と、通常設定での段階的負荷に分ける。上限時のキャッシュ発行skipで正規のアクセス認可が変更されないこと。旧Epochの監査レコードが猶予期間後に回収されること。無期限Ticket等、意図した残存を除外してリークを評価する。
4. 故障注入（キュー満杯、壁時計変動、ディスク書込失敗等）は専用環境・制限付きで実施する。VMの通常ファイルシステムを故意に満杯にする等の無制限故障注入はしない。
5. 比較性能は同一VM・カーネル設定・ハードウェア・同一操作、記録可能なCPU/メモリ/ストレージ条件で実施する。TEAL無効の対照起動、AUDIT、ENFORCE Slow/Fastを分け、必要に応じ旧C3と現C4を対にする。daemon停止はAUDITの代用にしない。
6. 既存teal-benchはループごとの時間ではなく、run全体の経過時間をloopsで割った値をサンプルとする。median/p95/p99はrun平均値の分布であり、個別syscallのtail latencyではない。warmup、loops、repeat、raw結果を保存する。p99を不十分な標本数で精密値扱いしない。
7. 試験中の実アクセス結果、チケット使用回数・TTL、監査レベル、実際のFast/Slow経路を確認する。既存C1ベンチルールの回数・TTLを超える場合は測定条件と必要なテストポリシー変更を事前に明示し、正規MPA更新を用いる。
8. 過去の異なるカーネル・物理PCの測定結果は参考値。同一条件での測定前に性能同等を断言しない。固定した性能目標値・許容損失率は予備結果を確認後、別途合意する。

## 8. C5aの最初の実行手順

端末aまたはd（sysadmin）、AUDITの隔離VM:

```bash
cd ~/TEAL
git status --short
git rev-parse HEAD
uname -r
cat /sys/kernel/security/lsm
grep -E '^CONFIG_KUNIT=|^# CONFIG_KUNIT is not set' /boot/config-$(uname -r)
sudo sha256sum /usr/local/sbin/teald /usr/local/bin/teal-logview
df -h / /var/log/teal
free -h
```

端末b（tealadmin）:

```bash
teal-cli status
teal-cli guard-verify | jq 'del(.manifest.entries)'
teal-cli list
```

現行ソースを再ビルドして導入する必要はない。まずRust回帰試験をsysadminで実行する。

```bash
cd ~/TEAL/src
mkdir -p ~/teal-build-records
rustc --version
cargo --version
set -o pipefail
cargo test --locked --workspace 2>&1 | tee ~/teal-build-records/C5a-workspace-test.log
```

通常試験が通った後、既存テスト機能を抽出して別ビルドで回帰する（通常版を上書きしない）。

```bash
cargo test --locked -p teald --features c3f-test-hold c3f_ -- --nocapture \
  2>&1 | tee ~/teal-build-records/C5a-c3f-unit-test.log
cargo test --locked -p teald --features c4e-test-hold c4e_ -- --nocapture \
  2>&1 | tee ~/teal-build-records/C5a-c4e-unit-test.log
cargo test --locked --workspace -- --ignored --list \
  2>&1 | tee ~/teal-build-records/C5a-ignored-test-list.log
```

ignoredは列挙だけを行う。root・対話ログイン・pidfd・プロセス全体のシグナル/RLIMIT変更・外部AI・定量測定などの個別前提があるため一括実行しない。KUnitは別の検証用カーネルで `teal-approve-epoch` と `teal-guard-staging` を実行する計画とし、既存稼働カーネルを即時置換しない。

## 9. 証跡・停止条件・完了判定

- 実行日時（UTC）、VM、kernelrelease、ソースコミット、導入済みバイナリhash、ポリシーhash、モード/Epoch、test feature、試験入力と結果を保存する。
- OS再起動時は稼働期間ごとに監査ログを分離保全する。監査ログを削除して失敗を隠さない。teald単独再起動のEpoch継続とは区別する。
- 意図しない許可、旧権限の再利用、Guard不整合、正規の管理・SSH等の喪失、監査喪失、想定外drop、カーネル警告や資源不足が生じたら次の負荷段階へ進まず調査する。試験で計画した異常値は独立して記録する。
- ENFORCE試験の前に別の管理セッションとVMコンソール/復旧手段を確保する。STOPは通常のMPAを経て承認する。
- 最終的に通常teald、試験用hook無効、試験追加ポリシー撤去、Guard検証、通常運用の確認を行う。
- テスト結果の成功と未検証を分け、C5完了は実施後の証跡で判断する。C5aの静的調査のみで製品全体の安全性・性能・リリース適格性を保証しない。

## 10. C5a 検証結果（2026-12-18）

### 基準環境

- Source commit: 12fe447
- Kernel: 6.8.12-teal-c4b
- Rust / Cargo: 1.100.0
- teald / teal-logview: C4検証報告書のSHA-256と一致
- Runtime mode: AUDIT
- Current Epoch: 32
- Guard: READY / verified=true
- Netlink drops: 0
- Pending requests: 0

### 回帰試験結果

| Test | Passed | Failed | Ignored |
|---|---:|---:|---:|
| Workspace | 510 | 0 | 27 |
| C3f test hook | 2 | 0 | 0 |
| C4e test hook | 5 | 0 | 0 |
| Total | 517 | 0 | 27 |

### 未実施試験

- PAM・ログイン・認可境界関連: 19件
- PAMモジュール異常系・性能関連: 4件
- Guard実機統合試験: 2件
- Ollama連携試験: 2件
- Kernel KUnit: 未実施

各試験は前提条件を確認の上、後続工程で個別に実施する。

### 結論

C4完了時の基準環境との整合性を確認した。
通常Workspace試験およびC3f/C4eテスト専用機能の
回帰試験はすべて合格した。

C5aの予定項目を完了とし、C5bへ移行する。
システム全体の実機回帰試験と残存課題の検証は
後続工程で実施する。


## C5d2追補（2026-12-28）

本書の当初工程番号・レビュー時の所見は歴史的記録として保持する。その後、C5c終了管理とC5d文書整備を優先したため、当初計画の番号を現在の完了判定に流用しない。

| 実施工程 | 到達点 |
|---|---|
| C5b5 | 操作認可・CONNECT境界、READY v8 |
| C5c1〜c4 | Epoch独立Slow Path監査、時刻、応答結果、遅延Resolvedの実証 |
| C5c5〜c6 | 終了管理・MPA SHUTDOWN・Kernel Guard復旧・監査保存の検証 |
| C5d1 | 運用ガイドの改訂・対象VM適用 |
| C5d2 | 中核開発仕様・Backlogの整合更新（VM適用確認は別） |

未完了のINFO欠落測定、負荷・性能、代表運用、残存セキュリティ課題は [Development Backlog](development-backlog.md) に集約する。続く工程番号と優先度はレビュー後に決定する。本書の旧計画をかってに完了扱いにしない。

## C5e5d追補（2026-12-30）

C5d2以降、INFO欠落計測をC5e1〜C5e5dとして実施した。当初のC5d/e番号と現在の工程は一致しない。C5eの実装・検証対象範囲は合格し、文書適用確認をもって総括を閉じる。

- Kernel INFO生成・送信結果、RX/Audit/Evidenceの計数を実装。INFO_STATUS v1、Supervisor定期取得、管理CLI info-healthを追加（READY v8維持）。
- 失敗分類、取得不能、決定的backpressureと収束、実機並行READ、60,000件のA/B負荷、正常終了・最新構成復元を検証。
- 最終Workspaceは798 passed、0 failed、31 ignored。実kernelの障害注入、KUnit実行、長時間の実飽和・代表業務等は未完了。
- 詳細は [C5e総合検証報告書](C5e-verification-report.md)、残件は [Development Backlog](development-backlog.md) を参照。当初計画の未実施項目を包括的に完了とはしない。
