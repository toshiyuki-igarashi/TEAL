# C5e：Kernel INFO欠落計測・監査健全性の総合検証報告書

- 作成日：2026-12-30（VMログの時刻はUTC）
- 対象ブランチ：`fix/mode-transition-ticket-lifecycle`
- 開始基準：`3dbd510`（C5d2文書改訂）
- 検証対象最終コミット：`e8b1ffe`（C5e5b）
- 判定：予定したINFO計測機能の実装・対象範囲の回帰検証は合格。C5e5dの文書適用・検証も完了。
- 関連課題：B18、B04、B19、B20、B21、B22、B25。

## 1. 目的と結論

C4のTicket監査相関とC5cのSlow Path監査・正常終了管理だけでは、Kernel側で生成対象となったINFOが送信されなかった場合を把握できなかった。C5eでは既存の認可を変更せず、KernelからEvidenceまでの各段階を計数し、確認済み失敗、未確認差分、処理途中、相関品質、統計取得不能を分離する。

実装は固定個数のカウンタと既存WorkerGate・Supervisor・TXを利用する。INFOごとのACK、再送、追加の認可待ち、イベント単位の永続ジャーナル、新たな計測Workerは導入しない。READY protocol v8、監査JSONLスキーマ、Kernel Guard、MPA、チケットの監査条件を変更しない。

実機のSTRICT Fast Path 60,000操作に対して対象監査記録60,000件を確認し、B環境の全システムINFO計数は各段階60,004件、既知失敗・overrun・未処理残数は0であった。決定的なbackpressure試験でも解消後に計数が収束した。VMの比較測定では監査計数追加による実用上の負担は小さいと判断し、PoC段階の追加最適化は見送る。ただし完全配送、個別イベント対応、任意の障害時の永続化、性能の統計的同等性は保証しない。

## 2. 開発履歴

| 工程 | コミット | 到達点 |
|---|---|---|
| C5e1 | 1d43a35 | フロー、母集団、失敗境界、低負荷計測設計 |
| C5e2 | 68558c3 | Kernel INFO生成対象・終端計数、INFO_STATUS v1、KUnitコード |
| C5e3a | 1734109 | RX識別・受付・引き渡し計数 |
| C5e3b | 58e6349 | Audit処理・相関・Evidence引き渡し計数 |
| C5e3c | 0da78bd | Evidence受付・queue・write結果計数 |
| C5e4a | 0d39112 | INFO_STATUS取得・デコード・検証、実kernel試験 |
| C5e4b | 87b8b95 | 同一boot/registration内の差分・残差・pending |
| C5e4c1 | 2fcd5dd | Supervisor定期取得、baseline、取得不能管理 |
| C5e4c2 | b472058 | 管理認可付きread-only info-health CLI |
| C5e5a | 9fcfddd | 失敗分類・欠測復旧・Evidence write障害回帰 |
| C5e5b | e8b1ffe | 決定的backpressureおよび実機負荷回帰 |
| C5e5c | 変更なし | A/B性能比較・最新環境復元 |
| C5e5d | 本書・関連文書 | 総括・運用とBacklog整合（対象VM適用検証完了） |

## 3. 計測の範囲・実装仕様

### 3.1 母集団

Kernel INFOサブタイプは TICKET_CONSUMED (0)、TICKET_EXPIRED (1)、EPOCH_MISMATCH (2)。STRICT消費は非ゼロIDの消費成功ごと、STANDARD消費は残回数0のときのみ、SILENT・予約ID 0等の意図的非生成は欠落でない。EXPIREDは既存GC条件を満たした期限切れ観測であり、Epoch変更・FLUSHによる無効化件数ではない。実際に確定されたEpoch不一致DENYのみMISMATCHとなる。REQ、Slow Path Resolved、PAM、管理操作、通知送信等は別の母集団である。

### 3.2 Kernel → RX → Audit → Evidence

| 段階 | 計数・意味 |
|---|---|
| Kernel | eligible、sent_ok、context_alloc_failed、no_receiver、skb_alloc_failed、encode_failed、unicast_failed |
| RX | observed、admitted、completed、failed、abandoned、after_boundary、admission_failed。malformed、unexpected_family、overrunは別枠 |
| Audit | admitted、correlation_matched、correlation_missing、evidence_queued、failed、abandoned |
| Evidence | admitted、queued、written、queue_failed、write_failed、abandoned_before_queue、abandoned_after_queue |

Kernelの3種×7個のatomic64カウンタのデータ量は168 bytes（構造や他の診断データ等を含む総メモリ量ではない）。選定済み観測に原則eligibleと終端結果の2回加算を追加する。カウンタはboot中累積し、Epoch・daemon再登録でリセットしない。

対象観測が完了し、静止状態で取得した場合のKernel保存則：

```text
kernel_known_failed = context_alloc_failed + no_receiver
                    + skb_alloc_failed + encode_failed + unicast_failed
eligible = sent_ok + kernel_known_failed
```

稼働中のsnapshotは段階間・カウンタ間で同時固定されない。差分の `receive_unconfirmed = Δsent_ok - Δobserved` は符号付きの受信未確認差分であり、正値が直ちに実欠落、負値が架空イベントを意味するわけではない。各laneのpendingも未完了・計数の時間差を含む。既知失敗は同一イベントが複数段階で観測され得るので合算しない。metadata相関不能でも得られたKernel情報を保存する。overrun/DropsはREQ等を含むtransport観測値であり、INFO欠落個数ではない。

### 3.3 統計の取得・公開

- `TEAL_CMD_INFO_STATUS` (16)、独立schema v1。登録済みTX経路のread-only診断。属性63〜88、既存Epoch/READY関連属性を使用する。送信元、sequence、family、command、属性形式、登録情報、時刻範囲を検証する。
- Kernel側集計はboot単位。teald側はWorker lifetime。boot ID、daemon instance、registration generationおよびRX portの整合と有効な端点を確認する。Epochだけの変更ではbaselineを破棄しない。異なるboot、daemon、registrationや不連続なカウンタは直接差分比較しない。
- Supervisorで10秒周期の任意診断を最大1件取得する。TX混雑や遷移時はskip、問い合わせには期限を設定する。既存FIFOに対する診断の影響を完全にゼロとするものではない。終了時は任意取得を停止し、既存TXの受理済み処理管理を利用する。
- CLIは `teal-cli info-health`。既存の明示的なguard_verify管理権限、非rootの登録済み管理ログインコンテキストを使用する。MPA不要。CLI参照で新たなKernel問い合わせを発行しない。
- JSON schema v1の `baseline`、`latest_valid`、`last_attempt`、`interval`、`since_baseline` を公開。取得失敗を0で代用しない。last_attemptの失敗はlatest_validを上書きしない。freshは状態・サンプルAge（20秒以内）・現行Epochとの一致で判定し、baseline/rebasedはfreshでも比較区間がない場合がある。
- 既存INFO_AUDIT_HEALTH等の診断とSupervisorの状態変化ログを活用する。計数上の異常を自動的にDENY通知へ変換しない。専用の監査健全性メール通知・外部永続監視は本工程では追加しない。

## 4. 機能・回帰検証

対象VMはUbuntu 24.04系、QEMU/KVM、Kernel 6.8.12-teal-c5e2。以下は対象VMの報告、保存された試験ログ・差分に基づく。未実施試験をPASSに読み替えない。

| 検証範囲 | 結果・境界 |
|---|---|
| Kernel正常経路 | 実kernelの起動、STRICT READ消費/期限切れ、MPA、従来の認可・Guardを確認。すべてのhook・監査条件の全組合せを実機で網羅したわけではない |
| INFO_STATUS | schema/wire異常の単体試験、実kernelからの取得、Epoch変更と再登録時の連続性を確認 |
| RX・Audit・Evidence | 種別別の受付・引き渡し・処理失敗、相関不能、write結果の単体・統合試験。正常実機経路の計数が一致 |
| 管理CLI | 未認可・ログインコンテキスト拒否、管理者・security officerの正規利用、既存STATUS/Guardと独立した診断 |
| 取得不能・異常統計 | C5e5aで全Kernel失敗カテゴリを合成データで評価。欠測中のlatest_valid保持、取得再開後の比較、符号付き残差を検証 |
| Evidence障害 | C5e5aでテスト用writerによるwrite失敗を検証。後続処理とwrite/sync結果の区別を確認 |
| Backpressure | C5e5bで決定的負荷の連鎖・解消後の収束（次節） |
| 終了・復旧 | MPA SHUTDOWN、同期結果、再起動、登録・Guard・ENFORCE復元を確認 |
| Workspace回帰 | 最終798 passed、0 failed、31 ignored。警告なし（対象VMログ）。ignored試験は未実施として扱う |
| Kernel KUnit | 分類・wireテストコード追加済み。実行環境のCONFIG_KUNITは未設定のため、KUnit実行・KUnit有効構成の確認は未実施 |
| 障害注入 | Kernel context/skb割当失敗等の実kernel強制注入は未実施。合成統計・userspace試験と区別 |

C5e5aのworkspace結果は797 passed、0 failed、31 ignored。C5e5bは追加試験1件を含む。C5e4c2のrelease buildはwarning-freeを確認し、C5e5a/bは試験専用変更で通常版の実装を変更しない。C5e1設計E01〜E14のうち、個別の実kernel異常注入（E04/E05）、全生成条件・全hookの網羅（E01〜E03）、極端な飽和・完全な永続化、すべての環境組合せは未完了の追加検証としてB21等に残す。

## 5. C5e5b：Backpressureと収束

決定的統合試験 `c5e5b_backpressure_propagates_then_accounting_converges` は80個の模擬Kernel INFOと実RX/Audit/Evidence処理のテスト経路を使用し、容量1のqueueとwriter停止により確実に滞留を発生させた。

| 計測値 | 滞留時 | 解放・drain後 |
|---|---:|---:|
| RX observed / admitted | 68 / 68 | 80 / 80 |
| RX completed | 67 | 80 |
| Audit admitted | 66 | 80 |
| Audit evidence_queued | 2 | 80 |
| Evidence admitted | 66 | 80 |
| Evidence queued | 2 | 80 |
| Evidence written | 0 | 80 |

解放後は80件の相関・書き込み、重複なし、未完了解消、正常終了を確認した。初回1/1および繰返し10/10合格（0.46〜0.49秒/回）。これはカーネルの送信側まで実際に飽和させた試験ではない。

実機ENFORCEで4並行×200 READを実行し800件成功、対象監査はSlow Path 9件とFast Path 791件。システム全体のINFOは各段階798件、失敗・overrunなし。対象以外の7件は個別に特定していない。実機でqueue飽和を強制したわけではない。Guard READY、Epoch 25、digest一致を確認。

## 6. C5e5c：比較性能

### 6.1 環境と測定方法

| 項目 | A：実装前 | B：実装後 |
|---|---|---|
| Kernel | 6.8.12-teal-c5b5c | 6.8.12-teal-c5e2 |
| 実装基準 | 3dbd510（C5d2、実装は3ec9d29相当） | b472058（e8b1ffeは試験専用差分） |
| teald SHA-256 | 844ec0ccd0f8ab4780386fdf24860b5ad8cf34638ecedfdf3e97588e2a77e33c | 0f564f630ee70a47615cef586432bf6c9bcf6e3ed8a8230c903e867a3f2fd52e |
| teal-cli SHA-256 | 1b30961ee66dc76783bcf8c37e427e815d970786f7509b9c78553a5e876ee4e4 | 4f6eaed35a77860137704cd8c2ecc3fce4c35efdc0962ff80c83aa8cfaee4fe3 |
| CPU/メモリ | 2 vCPU、Intel i5-6300U系、3.8 GiB | 同左 |
| Kernel config | CONFIG_LOCALVERSION以外一致 | 同左 |
| Policy | bundle/management/8 policy filesのSHA一致 | 同左 |
| mode / epoch | ENFORCE / 2 | ENFORCE / 2 |
| Guard | READY、27 entries、992 bytes、digest一致 | 同左 |

Guard SHA-256: `96ec4b451ba23243e44b309bd5242c62541367acfc9881aa8907f18c035f56ca`。

対象ポリシーは `test-c1-bench-fast`、uid=1001、origin_program=/usr/local/bin/teal-bench、対象=/opt/teal-test/c1-bench-fast.txt、READ allow、STRICT、max_uses=100000、TTL=600秒、silent_io=false。

測定順はB→A。各構成は新規boot、同一設定、ENFORCE。アイドルは10秒ごとの60サンプル、約600秒のプロセスCPU tick差で計算（CLK_TCK=100）。負荷は1,000回のwarmup後、1,000 open×60バッチ、各バッチ間にsleep 1秒。teal-benchのraw per_op_nsを集計し、pidstatは負荷開始前から100秒間1秒周期で取得した。CPU%は1論理CPUを100%とするtealdプロセス全体の値。カーネル全体のCPU時間や物理機の総消費を測ったものではない。

### 6.2 アイドル測定

| 項目 | A | B | B−A |
|---|---:|---:|---:|
| 経過秒 | 600.10 | 600.08 | -0.02 |
| User CPU秒 | 1.890 | 2.060 | +0.170 |
| System CPU秒 | 4.080 | 3.780 | -0.300 |
| Total CPU秒 | 5.970 | 5.840 | -0.130 |
| 平均CPU% | 0.9948 | 0.9732 | -0.0216ポイント |
| RSS KiB（全60点で一定） | 16920 | 16552 | -368 |
| PSS KiB（終了時） | 14829 | 14295 | -534 |
| VmHWM KiB | 17096 | 17304 | +208 |
| swap | 0 | 0 | 0 |

アイドル時に明瞭な増加は観測されなかった。少ない値をもって性能改善や統計的同等性を証明したとはいえない。

### 6.3 Fast Path負荷測定

| 項目 | A | B | B−A |
|---|---:|---:|---:|
| 操作成功数 | 60000 | 60000 | 0 |
| 平均 µs/op | 40.90465 | 43.6109 | +2.70625（+6.62%） |
| 中央値 µs/op | 35.272 | 39.078 | +3.806 |
| p95 µs/op | 78.499 | 83.656 | +5.157 |
| 最小 µs/op | 21.094 | 16.204 | -4.890 |
| 最大（p99）µs/op | 104.544 | 91.532 | -13.012 |
| raw計測合計秒 | 2.454308295 | 2.616685252 | +0.162376957 |
| 負荷実行全体秒（sleep等込み） | 64.4791 | 64.7731 | +0.2940 |
| CPU計測時間秒 | 100.07 | 100.06 | -0.01 |
| User CPU秒 | 3.450 | 3.680 | +0.230 |
| System CPU秒 | 3.660 | 4.260 | +0.600 |
| Total CPU秒 | 7.110 | 7.940 | +0.830 |
| 平均CPU% | 7.1050 | 7.9352 | +0.8302ポイント |
| 平均RSS KiB | 18129 | 18419 | +290（約1.6%） |
| 最大サンプルRSS KiB | 20932 | 23192 | +2260 |
| VmHWM KiB（終了時） | 21424 | 23192 | +1768 |
| RSS KiB（負荷前→後） | 17176→18328 | 17840→17788 | — |
| PSS KiB（負荷前→後） | 15080→16132 | 15615→15667 | — |
| swap | 0 | 0 | 0 |

平均CPU増加は相対11.67%、2 vCPU合計容量に対して約0.415ポイント。負荷時メモリの最大観測増加は約2.21 MiBで、負荷終了時BのRSSは負荷前近傍に戻った。この短時間試験のみで長期リーク不存在を証明しない。パーセンタイルは60バッチの平均操作時間の分布であり、個別syscallのp95/p99ではない。

Pilot（各1,000操作）はA 42.236 µs/op（Slow 2/Fast 998）、B 23.498 µs/op（Slow 1/Fast 999）。両者の全対象監査記録は1,000件。初回ticket発行・VM変動を含むため正式なFast Path比較値には使用しない。

### 6.4 監査件数とINFO計数

| 対象 | A | B |
|---|---:|---:|
| 対象ファイル・時刻・Epoch 2のTICKET_CONSUMED CSV行 | 60000 | 60000 |
| 相異なる全表示行 | 60000 | 60000 |
| ACCESS_ALLOWED / ACCESS_DENIED（正式負荷内） | 0 / 0 | 0 / 0 |
| Ticket ID | T-000000054 | T-000000100 |
| 全システム Kernel eligible / sent_ok | 計測不能 | 60004 / 60004 |
| 全システム RX observed / completed | 計測不能 | 60004 / 60004 |
| 全システム Audit correlation_matched / evidence_queued | 計測不能 | 60004 / 60004 |
| 全システム Evidence queued / written | 計測不能 | 60004 / 60004 |
| 既知失敗・abandoned・相関不能・overrun増加 | 新統計なし | 0 |
| pending_after（各lane） | 新統計なし | すべて0 |

A/BのCSVは保存済みファイルを再集計した。Bの統計端点 2026-12-30 01:54:56.633255319Z → 01:59:26.633490757Z は同一boot/daemon/registration/Epochの有効sample。対象負荷時間 01:57:22.128773380Z → 01:58:26.901833738Z より広い。全システムの追加4イベントは個別に特定していない。対象CSV件数と全システム統計の差を欠落・重複と断定しない。CSVの相異なる行と操作総数の一致は、個々のsyscallとINFOの厳密な一対一証明ではない。

### 6.5 性能判定と限界

今回のワークロードでは平均操作時間の増加は約2.71 µs、負荷時平均RSSの増加は約290 KiB、アイドルCPUとRSSには明瞭な増加がなかった。計測によって監査フローを観測可能にした効果との比較から、現PoCでは追加最適化不要と判断する。A/B各1回の独立測定、B→Aの順次実行、VMのスケジューリングやキャッシュ等の影響がある。60バッチは独立構成の60回再試験ではない。厳密な因果オーバーヘッドや統計的有意差を主張しない。公開性能評価には反復実験、順序効果・CPU負荷・ストレージ状態の管理、他のSlow/Fast Path条件が別途必要。

## 7. 正常終了と最新環境への復元

2026-12-30 UTC、Bの負荷後正常終了498ms（Epoch 3、MPA認可、exit_code=42）、Aの負荷後正常終了379ms（Epoch 3、MPA認可、audit_id=dbfe7e83-bb74-468f-b9bc-629fabe40e15、all_reports_clean=true、issues=[]）。Aは02:50:00に完了、MainPID=0、inactive/dead、NRestarts=0、Result=success。再起動は02:50:43。

| 確認 | 結果 |
|---|---|
| 起動Kernel | 6.8.12-teal-c5e2 |
| B退避元 | /root/teal-backup/C5e5c-before-A-20261230-021118 |
| teald / CLI | SHA-256が6.1節Bと一致 |
| service | 02:53:35起動、PID 959 |
| fresh boot | AUDIT epoch 1、Guard READY・verified=true |
| START | ENFORCE epoch 2、Guard digest/27 entries/992 bytes一致 |
| info-health | status=ok、fresh=true、sampling_status=interval、skipped_busy=0 |
| status/list | drops=0、各queue=0、pending requestsなし |

評価後の最新B構成復元は合格。サービスは検証VMの従来設定どおりdisabled（手動起動）であり、自動boot起動の有効化を意味しない。最後の出力は管理者の再登録と状態検証までで、security officerの復元後再登録はこの提示ログでは未確認。

## 8. 運用と残課題

- B18：対象範囲完了。計測・可視化は実装済み。全INFO配送・監査完全性の保証ではない。
- B21：実kernelの割当・encode・unicast障害注入、KUnit有効構成でのビルド/実行、全hook・条件の追加検証を残す。
- B19/B20：短時間負荷・比較測定は完了。長時間、実飽和、容量上限、代表業務、全モードの比較・反復試験は未完了。
- B04/B22：メタデータ相関とbootをまたぐ長期証跡の一意性は別問題。既存の期限・容量による相関不能は残る。
- B25：SIGKILL、電源喪失、ストレージ障害、通知失敗、独立監視等を含む復旧保証は別課題。writtenはfsync確認でなく、最終sync成功も過去の失敗を消さない。

統計取得不能、継続する既知失敗、安定した区間にも残る差分、処理停滞を監視し、操作・負荷・ログ・ストレージ・Guard状態を調査する。異常時は既存の保守・復旧判断に従い、監査を切って数字を改善したり、認可を緩めたりしない。外部監視は別途運用で確保する。計測専用の通知機能を追加するかは運用上の必要性に応じて判断する。

## 9. 検証根拠と文書適用

- 設計： [C5e1-info-loss-measurement-design.md](C5e1-info-loss-measurement-design.md)。
- 関連実装コミット：2節。対象VMから共有されたテスト・release build・kernel build/boot・管理操作・終了・復元ログ。
- C5e5b: C5e5b-integration-test.log、C5e5b-repeat-tests.log、workspace試験結果、C5e5b-target-audit.csv。
- C5e5c: A/B idleのcpu-before/after、cpu-summary、時系列RSS/pidstat、A/B benchmark raw出力、C5e5c3-A/B-pilot-audit.csv、C5e5c3-A/B-load-audit.csv、B info-before/afterの差分結果。生データは検証VMのteal-build-recordsおよび各RUN_DIRに保持する。
- 文書の変更のみを対象とし、C5e5dでは再ビルドや再起動を要求しない。対象VMの基準コミット、パッチ適用チェック、変更範囲、git diff --checkの確認後に文書改訂を完了とする。

C5eは実装・検証の対象範囲で合格とし、残課題はDevelopment Backlogに引き継ぐ。

## 10. C5e5d 対象VMでの最終適用検証

検証日：2026-12-30

基準コミット：e8b1ffe

| 検証項目 | 結果 |
|---|---|
| パッチ適用チェック | PASS |
| 対象VMへのパッチ適用 | PASS |
| 変更ファイル数 | 7 |
| パッチ追加行数 | 324 |
| パッチ削除行数 | 18 |
| git diff --check | PASS |
| プログラム変更 | なし |

文書のみの変更であるため、
再ビルド・実機回帰試験は実施しない。

C5e5dの文書改訂・適用検証を合格とし、
C5e全体を対象範囲内で完了とする。
残存課題はDevelopment Backlogへ引き継ぐ。
