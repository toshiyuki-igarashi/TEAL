# C5c5d4：Audit Worker・Netlink連携の総合回帰検証報告書

- 検証日: 2026-12-25 (JST)
- 対象: TEAL / Kernel-MPA / teald v0.5.0
- 検証環境: QEMU/KVM 検証用VM teal-uefi-test、Ubuntu 24.04.5 LTS
- カーネル: 6.8.12-teal-c5b5c
- ブランチ: fix/mode-transition-ticket-lifecycle
- 基準コミット: 308b89f (C5c5d3)
- 判定: C5c5d4の検証範囲について合格

## 1. 目的

C5c5d1〜C5c5d3で設計・実装したAudit Workerの独立したREQ、INFO、InternalEventの受付・処理完了管理、Evidence引き渡し結果、異常時の管理を、C5c5cで整備したNetlink RX/TX・セッション終了処理と接続して検証する。

特に、RXのREQ受付停止後も受付済みAudit REQがTXを利用できること、TX終了を待たずREQ処理を完了できること、TXの終了中もINFOを処理できること、Netlink終了結果とAudit Workerの処理結果を混同しないことを確認する。

本工程の対象はAudit Worker・Netlink連携とEvidenceキューへの引き渡しまでである。Evidenceの永続化、AI・Notificationの終了管理、MPA付きSHUTDOWN管理操作および通常版tealdの全体終了シーケンスへの統合は後続工程で行う。

## 2. 変更範囲

| ファイル | 内容 |
|---|---|
| src/teald/src/netlink.rs | 連携テストモジュールの登録 |
| src/teald/src/netlink/audit_session_tests.rs | 模擬通信を使った4件の決定的連携試験 |
| src/teald/src/netlink/session_live_tests.rs | C5c5c5実機セッション試験をAudit Worker・Evidence引き渡しまで拡張 |
| src/teald/src/worker/audit.rs | テスト専用のREQ・INFO・Resolved処理インタフェース |
| src/teald/src/worker/audit/lifecycle.rs | 通常のハンドラとテストハンドラが共通のレーン管理処理を利用するよう整理 |

5ファイル、499行追加、57行削除。

適用パッチ: C5c5d4-audit-netlink-regression.patch

SHA-256:

```text
09f428eec2c481e38be3abad8b1e69c9cfb9a59a3a6e96956523ab4bd59950fb
```

Audit Workerのレーン実行部分を共通化するが、通常の認可・監査ハンドラの意味を変更するものではない。追加の試験用ハンドラおよび実機テストはcfg(test)で分離する。通常版mainへの管理機能の接続、カーネル改修、ポリシースキーマ変更、READY v8の変更は行わない。

## 3. 検証設計

### 3.1 終了順序と独立した境界

1. Netlink RXのREQ受付を閉じる。受付済みのREQは引き渡しを完了させる。
2. Decision REQとAudit REQの入力EOFを確立し、受付済み処理を完了させる。Audit REQの完了条件には必要なEvidence引き渡しの結果を含める。
3. 全TX送信元の完了後にTX受付を閉じる。受付済み送信予約を処理し、TXをjoinする。
4. TX終了までINFO受付を維持し、その後INFO受付を閉じ、RXをjoinする。
5. RX/TXのjoin後、保持したソケットを明示的に解放する。
6. Audit INFO・InternalEventを含む各レーンの受付済み処理とjoinを完了し、Evidence引き渡しの結果を確認する。

実機試験ではDecisionレーンを受け取るタスクを用意するが、AUDITモードでDecision REQが0件であることを確認するものである。Admin等の他のTX送信元や全Workerの統括はC5c5f2の対象となる。

RX/TXの正常終了はAuditの正常終了と同義ではない。また、AuditのEvidenceキュー受付成功はディスク書き込み完了と同義ではない。

### 3.2 決定的連携試験

| テスト名（netlink::audit_session_tests） | 検証内容 |
|---|---|
| c5c5d4_audit_producer_and_late_info_drain_with_evidence_backpressure | 容量1のEvidenceキューを満杯にし、REQを保持する。REQ受付閉鎖後に受付済みREQからTXを利用し、監査引き渡し完了後にTXを閉じる。TX処理中のINFOとResolvedを保持し、ソケット解放後にも監査処理を完了できることを確認する。 |
| c5c5d4_clean_transport_does_not_imply_successful_audit | Evidenceキュー閉鎖でREQ/INFO/Internalの引き渡しが失敗しても、Netlinkの正常終了とは独立して失敗を保持する。 |
| c5c5d4_rx_failure_and_eof_preserve_both_failure_domains | RX異常終了とEvidence引き渡し失敗を独立して保持し、残りの処理を終了できることを確認する。 |
| c5c5d4_tx_failure_and_eof_preserve_both_failure_domains | TXのFatalUncertainとEvidence引き渡し失敗を独立して保持し、残りの処理を終了できることを確認する。 |

正常系ではREQのEpoch 7、遅延INFO・ResolvedのEpoch 6を維持し、INFOの元のイベント時刻およびResolvedの元の判定時刻を確認する。INFOのチケットメタデータ欠落はmetadata_missingとして扱い、受信した事実を保持する。全3レーンの処理結果とEvidence受付件数も一致させる。

これらの試験は実際の管理部品と監査ハンドラのEvidence生成・引き渡し部分を利用する一方、Netlink通信や一部の入力・応答はテスト用の模擬データである。実カーネルへの認可応答やチケット発行を行う試験ではない。

### 3.3 実カーネル連携試験

既存のignoredテスト netlink::session_live_tests::c5c5c5_live_registered_session_shutdown を拡張する。

既存Guardと同じダイジェストを維持してAUDITで登録し、実際のcatによる /opt/teal-test/b054-normal.txt のREADに対応したAUDIT REQを受信する。対象のパス・操作・PID・Epoch・transaction_idを確認し、テスト用AuditOnly記録をメモリ上のEvidenceキューへ引き渡す。その他のREQはテスト仕様として意図的にスキップする。

C5c5c5の既存試験と同じく、REQ境界、TXの受付済み送信予約、実カーネルのGUARD_STATUS応答、RX/TXのjoin、ソケット保持・明示的解放、次のEpochの再登録を確認する。これにAudit REQの独立完了、INFO・Internalの入力維持、全レーンの終了およびEvidence受付件数の照合を追加する。

## 4. 運用前提

- 外部アクセスを制限した検証VMで実施する。安全な管理接続を確保する。
- ENFORCE中の場合は管理者のSTOP要求と正規のMPA承認によってAUDITに移行する。
- 通常版tealdおよびサービスを停止し、テスト中の同時登録を避ける。
- テスト実行時はroot、TEAL_C5C5C5_LAB=1、通常版teald停止、AUDIT、同一Guardを要求する。
- MODE_SWITCH、APPROVE、TICKET_ADDは実機試験で発行しない。Guard同期および読み取り専用STATUSなどの制御通信は実行する。
- 通常監査ファイルへの書き込みは行わないため、通常版停止から復旧までは監査空白を伴う。運用中の実機で実行しない。

提出ログにはAUDIT状態、Ctrl+Cによる通常版停止、tealdプロセス不在、サービスinactive、テスト実行および復旧の記録がある。ネットワーク隔離の構成・実施状況そのものはログから独立には確認できないため、上記は運用上の前提として記載する。SHUTDOWN管理認可は未実装である。

## 5. 単体・総合回帰検証結果

| 検証項目 | 実測結果 |
|---|---|
| 基準コミット | 308b89f、working tree cleanから開始 |
| パッチSHA-256 | 一致 |
| git apply --check / git apply / git diff --check | PASS |
| cargo check --locked -p teald --all-targets | PASS (6.16秒) |
| C5c5d4追加テスト | 4 passed / 0 failed / 0 ignored (0.08秒) |
| Audit Worker関連回帰テスト | 21 passed / 0 failed / 0 ignored (0.09秒) |
| Netlink関連回帰テスト | 23 passed / 0 failed / 3 ignored (0.43秒) |
| tealdライブラリ（workspace実行内） | 470 passed / 0 failed / 26 ignored (7.44秒) |
| Workspace全体 | 633 passed / 0 failed / 30 ignored |
| テストバイナリ生成 | PASS |
| 実機テスト（別途単独実行） | 1 passed / 0 failed / 0 ignored (0.51秒)、2サイクル、終了コード0 |

Workspace結果は各ターゲットのtest resultを合計した値である。C5c5d4の4件はAudit Worker関連21件とWorkspace 633件にも含まれ、各行のテスト件数を単純加算しない。実機テストは通常Workspaceではignoredであり、表のWorkspace件数には成功として加えていない。

Evidence writer channel closed、RESOLVED_AUDIT_QUEUE_FAILED、injected handler panic、injected sweep failure、RX/TXの故意の失敗等は異常系試験に伴う想定ログであり、テスト結果はすべて成功した。

これは既定feature構成の回帰結果であり、全feature組合せやすべてのignored実機テストを再実行した結果ではない。

### 5.1 実行コマンドと記録

```bash
cd ~/TEAL/src
set -o pipefail
cargo check --locked -p teald --all-targets
cargo test --locked -p teald --lib c5c5d4 -- --nocapture
cargo test --locked -p teald --lib c5c5d -- --nocapture
cargo test --locked -p teald --lib c5c5c -- --nocapture
cargo test --locked --workspace
cargo test --locked -p teald --lib --no-run
```

ログは検証VMの ~/teal-build-records/ に保存した。

- C5c5d4-check.log
- C5c5d4-integration-test.log
- C5c5d4-audit-regression.log
- C5c5d4-netlink-regression.log
- C5c5d4-workspace-test.log
- C5c5d4-live-integration-test.log

実機テストの生成済み実行ファイルをTEST_BINに設定し、運用前提のもとで次の単独テストを実行した。

```bash
sudo env TEAL_C5C5C5_LAB=1 \
    timeout --signal=TERM --kill-after=5s 120s \
    "$TEST_BIN" --ignored \
    --exact netlink::session_live_tests::c5c5c5_live_registered_session_shutdown \
    --nocapture --test-threads=1
```

## 6. 実機検証結果

### 6.1 試験開始前

通常版tealdのGuard同期はEpoch 1で成功した。DRAINからAUDITへの移行、tealadminの登録、GUARD_VERIFYの成功、pending requestsなしを確認した。

Guardエントリ数: 50、canonical manifest: 1811 bytes。

Guard SHA-256:

```text
2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c
```

### 6.2 連続2サイクルの測定値

| 項目 | 1回目 | 2回目 |
|---|---:|---:|
| REGISTER時last_epoch | 1 | 2 |
| READY、AUDIT REQのEpoch | 2 | 3 |
| 対象READのPID | 7464 | 7469 |
| Evidence transaction_id | 157107 | 157144 |
| RX REQ受付数 / 完了数 | 18 / 18 | 18 / 18 |
| REQ受付停止後の到着カウント（REQ_DRAINED時） | 17 | 15 |
| REQ受付停止後の到着カウント（join時） | 18 | 18 |
| RX INFO受付数 / 完了数 | 0 / 0 | 0 / 0 |
| Audit REQ処理対象数（受付済み全体） | 18 | 18 |
| Audit REQ Evidence受付数 | 1 | 1 |
| Audit fixture_skipped | 17 | 17 |
| INFO Evidence受付数 | 0 | 0 |
| TX受付・完了・confirmed | 60 / 60 / 60 | 60 / 60 / 60 |
| TX rejected / not_sent / uncertain | 0 / 0 / 0 | 0 / 0 / 0 |
| RX/TX failed / abandoned | 0 / 0 | 0 / 0 |
| RX overrun | 0 | 0 |
| RX/TX join | true / true | true / true |
| producers_drained | true | true |
| deadline_exceeded / unexpected_exit | false / false | false / false |
| SOCKETS_RETAINED | PASS | PASS |
| RELEASED clean | true | true |
| AUDIT_JOINED clean | true | true |

TX confirmed 60件にはGuard同期等の制御コマンドが含まれ、60回の認可成功を示すものではない。

受付閉鎖後の到着カウントが増えても受付数は18のまま変化していない。これはローカルのREQ受付境界が機能したことを示す。カーネルからのREQ送信停止や、全イベント保存を意味しない。

両サイクルで受付済みREQ 18件＝Evidence引き渡し1件＋意図的スキップ17件が成立した。スキップは本実機試験の対象を限定するための処理であり、通常運用で17件の監査ログを落としてよいという意味ではない。

### 6.3 主要ログ

```text
C5c5d4 AUDIT_EVIDENCE_QUEUED epoch=2 pid=7464 trans_id=Some(157107)
C5c5d4 AUDIT_REQ_DRAINED epoch=2 req=18 INFO/Internal open
C5c5c5 SOCKETS_RETAINED epoch=2
C5c5c5 RELEASED epoch=2 clean=true req=18 info=0
C5c5d4 AUDIT_JOINED epoch=2 req_evidence=1 info_evidence=0 fixture_skipped=17 clean=true

C5c5d4 AUDIT_EVIDENCE_QUEUED epoch=3 pid=7469 trans_id=Some(157144)
C5c5d4 AUDIT_REQ_DRAINED epoch=3 req=18 INFO/Internal open
C5c5c5 SOCKETS_RETAINED epoch=3
C5c5c5 RELEASED epoch=3 clean=true req=18 info=0
C5c5d4 AUDIT_JOINED epoch=3 req_evidence=1 info_evidence=0 fixture_skipped=17 clean=true

C5c5d4 PASS first_epoch=2 second_epoch=3; restart normal teald
test result: ok. 1 passed; 0 failed; 0 ignored; 495 filtered out; finished in 0.51s
Live test rc=0
```

INFO・Internalの入力を維持したままAudit REQをdrainできた。TX/RXのjoin後にもソケットが保持され、明示的解放後にAudit Worker全レーンとメモリ上のEvidence受付を正常に終了できた。時刻の保存や実際の遅延INFOは決定的連携試験により確認しており、実機試験のINFO受信は両回0件である。

## 7. 通常版tealdの復旧

端末aで通常版tealdを再起動し、端末bでSSH再接続・REGISTER・status・guard-verify・listを実施した。

| 項目 | 試験前 | 復旧後 |
|---|---|---|
| current_epoch / policy_epoch | 1 / 1 | 4 / 4 |
| guard_epoch / last_epoch | 1 / 1 | 4 / 4 |
| runtime_mode | 0 (AUDIT) | 0 (AUDIT) |
| is_enforce | false | false |
| is_flushed | false | false |
| daemon_ready | true | true |
| guard_state | READY | READY |
| staged | false | false |
| Guard SHA-256 | 基準値と一致 | 基準値と一致 |
| expected_entry_count / total_bytes | 50 / 1811 | 50 / 1811 |
| verified | true | true |
| Netlink drops | 0 | 0 |
| decision / audit / pending queues | 0 / 0 / 0 | 0 / 0 / 0 |
| is_storming | false | false |
| pending requests | なし | なし |

同一ブートで通常版Epoch 1、実機試験Epoch 2、3、通常版復旧Epoch 4と順次進んだ。Guardダイジェストを変更せず、通常版のREADYとAUDIT状態を復旧できた。通常版の既存終了処理を新しい管理機構に切り替えたことを意味するものではない。

## 8. 合否と残る制約

C5c5d4の対象範囲について合格とする。C5c5d1の設計、C5c5d2のレーン管理、C5c5d3の監査処理結果・Evidence引き渡し・sweep終了管理に対する回帰検証も合格した。

ただし、次の範囲は未検証または後続工程の対象である。

- 実機では監査対象を限定したテスト用AuditOnly記録を生成した。通常ポリシー評価や実際のDecision Worker認可・MPA・チケット発行を含む全体実機試験ではない。
- 実機で遅延INFOや遅延Resolvedを強制発生させていない。これらの内容保持・滞留時動作と通信障害時の結果管理は決定的連携試験で検証した。
- Evidenceキューへの受付を確認したが、通常のaudit.jsonlへの永続化、flush/fsync、書き込み失敗と回復は本工程では保証しない。
- 実機の受付閉鎖はユーザ空間側の境界であり、カーネル側の全REQ/INFO配送の完了やイベント無損失を保証しない。
- 通常版のWorker統括、期限超過時のプロセス終了方針、AI・Notificationの最終処理、MPA付きSHUTDOWNは未統合である。
- 実機試験の0.51秒は2サイクルを含む試験実行時間であり、通常版tealdの終了時間や性能保証ではない。

## 9. 後続工程・運用マニュアルへの反映事項

| 工程 | 対応内容 |
|---|---|
| C5c5e | Evidence・AI・Notificationの受付停止、処理完了、永続化・通知結果と失敗管理 |
| C5c5f1 | SHUTDOWN管理操作とMPA認可 |
| C5c5f2 | 全体終了シーケンスへの統合、Worker依存関係・共通期限・全体結果の管理 |
| C5c6 | 終了処理・監査証跡の総合実機検証 |

運用マニュアルには、メンテナンス時の通信制限、安全な管理接続、MPA認可、通常版と試験セッションの排他、監査空白と記録の取り扱い、失敗・不完全終了の確認、復旧時のEpoch・Guard・READY確認を反映する。

試験開始時のディスク確認ではルート83%（空き9.5 GiB）、/boot 48%、Rust target 25 GiB、監査ログ1.4 GiBであった。今回の検証はカーネル再ビルド・通常版tealdの新規インストールを行わず完了した。ビルド成果物と監査記録の整理は保存の必要性を考慮し、別途管理する。

以上により、C5c5d4を完了とし、C5c5eへ進む。
