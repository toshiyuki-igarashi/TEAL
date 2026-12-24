# C5c5c5：Netlink終了処理の総合回帰検証報告書

- 検証日: 2026-12-24
- 対象: TEAL / Kernel-MPA / teald v0.5.0
- 検証環境: QEMU/KVM 検証用VM teal-uefi-test
- ブランチ: fix/mode-transition-ticket-lifecycle
- 基準コミット: dc4bfdd（C5c5c4）
- 判定: C5c5c5の検証範囲について合格

## 1. 目的

C5c5c2〜C5c5c4で実装したNetlink RX/TX Workerの受付停止、処理完了管理、終了順序、セッション所有権管理について、単体・ワークスペース回帰検証に加え、実TEALカーネルとの通信による統合検証を行う。

本工程はNetlinkサブシステムの検証であり、通常のtealdの終了シーケンスへの統合、監査ファイルの永続化、SHUTDOWN管理操作とMPA認可の実装は後続工程で行う。

## 2. 検証対象と変更範囲

| ファイル | 内容 |
|---|---|
| src/teald/src/netlink.rs | 実機テストモジュールの登録 |
| src/teald/src/netlink/session.rs | join後の登録確認用テストインタフェース |
| src/teald/src/netlink/tx.rs | 保持ソケットを使う読み取り専用STATUSテスト |
| src/teald/src/netlink/session_live_tests.rs | 実カーネルとの2サイクルの登録・終了検証 |

適用パッチ: C5c5c5-netlink-live-regression.patch

SHA-256:

```text
f320c6b6b416e8613cc5c5a25d157cb3c15e64bc4ed414d87a060dade364bae0
```

追加処理はテスト専用（cfg(test)）であり、実機テストはignoredとして明示的に選択した場合のみ実行する。READY v8を維持し、カーネルコード、通常版のmainおよび運用ポリシーは変更しない。カーネルの再ビルドは本工程では不要である。

## 3. 運用上の前提

C5c5c1で合意したメンテナンス前提を維持する。

- 外部からのアクセスを制限した検証VMで行う。管理に必要な安全な接続を確保する。
- ENFORCE中の場合は管理者のSTOP要求と正規のMPA承認でAUDITに移行する。
- 通常tealdとサービスを停止し、同時登録を避ける。
- 既存のGuardと同じSHA-256のポリシーを用いる。
- テストは実行者の明示的な検証環境確認（TEAL_C5C5C5_LAB=1）、root、既存tealdの停止を要求し、REGISTER時にAUDITを確認する。
- テストはMODE_SWITCH、APPROVE、TICKET_ADDを発行しない。テスト中の監査イベントは受け取って検証するが通常監査ファイルには記録しないため、この区間はメンテナンス上の監査空白となる。
- この実機テストは通常運用のSHUTDOWN管理認可を提供するものではない。

提出ログには隔離状態やSTOP承認・通常teald停止操作そのものの全記録は含まれていない。上記は検証設計・運用上の要求であり、確認できた実機状態は後述する。

## 4. 検証コマンドと試験結果

| 項目 | 結果 |
|---|---|
| 基準ブランチおよびHEAD | dc4bfdd、working tree cleanから開始 |
| パッチSHA-256 | 一致 |
| git apply --check / git apply / git diff --check | PASS |
| Netlink関連単体・回帰テスト | 23 passed / 0 failed / 3 ignored |
| tealdライブラリ（workspace実行内） | 449 passed / 0 failed / 26 ignored |
| workspace全体 | 612 passed / 0 failed / 30 ignored |
| テストバイナリ生成 | PASS |
| 実機Netlinkセッションテスト | 1 passed / 0 failed / 0 ignored（2サイクル、0.76秒） |

workspaceの集計は各テストスイートの結果の合計であり、tealdライブラリ449件を含む。選択実行の23件を重複加算しない。

Netlink関連テストの3 ignoredは、既存のRX実ソケット待機試験、既存のTX実ソケットACK期限試験、今回の登録済みセッション試験である。今回の登録済みセッション試験は別途実行して合格した。既存の2実ソケット試験は本ログでは再実行していない。

エラー・panic表示（injected RX panic、injected TX failure、handoffエラー、overrun等）は、異常系の注入テストによる意図した出力である。これらのテストはすべてokであり、実カーネル試験中の失敗を示すものではない。

### 4.1 再現コマンド

```bash
cd ~/TEAL/src
set -o pipefail

cargo test --locked -p teald --lib c5c5c -- --nocapture
cargo test --locked --workspace
cargo test --locked -p teald --lib --no-run
```

生成されたテストバイナリの実パスをTEST_BINに設定し、メンテナンス前提を満たした上で以下の正確なテストのみを実行する。

```bash
sudo env TEAL_C5C5C5_LAB=1 \
    timeout --signal=TERM --kill-after=5s 120s \
    "$TEST_BIN" --ignored \
    --exact netlink::session_live_tests::c5c5c5_live_registered_session_shutdown \
    --nocapture --test-threads=1
```

## 5. 実Netlinkセッションの検証

### 5.1 終了順序

実際の登録・Guard同期・READY確立後、READ操作から発生するAUDIT REQを受信し、以下を実行する。

1. REQ受付を閉じ、受付済みREQをすべて引き渡す。
2. REQ受付停止中もTXとINFO受付を維持する。
3. 受付済みTX送信予約を保持して、TX受付を閉じる。
4. 新規TX受付が拒否されることを確認し、保持していた予約からGUARD_STATUSを送信して応答を確認する。
5. TX Workerを終了・joinし、その後INFO受付を閉じてRX Workerを終了・joinする。
6. 両Workerのjoin後、明示的ソケット解放前に、テスト専用の読み取り専用GUARD_STATUSで実カーネルの登録とREADYを確認する。
7. ソケットを明示的に解放する。
8. 同一テストプロセスが次のEpochで再登録し、同様の終了処理を繰り返す。

テスト専用STATUS読み出しはTX Worker経由の通常認可処理ではない。join後にもソケットが保持されることを確認するためのものであり、通常実装の終了処理にこの読み出しを追加する必要はない。

### 5.2 実測ログ

| 項目 | 1回目 | 2回目 |
|---|---:|---:|
| REGISTER時のlast_epoch | 35 | 36 |
| READY / REQのEpoch | 36 | 37 |
| RX REQ受付数 | 18 | 18 |
| RX REQ完了数 | 18 | 18 |
| REQ受付停止後の境界カウント（join時） | 18 | 13 |
| RX INFO受付数 | 0 | 0 |
| TX受付数 | 60 | 60 |
| TX完了数 | 60 | 60 |
| TX応答確認数 | 60 | 60 |
| RX/TX失敗・放棄数 | 0 | 0 |
| RX overrun | 0 | 0 |
| TX rejected / not_sent / uncertain | 0 / 0 / 0 | 0 / 0 / 0 |
| RX/TX join | true / true | true / true |
| producers_drained | true | true |
| deadline_exceeded | false | false |
| unexpected_exit | false | false |
| SOCKETS_RETAINED | PASS | PASS |
| RELEASED clean | true | true |

2回目のREQ_DRAINED時点の境界カウントは12であり、join時は13である。受付閉鎖後も到着したREQがカウントされるためで、受付数18・完了数18は変化していない。これは内部受付境界の動作と整合する。カーネル側からのREQ送信が停止したことを意味しない。

実機テスト最終出力:

```text
C5c5c5 PASS first_epoch=36 second_epoch=37; restart normal teald
test result: ok. 1 passed; 0 failed; 0 ignored; 474 filtered out; finished in 0.76s
```

## 6. 通常版tealdの復旧確認

提出された端末bの状態は次のとおりである。端末別にまとめられたログで起動コマンド自体は含まれないが、Epoch 38の管理応答は実機試験後の復旧期待値と一致している。

| 項目 | 実測値 |
|---|---|
| current_epoch / policy_epoch | 38 / 38 |
| guard_epoch / last_epoch | 38 / 38 |
| runtime_mode | 0 (AUDIT) |
| daemon_ready | true |
| guard_state | READY |
| staged | false |
| expected_entry_count | 50 |
| total_bytes | 1811 |
| verified | true |
| netlink drops | 0 |
| decision/audit/pending queues | 0 / 0 / 0 |
| is_storming | false |
| pending requests | なし |

Epoch 35から実機試験の36、37を経て38に進んだ。両実機試験と端末bのGuard SHA-256は一致している。

```text
2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c
```

同一ブート中の再登録でEpochが単調に進み、既存のGuard内容を変えないままREADYを再確立できたことを確認した。

## 7. 合否と検証上の制約

C5c5c5のNetlinkサブシステムの検証範囲について合格とする。

- RX/TX受付境界、受付済み処理の完了、Workerの終了順序、ソケット保持・解放、再登録を確認した。
- INFOは両サイクルとも0件であり、実INFOデータの終了時引渡しや永続化を実測したとは言えない。受付順序は実機、INFOの滞留・異常時の処理は既存の単体試験で確認した。
- TX応答確認数60件/回はGuard同期等の制御コマンドを含む。60件のAPPROVEや認可成功を検証したという意味ではない。
- 実カーネルで故意の通信障害・タイムアウト・panicを誘発していない。異常時の終了管理は単体試験の範囲である。
- 終了試験そのものの成功は監査証拠の完全性、カーネルからの全イベント配送、プロセスの正常終了全体を保証するものではない。
- 通常版へ管理機能を統合する前の段階であり、MPA付きSHUTDOWNは未実装である。

## 8. 後続工程および運用マニュアルへの反映事項

| 工程 | 対応内容 |
|---|---|
| C5c5d | Audit Workerの受付停止・残存REQ/INFO処理・完了管理 |
| C5c5e | Evidence、AI、Notificationの終了管理 |
| C5c5f1 | 管理者権限およびMPAを要求するSHUTDOWN管理操作 |
| C5c5f2 | 依存関係を踏まえた全体終了シーケンスへの統合 |
| C5c6 | 終了処理と監査証跡の総合実機検証 |

運用マニュアルでは、緊急・計画メンテナンス時のネットワーク制限、安全な管理接続、MPA承認、終了結果確認、再起動時のGuard/Epoch検証を明文化する。正常終了時の監査処理完了、異常終了・期限超過時の記録と復旧、およびOS再起動時の監査ログ世代管理も明文化する。開発専用テストは本番環境で実行しない。

次工程はC5c5d（Audit Workerの終了管理）とする。
