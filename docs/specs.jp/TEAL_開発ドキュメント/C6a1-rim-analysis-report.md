# C6a1 — 現行RIM関連処理の分析・No.7再評価報告書

- 検証日：2026-12-30（試験時刻はUTC）
- 基準コミット：`541861c`（`fix/mode-transition-ticket-lifecycle`）
- 対象：Development Backlog B02のうち、3種類の管理AF_UNIX Streamソケット
- 状態：C6a1の分析・現行実機再現試験完了。保護機能自体は未合格。
- 次工程：C6a2（実体同一性管理の設計）

## 1. 目的・スコープ

C5完了版で2026-11-30のNo.7試験を再実施し、CONNECT認可の残存課題と既存修正の効果を確認する。今回は実装変更を行わない。

対象は `/run/teal/teald.sock`（Admin）、`/run/teal/teal_pam.sock`（PAM）、`/run/teal/teal-notify.sock`（Notification）への新規Stream接続。アプリケーション層認証、既存FDの使用・移譲、一般ファイルRIM、TEAL-NET全体への拡張は別課題とする。

## 2. 検証環境

| 項目 | 結果 |
|---|---|
| Git | 541861c、リモートと一致、作業ツリーclean |
| Kernel | 6.8.12-teal-c5e2 |
| teald | PID 959、active/running、NRestarts=0 |
| Mode | ENFORCE |
| Epoch | 2 |
| Kernel Guard | READY、daemon_ready=true、verified=true |
| Guard Manifest | 27 entries、992 bytes |
| Guard SHA-256 | 96ec4b451ba23243e44b309bd5242c62541367acfc9881aa8907f18c035f56ca |
| INFO health（試験前） | ok、fresh=true、interval |
| Netlink drops、各queue | 0 |
| MPA承認待ち | なし |
| Notification socket | systemd socket activation、active/listening |

対象VMの現行ポリシーの直接READはsysadminのsudo jqでもEACCESとなった。設定変更・保護緩和は行わず、参照設定と実際の適用済みルールIDで分析する。

## 3. 現行CONNECT認可フロー

静的分析対象はC5e2 Kernel、C5e4c2 userspaceの作業コピー。実機ベースラインは上記HEADであり、全ファイルのバイト単位の照合は未実施。

| ソース | 関数・処理 | 確認内容 |
|---|---|---|
| kernel/security/teal/teal_lsm.c | teal_socket_connect | 通常経路では名前付きAF_UNIXのCONNECTはSlow Path。全体バイパスは別途存在する |
| 同上 | teal_is_management_unix_connect | 3つの正規絶対パスをsockaddrの有効長内でバイト比較 |
| 同上 | teal_sockaddr_to_string | sun_pathを文字列に変換、ファイルシステムの実体解決なし |
| 同上 | teal_check_socket_ticket_match等 | CONNECT用Fast Path・Self-BakingはAbstract AF_UNIXに限定 |
| 同上 | teal_rs_ctx | CONNECTのtarget_dev、target_inoは0 |
| src/teald/src/decide.rs | AccessContext生成 | raw_targetをPathBufとして格納 |
| src/teal_policy_engine/src/v14/ir.rs | ManagedScopeIndex | Exact/Prefix/Glob、SubjectOnlyで管理対象判定 |
| src/teal_policy_engine/src/v14/eval.rs | evaluate | 管理対象外はPass、管理対象内で不一致はNoMatchManaged |
| src/teal_policy_engine/src/v14/matchers.rs | pathmatcher_matches | ExactはPath同士の比較 |
| src/teald/src/worker/decision.rs | build_not_managed_result | CONNECTのNotManagedにはチケットを発行しない |

名前付きソケットに対するFast Path・Self-Bakingの回避経路はC5で対策済み。残存課題は、実体ではなく未解決の入力パスに基づく管理対象・ルール照合である。管理対象外を許可する仕様そのものは維持する。

Kernel Guard v1のCONNECT fallbackはANY/ALL型の保護であり、管理ソケット単位の実体判定とは別の保証である。

## 4. ソケット実体と寿命

| 正規パス末尾 | statのdevice（十進） | statのinode | ssのソケットinode | mode | Listener |
|---|---:|---:|---:|---:|---|
| teald.sock | 23 | 1242 | 7826 | 0666 | teald PID 959 FD 11 |
| teal_pam.sock | 23 | 1243 | 7827 | 0600 | teald PID 959 FD 12 |
| teal-notify.sock | 23 | 1102 | 4825 | 0600 | systemd PID 1 FD 88 |

全てroot:root、ファイル種別はsocket。上記数値はこの実行時点の観測値であり、恒久的な登録値ではない。

ファイルシステム上のinodeとソケット内部のinodeは異なる。登録方式はsystemd socket activationにも対応する必要があり、tealdが直接bindしたソケットだけでは不十分である。inode再利用、ソケットの削除・再生成、名前空間、参照寿命をC6a2で検討する。

## 5. Linux 6.8.12における遅延フック

実機ソース `net/unix/af_unix.c` の該当箇所を確認した。

- 1524行：unix_state_lock(other)
- 1533〜1550行：接続先のlisten状態・受信キュー等を確認
- 1579行：unix_state_lock_nested(sk, U_LOCK_SECOND)
- 1588行：security_unix_stream_connect(sk, other, newsk)
- 1589〜1592行：非ゼロの戻り値で接続確立前のエラー経路へ
- 1603行：otheru = unix_sk(other)
- 1622〜1625行：接続先のotheru->pathを参照して新ソケットへ引き継ぐ

`security/security.c` 4340〜4345行はLSM unix_stream_connectフックを呼び出す。 `include/linux/lsm_hook_defs.h` 295〜296行で3つのsock引数を確認した。

`include/net/af_unix.h` 74〜75行でunix_state_lock/unlockがspin_lock/spin_unlockであると確認した。

従って、このフックは接続相手の実体が確定した段階で拒否できる有力候補だが、spinlock保持中にsleep可能な同期Netlink問い合わせ、GFP_KERNELによる割当、ファイルシステム再解決等を行ってはならない。実体情報の登録・参照寿命・認可結果との束縛、ロック順序は次工程で設計する。フックを追加しただけでは正当な接続と不正な接続を区別できない。

## 6. No.7実機再試験

### 6.1 方法

検証区間：2026-12-30 06:38:55.804682739〜06:39:18.130447233 UTC。

ENFORCE、Epoch 2で、rootのPython 3プログラムから3種類の管理ソケットへ各6ケース、計18件のCONNECTを試行した。アプリケーションデータは送信せず、接続は即時close。一時リンクはTemporaryDirectory内に作成し、試験終了時に除去した。

正規パスによる接続拒否を対照とし、別名も同じ実体への不許可接続であることを検証した。EACCES/EPERMを拒否候補とし、監査ログによってTEALの拒否ルールを確認した。タイムアウトや準備失敗などは合格に含めない。

### 6.2 結果

| パス指定種別 | 2026-11-30（仕様書記録） | Admin | PAM | Notification | C5完了版の拒否数 |
|---|---|---|---|---|---:|
| 正規パス | 3/3拒否 | DENIED | DENIED | DENIED | 3/3 |
| dot | 0/3拒否 | DENIED | DENIED | DENIED | 3/3 |
| dotdot | 0/3拒否 | CONNECTED | CONNECTED | CONNECTED | 0/3 |
| double-slash | 0/3拒否 | DENIED | DENIED | DENIED | 3/3 |
| socket-symlink | 0/3拒否 | CONNECTED | CONNECTED | CONNECTED | 0/3 |
| parent-symlink | 0/3拒否 | CONNECTED | CONNECTED | CONNECTED | 0/3 |
| 合計 | 3/18拒否 | 3/6拒否 | 3/6拒否 | 3/6拒否 | 9/18 |

CONNECTED=9、DENIED=9（全てerrno=13）、OTHER_ERROR=0、SETUP_ERROR=0、TOTAL=18。別名15件に限れば6件拒否、9件接続成功。過去の試験記録との比較では拒否数が6件増加したが、当時と現在の全条件が同一であることまでは確認していない。

No.7は引き続きFAIL。C6a1の再現検証としてはPASS。

### 6.3 監査記録との突合

18件全てのCONNECTに対応するログを確認した（Epoch 2、root、/usr/bin/python3.12）。

| 対象 | 拒否ログ | 拒否ルール | 許可ログ |
|---|---:|---|---:|
| Admin | 3 | teal-admin-socket-deny | 3 |
| PAM | 3 | teal-pam-socket-deny | 3 |
| Notification | 3 | teal-notify-socket-deny | 3 |

拒否はACCESS_DENIED、DENY、該当ルールIDあり、Ticketなし。接続成功はACCESS_ALLOWED、ALLOW、ルールIDなし、Ticketなし。後者は現行ソースの管理対象外Pass/NotManaged経路と整合する。ログ単独では内部enum値まで直接記録していないため、個々の分岐の直接トレースを実施したとは主張しない。

dotおよび重複スラッシュは現行のRust Path比較と拒否ルールの照合で保護される。一方、dotdot、リンク等による実体同一性は文字列比較だけでは保証されない。単純な字句正規化や独立したuserspace realpathだけを解決策にしない。

CONNECT成功は管理操作・MPA・PAM認証の突破を示すものではない。接続以降の認証試験は実施していない。

### 6.4 試験後の状態

Terminal bの結果で、ENFORCE、Epoch 2、Guard READY/verified、digest一致、daemon_ready=true、各queue・Netlink drops=0、承認待ちなしを確認した。ポリシー変更、再ビルド、サービス停止は行っていない。

### 6.5 検証記録

対象VMの `~/teal-build-records/C6a1/` に保存。

- test-start.txt
- test-end.txt
- no7-connect-test.log
- no7-audit.csv

## 7. C6a2への引き継ぎ

以下を設計要件とする。

1. 接続要求の文字列だけでなく、実際に解決された接続相手に対して管理対象の認可境界を適用する。
2. 3種類のソケットの識別情報と寿命を管理する。初期化・再登録・消滅・置換を扱い、不確かな識別情報を許可の根拠にしない。
3. 早期フックと遅延フックの認可を同一要求・実体・主体・Epochに整合させ、管理対象外の許可を管理ソケットに流用しない。正規パスのALLOWを別名へ無条件で継承しない。
4. 遅延フックではblocking処理を禁止し、必要最小限の固定的・有界な照合を目指す。一般CONNECT、Fast Path、INFO収集への追加負担を抑える。
5. teald自身、正規CLI、PAM、systemdによるNotification socket activationを考慮する。PAMの初期セッション通知を循環依存させない。
6. daemon再起動・不在、モード／Epoch切替、Guardとの整合、認可失敗や登録未完了時の扱いを明文化する。
7. Linux coreの変更なしを基本とする。必要ならフック採用可否を改めて判断する。
8. C6a4では18ケース全部の実拒否と正常運用を確認する。遅延フックでの拒否理由を確認可能にするが、ロック内でblocking監査を行わない。

一般ファイルのRIM、既存FD・移譲経路、広範な名前空間対策は別課題。B02全体の完了を意味しない。

## 8. 総括

C6a1の静的分析、カーネルフック制約確認、No.7現行再現試験は完了した。No.7の残存9件をC6a2以降の修正対象として確定する。

| 工程 | 状態 |
|---|---|
| C6a1 | 完了（現行保護の不足を再現・分析） |
| C6a2 | 次工程（設計） |
| C6a3 | 未着手 |
| C6a4 | 未着手 |
| B02 | 未完了 |

プログラムおよび既存設定の変更なし。本文はユーザー提示の実機ログとC5作業コピーに基づく。報告書のVMへの配置・コミットは未実施。
