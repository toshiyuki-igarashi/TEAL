# Management Login Context — 実装仕様案

基準: 2026-12-06 / ee29f51 / feature/management-login-context
関連: B01、workstation-login-context.md、B05、B07
状態: Task 18.2 設計案（実装・試験前）

## 1. 目的と境界

管理UNIXソケットの接続元に対し、既存のBLS署名、ロール、MPA、Epoch検証に加えて信頼済みLogin Contextを要求する。AUDIT/ENFORCE双方で強制する。通常リソースへのアクセス評価の意味は変更しない。Linux core及びJSON schemaは変更しない。カーネル侵害、同一の信頼済みセッション内のプロセス乗っ取り、ソケットFDの委譲、署名の再生に対する完全な防御を保証しない。RIMは別課題。

## 2. 対象

| コマンド | 要件 |
|---|---|
| START / STOP / POLICY_UPDATE / FLUSH | 必須。既存の管理ロール・署名・MPAも維持 |
| REGISTER | 必須。初回登録は既存鍵の署名を要求しない |
| TICKET / APPROVE / DENY | 必須。既存の署名・ルール・承認権限を維持 |
| STAGE_INIT | 必須。既存権限を維持 |
| LIST | 必須。参照ロール制限の追加は別途設計 |
| NOTIFY | 全サブコマンド必須。既存権限を維持 |
| STATUS / NETLINK_STATUS | 監視用途として例外。状態参照のみ |
| GUARD_VERIFY | 現行UID 0の診断例外を暫定維持。副作用と権限を再評価 |
| 未知のコマンド | 拒否 |

新規コマンドは明示的に分類する。監視例外は他コマンドへの迂回経路としない。REGISTERの鍵上書き、LISTのロール制限、診断例外の最終仕様は未確定。

## 3. 接続元の識別

worker/admin.rs の handle_admin_connection() を入口とし、peer_identity.rs 等に取得処理を分離する。SO_PEERCREDからUID/PIDを取得する。Linux 6.5以降のSO_PEERPIDFDを使用する案を採用し、対象6.8.12で実測する。接続元PIDに対するpidfd_openのみを同等の代替としない。既存libc/nix/tokioを優先する。FDはOwnedFd等で管理する。

保護対象コマンドではpidfdによる生存確認、/proc/PIDのディレクトリFDを用いた相対読み取り、sessionid/loginuid、statのtty_nr、statusのUIDの検証を組み合わせる。proc読取り前後に接続元の終了を検出した場合は拒否。PID <= 0、未設定audit ID (u32::MAX)、読取り不能、不整合、未対応の取得方法は拒否し、PID番号だけで許可しない。PID namespace等の前提をVMで確認する。SO_PEERPIDFDは接続時の主体を識別するもので、現在の送信者や全スレッドの資格情報を証明するものではない。

/proc/PID/stat のcommは空白や括弧を含むため単純なsplitで解析しない。tty_nrのデバイス番号をLinuxの符号化に従い解釈し、検証済みconsole/PTYの名称相当に変換する。TTYなしは空文字とし、PAM_TTY、環境変数、fd/0を代用しない。未知のTTYはCUIとして認めない。SSH ptsN/pts/N、console ttyN、GUIの扱いは既存matcherと整合させる。

## 4. 共通判定

AppState::check_registered_session(Some(sid), Some(loginuid))を再利用する。管理操作ではpeer_uid == loginuidを追加要求し、sudo/suによる別UIDへの切替を認可根拠としない。実際のpeerのUID変化も検出可能な範囲で拒否する。

同一PolicySnapshotから epoch、bundle.policy.system_type、bundle.roles.allowed_ssh_networks を取得。match_login_context() に require_interactive_tty=true、bind_registered_session=true、source_ip_network=None、auth_method=None を渡す。登録済みGUIによるTTY代替はworkstationのみ。SSH CIDRは既存roles設定を適用する。認証方式の自己申告値を本人性の証明にしない。

## 5. 状態変更と並行性

入口で検証し、認可時Epochとpeer情報を要求に保持する。署名検証後および状態変更直前にセッション、peer生存、Epochを再検証する。公開鍵登録、draft/pending生成、承認・拒否記録、stage変更、通知変更、管理実行を対象とする。署名検証に使用した鍵と現在の鍵の整合も確認する。

PolicySnapshotとCompiledManagementは別のArcSwapにあり、更新時に順次publishされる。MGMT_EXEC_LOCK及び既存transition gateとの整合を取り、異なる世代の組合せで認可しない。create_mgmt_pending()は現状ロック取得後のepochを記録するため、要求時epochを明示的に渡して比較する必要がある。execute_mgmt_ctl_core()の既存epoch確認を維持する。ロックを無条件に入口で保持したまま既存ハンドラへ渡すと再取得によるデッドロックが起こり得る。AppStateロックをNetlink ACK待ちや長時間I/Oにわたり保持しない。具体的なロック順序と線形化点は実装段階で確認する。

MPAは要求者と各承認者の操作時に検証する。承認済みの意思表示はセッション終了だけで自動撤回しない案とする。最終承認の処理が実行に進む前に最終承認者を再検証する。全承認者の同時ログインは要求しない。開始した不可逆操作をログアウトだけで中断しない。失敗時に部分的状態変更を残さないよう既存MPA finalizationの予約・解除も確認する。

## 6. FLUSH署名

既存のCLIはsend_command("FLUSH", true)、daemonは直接check_initiator_and_handle()を呼ぶ。common.rsのDecisionKindにFlushを追加し、CLIのrun_signed_decisionとdaemonのhandle_mgmt/handle_signed_decision/apply_decision経路を利用する。既存START/STOPと同じ形式の署名メッセージ FLUSH:、wire FLUSH <signature> を候補とし、旧unsigned形式は拒否する。CLI/daemonを同時更新する。署名形式のリプレイ耐性は別問題であり、nonce等は今回の既存形式との整合を優先し別途設計する。FLUSHはmode維持、epoch進行、ticket/pending無効化でありネットワーク遮断ではない。CLIヘルプも修正する。

## 7. 拒否と証跡

ERR management login context rejected 等の一貫した応答を返す。通常の監査経路への構造化記録（command, UID, PID, SID, epoch, reason等）は実装確認後に統合する。署名、公開鍵以外の秘密、コマンド生データを無条件にログへ出さない。不要なデバッグ出力を追加しない。

## 8. 実装順序

1. Task 18.3: VMでSO_PEERPIDFD/TTY取得を検証、peer identityモジュールと単体テスト。
2. Task 18.4: 既存matcherとの接続と固定条件。
3. Task 18.5: コマンド分類、入口及び状態変更点への適用。
4. Task 18.6: Epoch・管理設定・署名・MPA再検証、FLUSH署名化。
5. Task 18.7–18.10: 単体、AUDIT、ENFORCE、回帰、文書とコミット。

## 9. 試験項目

正常SSH/console、非対話SSH、setsid、未登録旧セッション、別UIDへのsudo/su、CIDR不一致、daemon再起動と再ログイン、登録解除・epoch変更との競合、peer終了・PID再利用、TTY解析、監視例外、未知コマンド、REGISTER/LIST、各署名付き操作、MPAの正負、unsigned FLUSH拒否、正規FLUSH後のepochとmode、既存SSH/SCP・通知・PAM・Fast Path回帰を実施する。AUDITでも管理拒否を確認し、ENFORCEは回復コンソール付きVMで実施する。GUIはホストのAUDIT試験を別途実施する。

## 10. 未確定事項

GUARD_VERIFYの最終例外、LIST/REGISTERの追加role/鍵更新制約、peer FD委譲やマルチスレッドの信頼境界、完全なepoch/lock統合、拒否監査の既存event型、PAM経路への共通化時期は未確定。今回のアーカイブだけではCargo workspace全体のビルドは行えない。実装・試験済みとしない。
