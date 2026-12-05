# PAM Session Lifecycle — 実装仕様

- 基準日: 2026-12-05
- 対象: TEAL / Linux 6.8.12 系、pam_teal、teald、teal_common、TEAL LSM
- 状態: 現段階の実装・回帰試験済み。RIMおよび管理操作のLogin Context強制は別工程。

## 1. 目的と信頼境界

ログイン時のAudit Session ID (SID) と Login UID (AUID) を登録し、Slow Pathで実行時のカーネル由来の情報と照合する。UIDだけの一致や環境変数、プロセスの親子関係だけではログイン済みと認定しない。GUI所属は人間がその瞬間に操作していることの証明ではない。root侵害への完全な耐性は通知経路・管理ソケットのRIM保護等を含む別の検証が必要である。

## 2. 登録対象

| PAM_SERVICE | 実行元の照合対象 | Session kind | 接続元 |
|---|---|---|---|
| sshd | /usr/sbin/sshd | Terminal | 有効なIPv4/IPv6必須 |
| login | /usr/bin/login | Terminal | なし |
| lightdm | /usr/sbin/lightdm | Gui | なし |

実行元は実装の許可リストおよびcanonicalizeによる照合に従う。その他のサービス（sudo、su、cron、systemd-user、lightdm-autologin、greeter等）は登録対象外。sudoによる同一UIDのセッション開閉も親ログインの登録を上書き・消去してはならない。検証済みGUIはLightDM/XFCE/X11であり、GDM・SDDM・Wayland等は未検証。

## 3. 初期化と通知

- 管理/PAMリスナーはmainで初期化し、READY成立後にワーカーのaccept処理を解放する。bind/listenとaccept開始は別であり、READY前の接続がキューに入る可能性はある。
- PAM側は対象サービスのopen_sessionでSID/AUIDを取得してPAMハンドルに保持し、close_sessionで保存した識別子を使う。未設定値（U32_MAX）は有効としない。
- 通知先は `/run/teal/teal_pam.sock`。JSONにはaction、uid、audit_session_id、loginuid、session_tty、pam_service、source_ip、auth_methodを含む。RHOSTの不正値はローカルログインとして扱わない。
- tealdはSO_PEERCREDでroot peerを確認し、peer PIDの `/proc/<pid>/sessionid`、`loginuid`、`exe` を確認して通知内容と照合する。受信サイズ上限8 KiB、読取りタイムアウト2秒。通知元のPID消滅・再利用問題は残存課題。
- auth_methodのpassword等はPAMフックで得られた情報であり、認証機構の暗号学的な証明ではない。未取得はNone。

## 4. ライフサイクル

| イベント | 処理 |
|---|---|
| LOGIN | PAM_EVENT_LOCKで直列化。SID/AUIDと通知UID一致を確認し、カーネルADDのACK後にactive_login_sessionsへ登録 |
| 同一LOGIN | 属性が一致する既登録通知はno-op。異なる属性による上書きは禁止 |
| LOGOUT | 所有関係を確認し、teald側を先に削除。カーネルDELを最大3回試行。失敗してもローカル認証を復活させない |
| 未登録の正当なLOGOUT | ADDのACK欠落の可能性を考慮しDELを試行 |
| teald再起動 | 旧登録を復元しない。信頼できるログイン入口から再ログイン |
| POLICY_UPDATE / FLUSH | セッション登録を維持（実測済み） |
| LOGOUT後の既発行チケット | セッションとは独立。有効期限・回数・Epoch等による失効まで利用可能 |

カーネル側の登録はSIDとloginuidの対応を管理する。teald側はさらにログイン種別、接続元、認証情報を保持する。実行時EUIDとログイン時AUIDは異なり得る。通常ルールのUID照合とログイン登録の照合を混同しない。BLS公開鍵登録（teal-cli register）はPAM登録とは独立する。

## 5. 導入・復旧上の注意

PAMの設定は実際のディストリビューションのinclude構成を確認する。sshd/login/lightdmのログイン入口でpam_loginuid.soがpam_teal.soより先に実行される必要がある。CF-SZ5のLightDMでは `/etc/pam.d/lightdm` の `session required pam_loginuid.so` を有効化した。共通sessionへのpam_teal導入時は二重呼出しを避ける。ENFORCEでGUIを使う際はLightDMのPAMソケット接続を許可するポリシーも必要（実機ENFORCE未検証）。

teald障害時は外部ネットワーク隔離を検討し、原因を調査した上で信頼できるtealdを復旧、管理者は信頼できる端末から再ログインする。旧セッションの無条件復元やENFORCEの自動解除は行わない。PAM通知失敗でOSログイン自体が必ず拒否されるわけではないが、登録必須のTEALルールでは未登録として扱う。

## 6. 実装・根拠

- `pam_teal/src/lib.rs`、`teal_common/src/lib.rs`、`teald/src/pam_server.rs`、`teald/src/types.rs`、`security/teal/teal_lsm.c`
- 提供済み `pam-session-lifecycle.patch`、`workstation-login-context.patch` とTest 15/16の端末ログ。パッチは後続のTTY修正前の版を含むため、コミットは実機の最新作業ツリーを正とする。
- 旧実装構成仕様書2.2の§10.3 Ancestry Walkは本仕様での信頼済みログイン判定の説明としては古い。環境情報の補助的な監査利用とは区別する。§11の通信断時の自動AUDIT化も現在のカーネル所有モード維持設計に合わせて改訂対象とする。
