# **TEAL PAM連携とログインコンテキスト認証の設計方針**

**整理日：2026年11月27日**\
**対象：TEAL Policy v1.4 / PAM連携 / AUDIT・ENFORCEモード検証**\
**状態：設計方針を整理済み、一部実装・検証は継続中**

## **1. 基本方針**

TEALでは、システムの利用形態に応じて、ログインコンテキスト認証の厳密さを切り替える。

ポリシーの `system_type` によって、次の2種類を区別する。

- `workstation`：個人利用PCなど、小規模なシステムを想定する。
- `server`：通常のサーバーや複数ユーザー環境を想定する。

PAMはログイン・ログアウトの事実をTEALへ通知する仕組みとして利用し、その通知情報を認可にどの程度要求するかは、`system_type` と各ルールの `login_context` によって決定する。

重要操作に対するMPA（多人数承認）は、どちらのモードでも維持する。

## **2. system_typeごとの認証モデル**

| 項目         | workstation        | server        |
| ---------- | ------------------ | ------------- |
| 想定環境       | 個人PC、小規模システム       | サーバー、複数ユーザー   |
| 認証方針       | 利便性とのバランスを重視       | 厳密なログイン認証を重視  |
| PAMセッション登録 | 利用可能なら優先           | 原則として必須       |
| TTY情報      | PAM未登録時の補助的な判断にも利用 | 原則として補助情報のみ   |
| SSH接続元IP   | 必要に応じて確認           | セキュリティ条件として活用 |
| 認証方式       | 必要に応じて確認           | 信頼できる認証情報を利用  |
| MPA        | 高リスク操作では必須         | 高リスク操作では必須    |

### **workstation**

PAMで認証されたセッションが存在する場合は、その情報を優先する。

PAM登録情報が存在しない場合でも、TTYなどの端末情報を利用して、一部操作を認可する設計を許容する。

ただし、TTYの存在自体は本人認証の証明ではないため、この方式はserverよりも防御能力が低下する可能性がある。

### **server**

PAM登録済みのログインセッションを主要な認証根拠とする。

TTYの存在だけでは正規ログインとは判断しない。

ただし、cronやsystemdサービスなど、対話ログインを伴わない正規プロセスについては、専用のポリシールールで認可する必要がある。

## **3. PAMを登録する対象**

PAMの登録範囲は、システムのログイン入口に限定することを基本とする。

| ログイン経路           | PAM設定                        | workstation  | server       |
| ---------------- | ---------------------------- | ------------ | ------------ |
| SSH              | `/etc/pam.d/sshd`            | 対象           | 対象           |
| ローカルコンソール        | `/etc/pam.d/login`           | 対象           | 対象           |
| GUIログイン（GDM）     | `/etc/pam.d/gdm-password` など | 対象           | 必要時のみ        |
| GUIログイン（LightDM） | `/etc/pam.d/lightdm`         | 対象           | 必要時のみ        |
| GUIログイン（SDDM）    | `/etc/pam.d/sddm`            | 対象           | 必要時のみ        |
| xtermの起動         | 通常PAMを呼ばない                   | 既存セッション情報を利用 | 既存セッション情報を利用 |
| sudo             | `/etc/pam.d/sudo`            | 当面対象外        | 当面対象外        |

### **common-sessionへの登録**

従来は次の設定を使用していた。

```
session optional pam_teal.so
```

これを `/etc/pam.d/common-session` に追加すると、多数のPAMサービスから呼び出される可能性がある。

今後は、監視対象のログイン入口へ個別に登録する方式を優先する。

また、現時点では `common-auth` に以下を追加する必要性は確認できていない。

```
auth optional pam_teal.so
```

今回の目的はPAMによるログイン・ログアウト通知であり、認証処理自体の変更ではない。

## **4. X Windowとxtermの扱い**

GUI環境では、ディスプレイマネージャーによるログイン時にPAMが呼び出される。

一方、GUIログイン後にxtermなどを起動しても、通常は新たなPAMセッションは作成されない。

```
GUI Login
    |
    | PAM open_session
    v
TEAL Session Registration
    |
    +---- xterm #1
    |
    +---- xterm #2
    |
    +---- GUI Application
```

TEALは、GUIログイン時に登録されたAudit Session IDとLogin UIDを、子プロセスの操作を評価する際に利用する。

ただし、すべてのGUIプロセスが同じAudit Session IDを継承するとは限らない。systemdユーザーサービス経由で起動したプロセスなどは別途確認する必要がある。

workstationでは、PAM登録情報を取得できない場合に、カーネルから取得したTTY情報を利用するフォールバックを検討する。

## **5. login_contextのポリシー定義**

Policy v1.4では、次の条件が定義されている。

```
"login_context": {
  "source_ip": "192.168.1.0/24",
  "auth_method": "publickey",
  "require_interactive_tty": true,
  "bind_registered_session": true
}
```

| 項目                        | 意味                       |
| ------------------------- | ------------------------ |
| `source_ip`               | SSHなどの接続元IPアドレスを制限       |
| `auth_method`             | PAM等で取得した認証方式を照合         |
| `require_interactive_tty` | 対話端末の存在を要求               |
| `bind_registered_session` | TEAL登録済みログインセッションとの照合を要求 |

`system_type` はポリシー全体の運用モデルを表すが、現時点でスキーマが定義しているのは `workstation` と `server` の選択肢である。

**両モードの認証動作が、実際のポリシー評価コードでどこまで実装されているかについては、別途確認が必要である。**

## **6. 現在のPAM通知処理**

`pam_server.rs` では、PAM通知の受信時に以下を確認する。

1. Unix Domain Socketの接続元がrootであること。
2. 接続元プロセスのPIDが取得できること。
3. `/proc/<pid>/sessionid` と `/proc/<pid>/loginuid` が有効であること。
4. 通知内容とカーネルから取得したAudit Session ID、Login UIDが一致すること。
5. 通知のUIDとLogin UIDが一致すること。

ログイン時は、カーネル側のPAMセッション台帳への登録を先に行う。

Netlinkによる登録が成功した後、teald内部の `active_login_sessions` に登録する。

```
state.slow.active_login_sessions.insert(sid, session);
```

ログアウト時には、対応するセッション情報を削除する。

なお、現在の送信元検証は、rootプロセスとAudit IDの整合性確認であり、PAMモジュール自身が呼び出されたことの暗号学的証明ではない。

## **7. 今回のVM検証結果**

検証VM：`teal-uefi-test`

運用モデル：`server`

2026年11月26日のEpoch 11では、次の監査情報が取得できた。

```
{
  "audit_session_id": 3,
  "loginuid": 1001,
  "pam_session_verified": false
}
```

このとき、`tealadmin` による `teal-cli` の実行は、ログインコンテキスト条件を緩和したルールによってALLOW判定となった。

調査の結果、今回のVMでは `pam_teal.so` がインストールされておらず、PAM設定にも登録されていなかったことが判明した。

従って、PAMセッション台帳への登録が成立していなかったことが、照合失敗を説明する有力な原因である。

## **8. VMでの検証手順**

今回は `server` を想定し、SSHログインとローカルコンソールログインを監視対象とする。

### **Step 1：PAMモジュールのインストール**

```
cd ~/TEAL/src

sudo install -o root -g root -m 0755 \
  target/release/libpam_teal.so \
  /lib/x86_64-linux-gnu/security/pam_teal.so
```

### **Step 2：PAM設定の確認**

```
sudo grep -nE \
  'pam_loginuid|common-session|pam_teal|pam_systemd' \
  /etc/pam.d/sshd /etc/pam.d/login
```

### **Step 3：SSHへの登録**

既存のSSHセッションを維持したままバックアップを取得し、`/etc/pam.d/sshd` に次を追加する。

```
session optional pam_teal.so
```

`pam_loginuid.so` によるAudit ID設定後に通知が送られるよう、実際のPAMスタックの実行順序を確認する。

`optional` とすることで、TEAL通知失敗がSSHログインそのものを妨げないようにする。ただし、通知失敗時にTEALのセッション登録が成功したものとして扱ってはならない。

### **Step 4：新規SSHセッションで試験**

```
cat /proc/self/sessionid
cat /proc/self/loginuid

teal-cli status
teal-cli list
```

tealdのログに以下のイベントが記録されることを確認する。

```
[TEAL-AUDIT] PAM_PEER action=login ...
[TEAL-AUDIT] SESSION_LOGIN sid=... uid=1001 ...
```

監査ログでは次を期待する。

```
{
  "pam_session_verified": true
}
```

ログアウト後は `SESSION_LOGOUT` も確認する。

### **Step 5：ローカルコンソールに拡張**

SSHでの動作確認後、`/etc/pam.d/login` にも `session optional pam_teal.so` を登録して同様の検証を行う。

### **Step 6：厳密なポリシー条件を復元**

PAM登録が正常に動作した段階で、server用のCLI認可ルールに以下を戻す。

```
"login_context": {
  "require_interactive_tty": true,
  "bind_registered_session": true
}
```

最初はAUDITモードで評価し、正規ログイン時のALLOW、未登録セッション時のDENY判定を確認する。

その後、ENFORCEモードで実際の拒否動作を試験する。

## **9. 今後の設計・検証課題**

| 課題                             | 状態                     |
| ------------------------------ | ---------------------- |
| SSHからのPAMログイン通知                | 未検証                    |
| SSHログアウト通知                     | 未検証                    |
| ローカルコンソールのPAM連携                | 未検証                    |
| GUIログインのPAM連携                  | 未検証                    |
| workstationのTTYフォールバック         | 設計方針を整理、実装確認待ち         |
| serverの厳密な登録済みセッション照合          | 実装あり、実動作検証中            |
| teald再起動後の既存セッション再構築           | 未解決                    |
| ログアウト後のキャッシュ済みチケット             | セッション非依存設計、セキュリティ評価が必要 |
| PAM通知元のなりすまし耐性                 | root侵害を前提に追加検討が必要      |
| GUI・systemdユーザーサービスのAudit ID継承 | 未検証                    |

## **10. 結論**

TEALのログインコンテキスト認証は、以下の方針とする。

**workstation：** 個人利用の利便性を重視し、PAM登録情報に加えてTTY情報を補助的な認可根拠として利用できる設計とする。ただし、認証強度が低下することを認識し、高リスク操作のMPAは維持する。

**server：** PAM登録済みログインセッションを原則として認可の根拠とし、TTYの存在のみでは正規ログインと判断しない。非対話プロセスについては専用の認可ルールを設ける。

**今回のVMはserverモードで検証する。** まずSSHのPAM連携を正常化し、ログイン・ログアウトの登録を確認してから、`bind_registered_session` を使った厳密なポリシー評価に進む。

PAMの監視対象の選択と、ポリシーによる認証強度の選択を分離することで、異なる運用環境に対応しながらTEALのMPA防御モデルを維持する。