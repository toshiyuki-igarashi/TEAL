# **TEAL Security Alert Notification 導入・設定手順と検証結果**

**検証日：** 2026年11月29日\
**検証環境：** Ubuntu 24.04.5 LTS / Linux 6.8.12-teal / QEMU VM（teal-uefi-test）\
**対象機能：** TEALのDENYイベントをメールで通知するSecurity Alert Notification

## **1. 概要**

今回のテストでは、TEALのDENY通知を正常に送信するために、以下の設定が必要であることを確認した。

1. `teal-mailer` 専用ユーザー・グループの作成
2. `mailer.json` の配置
3. `mailer.json` に対するACLの設定
4. systemd Encrypted CredentialsによるSMTP認証情報の登録
5. `teal-mailer.socket` と `teal-mailer.service` の設定・起動
6. ENFORCEモードでのDENY通知の送受信テスト

最終的に、以下の通知経路が正常に動作することを確認した。

```
Kernel LSM
    │
    │ ACCESS_DENIED
    ▼
teald
    │
    │ DENYイベントの集約・通知
    ▼
/run/teal/teal-notify.sock
    │
    │ AF_UNIX / systemd Socket Activation
    ▼
teal-mailer.service
    │
    │ SMTP認証情報をsystemd Credentialsから取得
    ▼
Gmail SMTP Server
    │
    ▼
通知先メールアドレス
```

## **2. 専用ユーザー・グループの作成**

`teal-mailer.service` は、専用ユーザー `teal-mailer` で実行する。

ユーザーが存在しない場合、systemdは次のエラーを返す。

```
status=217/USER
Failed to determine user credentials
```

### **2.1 存在確認**

```
getent passwd teal-mailer
getent group teal-mailer
```

### **2.2 ユーザー・グループ作成**

存在しない場合に実行する。

```
sudo groupadd --system teal-mailer

sudo useradd --system \
    --gid teal-mailer \
    --home-dir /nonexistent \
    --shell /usr/sbin/nologin \
    teal-mailer
```

`teal-mailer` にログインシェルや一般ユーザー権限を与える必要はない。

## **3. mailer.jsonの配置**

設定ファイルを以下に配置する。

```
/etc/teal.d/mailer.json
```

今回使用した設定形式は次のとおり。

```
{
  "version": "1.0",
  "smtp": {
    "host": "smtp.gmail.com",
    "port": 465,
    "from": "sender@gmail.com",
    "to_address": "recipient@gmail.com",
    "tls": "required",
    "credentials": {
      "provider": "systemd",
      "user": "smtp_user",
      "password": "smtp_password"
    }
  },
  "rate_limit": {
    "ai_per_minute": 10,
    "deny_per_minute": 5
  }
}
```

`sender@gmail.com` と `recipient@gmail.com` は実際に使用するアドレスに変更する。

`credentials.user` と `credentials.password` はSMTP認証情報そのものではなく、systemd Credentialsの識別名である。

### **3.1 ファイル属性の設定**

```
sudo chown root:teal /etc/teal.d/mailer.json
sudo chmod 640 /etc/teal.d/mailer.json
```

TEALの他の設定ファイルと同様に、管理対象の設定ファイルはrootが所有する。

## **4. mailer.jsonへのアクセス権限の設定**

今回、次のエラーが発生した。

```
Error: Io {
  path: "/etc/teal.d/mailer.json",
  source: Os {
    code: 13,
    kind: PermissionDenied
  }
}
```

原因は、`teal-mailer` が `root:teal`、モード0640の設定ファイルを読み取れなかったことである。

対処として、既存の所有権・アクセス権限を変更せず、ACLを追加した。

### **4.1 ディレクトリの通過権限**

```
sudo setfacl -m u:teal-mailer:--x /etc/teal.d
```

### **4.2 設定ファイルのREAD権限**

```
sudo setfacl -m u:teal-mailer:r-- /etc/teal.d/mailer.json
```

これにより、`teal-mailer` は `/etc/teal.d` を通過して `mailer.json` を読み取れる。

一方、`bundle.json`、`roles.json`、`management.json`、`policies/` への権限は追加しない。

### **4.3 動作確認**

```
sudo getfacl -p /etc/teal.d
sudo getfacl -p /etc/teal.d/mailer.json

sudo -u teal-mailer \
    test -r /etc/teal.d/mailer.json \
    && echo "READ OK" \
    || echo "READ DENIED"
```

今回のテストでは `READ OK` を確認した。

## **5. systemd Encrypted Credentialsの設定**

SMTPユーザー名とパスワードを `mailer.json` に直接記述しない。

systemd Encrypted Credentialsを使用して、認証情報を暗号化ファイルとして管理する。

今回使用したファイルは以下の2つ。

```
/etc/credstore.encrypted/teal.smtp_user
/etc/credstore.encrypted/teal.smtp_password
```

**注意：** systemdの暗号化Credentialsは、暗号化した環境のTPM2やローカル秘密鍵に結び付けられる場合がある。ホストUbuntuの暗号化ファイルをVMへ単純にコピーするのではなく、VM上で再生成する。

### **5.1 ディレクトリの作成**

```
sudo install -d \
    -o root -g root -m 0700 \
    /etc/credstore.encrypted
```

### **5.2 sudo認証**

```
sudo -v
set -o pipefail
```

### **5.3 SMTPユーザー名の暗号化**

```
systemd-ask-password -n "SMTP username:" |
    sudo systemd-creds encrypt \
        --name=smtp_user \
        - /etc/credstore.encrypted/teal.smtp_user
```

Gmailを利用する場合、SMTPユーザー名には完全なメールアドレスを指定する。

```
xxxx@gmail.com
```

`xxxx` だけではなく、`@gmail.com` を含める。

### **5.4 SMTPパスワードの暗号化**

```
systemd-ask-password -n "SMTP app password:" |
    sudo systemd-creds encrypt \
        --name=smtp_password \
        - /etc/credstore.encrypted/teal.smtp_password
```

Gmailでは、通常のログインパスワードではなく、SMTP認証に使用できるGoogleアプリパスワードを利用する。

### **5.5 重要：改行文字を含めない**

今回のテストでは、最初に次のコマンドを使用した。

```
systemd-ask-password "SMTP username:"
```

この方法では、入力文字列の末尾に改行が付加される場合がある。

その結果、`teal-mailer` が以下のエラーで終了した。

```
InvalidCharacters { kind: "username" }
```

**対策は&#x20;**`systemd-ask-password -n`**&#x20;を使用すること。**

ユーザー名だけでなく、SMTPパスワードについても改行なしで暗号化する。

### **5.6 ファイルのアクセス権限**

```
sudo chmod 600 \
    /etc/credstore.encrypted/teal.smtp_user \
    /etc/credstore.encrypted/teal.smtp_password
```

期待する属性：

```
-rw------- root root teal.smtp_user
-rw------- root root teal.smtp_password
```

### **5.7 復号データの検査**

資格情報を画面に表示せず、長さと制御文字の有無だけを確認する。

```
for name in user password; do
    file="/etc/credstore.encrypted/teal.smtp_${name}"

    sudo systemd-creds decrypt \
        --name="smtp_${name}" \
        "$file" - |
    python3 -c '
import sys

data = sys.stdin.buffer.read()

print(
    "length =", len(data),
    "ends_with_LF =", data.endswith(b"\n"),
    "ends_with_CR =", data.endswith(b"\r"),
    "contains_NUL =", b"\0" in data
)
'
done
```

今回の確認結果：

```
length = 20 ends_with_LF = False ends_with_CR = False contains_NUL = False
length = 16 ends_with_LF = False ends_with_CR = False contains_NUL = False
```

改行を除去した後、`teal-mailer` は正常起動した。

### **5.8 暗号鍵の保護に関する注意**

Credentials生成時に次の警告が出た。

```
Credential secret file '/var/lib/systemd/credential.secret'
is not located on encrypted media, using anyway.
```

これは暗号化処理の失敗ではないが、ローカル秘密鍵の保存先が暗号化されていないことを示している。

実運用では、TPM2へのバインド、ディスク暗号化などを検討する必要がある。

## **6. systemdサービスの設定**

今回の検証では、次の2つのunitを使用した。

```
/etc/systemd/system/teal-mailer.socket
/etc/systemd/system/teal-mailer.service
```

実際のunitファイル全文は今回提示されていないため、以下は確認できた設定要件である。

### **6.1 Socket**

```
[Socket]
ListenStream=/run/teal/teal-notify.sock
```

ソケットの所有権・パーミッションも適切に設定する。

今回の環境では、`/run/teal/teal-notify.sock` は `root:root`、モード0600だった。

### **6.2 Service**

確認できた実行コマンド：

```
ExecStart=/usr/local/sbin/teal-mailer --config /etc/teal.d/mailer.json
```

サービスは `teal-mailer` ユーザーで実行する。

systemd Credentialsの対応関係は次のとおり。

```
LoadCredentialEncrypted=smtp_user:/etc/credstore.encrypted/teal.smtp_user
LoadCredentialEncrypted=smtp_password:/etc/credstore.encrypted/teal.smtp_password
```

資格情報のIDは、`mailer.json` の `smtp.credentials` と一致させる。

**注意：** これは既存unitに必要な設定の抜粋であり、そのまま使用できる完全なunit定義ではない。

## **7. サービスの起動・確認**

### **7.1 起動失敗状態の解除**

サービスの起動失敗が繰り返されると、以下の状態になる。

```
service-start-limit-hit
```

その場合は、まず失敗状態を解除する。

```
sudo systemctl reset-failed \
    teal-mailer.service teal-mailer.socket
```

### **7.2 Socketの再起動**

```
sudo systemctl restart teal-mailer.socket
```

### **7.3 Serviceの起動確認**

```
sudo systemctl start teal-mailer.service
```

```
sudo systemctl status \
    teal-mailer.socket teal-mailer.service \
    --no-pager
```

今回の成功時には、両方とも `active (running)` となった。

### **7.4 ログの確認**

```
sudo journalctl -u teal-mailer.service \
    -n 30 --no-pager
```

正常起動時には、次のログが出力された。

```
Started teal-mailer.service - TEAL Mailer Service.
teal-mailer: IPC listener inherited from systemd
```

これは、systemdが管理するUNIXソケットを `teal-mailer` が引き継いだことを示す。

通常のSocket Activationでは、接続要求までサービスが `inactive (dead)` である場合も正常である。

## **8. 発生した障害と対応**

| エラー                                      | 原因                                           | 対応                              |
| ---------------------------------------- | -------------------------------------------- | ------------------------------- |
| `217/USER`                               | 専用ユーザー・グループ未作成                               | `teal-mailer` アカウントを作成          |
| `243/CREDENTIALS`                        | systemd Credentialsの準備失敗。今回のVMでは資格情報ファイルが未配置 | VM上でCredentialsを生成              |
| `Permission denied: mailer.json`         | 専用ユーザーにREAD権限がない                             | ACLで通過・READ権限を付与                |
| `InvalidCharacters { kind: "username" }` | 暗号化Credentialsに末尾改行が含まれていたと推定                | `systemd-ask-password -n` で再生成  |
| `service-start-limit-hit`                | 起動失敗を繰り返した                                   | 原因修正後に `systemctl reset-failed` |
| `Connection refused (os error 111)`      | 通知ソケットの待受が停止していた                             | mailerを復旧しSocketを再起動            |

## **9. DENY通知の動作検証**

### **9.1 テスト方法**

TEALをENFORCEモードに移行し、`teal-cli` の実行権限を持たない `sysadmin` から次を実行した。

```
teal-cli list
```

実行結果：

```
-bash: /usr/local/bin/teal-cli: Permission denied
```

この拒否は、`sysadmin` が `admin` または `security_officer` ロールを持たないために発生する。

### **9.2 tealdの送信ログ**

```
[TEAL][notify][Deny] accepted by SMTP:
id="DENY-8458a255-e5d1-4600-aac2-46e117dd0e18"
```

SMTPサーバーによる送信受理を確認した。

### **9.3 メール受信結果**

通知先のGmailで、次のメールを受信した。

**件名：**`TEAL: Action Denied`

主な内容：

```
TEAL Notification ID:
DENY-8458a255-e5d1-4600-aac2-46e117dd0e18

Type: Access denied
Hostname: teal-uefi-test
UID: 1003
Program: /usr/bin/bash
Action: READ
Rule ID: None
Policy Epoch: 1
Target parent: /usr/local/bin
Target samples: [/usr/local/bin/teal-cli]
Occurrences: 1
Early aggregation flush: false
```

今回の拒否は、ManagedScopeIndexの管理対象である `teal-cli` に対して、`sysadmin` に適合するALLOWルールが存在しないことによるFail-Closed判定と整合する。

**以上により、カーネルでのDENYから実際のメール受信まで、通知経路全体の基本動作を確認した。**

## **10. 運用上の注意事項**

### **10.1 SMTP認証情報を設定ファイルに保存しない**

`mailer.json` に直接パスワードを書かず、systemd Credentialsを使用する。

### **10.2 専用ユーザーには最小限の権限のみ付与する**

`teal-mailer` にTEAL管理ファイル全体のREAD権限を付与しない。

必要なのは、原則として以下だけである。

- `/etc/teal.d` の通過
- `/etc/teal.d/mailer.json` のREAD
- systemdから渡されるSMTP Credentialsへのアクセス
- 通知処理に必要な実行・通信権限

### **10.3 SMTP送信試験では実際のメールが送信される**

テスト用のメールアドレスを使用するか、送信先と試験件数を管理する。

### **10.4 DENY通知の成功と全通知の信頼性は別**

今回確認したのは、単一DENYイベントについての正常な通知送信である。

次の機能については、追加の試験が必要である。

- 多数のDENYイベントの集約
- レート制限
- SMTP障害時の再送
- 未送信通知の永続化と復旧
- mailer停止・再起動時の動作
- 異常な通知データの処理
- 不正なソケット接続の拒否

## **11. 導入マニュアルへの反映事項**

TEALのビルド・導入マニュアルには、少なくとも以下の工程を追加すべきである。

1. `teal-mailer` 専用ユーザー・グループの作成
2. `mailer.json` のインストール
3. ファイル所有者・パーミッション・ACLの設定
4. SMTP Credentialsの生成（改行禁止）
5. `teal-mailer.socket` / `teal-mailer.service` の配置
6. systemd Socket Activationの有効化
7. サービス起動・ログ確認
8. ENFORCEモードでのDENY通知試験

このうち、**専用ユーザーの作成、ACLの設定、systemd Credentialsの生成は、今回実際に問題が発生した項目**であるため、必須の導入手順として明記する必要がある。

## **12. 結論**

2026年11月29日の検証により、TEAL Security Alert Notificationのメール通知について、以下を確認した。

- systemd Socket Activationが正常に動作する。
- 専用ユーザーで `teal-mailer` を起動できる。
- Encrypted CredentialsからSMTP認証情報を取得できる。
- ENFORCEモードで発生したDENYイベントを通知できる。
- Gmail SMTPを経由して通知先へメールが到着する。

**Security Alert Notificationの基本機能は検証成功。**

残る課題は、異常系の検証と、今回判明した環境設定手順の導入マニュアルへの反映である。