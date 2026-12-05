# TEAL ユーザー・グループ・ファイルアクセス権限

2026-12-03 — 導入・運用マニュアル補足（開発時点）

## 1. 基本原則

Linux DAC（所有者・グループ・モード・ACL）とTEALポリシー（ロール・操作・プログラム・ログインコンテキスト・MPA）は独立した制御層である。ENFORCEでは両方の条件を満たす必要がある。Linuxグループへの追加だけではTEALロールは付与されない。現在参照した roles.json は UID による割当で、group_assignments は空である。

## 2. ユーザーとグループ

以下はQEMUで使用した設定を基準とする。ホストPCのUIDやアカウント名を固定するものではない。

| TEALロール | Linuxユーザー例 | Linuxグループの必要条件・推奨 | 用途 |
|---|---|---|---|
| admin | tealadmin (UID 1001) | teal-review 推奨（レビュー用共有読取）。ステージ編集権は所有者UIDで付与されるため、この所属自体は編集の必須条件ではない | START、STOP・ポリシー更新の要求、stage-init、通知管理 |
| security_officer | toshiyuki (UID 1000) | teal-review（ポリシー・ステージを直接レビューする場合に必要。他の明示ACLで代替可能） | MPA承認 |
| system_admin | root (UID 0) | rootには追加グループ不要。非root運用者は必要な個別権限のみ | OS管理、監査ログ閲覧等 |
| user | tealuser (UID 1002) 等 | TEAL専用グループ不要 | 通常利用 |
| ロールなし（専用サービス） | teal-mailer | teal-mailer のみを専用グループとして使用。teal、teal-review、sudoには追加しない | 通知送信 |
| デーモン | root | root（systemd unitのUser/Group） | teald実行 |

- `teal`：有効ポリシーの所有グループとして使用したグループ。所属者はポリシー全体を読み得るので、必要な者だけに限定する。全ロールに必須ではない。
- `teal-review`：stage-initが参照する固定グループ名。グループ自体の存在は必須。レビュー担当者に付与する。
- `sudo`：OS管理権限。TEALのadminやsecurity_officerには原則付与する必要がない。現在のホストPCの既存sudo所属は変更しない。
- `sysadmin` はLinuxアカウント名であり、提示されたroles.jsonではUID 1003にsystem_adminの明示割当はない。sudoでUID 0になった場合のロールと、本人のロールを区別する。
- 役割分離が必要な本番環境ではadminとsecurity_officerを別アカウントにする。

### 2.1 グループの準備（新規導入時）

```bash
getent group teal || sudo groupadd --system teal
getent group teal-review || sudo groupadd --system teal-review
getent group teal-mailer || sudo groupadd --system teal-mailer
id teal-mailer || sudo useradd --system --gid teal-mailer \
    --no-create-home --shell /usr/sbin/nologin teal-mailer
```

既存の人間アカウントに対する設定例（実際の担当者に置換する）：

```bash
sudo usermod -aG teal-review tealadmin
sudo usermod -aG teal-review toshiyuki
id tealadmin
id toshiyuki
id teal-mailer
```

グループ変更は新規ログイン後に反映される。`teal`への所属は必要に応じて個別に追加する。UIDを確認し roles.json に実際の値を設定する。ホストPCのUID 1000がadminかどうかはホストのroles.jsonとmanagement.jsonで確認すること。

## 3. ポリシー関連ファイルの属性

| パス | 所有者:グループ | モード | 補足 |
|---|---|---|---|
| /etc/teal.d | root:teal | 0750 | 編集者・レビューグループにr-x、mailerに--x |
| /etc/teal.d/policies | root:teal | 0750 | 編集者・レビューグループにr-x |
| /etc/teal.d/bundle.json | root:teal | 0640 | 編集者・レビューグループにr-- |
| /etc/teal.d/roles.json | root:teal | 0640 | 同上 |
| /etc/teal.d/management.json | root:teal | 0640 | 同上 |
| /etc/teal.d/policies/*.json | root:teal | 0640 | 同上 |
| /etc/teal.d/mailer.json | root:teal | 0640 | 同上＋mailerにr-- |
| /etc/teal.d/new および配下のディレクトリ | stage-init実行者:teal-review | 2750 | setgid、所有者のみ書込、レビューr-x、default ACLあり |
| /etc/teal.d/new 配下の通常ファイル | stage-init実行者:teal-review | 0640 | 所有者のみ書込、レビューr-- |
| 永続ステージングロック（STAGE_LOCK_PATH） | root所有 | 0644 | 通常ファイル、ハードリンク数1、親はroot所有かつgroup/other書込不可。正確なパスはbundle.rsで確認 |

有効ツリーの所有グループは secure_active_tree() が旧有効ディレクトリのGIDを引き継ぐ。`teal` はQEMU実測の値であり、コードに固定されてはいない。編集者への名前付きACLは最後にステージを作成した編集者UIDが対象となる。

### 3.1 初期属性設定例

新規導入またはAUDITでの復旧作業用。既存ツリーに一括適用しない。`new`、バックアップ、秘密情報、シンボリックリンク等は対象外とし、下記の明示した通常ファイルとディレクトリだけを処理する。編集者名は実環境に合わせる。

```bash
EDITOR_USER=tealadmin
sudo chown root:teal /etc/teal.d /etc/teal.d/policies
sudo chmod 0750 /etc/teal.d /etc/teal.d/policies
for d in /etc/teal.d /etc/teal.d/policies; do
    sudo setfacl --set "u::rwx,u:${EDITOR_USER}:r-x,g::r-x,g:teal-review:r-x,m::r-x,o::---,d:u::rwx,d:u:${EDITOR_USER}:r-x,d:g::r-x,d:g:teal-review:r-x,d:m::r-x,d:o::---" "$d"
done
for f in /etc/teal.d/{bundle,roles,management,mailer}.json /etc/teal.d/policies/*.json; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    sudo chown root:teal "$f"
    sudo chmod 0640 "$f"
    sudo setfacl --set "u::rw-,u:${EDITOR_USER}:r--,g::r--,g:teal-review:r--,m::r--,o::---" "$f"
done
```

mailerを使用する場合は最後に専用ACLを追加する。

```bash
sudo setfacl -m u:teal-mailer:--x /etc/teal.d
sudo setfacl -m u:teal-mailer:r-- /etc/teal.d/mailer.json
```

mailer向けdefault ACLは追加しない。他の設定ファイルを読ませない。修正済みsecure_active_tree()はポリシー更新時にもこのACLを再設定する。

### 3.2 ステージングの操作（adminロール本人）

```bash
teal-cli stage-init
cd /etc/teal.d/new/policies
# 新規ファイルを編集・保存した後（REFは実在する既存ファイルに置換）
REF=00-teal-core.json
NEW=90-test-login-context.json
chgrp --reference="$REF" "$NEW"
chmod --reference="$REF" "$NEW"
getfacl -a "$REF" | setfacl --set-file=- "$NEW"
jq empty "$NEW"
```

stage-initが所有者・グループ・ACLを自動設定する。adminに有効ツリーへの書込権やsudoを付与する必要はない。bundle.jsonのpolicy_filesへ追記後、policy-updateと必要なMPA承認を実施する。既存のステージがあるときは内容を確認し、安易に --force を使用しない。

## 4. 実行ファイル、ソケット、監査ログ

| パス | 所有者:グループ | モード | 根拠・注意 |
|---|---|---|---|
| /usr/local/sbin/teald | root:root | 0755 | 導入時推奨、rootで起動 |
| /usr/local/bin/teal-cli | root:root | 0755 | 導入時推奨、実行可否はTEALでも制御 |
| /usr/local/bin/teal-logview | root:root | 0755 | 導入時推奨、ログの読取権とは別 |
| /usr/local/sbin/teal-mailer | root:root | 0755 | 専用サービスUIDで実行 |
| /lib/x86_64-linux-gnu/security/pam_teal.so | root:root | 0644 | 推奨、実際のPAMモジュールパスを確認。共有ライブラリには実行ビット不要 |
| /etc/pam.d のTEAL関連設定 | root:root | 0644 | 推奨、他ユーザー書込不可 |
| /etc/systemd/system のTEAL unit・drop-in | root:root | 0644 | 推奨、ディレクトリ0755 |
| /run/teal | root:root | 0755 | 実装・unitの設定 |
| /run/teal/teald.sock | root:root | 0666 | main.rsの設定。接続後の認証・ポリシーが必要 |
| /run/teal/teal_pam.sock | root:root | 0600 | pam_server.rsで所有UID・モード検証 |
| /run/teal/teal-notify.sock | root:root | 0600 | systemd socket unit（所有者は既定root） |
| /var/log/teal | root:root | 0750 | 推奨、ログ閲覧者への個別ACLは運用で決定 |
| /var/log/teal/audit.jsonl、ai-results.jsonl | root:root | 0640 | ホスト実測。ローテーション後も維持すること |
| /var/lib/teal/epochs、notifications | root:root | 0700 | 推奨（実装上の必須値は未確認） |
| /etc/teal/ai-secrets.env | root:root | 0600 | unitのEnvironmentFile。秘密情報につき推奨 |
| /etc/credstore.encrypted/teal.smtp_user、teal.smtp_password | root:root | 0600 | systemd暗号化資格情報。推奨、mailerに直接読取権を与えない |
| /dev/teal | 未確定 | 未確定 | デバイス生成コード・udev設定の現物を要確認。一般ユーザーへの開放は行わない |

ソケットは生成元（tealdまたはsystemd）で設定する。手動chmodだけに依存しない。teald.sockの0666は現行設計値であり、root侵害耐性やManagement認証が完成したことを意味しない。

### 4.1 バイナリ・ログの設定例

```bash
# インストール元はビルド成果物に合わせる
sudo install -o root -g root -m 0755 target/release/teald /usr/local/sbin/teald
sudo install -o root -g root -m 0755 target/release/teal-cli /usr/local/bin/teal-cli
sudo install -d -o root -g root -m 0750 /var/log/teal
sudo chown root:root /var/log/teal/audit.jsonl
sudo chmod 0640 /var/log/teal/audit.jsonl
```

既存のログをtruncateしない。logrotate設定のcreate指定、他の監査ログや状態保存ファイルの生成処理も確認する。非rootのsystem_adminに監査ログを直接読ませる必要がある場合は、ディレクトリ通過権と対象ログの読取ACLを個別に設計する。TEALロールだけではDACを通過できない。

## 5. PAM・通知経路

- `pam_loginuid.so` は正規ログイン入口で `pam_teal.so` より前に実行する。LightDMでは /etc/pam.d/lightdm のコメント解除を検証済み。
- /etc/pam.d/common-session の `session optional pam_teal.so` を利用する現行構成では、モジュールがsshd、login、lightdmだけを通知対象とする。sudo、su、自動ログイン、systemd-userは対象外。
- ENFORCEではPAM通知ソケットへの正規ログインプログラムのCONNECT許可も必要。ホストのLightDMの許可ルールを確認する。
- mailerにはDACに加えて、実際のサービスUID・実行プログラム・mailer.jsonのREADを許可するTEALルールが必要。QEMUのUID 999をホストへ無条件に流用しない。

## 6. Test 16 専用ファイル

| パス | 所有者:グループ | モード |
|---|---|---|
| /opt/teal-test | root:root | 0755 |
| /opt/teal-test/login-context.txt | root:root | 0644 |
| /etc/teal.d/new/policies/90-test-login-context.json | 編集者:teal-review | 0640＋レビューACL |
| 更新後 /etc/teal.d/policies/90-test-login-context.json | root:teal（既存GID継承） | 0640＋編集者・レビュー読取ACL |

テストファイルはLinux DACでUID 1000から読めるようにし、TEALポリシーの判定を比較する。ポリシー編集はadminロールのアカウントで行う。テスト対象UIDと編集者UIDが同じである必要はない。

## 7. 確認コマンド

```bash
id
getent group teal teal-review teal-mailer
sudo jq '{assignments,group_assignments}' /etc/teal.d/roles.json
sudo jq .controls /etc/teal.d/management.json
sudo namei -l /etc/teal.d/policies/90-test-login-context.json
sudo getfacl -p /etc/teal.d /etc/teal.d/policies /etc/teal.d/roles.json
sudo getfacl -p /etc/teal.d/new /etc/teal.d/new/policies
sudo stat -c '%a %U:%G %n' /run/teal /run/teal/*.sock /var/log/teal/audit.jsonl
sudo systemctl cat teald.service teal-mailer.service teal-mailer.socket
```

mailer使用時のDAC確認（AUDITで実施）：

```bash
sudo -u teal-mailer -- test -r /etc/teal.d/mailer.json; echo "mailer=$?"  # 0
sudo -u teal-mailer -- test -r /etc/teal.d/roles.json; echo "roles=$?"    # 1
```

## 8. 根拠と未確認事項

参照：roles(6).json、management(3).json、admin(20261202-065125).rs（configure_editable_stage / secure_active_tree / staging_exclusive_lock）、main(20261201-083351).rs、pam_server(20261203-044314).rs、teald(1).service、teal-mailer.service/socket、20-audit-evidence(3).json、2026-12-02のACL実測、2026-12-03のホスト試験。

本資料はQEMUの設定とホストの実測を区別した導入ガイド案である。ホストの最新roles.json、management.json、全ファイル一覧、udev設定、logrotate設定、鍵ファイルの実装、状態保存先の生成処理は未確認。推奨値を実装上の必須値と混同しないこと。実行ファイルのインストール先やサービス名が異なる環境では現物を確認する。ENFORCE中の権限変更は通常の承認手順を守る。
