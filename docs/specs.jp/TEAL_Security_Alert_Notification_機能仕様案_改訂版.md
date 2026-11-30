# TEAL Security Alert Notification 機能仕様案

## 1. 目的

TEAL に、ENFORCE モードで発生した DENY イベント、および AI が高い確度で攻撃を検出した場合に、指定されたロールの担当者へメールで通知する機能を追加する。

この機能の目的は、アクセス制御の結果や AI による分析結果を管理者へ伝え、必要な調査・対応を開始する契機を提供することである。

## 2. 通知の種類

通知は以下の2種類に分ける。

| 項目    | DENY 通知                     | AI 攻撃検出通知                 |
| ----- | --------------------------- | ------------------------- |
| 通知条件  | ENFORCE モードでアクションが DENY された | AI が高確度で攻撃と判定した           |
| 件名    | Action Denied               | Suspected Attack Detected |
| 目的    | 原因調査の開始                     | 攻撃への対応判断                  |
| 攻撃の判断 | 行わない                        | AI による判断                  |
| 通知先   | 指定されたロール                    | 指定されたロール                  |

### 2.1 DENY 通知

DENY イベントは、必ずしも攻撃を意味しない。

主な原因として次の3つが考えられる。

1. 人為的な操作ミス
2. ポリシールールの不具合
3. 攻撃による不正操作

DENY 通知では攻撃であるという判断を行わず、拒否された事実と調査の必要性を伝える。

### 2.2 AI 攻撃検出通知

既存の AI 解析機能によって、設定された閾値以上の確度で攻撃の疑いが検出された場合に通知する。

通知には、攻撃と判断した根拠、関連イベント、対象ホスト、操作内容などを含める。

AI 判定は DENY の有無とは独立しており、DENY されていない操作についても通知できる。

## 3. 通知アーキテクチャ

```text
TEAL Kernel / LSM
  └─ ALLOW / DENY のアクセス制御
            │
            ▼
          teald
     ┌──────┴─────────────┐
     │                    │
 DENY Event           AI Analysis
 (ENFORCEで拒否)       (高確度の攻撃判定)
     │                    │
     └────────┬───────────┘
              ▼
     Notification Manager
     ・通知条件と通知先の解決
     ・DENY の集約／上限管理
     ・非ブロッキング投入
              │
       ┌──────┴──────────┐
       ▼                 ▼
   AI Queue            DENY Queue
   (128件)             (896件)
       │                 │
       ▼                 ▼
   AI Mail Worker     DENY Mail Worker
   (独立レート制限)     (独立レート制限)
       │                 │
       └────────┬────────┘
                ▼
           SMTP Server
                ▼
          指定ロールの担当者
```

- **AI 通知と DENY 通知は、キューおよび Mail Worker を分離する。** DENY 側の大量イベントが AI 側のキュー容量を占有しないようにする。
- AI 側の Worker は DENY 側の送信待ちとは独立して動作する。ただし、SMTP サーバー自体の共通障害やサービス側の全体送信制限までは分離できないため、接続・送信枠にも配慮する。
- メール通知の生成と送信はカーネルのアクセス制御から独立し、SMTP の遅延・障害がアクセス制御に波及しない構成とする。
- 通知キューへの投入は待機しない方式とし、満杯時には種別ごとの過負荷処理を実行する（9章）。

## 4. DENY 通知の集約

大量の DENY が発生した場合、メールが大量に送信されることを防ぐため、通知を集約する。DENY の原因は人為的ミス、ルールの不具合、攻撃などがあり、集約自体は原因を判定しない。

### 4.1 基本方式

**初回の DENY は即時に通知キューへ投入し、以後の同種 DENY は5分（300秒）単位で集約する。** 「即時」は SMTP による即時配送を保証する意味ではなく、送信待ちキューへ速やかに投入することを意味する。

| 時刻 | 発生内容 | 通知処理 |
| --- | --- | --- |
| 10:00:00 | 最初の DENY | 即時キュー投入 |
| 10:00:05 | 同種 DENY | 集約 |
| 10:00:10 | 同種 DENY | 集約 |
| 10:01:00 | 別種 DENY | 即時キュー投入 |
| 10:05:00 | 同種 DENY が計120回 | 集約通知をキュー投入 |
| 10:10:00 | さらに300回発生 | 集約通知をキュー投入 |

集約期間中に新たな DENY がなければ、不要な定期通知は送らない。集約期間は最終イベント発生時刻で延長せず、最初の通知からの固定期間で管理する。

### 4.2 同種イベントの判定

集約キーは次の **7属性** とする。

1. Hostname
2. UID
3. Program
4. Action
5. Rule ID
6. **Target の親ディレクトリパス**（個別ファイル名はキーに含めない）
7. **Policy Epoch**（ポリシー変更前後を混在させない）

同一親ディレクトリ配下で多数のファイルが操作されても同一グループとしてまとめる。元の個別 Target パスは、**集約構造体内に最大10件のサンプル**を保持する。集約回数、最初／最後の発生時刻、代表 Event ID なども保持する。

ファイルパスでない Target（例：接続先）の正規化方法は、操作種別に応じて実装時に規定する。

### 4.3 集約グループ数の上限

- 同時に保持できる集約グループの上限は **1000件** とする。
- 上限を超えて新たなグループを追加する場合は、最古のグループを **DENY Mail Worker の送信キューへ即時投入**し、そのグループを集約領域から除去する。
- キューが満杯で投入できない場合は処理元を待機させず、超過情報の集約・計数など9章の過負荷処理へ移す。通知データの保全方法と、集約領域の上限維持を両立させる。
- 1000グループの大量入れ替わりによるメール洪水を抑えるため、**DENY 側の送信レート上限**を適用する。

### 4.4 監査ログとの関係

TEAL では、すでに **ALLOW / DENY のすべての結果が監査ログに記録される**。今回の機能では監査ログを追加・変更しない。

通知の集約はメール送信量を制御する仕組みであり、個々のアクセス制御結果を記録する既存監査ログには影響させない。

## 5. 通知メールの内容

### 5.1 DENY 通知

件名：`[TEAL][DENY] Action Denied on server01`

```text
TEAL Security Notification

An action was denied by TEAL in ENFORCE mode.

Host: server01
Time: 2026-11-03 09:15:00 JST
Mode: ENFORCE
Event: ACCESS_DENIED

UID: 1000
PID: 12345
Program: /usr/bin/bash
Action: UNLINK
Target: /var/backups/database.sql

Rule ID: protect-backups
Policy Epoch: 42
Event ID: EVT-123456

Investigation Required

This notification does not indicate that
an attack has been detected.

The action may have been denied due to:
- An operational or human error.
- An incorrect policy rule.
- Potentially malicious activity.

Please review the associated audit logs.
```

### 5.2 集約 DENY 通知

件名：`[TEAL][DENY] Repeated Denied Actions on server01`

本文には以下を含める。

- 最初と最後の DENY 発生時刻、集約期間、DENY 発生回数
- Hostname、UID、Program、Action、Rule ID、**Policy Epoch、親ディレクトリパス**
- 個別 Target のサンプル（最大10件）
- 関連する監査ログを調査するための代表 Event ID など
- 集約グループ上限超過による早期通知である場合は、その旨

### 5.3 AI 攻撃検出通知

件名：`[TEAL][CRITICAL] Suspected Attack Detected on server01`

既存の `run_ai_analysis_worker()` から、**確度（`f64`）、判定根拠テキスト、関連 Event ID のリスト、対象ホスト、操作内容**を含む解析結果を受け取る。確度が設定した閾値以上の場合のみ通知する（初期仮値 `0.95`）。この確度は事前に検証・校正する必要がある。

AI による判定であり、攻撃が確定したという意味ではないことを明示する。該当する DENY があれば、**その Event ID を AI 通知本文にも列挙して関連付ける**。DENY 通知は取り消さず、両方の通知を送る。

## 6. 通知設定ファイル

他の TEAL 設定と同様に JSON 形式とし、アクセス制御ポリシーから独立した `/etc/teal/notifications.json` を用意する。以下は **設定構造の例** であり、数値のうちキュー分割比率と送信レートは初期仮値とする。

```json
{
  "version": "1.0",
  "enabled": true,
  "mode": "enforce",
  "deny": {
    "enabled": true,
    "recipient_roles": ["security_admin"],
    "aggregation": {
      "enabled": true,
      "window_sec": 300,
      "notify_immediately": true,
      "max_groups": 1000,
      "target_sample_limit": 10,
      "group_by": [
        "hostname", "uid", "program", "action",
        "rule_id", "target_parent_directory", "policy_epoch"
      ],
      "on_group_overflow": "enqueue_oldest"
    }
  },
  "ai": {
    "enabled": true,
    "min_confidence": 0.95,
    "recipient_roles": ["security_admin", "system_admin"]
  },
  "mail": {
    "transport": "smtp",
    "host": "smtp.example.com",
    "port": 587,
    "from": "teal@example.com",
    "tls": "required",
    "queue": {
      "ai_capacity": 128,
      "deny_capacity": 896,
      "on_ai_full": "async_emergency_spool",
      "on_deny_full": "aggregate_overflow"
    },
    "rate_limit": {
      "ai_per_minute": 10,
      "deny_per_minute": 5
    },
    "retry": {
      "max_attempts": 5,
      "initial_delay_sec": 10
    }
  }
}
```

- キュー容量の**合計1024件**は基本仕様とする。上記の内訳（AI 128件／DENY 896件）は調整可能な初期案である。
- AI と DENY の送信レートは独立して制限する。上記の毎分10通／5通は初期仮値であり、SMTP サーバーの能力などに応じて調整する。
- 送信レートの制限は通知集中を抑えるための制御であり、それだけでキュー満杯を防げるわけではない。キュー満杯時の動作を別途定義する。
- 設定を読み込む際は構造・値範囲・指定ロールの存在・キュー容量合計などを検証する。

### 6.1 SMTP 認証情報の管理

SMTP 認証に使用するユーザー名（smtp_user）およびパスワード（smtp_password）は、systemd Credentials により一元管理する。

原則として LoadCredentialEncrypted= を使用し、認証情報を暗号化して保存する。

notifications.json には認証情報そのものを記載せず、Credential 名のみを指定する。

teald はサービス起動時に $CREDENTIALS_DIRECTORY から認証情報を取得する。

認証情報が取得できない場合、メール通知機能は初期化エラーとし、そのエラーを記録する。アクセス制御機能は独立して動作を継続する。


## 7. ロール管理

既存の TEAL Roles v1.0 を利用して通知先を指定する。**MPA の承認権限と通知受信権限は分離する。**

`roles.json` の各ロール定義に通知先メールアドレスのリストを追加する。例（ロール定義の断片であり、実際の形式は既存スキーマに合わせる）：

```json
{
  "id": "security_admin",
  "notification_emails": [
    "admin1@example.com",
    "admin2@example.com"
  ]
}
```

`notifications.json` の `recipient_roles` はロール名を指定し、**TEAL の設定ロード／ポリシーコンパイル時に**ロール所属先のメールアドレスを解決する（Rust のビルド時ではない）。同じメールアドレスが複数ロールに重複する場合は重複送信を避ける。

ロール定義が更新された場合は、通知先のスナップショットも整合性を保って切り替える。

## 8. Rust 実装方針

新しい通知モジュールを追加する。構成例：

```text
teald/src/notification/
    mod.rs
    config.rs
    event.rs
    manager.rs
    aggregation.rs
    queue.rs
    mail.rs
    recovery.rs
```

既存機能との接続は次のようにする。

- **DENY 通知**：ENFORCE モードで実際に拒否された `ACCESS_DENIED` イベントを Notification Manager に渡す。
- **AI 通知**：`run_ai_analysis_worker()` の高確度判定結果（`f64` 確度、判定根拠、Event ID 一覧、ホスト、操作）を Notification Manager に渡す。
- **通知先**：既存の Roles v1.0 に追加したメールアドレスを、設定ロード時に解決する。
- **キュー**：`tokio::sync::mpsc::channel` の固定長チャネルを AI 128件・DENY 896件（合計1024件）で用意する。イベント生成側は原則として `try_send()` を使用し、満杯でも待機しない。
- **Mail Worker**：AI 用と DENY 用を独立タスクとして起動し、各自の送信レート制限・再送処理を持つ。SMTP の接続枠も必要に応じて分離する。
- **優先度**：全体を単一キューの優先順位で並べ替えるのではなく、**AI 用のキュー容量および Worker を専有させる**方式で実現する。

SMTP ライブラリには Rust の `lettre` を候補とする。

## 9. 信頼性とセキュリティ

### 9.1 メール送信レートの制御

- **AI 通知**と**DENY 通知**で独立した送信レート上限を設定する。
- 初期仮値は AI 10通/分、DENY 5通/分とする（確定値は SMTP 制限とテスト結果に合わせる）。
- レート制限は Mail Worker 側で実施する。生成側は送信待ちや SMTP の応答を待たない。
- レート制限だけではキューの滞留・満杯を防げないため、9.2の過負荷処理を併用する。

### 9.2 キュー満杯時の動作

キューは合計1024件で、AI 用と DENY 用に分離する。どちらのキューも **満杯時にアクセス制御・イベント生成側を待機させない**。

| 状況 | 対処 |
| --- | --- |
| DENY キュー満杯 | 個別メールの追加投入を止め、超過件数を集約・計数して後続の通知で報告する。監査ログは通常どおり維持する。 |
| AI キュー満杯 | 重要通知を失わないよう、非同期の緊急退避処理へ回し、後で再投入・再送する。退避処理自体もイベント生成経路をブロックしない。 |
| 集約1000グループ超過 | 最古のグループを DENY キューへ投入。キューも満杯の場合は超過集約・計数へ移して容量上限を維持する。 |
| SMTP 停止・遅延 | 両 Worker で独立して再送管理する。メモリ上限とレート制限を維持する。 |

緊急退避ファイルもディスク容量・書き込み失敗・I/O 遅延の影響を受けるため、**AI 通知の配送が必ず成功する保証ではない**。退避処理の成否を検出し、失敗時は内部メトリクス・診断情報として把握できるようにする。非同期退避処理にも有界の受け口／メモリ上限を設ける。

DENY 超過集約の状態やキュー投入失敗件数は有界な構造で保持し、攻撃者が無制限のメモリ消費を引き起こせないようにする。

### 9.3 停止・再起動時の扱い

- 正常シャットダウン時は、AI・DENY 両キューの**未送信通知**および**集約中のデータ**をローカルファイルへ保存する。
- 正常再起動時は保存データを読み込み、送信処理・集約処理を再開する。再送時には重複送信の可能性があるため、通知 ID 等による識別を考慮する。
- 異常終了や電源断時にはオンメモリの未送信通知が失われる可能性がある。これは本方式の既知の制約である。
- 退避・保存ファイルはメール本文等の情報を含むため、保存先・アクセス権限・保持期間を適切に管理する。

### 9.4 その他のセキュリティ要件

- 通知メールには必要な情報のみ含め、機密情報や認証情報が漏れないようにする。
- SMTP 認証情報を保護し、設定の不正変更を防止する。
- 通知機能の失敗が TEAL のカーネルアクセス制御に波及しないようにする。
- 全 ALLOW / DENY の監査ログは既存機能を利用し、通知機能側では重複記録しない。

## 10. 実装順序

| 段階 | 内容 |
| --- | --- |
| Phase 1 | `notifications.json`、Roles v1.0 拡張、Notification Manager、AI/DENY 分離キューと Mail Worker の基本実装 |
| Phase 2 | DENY イベントによる初回即時通知、独立した DENY 送信レート制限 |
| Phase 3 | 7属性（Policy Epoch 含む）による5分集約、Target 最大10件、集約1000グループ上限・追い出し処理 |
| Phase 4 | AI 高確度検出による通知、DENY Event ID との関連付け、独立した AI Worker／送信枠 |
| Phase 5 | キュー満杯時の非ブロッキング処理、AI 緊急退避、正常終了時の保存と再開、再送・障害・負荷試験 |

## 11. 詳細設計・検証事項

以下の基本方針は確定している：集約キー（Hostname、UID、Program、Action、Rule ID、Target 親ディレクトリ、Policy Epoch）、Target サンプル最大10件、集約上限1000件、Roles v1.0 の通知先リスト、AI 判定結果の項目と閾値、二系統キュー（合計1024件）、AI/DENY 独立 Worker・送信レート、正常終了時の保全、DENY と AI の両方の通知。

実装時に詳細を定め、テストで検証する事項：

- AI 128件／DENY 896件の分割比率、および送信レート初期仮値（AI 10通/分、DENY 5通/分）の適正値。
- 非ファイル Target に対する集約キーの正規化と、最古グループの選択方法。
- DENY キュー満杯時に保持する超過件数・概要の具体的なデータ構造と通知のタイミング。
- AI 緊急退避経路の容量上限、ファイル形式、回収順序、書き込み失敗時の診断方法。
- 保存・再開時の通知 ID、重複送信の抑制、ファイル権限・保持期間。
- SMTP サーバー側の同時接続数や全体レート制限が、二つの Worker に与える影響。
- AI 確度の意味と閾値 `0.95` の妥当性検証。

## 12. 設計方針のまとめ

TEAL Security Alert Notification は、アクセス制御や AI 解析とは独立した通知機能として実装する。

1. **DENY は調査開始のトリガー。** ポリシーにより操作が拒否された事実を通知し、攻撃であるという判断は行わない。
2. **AI 高確度判定はセキュリティ対応のトリガー。** 攻撃の疑いと判断根拠を通知する。関連する DENY があれば Event ID で関連付け、両方送信する。
3. **DENY は初回即時通知・5分集約。** 集約キーは Hostname、UID、Program、Action、Rule ID、Target 親ディレクトリ、Policy Epoch。Target サンプル最大10件、グループ上限1000件とする。
4. **AI/DENY は独立した非同期キューと Mail Worker を使う。** 容量合計1024件、独立した送信レート制限で DENY の集中が AI 通知を阻害しないようにする。
5. **満杯時もイベント生成元を待機させない。** DENY は超過件数を集約し、AI は非同期緊急退避を試みる。正常終了時には未送信通知・集約データを保存し、再起動時に再開する。
6. **既存の監査ログを維持する。** ALLOW / DENY の全記録は既存機能を利用し、通知の集約・送信制御とは独立させる。

実装ブランチ名は `feature/security-alert-notification` とする。

