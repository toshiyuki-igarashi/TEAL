# C5c5f1d 外部シグナル・OS管理との整合性

作成日: 2026-12-25 (JST)

## 1. 設計方針

TEALはOSのサービス管理を置換しない。
tealdを絶対に停止させないことではなく、ENFORCE中にtealdを失っても、
Kernel Guardの保護対象に対する防御を維持することを設計の中心とする。
これは全リソースやカーネル自体が侵害された場合の保護を保証するものではない。

計画保守ではネットワーク接続と業務アクセスを制限し、管理者と承認者が
STOPを承認してAUDITに移行した後、別のSHUTDOWN管理操作をMPAで承認する。
この間は通常のENFORCE保護を前提としない。

## 2. 終了原因と処理完了の独立性

| 原因 | TEALの認可 | 方針 |
|---|---|---|
| SHUTDOWNの最終MPA認可をSupervisorが受理 | 認可済み | 正規終了シーケンス |
| SIGINT / SIGTERM | シグナル単体は未認可 | 警告し、可能な範囲で終了処理 |
| Worker異常終了・起動失敗 | 未認可 | 異常として記録し可能な範囲で回収 |
| SIGKILL・プロセスクラッシュ | 未認可 | 外部監視により検知 |
| SIGHUP | 終了要求ではない | 既存のEvidenceログ再オープン |

SIGTERMはsystemctl stop、OS終了などでも使用される。その受信だけで攻撃と断定しない。
終了原因は回収・永続化の成功可否と独立であり、未認可であっても終了処理自体は
Completeになり得る。認可済みであっても処理失敗時はIncompleteとなる。

既存のShutdownStateの最初の原因・単調時刻の期限保持を使用する。
繰り返しのシグナルで期限を延長したり、後から原因をMPA認可済みに変更しない。
Supervisorとの実際の接続はC5c5f2で行う。

## 3. 本工程の変更範囲

- ShutdownCauseにAuthorizedManagementを追加する（Supervisor統合用）。
- 稼働時のSIGINT/SIGTERM受信を区別し、既存の終了処理前にstderrへ警告を出す。
- シグナル待機の異常終了を本物のシグナルと誤認しない。
- OSシグナルをSTOPや署名済みSHUTDOWNに変換しない。
- READY v8、Epoch、Kernel Guard、設定スキーマ、既存の終了処理順序は変更しない。
- SIGHUP処理、systemd unit、終了コードの既存挙動は変更しない。

警告形式:

```text
TEAL_SHUTDOWN_ALERT event=EXTERNAL_SIGNAL cause=SIGTERM mpa_authorized=false pid=1234 observed_epoch=42
```

observed_epochは警告生成時の観測値であり、送信者の認証やGuard状態を証明しない。
mpa_authorized=falseは、この外部シグナル自体がTEALの認可済み管理操作ではないことを示す。
この警告は終了要求の受信を示し、終了シーケンス成功や永続化を保証しない。
stderrへの出力はベストエフォートで、送信者のUIDなどは推測しない。

## 4. 通知と外部監視

既存NotificationはAI・DENYイベントを扱うため、プロセス停止を偽のDENYや
AI検知として登録しない。本工程ではローカル警告を外部監視の入力として提供する。
SMTP配送や外部監視設定の追加は本工程の実装には含まない。

運用マニュアルには以下を明記する。

- journalまたは標準エラーの収集と、TEAL_SHUTDOWN_ALERTの外部通知設定。
- 予期しないプロセス停止、再起動、応答消失、正規終了完了記録の欠落の監視。
- SIGKILL、クラッシュ、起動途中の終了ではteald自身が警告できないこと。
- ネットワーク隔離時は即時のリモート配送ができないことがあるため、独立した
  監視側の死活監視と保守記録の照合を使用すること。
- rootが侵害されたホストのローカルログだけを信頼しないこと。

## 5. systemd・OSとの境界

現在のexamples/systemd/teald.serviceはRestart=alwaysである。
systemd自身による明示的な停止は自動再起動の例外であるが、tealdが単独で
正常終了するとRestart=alwaysにより再起動され得る。
OSの停止・再起動を妨げず、tealdがOS管理の可否を判断する新しいLSM制御は追加しない。

C5c5f2では、正規SHUTDOWNの完全終了だけに専用終了コードを割り当て、
SuccessExitStatusとRestartPreventExitStatusに対応する値を設定する案を検討する。
これによりRestart=alwaysの復旧性を維持しながら正規SHUTDOWNの再起動を抑制できる。
具体的な終了コードとTimeoutStopSec、単調時刻の全体期限は統合時に確定する。
未認可終了やIncompleteを正規完全終了と誤認しない。
既存のsystemd stop/restartやOS shutdownの運用は維持する。

参考: https://www.freedesktop.org/software/systemd/man/249/systemd.service.html

## 6. 検証

本工程では次の単体・回帰テストを実施する。

- SIGINTとSIGTERMの警告内容、MPA認可済み原因との区別。
- 終了処理CompleteとMPA認可の独立性、最初の原因の保持。
- 既存C5c5f1b/f1c認可テストと全ワークスペース回帰。
- コンパイル警告なし。

C5c5f2/C5c6では、隔離した実機検証環境で以下を確認する。

- 正規STOP・SHUTDOWN、実際の終了、監査永続化、再起動抑止。
- AUDIT/ENFORCE双方におけるSIGINT/SIGTERMの分類とOS停止への応答。
- SIGHUPによるログ再オープンでtealdが終了しないこと。
- ENFORCE中のteald喪失後のGuard保護対象の拒否、復帰時のGuard・Epoch整合性。
- SIGKILL等で警告出力ができない場合の外部監視。
- 終了期限超過時のIncomplete、systemdの停止・復旧動作、管理者への通知。

本工程は原因分類と警告の追加に限定する。全Workerの終了順序・期限、
MPA認可ラッチ消費、全体終了結果及びsystemdへの接続は未統合である。
