# TEAL 開発バックログ — 2026-12-06

優先度は提案。観測された現象、原因仮説、将来の実装方針を区別する。

| ID | 優先度 | 課題・ブランチ候補 | 完了条件 |
|---|---|---|---|
| B01 | 高 | Management Login Context (`feature/management-login-context`) | 管理操作で信頼済みログイン評価を共通化、署名・ロール・Epoch・MPAの整合、未登録/不正入力の拒否試験 |
| B02 | 高 | RIM (`feature/resource-identity-management` は候補名) | 管理UNIXソケットの実体同一性と別名防御、登録・寿命・遅延hookの安全性。Linux core変更なし |
| B03 | 高 | `feature/epoch-bound-decision-barrier` | 旧Epochのin-flight ALLOW/APPROVEと新Guardの競合を排除し、ENFORCE中の更新を検証（16.11-G3） |
| B04 | 高 | `fix/ticket-consumed-evidence` | チケットIDと対象情報の相関が一致。再起動/遷移/遅延イベントで再現試験 |
| B05 | 高 | `fix/pam-peer-identity-race` | peer PID消滅・再利用を扱い、特にLOGOUT失敗による残存登録を防ぐ |
| B06 | 高 | `fix/audit-shutdown-order` | 停止時にproducerを停止・drainし、監査logger終了後のイベント生成を防ぐ |
| B07 | 中 | `fix/flush-semantics` | CLI/監査action/targetを実態に合わせ、is_flushedを明文化 |
| B08 | 中 | `fix/pre-approval-semantics` | enabled=falseとTTLの意味、通常キャッシュの明示的抑止、TTL上限を仕様・実装で整合 |
| B09 | 中 | `feature/policy-diff-login-context` | rolesのSSH CIDR変更をMPAレビュー用diffに表示 |
| B10 | 中 | `fix/management-diff-classification` | 未定義→許可された管理操作を単純にSTRICTERと分類しない |
| B11 | リリース前 | Workstation ENFORCE総合試験 | LightDM GUI/TTYなし、SSH、console、systemd-user、PAM保護ポリシーと通常運用の実測 |
| B12 | 延期 | TEAL組込みホストカーネルでVM動作不可 | 実際のエラー採取、稼働カーネルconfig・KVM/TUN/VHOST/bridge・モジュール比較、原因を特定 |
| B13 | 中 | 標準仕様・導入マニュアル同期 | PAM設定順、ユーザー/ACL設定、FLUSH管理定義、復旧手順、旧記述の改訂 |
| B14 | 高 | 長期AUDIT・運用網羅性検証 | 数日～数週間の代表運用、定期処理・更新・復旧の検証とENFORCE移行判定を記録 |
| B15 | 高 | 自動アップデート全体のENFORCE試験 | 隔離検証環境で実際の更新とサービス再起動を実施、正常操作の意図しない拒否なし |
| B16 | 高 | MPA事前承認後のWRITE回帰試験 | Test 17.10b、明示的ticket要求・承認・JIT Hydration・許可範囲・失効を確認 |
| B17 | 中 | `fix/audit-action-display` | 実要求ActionとルールAction集合、Rule Effectと最終Decisionを区別し、DENY理由も確認可能にする |

## 観測根拠と注意

- B03: admin.rsの `execute_policy_update()` は明示的にENFORCEを拒否する。TICKET_ADDゲートはあるがsend_approveはtrans_idのみ。既存の拒否を解除して試験を進めない。
- B04: 12-04のEpoch3においてTICKET_CONSUMEDとACCESS_ALLOWEDの同IDに異なる対象パスが観測された。例: T-000000001のmailer.json対teal-cli。12-05のmax_uses試験では正常。ID再利用や遅延イベント等は仮説で、原因未確定。
- B05: QEMUで `cannot establish peer audit identity ... No such file or directory`。通知種別と原因の詳細は未確定。ACK方式・PID identity固定等を検討。root peer検査だけでroot侵害耐性を保証しない。
- B06: `Audit event produced after logger shutdown` とenrichment取消警告。停止順序の詳細原因は未確定。
- B07: CLI `Global Kill Switch`、監査 `flush caches and lockdown` / `system:network/lockdown` は現行動作と不一致。FLUSHは標準管理操作として採用済み。要求の署名検証はB01に含める。
- B08: コンパイラはenabled=falseのTTLを無視すると警告するがCompiledRuleにTTLを保持し、通常ALLOWの発行条件はTTL>0。実装確認済み。pre_approvalの意味を一律に「チケット無効」と解釈しない。
- B09/B10: roles CIDR変更時ハッシュは変化するがルールdiffはUNCHANGED。FLUSH未定義からMPA付き許可への変更がSTRICTER表示された。
- B12: カーネルコンフィグ差が第一の調査候補だが原因未確認。ユーザー方針により当面延期。ホスト再起動やVM停止は現段階では不要。

- B14/B15: 2026-12-05の自動更新でSSHサービスが停止。限定READルール2件の追加後、Test 17でAUDIT/ENFORCE再起動・新規SSH/SCPを確認。自動更新全体の再実行は未実施。詳細は [試験報告](sshd-service-regression-test.md) と [導入検証ガイドライン](teal-deployment-validation.md)。
- B16: 事前承認なしWRITEは設計どおり拒否され、承認要求は自動生成されない。承認後の許可は未試験。
- B17: 通知のActionはWRITEだがteal-logview debugはWRITE UNLINKと表示。表示元の実装未確認。原因は仮説に留める。

## 次の工程

1. 現在の実装と文書をコミット・Push（未実施ならPAM lifecycleを先行コミットとして保持）。
2. Management Login Context: 通常ルールと評価を共有し、重要管理操作で登録済みログインを必須にする。peer identityと署名の関係、管理操作の対象範囲、例外・回復経路を設計。
3. RIMに戻る。管理ソケットaliasの早期文字列照合だけでは不十分。実際のpeer/ファイルinodeを遅いhookで照合する設計を検討。非sleepable hookの制約、1回限りの要求束縛、systemd socket activationを考慮。カーネルcoreは変更しない方針。
4. 他の高優先度課題の修正とWorkstation ENFORCEを正式リリース前に検証。

現時点で既存の安全制限を解除することは提案しない。
