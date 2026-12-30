# TEAL Development Backlog — C5e5d（2026-12-30）

基準: `fix/mode-transition-ticket-lifecycle` / `e8b1ffe`。C5c6、C5dの文書整備、C5eのINFO欠落計測・比較評価を反映。IDは従来から維持する。優先度・次工程は提案であり、合意済み工程番号を遡及変更しない。

状態の意味: **対象範囲完了** = 当該工程の実装・検証範囲内で完了、**追加検証** = 主要実装済みで未検証境界が残る、**一部対応** = 実装または文書の残件あり、**未完了** = 実装・検証が必要、**延期** = 着手時期未定。

| ID | 優先度 | 状態 | 課題・実績／残る完了条件 |
|---|---|---|---|
| B01 | 高 | 対象範囲完了 | Management Login Context / B05.4、C5c5f1〜f2、C5c6。重要管理操作の署名・ロール・Epoch・ログイン・MPAを検証。STATUS等の参照操作の扱いは別。全ログイン方式はB11。 |
| B02 | 高 | 未完了 | RIM：名前付き管理UNIXソケットの実体同一性、別名・名前空間、寿命、遅延hook評価。Linux core変更なしを基本方針とする。 |
| B03 | 高 | 一部対応 | C1〜C3でAPPROVEとモード切替の世代境界を実装。ENFORCE中の任意のポリシー置換は禁止を維持。完全な更新barrier（16.11-G3）は未完了。 |
| B04 | 高 | 追加検証 | C4でEpoch/ID相関・退役保持・欠落明示を実装、C5cで遅延Resolvedと時刻・MPA証跡を検証。C5eでINFO計数・相関不能の分離を実装（B18対象範囲完了）。boot間相関（B22）は別。 |
| B05 | 高 | 対象範囲完了 | B05.4のPAM peer認証・pidfd監視、C5c5b4の受付停止とWatcher管理。任意のroot侵害や全ログイン方法の保証ではない。 |
| B06 | 高 | 対象範囲完了 | C5c5〜C5c6のSupervisor、順序付きdrain、Evidence同期、通知保存、正規SHUTDOWNと外部終了の区別。SIGKILL・電源喪失などはB25。 |
| B07 | 中 | 一部対応 | FLUSHのCLI説明、Epoch失効、運用文書を修正済み。旧監査action/target（lockdown）と利用側互換性の改訂が残る。 |
| B08 | 中 | 一部対応 | C2のNoCacheと認可分離を検証。pre_approval.enabledと通常ALLOWキャッシュは別。TTL警告・上限・設定の意味の整合を追加確認。 |
| B09 | 中 | 未完了 | POLICY_UPDATE diffにrolesのログインコンテキスト（SSH CIDR等）変更を表示する。 |
| B10 | 中 | 一部対応 | GUARD_VERIFYの参照操作追加等の対応はあるが、未定義から許可への管理操作diff分類の一般的整合を確認・修正。 |
| B11 | リリース前 | 未完了 | Workstation ENFORCE：LightDM、GUI、console、SSH、systemd-user、PAMと代表業務。 |
| B12 | 延期 | 延期 | TEAL組込みホストカーネルでVM動作不可。KVM/TUN/VHOST/bridge等の差分と実エラーを確認。 |
| B13 | 中 | 一部対応 | C5d1の導入・運用ガイド、C5d2/C5e5dの中核仕様・Backlog整合。周辺仕様、公開文書、クリーン導入は残件。 |
| B14 | 高 | 未完了 | 数日〜数週間の代表AUDIT運用、定期処理・更新・復旧、ENFORCE切替判定。意図しない許可・拒否を検証。 |
| B15 | 高 | 未完了 | unattended-upgrade全体の実機ENFORCE回帰。sshd単体の成功と区別。 |
| B16 | 高 | 未完了 | Test 17.10bのSSH設定MPA WRITE：限定された正規操作の事前承認、JIT Hydration、範囲・失効を再検証。一般WRITE試験の結果だけで閉じない。 |
| B17 | 中 | 追加検証 | C5b5/C5c2/C5c3で実操作、評価時刻、ポリシー決定と応答結果を分離。全DENY理由の表示と利用側互換性は追加確認。 |
| B18 | 高 | 対象範囲完了 | C5eでKernel INFO生成・送信結果、RX/Audit/Evidence計数、INFO_STATUS、info-health、欠測・backpressure・短時間負荷検証を完了。全件配送は保証しない。実kernel障害注入はB21、長時間飽和はB19。 |
| B19 | 高 | 一部対応 | C5e5bで決定的なqueue backpressure/収束、C5e5cで60,000件の短時間負荷・メモリ計測を検証。長時間高負荷、実kernel/socket飽和、容量上限、ticket sweep、drop、長期資源推移が残る。 |
| B20 | 中 | 一部対応 | C5e5cでINFO計数実装前後のENFORCE STRICT Fast Path A/B比較（各60,000操作、独立測定各1回）を実施。同一環境・条件でTEAL無効baseline/AUDIT/ENFORCE Slow/Fast Pathを比較する本来の課題、反復測定・代表業務は残る。 |
| B21 | 中 | 追加検証 | C5eのKernel KUnitコード、wire検証・合成失敗統計・userspace障害試験は追加済み。CONFIG_KUNIT未設定のため実行未確認、実kernel割当/送信障害注入も未実施。対応版混在、ACK不確定、極端な境界値等を引き続き検証。READY v8を維持し、INFO_STATUSは任意診断。 |
| B22 | 中 | 未完了 | bootをまたぐ監査識別、時計補正・イベント時刻、ログローテーションと保存期間。ID/Epochのみの全期間一意性は保証しない。 |
| B23 | 高 | 未完了 | 同一EpochのAPPROVE不成立とキャッシュ登録の関係。C2の認可・キャッシュ分離を維持して仕様判断と試験。 |
| B24 | 高（将来） | 未完了 | TEAL-NET：IP/port/UNIX識別、名前空間・別名、接続先別Fast Path、既存接続、保守・復旧時の限定SSHとログインコンテキスト。現在は外部ネットワーク制限を運用前提とする。 |
| B25 | 高 | 未完了 | 異常終了（catch不能を含む）、永続化障害、通知回復・配送不確実性、独立監視と安全な復旧。AI有効環境の実機回帰を含む。 |
| B26 | リリース前 | 未完了 | 信頼基盤の配備・クリーン導入、Secure Boot/Lockdown/IMA等の実構成検証、カーネルビルド警告の評価、TPM等は別途設計。 |

## 検証根拠

- C1〜C4の対応報告書、B05.4報告書、C5b5（b4cd95e）、C5c4（e394b93）、C5c5e（493f4e9）、C5c6（cb40089）、C5d1（fcc7fbe）。
- C5e: [総合検証報告書](C5e-verification-report.md)（e8b1ffe、最終Workspace 798 passed / 0 failed / 31 ignored）。性能比較は限定されたVM・ワークロードでの測定。
- C5c6の修正: Netlink TX寿命（0d48bcc）、Guard明示操作マスク（3ec9d29）。
- 対象範囲完了は実証された範囲を指す。未実装の全資源防御、完全な監査・配送、全Linux構成を含めない。

## 今後の工程案（未確定）

1. C5eのINFO欠落測定（B18）は対象範囲完了。実kernel障害注入・KUnit等（B21）の追加検証範囲を明確にする。
2. 残る負荷・容量・性能（B19/B20）、代表運用のAUDIT/ENFORCE（B14/B15/B16）を段階的に検証する。
3. 残存仕様差と安全性課題（B02/B03/B07〜B10/B23）を課題単位で判断する。
4. 配備・Workstation・異常復旧（B11/B13/B22/B25/B26）をリリース判定に含める。
5. TEAL-NETは別設計として進める（B24）。保守・復旧の運用制限は現時点でも必要。

## 旧版観測記録（2026-12-06、歴史的資料）

以下は当時の証拠と仮説であり、上表の現行状態に読み替える。旧版の「未確認」「未実装」等は当時の判断である。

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
