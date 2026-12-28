# C5d2 開発仕様書・Development Backlog 整合性確認／改訂報告書

- 日付: 2026-12-28 (JST)
- 対象: TEAL / Kernel-MPA
- ブランチ: fix/mode-transition-ticket-lifecycle
- 適用基準: fcc7fbe（C5d1完了）
- 状態: ローカル文書改訂・静的検証および対象VMでの適用検証完了

## 1. 目的と範囲

C1〜C5c6の実装・検証結果およびC5d1の導入・運用文書を開発仕様書と
Development Backlogに反映する。旧設計の検証記録を消さず、現行仕様と将来設計を
区別し、次工程に引き継ぐ課題を整理する。本工程は文書のみの変更である。

## 2. 調査根拠

- C5aレビューの基準、B05.4、C1〜C4、C5b5の検証報告と参照ソース。
- C5c4: e394b93（遅延Resolved検証）、C5c5e: 493f4e9（Evidence・AI・Notification）。
- C5c5f2: d5fbf68（Supervisorの本番経路）、C5c6: 0d48bcc（TX寿命）、3ec9d29（Guard操作マスク）、cb40089（総合報告）。
- C5d1: 83a71a1、21a20fe、03e0981、9aa249c、f4be393、fcc7fbe。
- local参照ツリーのkernel/security/teal/teal_rs.rs、teal_lsm.c、src/teald/src/netlink.rs、types.rs、worker/admin.rs、worker/audit.rs、evidence/schema.rs、supervisor配下、src/teal_policy_engine/src/v14/types.rs。
- C5c6 Guard差分適用済みのローカルnetlink.rsとC5d1最終版の導入・運用ガイド。

対象VMの最新リポジトリを直接cloneしたものではなく、既存の開発参照ツリーと
ユーザー提示のコミット・パッチ適用出力に基づく。全工程の実行ログ・報告書本文は
揃っていない。過去の実機結果を本工程で再現したものではない。

## 3. 改訂対象

| ファイル（docs/specs.jp配下） | 改訂 |
|---|---|
| TEALシステム実装構成仕様書.md | C5時点の認可、Epoch、Guard、操作、監査、終了、Alpha境界 |
| TEAL_MPA_Guard_Netlink・Epoch同期設計_v1.0.md | 旧設計と現行wire/状態契約の区別 |
| TEAL_MPA_Guard_カーネルデータ構造設計_v1.0.md | 旧概念構造体と現行Guard操作境界の区別 |
| TEAL_開発ドキュメント/development-backlog.md | B01〜B17継続、B18〜B26追加 |
| TEAL_開発ドキュメント/mode-transition-ticket-lifecycle-spec.md | 現行契約の追補、旧設計を保存 |
| TEAL_開発ドキュメント/epoch-transition-operations.md | 運用・監査解釈の現行化 |
| TEAL_開発ドキュメント/C5a-system-review-and-validation-plan.md | 当初計画と実際の進捗を区別 |
| TEAL_開発ドキュメント/C5d1-verification-report.md | fcc7fbeの反映、適用確認済み文言を統一 |

## 4. 主な整合性修正

| 旧記述・懸念 | 現行仕様として反映する内容 |
|---|---|
| START/STOPでEpoch不変 | 実遷移E+1、同一modeは検証済みno-op、READY再成立 |
| READY v4、REQ世代なし | READY v8、受理時REQ_EPOCH必須、APPROVE評価Epoch束縛 |
| FLUSHをGlobal Kill Switchと説明 | modeを維持した一時認可失効、ネット封鎖ではない |
| READ/WRITEをfile_permissionによる全I/O制御と説明 | file_open時の保護、既存FDの再認可を保証しない |
| DELETEとUNLINKの混同 | rmdir=DELETE、unlink=UNLINK、操作bitを実装に合わせる |
| CONNECTの一般ファイルキャッシュ | 名前付きUNIXの接続先指定Slow Path、限定的抽象UNIX高速化 |
| Guardの過大な操作範囲 | 明示操作の正確な和集合、保守的な未知操作処理 |
| Auditメタデータをキュー投入後に登録 | TX公開前に登録し、Epoch/IDで相関、退役と回収を分離 |
| Slow Pathの最新ポリシー参照 | 元の評価属性、実操作・時刻・MPA要求、応答結果の保存 |
| 全件監査・全ネットワーク封鎖 | 取得済み情報の保存、選択的Guard、未保証境界を明記 |
| 旧AlphaのEpoch=0固定 | 有効な認可とキャッシュへの非ゼロEpoch要求 |
| 内部の無制限再接続・panic/halt | Supervisor順序付き終了、systemd復旧、独立監視 |
| STOPとdaemon終了の混同 | 別個のMPA SHUTDOWN、外部シグナルと区別、成功時のみ42 |

## 5. Backlogの判断

旧B01〜B17は削除、再採番しない。B01/B05/B06を対象範囲完了、B04/B17を
追加検証、B03/B07/B08/B10/B13を一部対応とした。残存未実装・試験未完了項目を
保持し、INFO欠落、負荷、比較性能、障害境界、boot間相関、同一Epoch競合、
TEAL-NET、異常復旧、信頼基盤をB18〜B26として追加した。

特にRIMは未実装課題として維持し、ENFORCE中の任意ポリシー置換の禁止を解除しない。
保守・復旧はネット接続制限と信頼済み管理ログインを運用の前提とし、
将来TEAL-NETの実装で強制する方法を検討する。

## 6. 静的検証結果

| 項目 | 結果 |
|---|---|
| ローカル参照文書からのパッチ作成 | PASS |
| 別の同一ベースライン作業ツリーへのgit apply --check/適用 | PASS |
| git diff --check | PASS |
| 適用後の8ファイルと改訂原本の一致 | PASS |
| B01〜B26の一意性・順序 | PASS |
| 操作bit・Action enum・READY v8・相関容量/時間等の参照ソース照合 | PASS（確認対象に限る） |
| 追加した参照リンク | 手元で確認可能なファイルは存在。C5c4/C5c6報告はユーザーのコミット出力で存在を確認 |
| 対象VM fcc7fbeへのパッチ適用 | PASS（修正版v2） |
| 新規ビルド・実機試験 | 実施せず（文書のみの変更） |

## 7. 残件と次工程

C5d2の完了条件は対象VMへの適用、差分レビュー、報告書への適用結果反映、
コミット・Pushである。周辺のPAM・通知・公開用論文・プロジェクト外の仕様資料は
今回すべてを同期したものではなく、B13として引き続き検討する。

次工程はKernel INFO送信前欠落の計測・検証を優先候補とする。その後は
負荷・容量、比較性能、代表運用のAUDIT/ENFORCE、残る認可境界と配備を検証する。
工程名・順序の確定は別途合意する。C5d2の完了はTEALの正式リリース資格や
すべての防御・監査保証の成立を意味しない。

## 8. 対象VMでの最終適用検証

検証日: 2026-12-28

基準コミット: fcc7fbe

初版パッチはC5d1検証報告書の空白文字の差異により
適用チェックに失敗した。

対象VMの実際の報告書を基準に修正版v2を作成し、
当初の改訂内容と8ファイルすべてが一致することを
ローカルで確認した。

| 検証項目 | 結果 |
|---|---|
| 修正版パッチ適用チェック | PASS |
| 対象VMへのパッチ適用 | PASS |
| 変更ファイル数 | 8 |
| 追加行数 | 224 |
| 削除行数 | 215 |
| git diff --check | PASS |

C5d2の文書改訂・適用検証を合格とする。
プログラムの変更はないため、再ビルド・実機回帰試験は実施しない。
