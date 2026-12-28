# C5d1a 現行運用マニュアルのレビュー・改訂方針

- 作成日：2026-12-28
- 対象ブランチ：fix/mode-transition-ticket-lifecycle
- 基準：C5c6 検証完了、コミット cb40089（検証対象コード 3ec9d29）
- 状態：レビュー・改訂計画（本工程ではユーザー向けマニュアルや実装コードを変更しない）

## 1. 目的

C5 で追加・改善された認可、Guard、監査、終了・復旧機能を、安全に運用するための文書体系を整理する。既存の防御モデルを変えるのではなく、管理者・承認者・OS 運用者が各機能の実装範囲を理解し、正常業務、計画保守、異常時対応を再現可能な手順で進められることを目標とする。

本書は作業計画であり、PoC の検証結果を製品レベルの安全性保証へ拡大しない。現行ガイドの英語表記を維持し、日本語の設計・検証資料は開発文書ディレクトリで管理する。

## 2. レビュー対象と根拠

| 文書・実装 | 役割 |
|---|---|
| docs/operational-guide-poc.md | 主たる運用ガイド |
| docs/build-teal-system.md | 導入・ビルド・OS 設定・サービス設定 |
| docs/specs.jp/TEAL_開発ドキュメント/development-backlog.md | 開発課題の状態確認。更新は C5d2 以降で整理 |
| C3/C4/C5 の各設計・検証報告書 | 実装済みの機能、検証範囲、未解決事項 |
| C5b5-verification-report.md | 操作種別、UNIX CONNECT と Fast Path 境界 |
| C5c4-verification-report.md | 遅延 Resolved イベント・監査メタデータ |
| C5c5f2a-shutdown-supervisor-design.md | 終了順序、管理認可と運用前提 |
| C5c6-verification-report.md | 実機での終了・復旧・Guard 保護、残存制約 |
| examples/teal.d、examples/systemd | 導入時の参照設定、実際の設定はサイトごとに確認 |
| src/teald、src/teal-cli、src/teal-logview、src/teal_policy_engine | 現行実装の動作確認 |

レビューにはワークスペースにある C5c5f2f 時点の再構成ソース・文書、C5c6 の差分と実機ログを使用した。VM 上の Git HEAD はユーザー提示の push ログから確認した。リモート HEAD の全ファイルを再取得したものではないため、C5d1b で実際のブランチの文書に対し差分を適用する前に最新内容を照合する。C5c6 の後続修正は Netlink 実装と報告書であり、提示されたコミット記録上は運用ガイドの変更を含まない。

## 3. 文書改訂の基本原則

1. **運用前の検証を必須とする。** 本番と同等の別環境を用意し、AUDIT で合法的な通常業務の許可判定と危険操作の拒否判定を確認し、ENFORCE で両者の実際の結果を確認してから本番へ展開する。
2. **保守開始前に攻撃への露出を下げる。** 信頼できる外部のネットワーク制御で接続を制限し、指定された保守用ログインと独立コンソールを確保する。通常ワークロードは停止・静止させる。保守・障害復旧は同じ保護された運用環境で行う。
3. **認可と処理完了を分離する。** MPA 承認、CLI の OK/PENDING、Worker drain、Evidence 同期、Notification 保存、実際の操作成功は別々の事実である。
4. **daemon の停止と防御の停止を区別する。** STOP、SHUTDOWN、外部シグナル、FLUSH の意味を混同しない。ENFORCE 中に teald が不在となっても既存 Guard が保護する範囲は維持されるが、AUDIT に切り替えた保守中に同じ防御を期待しない。
5. **復旧判定を明文化する。** プロセスの起動だけでなく READY、Guard digest、Epoch、意図したモード、認証済みログイン、認可、監査、通知を確認する。
6. **実装済み・検証済み・未検証・将来設計を区別する。** C5c6 の合格は試験環境・対象操作の範囲に限定する。運用者が危険な例外を推測で作らないようにする。

## 4. 現行運用ガイドのレビュー

### 4.1 主要な旧記述と改訂内容

| ID | 現行箇所 | 現行の記述・課題 | 改訂方針 |
|---|---|---|---|
| O01 | §2, §3 | Test 17 時点の参照構成が中心 | 参照設定と実機検証構成を区別。稼働カーネル・daemon・CLI・unit・policy の版を確認する |
| O02 | §4 | FLUSH 開始は未署名、管理 Login Context は計画段階 | FLUSH は署名付き。管理ソケットのコマンド処理に Login Context が実装済みである点へ更新 |
| O03 | §5, §15 | 管理 Login Context・PAM peer lifetime が未実装課題のまま | 実装と回帰済み範囲、残る PID/FD/namespace 等の信頼境界を区別 |
| O04 | §6–7 | MPA、pre_approval、max_uses、ticket_profile の説明が一般化されている | 通常 ALLOW と明示的事前承認を分離。実操作・対象・期限・回数・キャッシュ条件の境界を整理。単一操作等の明示的 TICKET 要件を説明 |
| O05 | §6 | UNIX CONNECT と IP 接続の境界が不足 | Named UNIX CONNECT は Slow Path。Abstract UNIX IPC の限定キャッシュ、SILENT_IO/NAMELESS_IPC の範囲を説明。TEAL-NET は将来 |
| O06 | §7 | Test 17 の特定 WRITE 正試験だけを根拠に MPA WRITE 全体を未検証扱いする恐れ | C5 の実機試験で確認した別対象の認可・拒否を紹介。特定 SSH 構成ファイルの承認済み WRITE を一般の合格へ読み替えない |
| O07 | §8 | guard-verify の権限・管理設定条件・表示の意味が不足 | 管理操作表に追加。設定と明示許可ロールが必要、UID 0 は不可、MPA なし、fresh login context が必要 |
| O08 | §8.1 | C5c6 を今後の検証として記載 | C5c6 修正後 PASS へ更新。STOP と SHUTDOWN の別要求、承認後の終端報告、exit 42 と再起動条件を維持 |
| O09 | §9 | policy-update の AUDIT 条件 | 現行実装に明示的拒否が残るため維持。更新完了・Guard・新 Epoch の検証を強化 |
| O10 | §10 | 代表的 AUDIT/ENFORCE 前検証は既に記載あり | 本番変更前の別環境での正負テストを必須化し、実測結果と判定を定義。現行段落を活用 |
| O11 | §11, §11.4 | WRITE UNLINK と実操作 WRITE の相違を未解決と記載 | C5c2 の実操作・判定時刻、C5c1/c4 の旧 Epoch のメタデータ保持を反映。旧版ログや Fast Path まで情報が揃うとは断定しない |
| O12 | §11, §13 | ポリシー判断と response 異常の区別が不足 | C5c3 の RESPONSE_ERROR、MPA_EPOCH_REJECTED と通知・ポリシー生成からの除外を追加。ACK や実 syscall 成功と混同しない |
| O13 | §11.1–5 | 全 DENY/AI 通知の到達保証の境界が曖昧、shutdown 保存の記述が古い | 実装済み集約・停止時保存と実測結果を反映。SMTP 受理≠最終受信、未知の送達状態、再試行、AI 無効時の動作を区別 |
| O14 | §14 | 復旧概要のみ、C5c6 の失敗・修正・回帰が未反映 | Kernel Guard の選択的 fail-safe、切断時チケット無効化、外部監視、再起動不能と初動を追加 |
| O15 | §15 | C5 で対処した項目がすべて未完了 | 完了済み・限定検証・残存制約に分類。JIT/証跡相関・PAM/終了処理を全ケース解決とは表現しない |
| O16 | §16 | CLI/Guard/終了異常の診断が抽象的 | 実機のエラー・診断結果・次の操作を表にする。保護を緩和して症状を隠さない |
| O17 | Appendix A | AI の shutdown と Evidence への依存が不足 | AI は advisory、停止時に新規推論抑止、未分析分を区別、取得済み結果を処理。C5c6 は AI 無効だったことを明記 |

### 4.2 実装確認により維持する記述

- 管理 Login Context：worker/admin.rs の requires_management_login() は STATUS/NETLINK_STATUS のみ例外とする。その他の daemon コマンドは管理用認可を行う。CLI のローカル処理まで一律に同一ゲートを通ると説明しない。DAC/LSM による CLI 実行制限は別途適用される。
- 管理認可は management_login_context.rs で interactive、registered session、peer UID と Login UID の一致等を検証する。sudo -u による切替をログイン代替としない。REGISTER は公開鍵登録であり、既存の秘密鍵の所有証明や role 付与とは別である。
- ログアウトで PAM 登録は失効するが、発行済みチケット自体を一般に revoke するものではない（pam_server.rs の明示コメント）。旧セッションのチケットに関しては、Epoch、期限、使用回数、対象その他の束縛を説明する。
- execute_policy_update() は ENFORCE 中の Guard policy replacement を拒否する。実装済みの Epoch 保護と ENFORCE 中更新未対応を別の事項として扱う。
- C5b5c の cache_op_mask() は通常の file cache に CONNECT を混入させない。Named UNIX の事前承認は Slow Path で精査。Abstract UNIX の高速化は object 非依存 SubjectOnly ALLOW、明示 profile、login/context 等の制約に該当するケースに限定する。フラグを有効化すれば全 IPC が許可されるわけではない。
- 明示的 TICKET は pre_approval.enabled、TTL、対象・subject・action 等の制約を満たす必要がある。ticket.rs の単一 action 条件を尊重し、複数 action の MPA 全体に対して一括承認が可能とは説明しない。
- 通常 ALLOW の max_uses は Fast Path の再利用条件である。MPA の Slow Path 消費や再利用も含む一般的な意味として一律に説明せず、実装経路に応じて記述する。
- GUARD_VERIFY は guard_verify 管理設定なしでは使用不可。UID 0 は role 設定にかかわらず不可。MPA は disabled でなければならない。表示された entries はコンパイル済み manifest の内容であり、カーネルから全 entry を取得した一覧ではない。

### 4.3 参照設定の整合性

レビューした examples/teal.d/management.json には guard_verify と shutdown の設定がない。これらは optional であり、欠落で通常の起動を阻害しないが、記載された診断・正常終了手順は設定なしでは成立しない。

C5d1b では次の扱いを明確にする。

- 初回導入では参照設定を作業コピーにして、管理者・独立承認者の role をサイトに合わせて設定する。
- guard_verify の設定例は admin/security_officer（UID 0 を含まない role）、MPA disabled。
- shutdown の設定例は非 root admin、独立した非 root approver、enabled=true、実現可能な quorum。
- 既存環境では stage-init、diff、署名付き POLICY_UPDATE と MPA の正規手順。現行ポリシーを直接編集する手順にはしない。
- この optional control を参照ファイルに標準で追加するか、ガイド内の明示的設定例とするかは次工程で確認する。C5d1a では security defaults を変更しない。
- 参照例の file count、個別ブートパス、mailer UID、ACL、management.json の定義は実際の対象環境と照合する。試験環境固有の UID・Epoch・Guard digest は汎用の期待値にしない。

## 5. 運用分類と制御の意味

| 状況 | 正規の対応 | 留意事項 |
|---|---|---|
| 通常 ENFORCE 運用 | 監視、正規 MPA、ログレビュー | 意図しない DENY は原因分析。原則として防御を弱めない |
| 計画保守・ポリシー変更 | 隔離/静止 → MPA STOP → AUDIT → 作業・試験 → START | STOP は daemon 終了ではない |
| 計画 daemon 停止 | 保守制限 → AUDIT/READY 検証 → 別の MPA SHUTDOWN → 完了確認 | exit 42 が MPA 認可と完了の両方を示す |
| 外部 SIGINT/SIGTERM | structured warning、順次後処理、OS service 状態の確認 | 通常の外部シグナルは非 MPA。systemd の再起動条件に従う |
| 明示的 systemctl stop / OS shutdown | OS の運用手順 | Restart=always でも明示的停止は自動再起動しない。通常保守の MPA 正規手順とは区別 |
| ENFORCE 中の daemon loss | 外部隔離、保護対象、証跡・状態確認、信頼済み再起動 | Guard 保護は対象 operation に限定。daemon 不在のため JSONL/通知が継続するとは限らない |
| 攻撃疑い | 信頼済み外部ネットワーク制御、独立監視・コンソール、調査・復旧 | 単に STOP/FLUSH で防御を弱めない |
| FLUSH | 承認済みのチケット・pending 無効化、Epoch 進行、mode 維持 | ネットワーク遮断、既存 fd/接続の切断、全 session revoke ではない |

## 6. ビルドガイドのレビュー

| 箇所 | 改訂方針 |
|---|---|
| systemd service 導入 | matching binary/unit の導入、Restart=always、exit 42、45 秒 timeout（Supervisor 30 秒）、C5c6 結果への参照 |
| Starting the Daemon | 初回 boot/AUDIT と既存 ENFORCE 復旧を分ける。単なる inactive→active でなく READY と Guard、fresh logins を確認 |
| 参照設定の作成 | guard_verify/SHUTDOWN の optional control、roles、設定変更後の検証を主ガイドへ参照 |
| Log Rotation | SIGHUP は Evidence rotation 用。SIGINT/SIGTERM と区別し、postrotate が実際に動作するか、所有権/ACL/保護ルールと同期を検証。現行 logrotate 設定を自動的に変更しない |
| AI/SMTP | 実際の構成、資格情報保護、queue/永続化、停止・復元の運用を主ガイドへ参照。クラウドモデルの利用可能性は別途確認 |
| カーネル切替 | 実際に選択した kernelrelease・LSM・READY protocol と保護する boot 資産の対応を検証。古い版のパスだけを保護した状態で合格にしない |

導入ガイドと運用ガイドで同一手順を重複して保守しない。前者はインストール・OS 設定、後者は運用時の判断・正規手順・確認結果を担当する。

## 7. 監査と通知の運用上の解釈

- 現行 JSONL の policy_eval と syscall_context、response 等を読み分ける。AUDIT の ACCESS_ALLOWED + DENY/NEEDAPPROVAL は実際の拒否ではない。ENFORCE で queue admission と kernel 側の最終実行結果・ACK を混同しない。
- Slow Path は実要求 action、判定時刻、当時の policy epoch とルール属性を保存する。C5c4 の遅延試験では MPA required roles/threshold も保全。実際の署名を捏造して補完しない。
- Fast Path は ticket epoch + ticket ID の相関を同一ホスト・同一 OS 稼働期間内で使用する。OS 再起動により Epoch が再始動するため、boot journal/ログ区間と関連付ける。相関不能は UNKNOWN 等として扱い、存在しない情報を補完しない。Pathless IPC を対象不明と混同しない。
- RESPONSE_ERROR や MPA_EPOCH_REJECTED は通常ポリシー ALLOW/DENY と別の意味を持つ。AI 自動分析・ポリシードラフト生成の入力処理も区別する。
- DENY は拒否操作の観測であり、攻撃確定ではない。ただし、検証を済ませた ENFORCE 環境では意図しない拒否も含め調査を要する。メール不達は拒否がないことの証明ではない。
- SMTP 受理、Notification queue admission、未送信 snapshot 保存、受信者への実配信は別々の状態である。
- daemon 不在時の kernel journal は重要な独立証跡。停止時に受け付けていない新規操作が Evidence JSONL に記録されるとは限らない。
- SIGINT/SIGTERM の structured alert は journal で検証済み。外部シグナルそれ自体のメール通知は未実証。SIGKILL やホスト停止など通知できない事象もあるため、独立監視を必須の運用条件として検討する。

## 8. 残存制約と文書での扱い

| 項目 | 文書化する状態 |
|---|---|
| ENFORCE 中の policy update | 未対応。既存拒否を維持 |
| RIM（ソケット実体・alias 耐性） | 未完了。パス制御だけで完全耐性を主張しない |
| TEAL-NET / 復旧用ネットワーク隔離 | 将来設計。外部の信頼できる制御で補う |
| Guard の対象外操作、既存 fd、namespace/alias、カーネル侵害 | 防御を一律保証しない。実対象と LSM hook の範囲で評価 |
| root による daemon 強制停止・OS manager 操作 | daemon 不可停止性を保証しない。既存 Guard と外部監視で対応 |
| SIGKILL/OOM/電源断 | C5c6 の正常な後処理を伴う SIGTERM と同じ結果とはみなさない |
| AI 有効状態の本番 provider / SMTP 障害 | C5c5e の限定検証と C5c6 の AI 無効実機結果を区別。実運用構成で検証 |
| Workstation ENFORCE / 自動更新全体 | 実機の対象環境で未検証。Server VM 合格から一般化しない |
| 長期運用・定期処理 | 本番相当の別環境で検証し、時間ではなく業務網羅性により判定 |
| Test 17.10b 特定 sshd_config WRITE | 当該対象に対する正の承認試験の証跡を別途確認。別ファイルの試験で代替しない |

## 9. C5d1 の詳細工程

| 工程 | 対象と成果 | 完了条件 |
|---|---|---|
| C5d1a | 本文書：レビューと改訂方針 | 旧記述、維持項目、計画、未検証事項を合意 |
| C5d1b | §2–8（認可・login・ticket）、§9–10、§13（policy 変更と事前検証）、Build Guide 参照設定 | 管理 control の前提、操作表、別環境での正負検証、導入 readiness を明示 |
| C5d1c | §8.1 と Build Guide の service/starting | 保守制限、正規 STOP/SHUTDOWN、完了判定、起動後の検証を再現可能にする |
| C5d1d | §14–16 | 外部停止、攻撃疑い、daemon 不在、起動不能、trusted recovery、未保証範囲を区別 |
| C5d1e | §11、§13、Appendix A、Build Guide rotation/通知参照 | Audit/response/INFO、通知・AI、独立監視、保存、運用上の判断を記載 |
| C5d1f | 全体の英語・参照・コマンド・矛盾・設定例チェック | 実装と検証証跡への追跡可能性、重複・旧記述排除、残存課題の正確性、Git diff check |

工程を分け、小さな文書差分ごとにレビューとコミットを行う。C5d1a では実装修正を伴わない。C5d1b 以降で実際の不具合を発見した場合は、文書だけで動作を保証せず、独立した実装修正・回帰試験を提案する。

## 10. マニュアル改訂の共通受け入れ基準

- 各操作について実行主体、前提権限、モード、独立承認者の有無、期待状態、失敗時の対応が明示されている。
- 正規管理コマンドの文法・必要署名・role が現行実装と一致する。
- 試験対象は専用リソース・隔離環境を使用し、実稼働の SSH/PAM/boot 資産等を変更する例を安易に置かない。
- 初回起動、daemon 単独復旧、OS 再起動を区別し、Epoch の数値を固定期待値としない。
- Guard verify の digest 一致の意味と限界、C5c6 の実測例と参照値を区別する。
- 拒否を発生させた理由が不明なまま role・ACL・MPA・Guard mask を広げる操作を推奨しない。
- SIGHUP と終了シグナルを区別し、ログローテーションを実環境で確認する。
- 認可のためにネットワーク制限を解除したり、通知のために保守隔離を解除したりしない。
- 検証結果へのリンク、設定例の JSON 妥当性、文書内コマンドの整合性、git diff --check を確認する。
- 実装変更がない場合はコードの再ビルドを完了条件にしない。新しい手順を実証済みと記載する前に、対象環境の必要な実機確認を行う。

## 11. 次工程

C5d1b では既存マニュアルを全面的に置換せず、運用者が最初に必要とする通常運用・管理認可・ポリシー変更・事前検証の節を先に改訂する。現行文書の有用な Test 17 の事例や、既に記載されている正負テスト方針は保持して更新する。設計仕様書と development-backlog.md の状態同期は C5d2 で実施する。
