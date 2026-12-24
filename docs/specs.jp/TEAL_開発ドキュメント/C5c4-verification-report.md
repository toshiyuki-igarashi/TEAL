# TEAL C5c4 実装・検証報告書

- 作成日: 2026-12-24 (JST)
- 対象: Slow Path の Resolved 監査処理の Epoch 独立性、実操作・判定時刻・応答結果・通知および MPA 承認要件
- Branch: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `d9d03c4`（C5c3完了時点）
- 検証フック: `d953e35`
- 最終実装コミット: `b6798ae`
- 判定: **対象とした決定的遅延実機試験、MPA監査情報修正後の再試験および通常版の回帰試験は合格。**
- 根拠: 開発時のソース差分、ユーザー提供のVM実行・ビルド・テスト・Gitログ。報告書作成時にVM上で新たに試験を実行したものではない。
- 以下の実機時刻はUTC。Epoch、Transaction ID、Ticket IDは同一OS稼働期間内で扱う。

## 1. 目的と対象範囲

C5c1〜C5c3で整備されたSlow Pathの監査情報を、実際のモード切替・ポリシー更新をまたいで処理した場合でも、判定時点の情報として保存できることを実機で検証する。

| 工程 | 開発内容 | C5c4時点の状態 |
|---|---|---|
| C5c1 | Slow Path監査情報のEpoch独立性 | 実装・対象試験完了 |
| C5c2 | 実操作種別・判定時刻の正確な保存 | 実装・対象試験完了 |
| C5c3 | 応答処理結果・監査結果・通知の整合性 | 実装・対象試験完了 |
| C5c4 | 遅延Resolvedイベントの決定的実機検証 | 合格 |
| C5c5 | tealdの正常終了時の処理順序改善 | 次工程 |
| C5c6 | 終了処理・監査証跡の総合回帰検証 | 未着手 |

本報告は特定の試験シナリオの結果であり、すべての競合条件、障害時の永続化、通知の最終配信、TEAL全体の安全性を証明するものではない。

## 2. 設計上の保証

### 2.1 認可処理と監査処理の分離

- 現在の認可処理は該当する現行ポリシーとEpochの制約に従う。
- Resolvedイベントには判定時のEpoch、評価ルールの監査属性、実際の操作、判定完了時刻、応答処理結果を保持する。
- 遅延したResolvedを監査処理する際、Rule IDだけをもとに現行ポリシーを再検索しない。
- ポリシー更新が以前の認可判定、監査情報、通知の意味を変えてはならない。
- 旧Epochの監査証跡を保存することと、旧Epochの認可・Ticketを再有効化することは別である。

### 2.2 応答結果と証跡

C5c3の応答状態を保持する。例えば `policy_decision: need_approval` は評価ルールがMPAを必要とすることを示し、`primary: deny_queued` はDENY応答がキューに登録されたことを示す。キュー登録はカーネルの受理・実操作の最終結果と同義ではない。

通常のDENY通知は元のENFORCE判定、一次DENY応答のキュー登録、監査キュー登録などの条件に従う。監査キュー登録はファイルへの永続化完了と同義ではない。通知のSMTP受理は宛先への最終配信を保証しない。

### 2.3 MPA承認要件と承認証跡

MPA要求人数・承認ロールはポリシーの要求であり、実際に承認が成立したという証明ではない。これらを分離して記録し、未承認イベントについて承認者情報や署名を生成しない。既存の承認済みGrant参照と発行証跡は別途保持する。

## 3. 実装履歴

| Commit | 内容 |
|---|---|
| `b3f5bbb` | 判定ルールから監査属性を取得し、Resolvedの元Epochとともに保持 |
| `98f186b` | 実リクエストの操作種別・判定完了時刻を保存 |
| `d9d03c4` | 元のポリシー判定、応答キュー登録、フォールバック、MPA Epoch拒否、通知の条件を区別 |
| `d953e35` | 非デフォルトの決定的遅延Resolved試験フック |
| `b6798ae` | 元のMPA要求人数・ロールをResolved監査情報に保存 |

試験フックと本番コードの修正は別コミット。最後の修正は `src/teald/src/types.rs` と `src/teald/src/evidence/mod.rs` の2ファイル、157行追加。git diff --checkで問題なし。2026-12-24に両コミットをremoteへpush済み。

### 3.1 テストフックの設計

- 非デフォルトCargo feature: `c5c4-test-hold`。
- 実行時の有効化: `TEAL_C5C4_TEST_HOLD=1`。
- テスト専用実行ファイル: `/usr/local/sbin/teald-c5c4-test`（root:root、0700）。
- 対象はENFORCEの同じEpochで発生したUID 1001、/usr/bin/cat、READ、指定した2つのテストパス・Rule ID・応答状態のイベントに限定。
- AllowとNeedApprovalの各1件のみ保留する。通常の応答・必要なキャッシュのキュー登録後、元の監査処理へ進む前に保留する。
- STOP後、実際のPOLICY_UPDATEによるE+2の完了、READYと更新後ルール属性を確認して解放する。単なるEpochの変化だけでは解放成功としない。
- 保留時間の上限は600秒。タイムアウト・不正条件の場合はテスト成功とせず、元の証跡処理に復帰する。
- フックは認可判定を再実行せず、旧Epochの権限を再付与しない。
- HOLD、RESUME、AUDIT、NOTIFICATIONマーカーにより同一イベントの経過を追跡できる。

通常版にはこの非デフォルトfeatureを指定しない。実機で通常版バイナリから対象マーカーが検出されないことも補助的に確認した。

## 4. 実機環境とテストポリシー

| 項目 | 内容 |
|---|---|
| ホスト | teal-uefi-test (QEMU/KVM) |
| OS | Ubuntu 24.04.5 LTS |
| Kernel | 6.8.12-teal-c5b5c |
| teald | 0.5.0 |
| 操作者 | tealadmin (UID 1001)、admin |
| 承認者 | toshiyuki (UID 1000)、security_officer |
| 監査ログ確認 | sysadmin (UID 1003) |
| 監査ファイル | /var/log/teal/audit.jsonl |

### 4.1 変更内容

対象は既存の `90-test-b054.json` の2ルールのみ。Rule IDを維持したまま認可判定と属性を反転させることで、現在ルールの再参照による過去の監査情報の汚染を検出する。

| Rule ID | 元の内容 | 更新後の内容 |
|---|---|---|
| test-b054-normal | allow、pre_approval有効、TTL 120秒、max_uses 100 | deny、pre_approval無効、TTL設定60秒（無効のため適用されない）、max_uses 1 |
| test-b054-mpa-unverified | need_approval、threshold 1、security_officer、pre_approval有効、TTL 120秒、max_uses 100 | allow、MPA要求削除、pre_approval有効、TTL 60秒、max_uses 1 |

対象パスはそれぞれ /opt/teal-test/b054-normal.txt と /opt/teal-test/b054-mpa-unverified.txt。

### 4.2 ハッシュとGuard

| 項目 | 元の状態 | 更新後 |
|---|---|---|
| 結合ポリシーSHA-256 | e259e2d27ddbe2d892391a0087b4535c1bb983bcf4242fbca6bc6afb914e545b | a9c9f22cf8b1ad564c6aaf09b8c916440c8d54bd5c6c0d9f28e8af75ca02e285 |
| Guard SHA-256 | 2486e72f4ad7104adbdcfff58b6dc11c5bdb5fb43e00e764937a3a9a59218c6c | 26a8a0a4777792f2b464a9bcaae4b2dc934325b5624a06b40e133a027df19508 |
| Guard entries | 50 | 49 |
| Guard bytes | 1811 | 1764 |

Guard検証はカーネルGUARD_STATUSのdigestとtealdがコンパイルしたcanonical Guard SHA-256との一致を確認する機能で、カーネルエントリの直接ダンプではない。

## 5. 初回実機試験

### 5.1 遷移と結果

| Epoch | 動作 |
|---|---|
| 20 | ENFORCEで通常READ許可、MPA未承認READ拒否。2件保留 |
| 21 | MPA承認済みSTOPでAUDIT |
| 22 | MPA承認済みPOLICY_UPDATE完了後、2件の元監査処理を再開 |
| 23 | START後、新ポリシーにより通常READ拒否、MPA不要になったREAD許可 |
| 24 | STOP |
| 25 | 元のポリシーを復元 |

| 項目 | Allow | NeedApproval |
|---|---|---|
| Transaction ID | 102285 | 102286 |
| 判定時刻（2026-12-24 UTC） | 02:40:35.280391223 | 02:40:35.288987470 |
| 元Epoch | 20 | 20 |
| 再開時Epoch | 22 | 22 |
| TTL / max_uses（マーカー） | 120 / 100 | 120 / 100 |
| Ticket | T-000000005 | なし |
| 監査ID | d802f460-eda1-42f0-97fd-dbb80f982369 | ed2d8325-b8c1-47e0-a324-21685bbf150b |
| DENY通知 | 対象外 | 対象、送信登録成功 |

保留から再開まで約142.5秒。元のEpoch、判定時刻、実操作、Rule ID、応答状態を維持し、DENY通知は拒否イベントのみでSMTP受理された。

### 5.2 発見した不具合

初回のNeedApprovalイベントの監査ログはMPA要求人数0、required_roles空を記録していた。しかし判定当時のポリシーはthreshold 1、security_officerであり、未承認であることを要求人数0として表現するのは誤り。

原因は `ResolvedAuditRule` の監査スナップショットにMPA要求人数と承認ロールが含まれていなかったこと。認可動作は期待値と一致していたが、監査証跡として不正確だったため修正後の再検証を必要とした。

## 6. MPA監査情報の追加修正

`b6798ae` で以下を実施。

- ResolvedAuditRuleに `mpa_threshold` と `mpa_required_roles` を追加。
- 評価に使ったルールのthresholdとapprover_rolesを判定時に取得する。
- PendingEntryへの変換時に要求人数とロールを引き継ぐ。
- 未承認時に承認者・署名を作らない。承認済みGrantの参照は既存の応答側approval_ticket_idを維持する。
- 認可範囲、Ticketの発行条件、通常DENY通知の条件を変更しない。

追加したテスト:

- c5c4_mpa_resolved_json_preserves_old_requirements_and_grant_reference
- c5c4_mpa_audit_mode_and_unmatched_requirements

同じIDのルールが変更・削除された場合にも以前の要求属性を元の証跡に保存すること、承認Grant参照がある場合に実証されていない承認者や署名を作らないこと、AUDITおよび非マッチ時の属性処理を確認する。

### 6.1 ユーザー提供の実行結果

| 試験 | passed | failed | ignored |
|---|---:|---:|---:|
| MPA要求情報の対象単体試験 | 2 | 0 | 0 |
| cargo test --locked --workspace | 533 | 0 | 27 |
| うちtealdライブラリ | 370 | 0 | 23 |
| c5c4-test-holdの対象単体試験 | 4 | 0 | 0 |

workspace合計に含まれるtealdの件数は内数。feature別・対象別のテスト件数はworkspace合計に重複加算しない。ignored試験は未実施であり、合格には含めない。

テスト専用releaseビルド成功（2m25.808s）。導入先とのSHA-256一致:

```text
b265e8e5e3d0e7e4f6fa4d1995da204ff2f3fe85967c7ca41970d3ae52c3820b
```

## 7. 修正後の決定的実機再試験

### 7.1 遷移

| Epoch | 処理 | 結果 |
|---|---|---|
| 26 | 修正版テスト専用teald起動 | AUDIT、Guard 50、READY |
| 27 | START、対象2 READ | rc=0 / rc=1、HOLD各1件 |
| 28 | STOPのMPA承認 | AUDIT、元Guard維持 |
| 29 | POLICY_UPDATEのMPA承認 | Guard 49、更新完了後RESUME各1件 |
| 30 | START、新ポリシー認可試験 | rc=1 / rc=0 |
| 31 | STOPのMPA承認 | AUDIT |
| 32 | 元ポリシー復元のMPA承認 | 元Guard 50、READY |

Epoch 29の再開はGUARD_COMMIT ACK (seq=1125)、DAEMON_READY ACK (seq=1128) 後で、マーカーに current_epoch=29、completed_update_epoch=29 が記録された。

### 7.2 元のイベントと監査証跡

| 項目 | Allow | NeedApproval |
|---|---|---|
| Transaction ID | 125757 | 125758 |
| 判定時刻（2026-12-24 UTC） | 05:00:36.595619141 | 05:00:36.621565793 |
| 元Epoch | 27 | 27 |
| 再開時Epoch | 29 | 29 |
| 実操作 | READ | READ |
| Rule ID | test-b054-normal | test-b054-mpa-unverified |
| policy_decision | allow | need_approval |
| primary | approve_queued | deny_queued |
| cache | queued | not_requested |
| mpa_epoch_rejected | false | false |
| TTL / max_uses（マーカー） | 120 / 100 | 120 / 100 |
| Ticket | T-000000002 | なし |
| audit_enqueued | true | true |
| notify_eligible | false | true |
| 監査ID | 76c6495b-6b47-4a4c-9136-130b815bec97 | fbfcd15d-7aa6-4425-bfa5-d93eae3e3cde |

保留時間は約480.9秒（600秒未満）。元の判定時刻はJSONLでもナノ秒精度まで一致した。max_usesの確認根拠はHOLD/AUDITマーカー、AllowのTTL 120はJSONLのissued_ticketにも保存されていた。

NeedApprovalに関するJSONL抜粋:

```json
{
  "type": "ACCESS_DENIED",
  "epoch": 27,
  "transaction_id": 125758,
  "ts": "2026-12-24T05:00:36.621565793Z",
  "policy_eval": {
    "rule_id": "test-b054-mpa-unverified",
    "matched_file": "unknown",
    "mpa_level_required": 1,
    "decision": "deny",
    "response": {
      "policy_decision": "need_approval",
      "primary": "deny_queued",
      "mpa_epoch_rejected": false,
      "cache": "not_requested"
    }
  },
  "mpa_proof": {
    "threshold": 1,
    "required_roles": ["security_officer"],
    "approvals": {},
    "aggregated_signature": null
  }
}
```

Allowイベントではmpa_level_required=0、threshold=0、required_roles=[]、approvals={}、aggregated_signature=null。両イベントとも元の実パスとREADが保存された。

拒否イベントの通知ログは audit_id=fbfcd15d-7aa6-4425-bfa5-d93eae3e3cde、submitted=true。SMTP受理IDはDENY-fbfcd15d-7aa6-4425-bfa5-d93eae3e3cdeで監査IDと一致。Allowは通知対象外。

### 7.3 更新後の認可

Epoch 30、2026-12-24 05:13:51 UTCの実測:

| 操作 | rc | ログ |
|---|---:|---|
| 通常READ | 1 | ACCESS_DENIED / DENY、test-b054-normal |
| MPA要求を削除したREAD | 0 | ACCESS_ALLOWED / ALLOW、test-b054-mpa-unverified、T-000000015 |

新しい認可処理は新ポリシーに従い、旧監査証跡は元ポリシーを保持した。これは本試験の主要合格条件。

## 8. 原状復元と通常版の回帰

### 8.1 ポリシー復元

バックアップ `C5c4-b054-original-20261224-023309.json` とステージングファイルのSHA-256:

```text
9648e8bf4e3c93cdf496e26321b2aca22ab89082e877cd19d3b5b348bb0a4bc6
```

Epoch 32で元の結合ポリシーハッシュ（e259e2d2…）・Guard SHA-256（2486e72f…）・entries 50・1811 bytesを復元。verified=true、AUDIT、未処理要求なし。

### 8.2 通常版導入

```bash
cargo build --locked --release -p teald
```

ビルド成功（2m5.577s）。テスト専用tealdを終了し、通常版の旧バイナリをバックアップして新バイナリを /usr/local/sbin/teald に導入した。

| 項目 | SHA-256 |
|---|---|
| 旧通常版バックアップ | bbce68bfed24323d7492fe4102f37e4dd224da5db0a9be0549a351bef7aaee0c |
| 新通常版ビルド・導入先一致 | 2fc077d4516736c205fe1dda423fb002edeb38a8445edebc3c8d0ca9f0c82189 |

通常版にC5C4_TEST_(HOLD/RESUME/AUDIT/NOTIFICATION)マーカーが検出されないことをstringsで確認（補助確認）。非デフォルトfeatureなし・環境変数指定なしで起動し、Epoch 33で初期Guard同期、DAEMON_READY、DRAINからAUDITへの移行、PAM再ログインおよび管理者・承認者の再登録を確認した。カーネル再ビルド・OS再起動は実施していない。

### 8.3 通常版最終回帰試験

Epoch 34、2026-12-24 UTC:

| 時刻 | 結果 | 証跡 |
|---|---|---|
| 05:34:19.473822436 | 通常READ rc=0 | ACCESS_ALLOWED、T-000000003 |
| 05:34:21.527222264 | 通常READ rc=0 | TICKET_CONSUMED / FAST PATH、T-000000003 |
| 05:34:32.839658865 | MPA未承認READ rc=1 | ACCESS_DENIED、test-b054-mpa-unverified |

DENY通知のSMTP受理ログあり（DENY-f226e131-01a4-4eee-99d8-6298f69ece73）。この回帰試験のlogview出力に監査IDは表示されていないため、通知IDとの厳密な照合は行っていない（遅延再試験では照合済み）。

STOPのMPA承認後、Epoch 35のAUDITに復帰。Guard 50 entries、1811 bytes、verified=true、daemon_ready=true、Netlink drops=0、decision/audit/pendingの各キュー0、未処理要求なし。通常版tealdは稼働中。

## 9. 最終判定

| 項目 | 判定 |
|---|---|
| 決定的遅延フック対象選択・解放 | PASS |
| 元のEpoch・実操作・判定時刻の保存 | PASS |
| 元のRule ID・TTL・max_usesの保持 | PASS（max_usesはマーカーで確認） |
| 修正後のMPA承認要件・未承認証跡 | PASS |
| Allow/Denyの応答状態と監査・通知 | PASS（対象シナリオ） |
| 更新後の新規認可動作 | PASS |
| Guard digest一致 | PASS |
| 元ポリシー・通常バイナリへの復元 | PASS |
| 通常Slow Path・Fast Path・MPA拒否の回帰 | PASS |
| workspace試験 | 533 passed、0 failed、27 ignored |
| 正常終了時の全キュー排出・永続化保証 | 未検証（C5c5/C5c6） |

## 10. 残存事項と次工程

- ポリシー更新時の `Audit TICKET_ADD not queued: TICKET_ADD suspended during epoch transition` は意図した登録抑止と整合する。初回と再試験で多数発生したため、集約カウンタ等によるログ量改善を将来検討する。再試験の更新時130件、復元時2件。これは認可エラー件数やNetlink drop件数と同義ではない。
- 再試験の更新中、systemdの別リクエストに `AUDIT_REQ_EPOCH_SKIPPED`（request_epoch=Some(0)、current_epoch=28）が1件記録された。対象2イベントではなく、原因の詳細は未確認。
- テストポリシーでpre_approval無効かつttl_sec指定に伴う警告は意図した設定に対応する。通常ポリシーは復元済み。
- `matched_file: "unknown"` は既存の表示で、本試験はRule ID・具体パスと元の監査属性の保存を対象とした。
- 判定時のスナップショットに含まれない情報を遅延後にプロセスから補完する場合の正確性、PID消滅・再利用時の境界は本試験で網羅していない。
- 現在のテストではキュー登録成功・実際のJSONL記録・SMTP受理を個別に確認したが、すべての障害時の書き込み保証や最終配信を検証したものではない。
- ignored試験および他の操作種別・並行性・障害シナリオの網羅的回帰は別途実施する。
- C5c5では正常終了時の新規受付停止、処理中の判定・監査の完了、通知処理・保存やワーカー終了の順序をソースに即して見直す。C5c6で終了処理と監査証跡の総合回帰を実施する。

C5c4は上記の試験範囲で合格。次工程C5c5へ進む。
