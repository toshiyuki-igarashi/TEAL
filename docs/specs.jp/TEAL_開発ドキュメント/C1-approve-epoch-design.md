# TEAL C1 — APPROVEのEpoch整合性保証 詳細設計（Draft 0.2）

- 日付: 2026-12-13
- ブランチ: `fix/mode-transition-ticket-lifecycle`
- 基準コミット: `790e56d`（提示されたGit記録による）
- 参照: `C1-approve-epoch-design.md` (Draft 0.1)、`mode-transition-ticket-lifecycle-spec-v0.3.md`、`epoch-transition-operations.md`
- 調査対象: `teal-mode-transition-full-source.tar.gz`（SHA256 `7658b45c0177c4b5b8eb1bf8c988746d8efdad1d2f5a836b59e9f99a4f993c39`）
- 状態: 基本方針は合意済み。詳細実装案。コード変更・ビルド・実機検証は未実施。

## 1. 目的と責任分担

REQはLSMが捕捉した操作の事実情報であり、認可そのものではない。REQ発生時のEpochを認可条件にしない。評価に使用したsnapshotのEpochを認可判断に付与し、その値を途中で変更しない。最終的な有効性判断はカーネルの現在Epochを基準とする。

| 主体 | 責任 |
|---|---|
| teald | ポリシー評価、評価時Epochの保持、APPROVEとEpochの送信、既存のMPA・PAM認証 |
| Kernel | 正規送信元、未決REQ、READY、非ゼロの現在Epochとの一致の確認、認可確定 |
| 運用者・アプリケーション | 計画的な切替の時期、拒否された業務処理の再実行・復旧判断 |

Epoch不一致のAPPROVEは未決REQを明示的にDENY（`-EACCES`）とする。自動再評価・自動再実行なし。既に確定した認可は遡及して変更しない。REQ・監査情報はEpochによる認可失効の対象ではない。Self-BakingはTicketの派生機能である。

### 1.1 Draft 0.1からの変更

- tealdの返信直前・送信ワーカーでの追加APPROVE Epoch照合は要求しない。現在のカーネルEpochを問い合わせない。
- APPROVE単位の同期ACK、oneshot応答待ち、ACK成功を待ってからのTicket送信はC1の必須要件から除外する。現行の非同期送信を維持する。
- 既存の管理操作のACK、MPA承認時の再検証、TICKET_ADD gate・epoch checkは削除しない。
- 監査結果はカーネルが確定した事実とtealdの評価・キュー投入を区別する。同期ACKなしでも拒否を記録できる設計とする。
- START/STOPのEpoch更新はC3、旧承認のJIT HydrationはC2、監査相関情報の保持はC4。C1では既存FLUSHを使用する。ENFORCE中POLICY_UPDATEの禁止は維持する。

## 2. 現行ソースの変更対象

以下の位置は基準アーカイブに対する参考行番号。

| ファイル | 現行位置・関数 | 変更 |
|---|---|---|
| `src/teald/src/netlink.rs` | 447, 512, 1421, 1808 `Approve`, `send_approve`, `build_approve` | u32の評価Epochを伝播し既存属性に格納 |
| `src/teald/src/worker/decision.rs` | 118付近、510–600 `reply_to_kernel` | 9箇所の肯定応答へ `PolicyResult.current_epoch` を渡す |
| `src/teald/src/worker/admin.rs` | 2046–2065、2073以降 `queue_final_entry_approval`, `finalize_entry_approval` | `entry.policy_epoch` を予約permitへ渡す |
| `kernel/security/teal/teal_lsm.c` | 438, 1290–1309, 2549–2586 | 既存認証、APPROVE受理、決定確定の変更 |
| 同上 | 2408–2417、2437、2525、2857–2888 | Epoch/READY公開の排他規約を確認・必要最小限修正 |
| `src/teald/src/worker/audit.rs` | 276–285、442–459 | AUDIT NotManagedの評価Epoch再取得を廃止 |
| 関連テスト | decision.rs:884、admin.rs:3956–4008等 | enumの新形式・評価Epoch伝播の検証 |

## 3. Wire形式とteald実装

| コマンド | 属性 |
|---|---|
| APPROVE | `TEAL_ATTR_TRANS_ID` (u64) + `TEAL_ATTR_EPOCH` (u32, 既存属性番号26、必須) |
| DENY | 現行のTRANS_IDのみ |
| REQ | 変更なし |
| TICKET_ADD | 現行形式・検証を維持 |

既存 `NLA_U32` policyを使用。受信時に欠損・0を拒否する。長さ不正等はGeneric Netlink policyの拒否を含め、肯定されないことを保証する。IDを特定できない不正packetから任意のREQを拒否しない。

### 3.1 送信形式

実装の最小差分を意図した概念例（実コードへの適用はC1a/b）。

```rust
NetlinkSendRequest::Approve(u64, u32)

pub async fn send_approve(&self, trans_id: u64, decision_epoch: u32) -> Result<()> {
    self.tx.send(NetlinkSendRequest::Approve(trans_id, decision_epoch))
        .await.map_err(|_| anyhow::anyhow!("Failed to queue APPROVE"))
}
```

`netlink_send_worker_loop` で `Approve(id, epoch)` を `build_approve(family_id, id, epoch)` へ渡す。`build_approve` で既存 `TealAttr::Epoch` に `decision_epoch.to_ne_bytes()` を格納。現行のNLM_F_REQUESTとキュー送信を維持する。APPROVEの同期ACK待機は新設しない。送信成功はキュー投入成功のみであり、カーネル受理成功を意味しない。

### 3.2 評価Epochの伝播

通常Slow Path（NotManaged, Allow, Approved, AuditOnlyの全肯定経路）は `policy_result.current_epoch` を渡す。可読性のためmatch前に `let decision_epoch = policy_result.current_epoch;` としてもよい。`policy_snapshot().epoch` の再取得で代替しない。

個別MPA承認経路は `entry.policy_epoch` を `queue_final_entry_approval` に追加し、`permit.send(Approve(id, decision_epoch))` に渡す。容量予約→AppState lock→最終認証再検証→permit送信のB05.4の順序を維持する。既存MPA管理操作の検証を省略しない。承認済みDraftのJITで古い承認を新Epochに変換しないための検証はC2で完了させる。

### 3.3 旧版との組合せ

新kernelは旧tealdのEpoch欠損APPROVEを許可しない。一方、旧kernelが新tealdの追加属性を無視する可能性がある。旧版混在をサポートしない。REGISTERで既存version交渉に準じたAPPROVE Epoch対応能力を検証する案を維持する（名称・属性番号は実装時に確定）。試験段階から新旧を対で配備し、未対応の組合せで通常稼働/READYへ進めないことをリリース条件とする。これは起動時の互換性確認であり、REQごとの通信追加ではない。

## 4. Kernel側の認可確定

`teal_nl_recv_approve()` からTRANS_IDとEpoch（欠損時は無効として扱う）を取得。`handle_approve_deny()` に渡して既存の待機REQ検索を利用する。送信元認証は必須。

| 状態（正規送信元） | 未決REQの結果 | handlerの戻り値案 |
|---|---|---|
| 非ゼロEpoch一致・READY | APPROVE | 0 |
| Epoch不一致 | -EACCES | -ESTALE |
| Epoch欠損・0 | -EACCES（ID特定可能な場合） | -EINVAL |
| READYなし | -EACCES | -EAGAIN |
| ID不存在・既決 | 変更なし | -ENOENT |
| 送信元認証失敗 | 変更なし | -EPERM等 |

DENYにはEpoch照合を課さない。正規送信元と未決IDは必要。handlerのerrnoは診断にも用いるがtealdが各応答を同期的に受け取ることを前提としない。Epoch不一致は単なるpacket破棄ではなく、未決REQのdecisionを`-EACCES`で確定してwakeする。タイムアウトのGuard fallbackへ委ねない。

### 4.1 最小限の排他制御

比較と決定書込みを同一の直列化領域に入れる。現在の `teal_daemon_state_lock`（Epoch/READY/owner公開）→ `teal_ctl_lock`（待機リストとdecision）を候補とする。既存の `teal_nl_check_authorized()` は内部でstate lockを取得するため、lock-heldヘルパーと通常wrapperに分け、再帰取得を避ける。ownerの有効性を確定時に確認する。

```c
/* 概念コード：既存の送信元認証・未決ID探索を省略して表記 */
spin_lock_irqsave(&teal_daemon_state_lock, irqflags);
/* lock-held sender authentication */
spin_lock(&teal_ctl_lock);
/* find pending req */
/* 以下は対象REQが存在し未決である場合のみ */
if (approve) {
    kernel_epoch = (u32)atomic_read(&teal_current_epoch);
    if (!has_epoch || !decision_epoch) {
        new_dec = -EACCES;
        rc = -EINVAL;
    } else if (decision_epoch != kernel_epoch) {
        new_dec = -EACCES;
        rc = -ESTALE;
    } else if (!atomic_read(&teal_daemon_ready)) {
        new_dec = -EACCES;
        rc = -EAGAIN;
    } else {
        new_dec = TEAL_DECISION_APPROVE;
        rc = 0;
    }
} else {
    new_dec = -EACCES;
    rc = 0;
}
WRITE_ONCE(req->decision, new_dec);
/* record scalar diagnostic values while req is still valid */
spin_unlock(&teal_ctl_lock);
spin_unlock_irqrestore(&teal_daemon_state_lock, irqflags);
/* wake and report outside locks; never dereference req after release */
```

上記は実装パッチではない。実際には認証失敗や未決REQなしの分岐を含め、lock releaseとwakeを正しく制御する。全Epoch書込みを確認する。POLICY_UPDATEと切断notifierは既にstate lock内で更新するが、RX REGISTERのEpoch=0/READY=0は現状lock外にあるので同じ規約に揃える。初期化時の書込みは並行実行の有無を確認。sleep・Netlink送信・メモリ確保/解放はspinlock外。既存mutex順序との逆順を作らない。

### 4.2 待機REQと既存FLUSH

C1の認可確定の線形化点は `req->decision` への書込みである。切替前に確定した認可は取り消さない。既存FLUSHは待機REQを拒否・wakeする。Epochを理由に古いREQそのものを識別する必要はない。

現行待機処理には、READY確認とenqueue、timeout/signal/send failureと応答受理の競合もある。明示的なDENYをGuard fallbackが上書きしてALLOWしないこと、確定済みREQに後着APPROVEが成功しないことをC1の検証に含める。必要なterminal-state修正はカーネル内に限定し、REQ wireの世代属性やtealdの待機同期は新設しない。READY閉鎖中の一般的なGuard fallbackの変更、遷移の原子化、全Fast Path競合の解消はC3/B03で別途扱う。C1だけで全遷移の安全性を保証したとは主張しない。

## 5. TicketとSelf-Baking

評価結果から作るAPPROVEとTicketには同じ評価Epochを保持させる。カーネルの `handle_ticket_add()` は既存の `teal_ticket_update_mutex` の下でREADY・非ゼロEpoch・現在Epochとの一致を確認する。旧EpochのAPPROVEがEpoch不一致でDENYとなっても、対応する旧EpochのTICKET_ADDは登録時に拒否される（Epochは巻き戻さないことが前提）。送信側の既存gateも維持する。Ticketの利用時、Self-Bakingの参照・継承時の既存Epoch照合も維持する。

例外・範囲: 同一EpochでもREQ timeout/既終了、READYの一時解除、通信失敗等でAPPROVEが受理されず、後にTicketが登録される可能性は残る。C1ではキャッシュ生成を個々のsyscall成功と同一視しない。これはEpochの不整合とは別のキャッシュ発行仕様・監査整合の論点であり、必要ならC2/B04で扱う。APPROVE成功を条件とするTicket発行を新たな必須仕様にはしない。旧承認の再ラベル防止、同一評価Epoch保持を優先する。Self-BakingのTTL等の寿命設計を変更しない。

### 5.1 AUDIT NotManagedの修正

`build_audit_not_managed_result(req, epoch)` から呼ぶ `create_not_managed_ticket(req)` が現在snapshotを再取得している。`create_not_managed_ticket(req, epoch)` に変更し、payload.epochに渡された評価Epochを使用する。既に実行済みのAUDITイベントにAPPROVE/DENYを返信しない。他のTicket生成箇所も、評価と別のsnapshotでepochだけを付け直さないことを確認する。MPA承認済みDraftの照合はC2。

## 6. 監査と運用

ポリシー評価のAllowと、カーネルで認可が確定した結果を混同しない。tealdのキュー投入を「カーネルALLOW確定」と記録しない。同期ACKを導入しないため、カーネルで確定したEpoch不一致の拒否はカーネル起源の証跡にする。

C1aの最低限: 認可確定箇所で採取したtrans_id、decision_epoch、kernel_epoch、reason=EPOCH_MISMATCH、verdict=DENYを、既存GUARD_FAILUREに準じたレート制限付き運用診断としてlock外で出力し、全不一致件数をカウンタで保持する。成功時の追加printは禁止。レート制限付きログだけでは全件監査にならない。

C1c: 個別の拒否証跡を監査ログへ非同期に渡す方式を設計・実装する。既存 `TEAL_CMD_INFO` はTicketのCONSUMED/EXPIRED専用なので、同じpayloadを誤解させない。独立した認可結果通知、または明示的に識別できるイベント型を候補とする。イベントは確定時の値を保持し、後から現在Epochを問い合わせて補わない。受信経路・キュー上限・dropの計数/明示、Transaction IDの相関、再登録境界を確認する。送信失敗が認可確定を覆さないこと。既に終了したREQはEPOCH_MISMATCHによる確定DENYとして記録しない。ログ形式、イベント番号、永続化方式はC1c設計で決定する。未確認の認可は未確認として扱う。

例（名称案）: `transaction_id`, `decision_epoch`, `kernel_epoch`, `reason`, `authorization_outcome`, 時刻、主体・対象・操作（実際に得られた情報のみ）。`process_resolved_event()` の現行Epoch不一致時ERRによる証跡欠落をレビューし、評価時の情報を使う。既存ログ/通知の後方互換を確認。予定された切替に伴う拒否は通常のポリシーDENYと区別するが、予期せぬ不一致を隠さない。ログの成功保証は永続化/配送の試験に基づく。運用方針は `epoch-transition-operations.md` を維持する。

## 7. 開発工程と試験

| 工程 | 内容 |
|---|---|
| C1a | カーネル受理時のEpoch照合・認可確定・排他制御・拒否診断 |
| C1b | teald wire送信・全経路の評価Epoch伝播・既存非同期送信維持・対応版確認 |
| C1c | AUDIT NotManagedの再ラベル修正・非同期拒否監査・評価結果と実認可の区別 |
| C1d | 単体・競合・回帰・QEMU・Slow Path性能試験 |

C1a/bを対で組み込むまで通常稼働させない。既存B05.4試験ポリシーの無害なファイルを使用し、管理者承認・コンソール復旧経路を維持する。

| ID | 試験 | 期待結果 |
|---|---|---|
| C1-T01 | 同一非ゼロEpoch、READY、未決REQ | ALLOW |
| C1-T02 | tealdが保持する旧評価結果を変更せず送信 | Kernelで明示DENY、tealdの追加同期なし |
| C1-T03 | Kernel側だけ先に更新 | 未決ならDENY、既決なら変更なし |
| C1-T04 | Epoch欠損・0・不正属性 | 肯定なし、特定できる未決REQは明示DENY |
| C1-T05 | Epoch更新とAPPROVEの両順序 | 更新後に旧認可を確定しない |
| C1-T06 | 切断・再登録・READY解除・待機登録 | 不正送信元の副作用なし、拒否の上書きなし |
| C1-T07 | timeout/signal/send failureと応答競合 | 未決/既決の区別、後着肯定なし、明示拒否優先 |
| C1-T08 | 全通常肯定分岐・個別MPA・NoCache | 評価Epoch伝播、B05.4の認証を維持 |
| C1-T09 | 旧APPROVE後の旧TICKET_ADD | 旧Ticketは登録・利用不可、Epoch再ラベルなし |
| C1-T10 | AUDIT NotManaged評価中のFLUSH | payload.epochは評価epochのまま |
| C1-T11 | Epoch不一致時の拒否証跡、遅延・欠落 | 実結果と評価の区別、正しい両Epoch、drop明示 |
| C1-T12 | 新旧バイナリ混在 | 未対応版で通常稼働しない |
| C1-T13 | 既存FLUSH・Guard READY・PAM | 従来の管理操作・ログイン管理を維持 |
| C1-T14 | 高負荷・受信キュー飽和 | APPROVEの同期ACK待機追加なし、ログstormなし、障害時の回復 |
| C1-T15 | 性能測定 | Slow Path p50/p95/p99・処理件数/秒をbaseline比較、Fast Pathに追加通信なし |

競合試験はテスト専用同期点で行い、production debug printや任意sleepに依存しない。lockdep等でロック順序を確認し、B05.4を含むworkspace回帰試験と該当ignored試験を再実施。性能閾値はbaseline取得後に確定する。

## 8. 残存事項・設計判断

この改訂はC1の責任分担を簡略化するものであり、既存Guard障害時方針、C2のMPA世代管理、C3のモード切替、C4の監査相関情報保持を完成させるものではない。同一Epoch内でのAPPROVE不成立とTicket発行の関係は別途仕様化する。非同期拒否監査の具体的なwire方式、REGISTER対応版交渉、terminal-state競合の修正範囲は実装時に確認する。カーネルの排他と監査の必要性は簡略化しても維持する。実装・ビルド・試験・Git操作は未実施。
