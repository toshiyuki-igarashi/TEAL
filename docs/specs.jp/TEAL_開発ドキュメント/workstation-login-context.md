# Workstation Login Context — 実装仕様

基準日: 2026-12-05 / Policy schema 1.4、Roles schema 1.0

## 1. 評価仕様

`match_login_context()` を通常ルールの共通評価関数とする。将来のManagement Login Contextでも再利用する方針だが、管理操作側への適用は未実装。

入力は `LoginContextMatcher`、rolesからコンパイルしたUID別CIDR、カーネル由来の実行時TTY、照合済みRegisteredSession、SystemType。RegisteredSessionの `LoginSessionKind::{Terminal, Gui}` は検証済みPAM_SERVICEと接続元の組み合わせから生成する。

```json
"login_context": {
  "require_interactive_tty": true,
  "bind_registered_session": true
}
```

| 条件（上記の両フラグtrue） | Server | Workstation |
|---|---|---|
| 登録済みTerminal・実行時TTYあり | 成立 | 成立 |
| 登録済みTerminal・TTYなし | 不成立 | 不成立 |
| 登録済みGui・TTYあり | 成立 | 成立 |
| 登録済みGui・TTYなし | 不成立 | 成立 |
| 未登録・TTYあり/なし | 不成立 | 不成立 |

表はログインコンテキスト単独の成立条件であり、他のsubject/object/action条件およびSSH制約を別途満たす必要がある。

実行時TTYは `/dev/` を除いた `pts/`、`pts`、`tty` に続く非空のASCII数字列を許容する（例: pts1、/dev/pts/1、tty3）。PAM_TTYやDISPLAY、監査補助情報のenvironment_context.ttyを実行時TTYの代用にしない。ttyS0等は現実装の対象外。SSHのカーネルTTYが `pts1` であることが試験で判明し修正済み。

## 2. フラグの独立性

- require_interactive_ttyのみ: 実行時CUI TTYがあれば登録を必須としない。WorkstationでGUIをTTYの代わりに使う場合は登録必須。
- bind_registered_sessionのみ: 登録を必須とするが、TTYを必須とはしない。
- auth_method / source_ipの明示条件: bindがfalseでも登録済みファクトを必要とする。
- セッションが必要な場合はUID別SSH接続元制約も評価する。未登録セッションの救済はしない。
- ログイン条件を持たない通常ルールには、この条件が自動適用されるわけではない。

## 3. SSH接続元制約

roles.jsonの例（既存の他フィールドは維持する）:

```json
"login_contexts": [
  { "uid": 1000, "allowed_ssh_sources": ["192.0.2.0/24"] }
]
```

SSHの接続元は有効なIPでなければならない。登録済みセッションのUID（loginuid）でCIDRを検索し、設定されていればいずれかのCIDRへの所属を要求する。未設定のUIDでは有効なIPを許容する。個別ルールのsource_ip/auth_method条件も指定されていればAND評価する。ローカルlogin/lightdmにはrolesのSSH CIDR制約を適用しない。個別ルールがIPを要求するならIPなしのローカルログインは不成立となる。

## 4. Slow PathとFast Path

| 項目 | Slow Path | Fast Path |
|---|---|---|
| ログイン登録、実行時TTY、system_type、SSH CIDR | ルール条件に従い評価 | 再評価しない |
| UID、実行元、対象、操作 | ポリシー評価 | チケット条件照合（特殊フラグの例外あり） |
| TTL、max_uses | チケットに設定 | 照合・消費 |
| Epoch | ポリシースナップショット | 現在値と照合 |

通常のキャッシュ発行ではAudit SID/AUIDが有効な場合に登録済みであることを要求する。未登録の有効SID/AUIDはNoCacheとなり、ALLOWルールであっても通常チケットを追加しない。両ID未設定のUnbound経路、SILENT_IO/NAMELESS_IPC、NotManaged等の例外を一律の登録必須と混同しない。

一度発行された通常チケットはPAMセッション・TTYに束縛されない。同じUID・実行元・対象・操作等の条件を満たす別セッションでも利用可能。これは性能上の明示的な仕様であり、すべてのアクセスにログイン条件を強制する機能ではない。高リスク操作に毎回の評価を求める場合、確実にキャッシュを抑止する仕様の整理が必要（pre_approvalの現状に注意）。

max_usesはFast Path利用回数であり初回Slow Pathの許可を含まない。TTL判定とGC回収ログは独立。現実装のTTL比較は秒単位の実時間と `now > expires_at` に基づくため、厳密な単調時計ベースの期限保証とは異なる。Epoch変更ではREADY再同期とチケット消去を伴う。

## 5. FLUSH — 標準管理機能

採用方針: adminの要求とsecurity_officer 1名のMPA承認。標準management.jsonのcontrolsへ次を追加する。

```json
"flush": {
  "description": "Invalidate cached tickets and pending approvals",
  "initiator_roles": ["admin"],
  "mpa": {"enabled": true, "threshold": 1,
          "approver_roles": ["security_officer"], "timeout_minutes": 30}
}
```

`teal-cli flush` → `teal-cli list` → `teal-cli approve flush <audit_id>`。Guard REUSEで内容を維持し、Epochを+1、カーネルとtealdのチケット・承認待ち等を消去、DAEMON_READYを再同期する。ENFORCEモードとPAM登録は維持。is_flushedはtrueとなり、STARTでfalseに戻る。STOP/POLICY_UPDATEではtrueが残る実測あり。

FLUSHはネットワーク遮断、PAMセッション失効、既存FD/接続の強制終了ではない。正当なログインから新チケット発行可能。要求自体は現状署名なしの管理経路であり、MPA承認の署名とは区別する。署名・管理Login Context・監査説明の改善は別工程。ENFORCE中のGuard置換を伴うPOLICY_UPDATEはdecision barrier未完成のため拒否する。

## 6. 実装箇所と適用範囲

- `teal_policy_engine/src/v14/{ir,matchers,eval}.rs`、`teald/src/{pam_server,types}.rs`
- `admin.rs` / `netlink.rs` / `teal_lsm.c` のFLUSH・Epoch既存実装を検証し標準採用を決定。今回のLogin Context変更にカーネル本体改変は不要。
- 旧仕様書2.2 §10の記述とは差があるため本補足を現行実装の記録とする。時間制約・猶予期間の既存仕様全体を本書で保証するものではない。

## 追記（2026-12-06）：need_approvalと事前承認

現行の `process_need_approval()` は承認済みdraftがなければ `NeedApproval` を返し、`reply_to_kernel()` が拒否する。アクセスを契機に承認待ちを自動生成しない。管理者が明示的に `teal-cli ticket` で要求し、MPA承認後に対象操作を行う。Test 17.10aで事前承認なしのWRITE拒否を確認した。承認後の許可（17.10b）は未試験であり、次期回帰試験へ持ち越す。詳細は [SSHサービス回帰試験報告](sshd-service-regression-test.md)。
