# C6a2 — 管理UNIXソケットの実体同一性管理設計

- 策定日：2026-12-30
- 基準コミット：007c807（fix/mode-transition-ticket-lifecycle）
- 前工程：C6a1-rim-analysis-report.md
- 対象：B02のうちAdmin・PAM・Notificationの名前付きAF_UNIX Stream CONNECT
- 状態：設計案。C6a3でソース上の成立条件を確認後に実装する。No.7は未修正。

## 1. 目的

正規パスによらない接続要求であっても、実際の接続相手が管理ソケットであれば、管理ソケット固有の認可境界を越えられないようにする。既存のポリシー、ログインコンテキスト、MPA、PAM通知元検証、Fast Pathは維持する。

C6a1では18件中9件を拒否し、残り9件は意図せず接続に成功した。成功9件の監査記録はALLOW、ルールIDなし、チケットなしであり、現行のNotManaged処理と整合する。CONNECT成功はアプリケーション層の認証突破を意味しない。

## 2. 対象と非対象

| 固定エンドポイント種別 | 正規bind名 | 正常な利用者 |
|---|---|---|
| ADMIN | /run/teal/teald.sock | ポリシーで許可されるteal-cli等 |
| PAM | /run/teal/teal_pam.sock | ポリシーで許可されるPAM通知元 |
| NOTIFY | /run/teal/teal-notify.sock | 現行の正規teald所有者経路等 |

対象は固定名でbindされた正規サービスの新規Stream接続。systemd socket activationを含む。運用契約として3つの固定正規名を維持する。PAMやAdminの実行元をKernelに固定列挙するのではなく、現行ポリシーで評価する。

C6aでは以下を追加しない。

- 全ファイル・全ソケットの汎用実体ID登録DB、全パスの定期走査
- 一般AF_UNIXやTCP/IP CONNECTの新規認可ルール
- 既存FDの取得・移譲、プロセス注入、bind主体の完全な真正性保証
- 任意の別名でbindしたサービスや任意の管理パスへの設定変更のサポート
- Linux coreの修正（既存LSMフックで成立することを実装前条件とする）

正規サービスのbind設定・配置の保護は既存Kernel Guard、TEALポリシー、OSの起動信頼基盤を前提とする。ソケットのbind名はサービスプロセスの真正性を証明するものではない。任意の名前空間でのサービス移設、管理パスの親ディレクトリ置換、偽listenerの生成防止は別の保護課題である。B02全体の完了を主張しない。

## 3. 現行ソースから分かった制約

1. teal_socket_connectはVFSによるpeer解決前に呼ばれ、入力sun_pathをSlow Pathに送る。名前付きUNIX用のCONNECTチケットは発行・利用しない。
2. tealdのPolicyDecision::NotManagedとPolicyDecision::Allowは、ともにsend_approve(id, epoch)を使う場合がある。
3. Kernelのteal_wait_for_approvalは、正規のAPPROVE、AUDITの非同期成功、Guard fallbackの許可を最終的にrc=0で返し得る。rc=0のみでは管理ソケット固有の明示的な認可を証明できない。
4. Linux 6.8.12のunix_stream_connectは接続先otherが確定した後、skとotherのspinlockを保持して実行される。同期Netlink、sleep、GFP_KERNEL割当、新しいVFS名前解決は禁止する。
5. tealdはAdmin/PAMをbindしてからDAEMON_READYを発行する。Notification listenerはsystemdが先に作成する場合がある。
6. graceful shutdownではNetlink解放がEvidence/AI/Notification完了より前にある。Netlink所有者の消滅とNotification送信可能性を区別する。

## 4. 実体管理方式の比較と選択

| 方式 | 評価 |
|---|---|
| 入力パスの字句正規化だけ | 実体を確定できないため不採用 |
| tealdによるrealpath/stat結果だけで許可 | 同じconnectのpeerであることを保証できないため不採用 |
| 全ソケットのdev/ino登録DB | 置換、参照寿命、名前空間、更新通知の管理が重く、今回の範囲には過剰 |
| 遅延フックで再度tealdに同期問い合わせ | spinlock保持中なので不採用 |
| 実際のlistenerのbind属性で保護対象を識別し、個別CONNECTにおいて早期認可とpeerの実体を照合 | 固定3種の範囲に限り採用する設計案 |

この方式は永続的なinode番号登録を原則不要とする。既に存在するlistenerのカーネルオブジェクトを正本にし、接続ごとに必要なVFS実体の参照を保持する。別名でconnectしても同じlistenerに到達するという性質を利用する。

## 5. 管理エンドポイントの識別

### 5.1 固定bind名に基づく実体分類

遅延フックでotherを参照して、unix_sk(other)のbind済みアドレスとpathから種別を判定する。入力CONNECTのsockaddrではなく、接続相手自身の保持するbind属性であることが重要である。

- bindアドレスの有効長、AF_UNIX、名前付きStream、3種の完全一致を検証する。抽象名前空間は別種別。
- bind済みpathのdentry/inodeを参照する。保護種別でpathが欠落するなど矛盾した状態は不明として扱う。
- 実際のlistenerの属性が存続期間中に維持されることをLinux 6.8.12のunix_bind系、unix_find_other、解放処理で確認する。
- inode番号を単独で同一性の根拠にしない。照合時に寿命が保たれているinodeオブジェクトの同一性を使用する。
- 一般ソケットは保護種別に該当しないことが確定できれば既存処理を維持する。正規名でbindされたものは別名前空間でも保守的に管理対象候補とする。

登録済み管理listenerを数値でキャッシュしないため、正規名の再bindでは新listenerが同じ種別となり、旧実体に対する許可は新しい実体に継承しない。

この分類は固定bind名を保つサービスを保護する方式である。任意の別名を用いてbindされたlistenerを一般的に保護対象として発見する仕組みではない。正規名への接続で相手が期待するbind種別でなければ拒否する。

### 5.2 早期フックにおける候補識別

ENFORCEで正規の管理エンドポイントを指定した場合のみ、管理CONNECT専用の認可コンテキストを生成する。既存CLI/PAM/Notificationが利用する固定正規名を対象とする。

正規bind名と同じバイト列を正規CONNECT入力として採用する。正当な主体でも別名による接続は専用の許可を得ない。従来Rust Path比較で正規名と同一視され得るdotや重複スラッシュも、この専用許可に関しては固定正規名を要求する。これはC6aの意図的な制限であり、一般ファイルのパス照合規則や一般ソケットは変更しない。

対象のVFS pathをsleep可能な早期フックで解決し、S_ISSOCK等を検証して実体の参照を保持する。解決環境は実際のUNIX接続と整合させる。CONNECT時の再解決との競合は遅延フックの一致確認で検出する。

## 6. 一回限りの管理CONNECT認可

### 6.1 Proofの意味

ProofはTicketとは異なる。再利用・継承・ユーザー空間への発行を行わない、Kernel内部の同一接続要求に限定された認可状態である。

必要な束縛情報（実装時に最小化する）：

- 現在のtask、接続元sockの寿命を保証した参照
- 接続主体のcredまたは同等の不変性が確認できる識別
- 期待する管理種別と早期に解決したVFS inodeへの有効な参照
- 認可要求ID、Epoch、daemon登録generation、runtime mode
- 明示的APPROVEの成立と消費状態

全taskに巨大な構造を追加しない。task blobに小さな管理用状態またはポインタを追加し、正規管理CONNECTだけに必要な参照・小さな状態を確保する。

### 6.2 既存APPROVEの拡張

明示的ALLOWまたは正規MPA承認をtealdが確定した管理CONNECTと、NotManagedの汎用APPROVEを区別する。管理CONNECT要求の種別をKernelからtealdへ明示し、tealdは専用の明示許可結果を返信する。該当種別で評価対象外・許可ルールなし・状態不明は拒否する。既存ポリシーの評価順序は保つ。

Kernelは認可されたNetlink送信元、要求ID、管理CONNECT種別、元のEpoch、登録generation、READYを確認し、該当するpending requestにのみ明示許可を確定する。一般APPROVE、NotManaged、Guard fallback、AUDITの非同期受付、未知の応答、旧版tealdの応答ではProofを発行しない。

既存のC/Rust ABIは必要な箇所のみ拡張する。既存APPROVEの意味を暗黙に上書きしない。追加のREQフラグ・応答属性または専用応答を定義し、実装段階で現在の採番とデコーダを確認する。

互換性：この機能を必須能力とする新しいREADY capability（v9を候補とする）を設ける。既存INFO_STATUS schema v1、Guard形式、v8までの認可動作を維持する。旧版との混在時にRIMが有効と誤認しない。新Kernelと旧daemon、旧Kernelと新daemonの起動時挙動を検証する。バージョン番号・wireの具体値はC6a3確定事項。

### 6.3 遅延フックでの消費

unix_stream_connectで次の組合せを判定する。

| 実際のpeer | Proof | ENFORCEの結果 |
|---|---|---|
| 非管理対象 | なし | 既存認可結果を維持 |
| 非管理対象 | 管理CONNECT用 | 拒否（期待peerとの不一致） |
| 管理対象 | なし・不明・消費済み | 拒否 |
| 管理対象 | 種別または実体等が不一致 | 拒否 |
| 管理対象 | 同一要求・実体・登録・Epochに有効な明示許可 | 1回限り消費して接続継続 |

安全に対象外と確定できない管理候補は無条件PASSとしない。接続が遅延フックへ到達する前に別LSMやLinuxが拒否した場合も、次の要求にProofを流用しない。

消費はspinlock内で定数規模の処理とする。参照解放のうちsleepし得る処理はロック外へ延期する。追加のNetlink応答待ち、ユーザー空間アクセス、複雑な名前解決は行わない。

### 6.4 Proofの寿命と実装成立条件

早期の全socket_connect入口で以前の状態を無効化する。成功・失敗・接続確立前の途中エラー・signal・再試行・task終了・exec・fork・credential変更・Epoch/登録変更を取り扱う。fork時にProofをコピーしない。

単にtaskに前回のALLOWを保存し、次の遅延フックで読むだけの実装は禁止する。接続途中に早期フックの成功後、遅延フックに到達しない経路があり得るからである。

候補はtask_work等の要求終了境界での無効化・参照解放と、毎回のearly reset、sock/cred/peer/epoch照合を組み合わせる方式。参照の獲得・解放はsleep可能な位置を確認する。deferred cleanupが失敗した場合はProofを発行しない。1taskあたりの未回収状態を有界にする。

Linux 6.8.12の通常connect、compat、io_uring、kernel_connect等についてearly/late hookの呼出関係を追加調査する。早期フックを通らずに古いProofを消費できる余地がないことを示せなければ、この方式を実装済みと扱わない。必要なら未保証の管理CONNECT経路の安全な拒否または別方式を設計する。一般CONNECTには波及させない。Linux core変更なしで安全に要求束縛できないと判明した場合はC6a2を再評価する。

## 7. Mode、READY、Guard、所有者

| 状態 | 設計方針 |
|---|---|
| AUDIT | 通常の監査モードの非強制動作を維持。遅延フックの保護候補・would-denyを区別して観測し、APPROVE Proofとして扱わない |
| ENFORCE / READY | 管理peerへの一般接続は明示Proofを要求 |
| ENFORCE / RECOVERING・daemon不在 | 管理peerへの一般接続はProofなしとして拒否。NotManaged/Guardの対象外許可を管理peerへ適用しない |
| MODE_SWITCH / Epoch移行 | 既存の認可結果を新Epoch・登録へ持ち越さない |
| 無効化されたTEAL | 既存の明示的disable仕様は維持。ただし単なるcallback不在、teald消滅をdisableと同一視しない |

Kernel Guardの一般ファイル・他CONNECTのfallbackを変更しない。遅延コミットとdaemon_state_lockの順序を検証する。逆順ロックやspinlock中の待機を導入しない。

teald自身の正規Notification送信は現行の認証済み所有者識別（task_tgidのpid参照、登録generation）を利用する。UID=0や実行元パスだけを例外にしない。管理種別と実体一致を確認し、一般的な管理ソケットへの例外を新設しない。

Netlink所有者の解放後はこの例外を新規発行しない。通常のMPA SHUTDOWNはAUDITを前提に現行の完了・永続化を維持する。ENFORCE中の外部終了・復旧で新規通知CONNECTが失敗する場合は既存の未送信通知永続化と復旧送信を利用する。所有者の寿命延長を暗黙に導入しない。C6a4で配送可否と永続化の結果を区別して確認する。

## 8. ソケットの生成・寿命・再生成

| 操作 | 対応 |
|---|---|
| 正規サービス起動 | 現在の正規bind名を確認。Admin/PAMは既存の起動手順・権限検証を維持 |
| systemd socket activation | NOTIFYを実listenerのbind名とpathで識別。tealdが所有していることを要求しない |
| 同一listenerへの別名アクセス | 遅延フックで同じ管理種別、ProofなしならENFORCEで拒否 |
| 認可待ち中のソケット置換 | 早期に保持したinode参照と遅延peerの不一致を拒否 |
| teald再起動・正規再bind | 新接続時に再解決・新しい明示許可。古いProofは無効 |
| Notification socket停止・再生成 | 次の正規CONNECTで新しい実体を再取得。認可中の置換は拒否し再試行 |
| 開いたままの旧listener | bind属性が保たれる限り保護対象として分類。既存接続FDは対象外 |

静的なdev/ino登録リスト、監視イベント受信を正当性の前提にしない。固有のlistenerを実際に参照して評価する。ただし、固定bind名でない任意のlistenerへのRIM拡張は別設計とする。

## 9. 監査と性能

遅延フックでの拒否を、先行するtealdのポリシー判定結果と区別する。特に早期ACCESS_ALLOWEDは接続完了を意味しない。C5のResolved、INFO欠落計測の定義を変えない。

最小限のKernel側の種別別・理由別カウンタおよびレート制限付きの別個の診断を検討する。必要なら有界・非blockingのdeferred記録を使う。診断取得失敗は認可方針を変更しない。監査レコードの完全配送は保証しない。試験時は各CONNECT戻り値と遅延拒否の記録・カウンタを突合可能にする。

一般AF_UNIX Streamには短いpeer分類だけ追加し、一般TCP/IP・ファイルFast Pathには名前解決や新規通信を加えない。追加のVFS解決、Proof割当、認可メタデータは正規管理CONNECTに限定する。既存Slow Pathの1回の問い合わせで完結させる。追加CPU・メモリが小さいことは目標であり実測前に保証しない。

## 10. C6a3の工程案

| 小工程 | 内容 |
|---|---|
| C6a3a | Linux hook呼出経路、bind属性寿命、Proof終了処理の成立性確認。Kernel分類・照合の単体/KUnit |
| C6a3b | 管理CONNECT明示認可のREQ/応答・READY能力、teald評価処理、既存認可との区別 |
| C6a3c | early/late統合、参照解放、Epoch/登録/所有者、起動と終了の整合。診断・回帰テスト |

実装順序は設計レビュー後に確定する。新しい強制経路は関連機構が揃うまで本番適用しない。C6a3aで要求束縛・参照安全性を説明できなければ先へ進まない。

## 11. C6a4受入条件

- C6a1の18件がENFORCEで全て拒否される。その他のerrnoや準備失敗を合格としない。
- 早期DENYと遅延RIM拒否を識別し、接続結果と突合できる。
- 正規管理CLI、PAMログイン/ログアウト、DENY通知、AI通知経路、START/STOP/SHUTDOWNを維持する。
- 管理CONNECTでNotManaged、汎用APPROVE、Guard fallback、旧Epoch・登録、使い回し、異なるpeerに対する潜在的な許可を拒否する。
- 失敗したconnectの後、別connect、同時接続、再試行、ソケット削除・再生成、teald再起動、systemd socket activationを代表ケースで確認する。
- AUDITの非強制動作と診断、ENFORCE回復、永続化された通知の復旧を区別する。
- 管理対象外の通常AF_UNIX、Abstract AF_UNIX、TCP/IP、既存Fast Path、INFO統計に回帰がない。
- warning-free build、Rust workspace回帰、Kernel build、実機回帰。KUnitは実施可能な検証環境で行い未実行なら明記する。

C6a全体の合格後、固定管理ソケット新規CONNECTの範囲でB02の部分達成を記録する。汎用RIM、広範な名前空間、既存FD等を引き続きBacklogに残す。

## 12. 設計レビュー時の留意点

本案はC5作業コピーとC6a1で取得した実機ログ・Linuxソース断片から策定した。Linux core全体の呼出順序、task_work/参照寿命、io_uring経路およびwire採番は未確認であり、C6a3aで確認する。具体的な型・フック登録・wire属性・ログ形式はまだ実装していない。本設計を実装・検証済みの保証として扱わない。

設計上の新しい選択は、固定正規bind名を前提とし、正規のCONNECT入力に限って専用Proofを発行すること、管理CONNECTの明示認可を一般APPROVEと区別すること、永続的な汎用inode対応表を導入しないことである。
