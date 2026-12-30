# TEAL システム実装構成仕様書

**2026-12-30 C5e5d改訂（C5eのINFO欠落計測までの反映）**

現行実装の参照基準はブランチ `fix/mode-transition-ticket-lifecycle` の `e8b1ffe`。本書は実装仕様と将来設計を区別する。旧版の検証記録・設計例は歴史的資料として保持し、矛盾する場合は本追補、第2.2、3.3、4.10、5、6、7.12、12章の現行仕様を優先する。

- C1〜C3: 認可のEpoch束縛、認可とキャッシュの分離、実モード切替に伴う旧承認・チケット・Self-Bakingの無効化。ENFORCE中のポリシー置換は禁止のまま。
- C4: Ticket監査メタデータを認可状態と独立して保持し、遅延INFOを元のEpochとIDで相関する。
- C5b5: RENAMEの両対象、UNLINKとDELETEの区別、名前付きUNIXソケットCONNECTの接続先別Slow Path。READY protocol v8。
- C5c: Slow Path監査情報を元の評価結果・時刻から生成し、Supervisorによる順序付き終了、MPA認可SHUTDOWN、外部終了と復旧を実装・検証。
- C5c6: daemon不在時の選択的Kernel Guard、ENFORCE復旧、明示的なGuard操作マスクの和集合を検証。
- C5d1: [導入ガイド](../build-teal-system.md) と [運用ガイド](../operational-guide-poc.md) を更新済み。
- C5e: Kernel INFOの生成・送信結果およびRX/Audit/Evidenceを計数し、INFO_STATUS v1と管理CLI info-healthにより統合統計を取得する。詳細は第6.3.2b、第7.13節と [C5e検証報告](TEAL_開発ドキュメント/C5e-verification-report.md) を参照。

検証範囲は [開発Backlog](TEAL_開発ドキュメント/development-backlog.md)、[C3報告](TEAL_開発ドキュメント/C3-verification-report.md)、[C4報告](TEAL_開発ドキュメント/C4-verification-report.md)、[C5b5報告](TEAL_開発ドキュメント/C5b5-verification-report.md)、[C5c4報告](TEAL_開発ドキュメント/C5c4-verification-report.md)、[C5c6報告](TEAL_開発ドキュメント/C5c6-verification-report.md)、[C5d1報告](TEAL_開発ドキュメント/C5d1-verification-report.md) を参照する。

本改訂は新規機能の追加でも全攻撃に対する防御保証でもない。RIM、既存FD等の対象外経路、INFOの実kernel障害注入とKUnit実行、長期負荷・広範な比較性能、TEAL-NET、実配備の信頼基盤は未完了または追加検証を要する。INFO欠落計測は対象範囲内で実装・検証済みであり、全件配送の保証ではない。

---

## 1. システム概要

本システムは、Linuxカーネル空間とユーザー空間が連携し、特権操作や重要データへのアクセスに対して「MPA（Multi-Party Authorization）」および「ゼロトラスト制御」を強制するセキュリティ機構である。

### 構成コンポーネント

システムは以下の2つの機能モジュールで構成される。

| コンポーネント         | 動作領域   | 役割                                                                                                |
| --------------- | ------ | ------------------------------------------------------------------------------------------------- |
| **teal_lsm**    | Kernel | **【センサー】** LSM (Linux Security Module) フックを使用し、システムコールやファイルアクセスを捕捉する。 <BR> **【通信・制御】** ユーザー空間との通信管理、プロセスの一時停止・再開制御、および**プロセスのクレデンシャル（`cred`）に基づく高速キャッシュ判定（Fast Path）**を担当する。 |
| **teald**       | User   | **【頭脳・判定】** ポリシー管理、外部認証システムとの連携、承認者への通知、最終的な許可/拒否の判定を行うデーモン。                                      |

### 1.1 真のDefault-Deny（プロセスベース実行制御）

本システムは、監視対象のファイルリスト（ターゲットリスト）に依存しない。特定のファイルのみを監視した場合、攻撃者がリスト外のテンポラリファイルを用いてペイロードを展開する「安全地帯」を生むためである。
現行ENFORCEのDefault-Denyは管理対象の操作に適用する。NotManagedや明示的な高速化・除外経路は別扱いであり、全システムコールや全I/Oを一律に拒否する実装ではない。

### 1.2 セキュリティ脅威モデルと防御保証範囲（2026-11-21改訂）

#### 1.2.1 目的および信頼境界

TEALの主要な防御目的は、**ユーザー空間のroot権限が攻撃者に奪われても、LinuxカーネルおよびTEALのカーネル内保護機構が健全である限り、定義された重要操作をカーネル実行点で制御すること**である。root権限の取得自体を必ず阻止する製品とは位置付けない。

防御の前提条件は、カーネルの制御フローとメモリの完全性、LSMの有効性、および保護規則がroot単独では変更・無効化できないことである。rootが通常のシステム管理インターフェースからカーネル保護を解除できる構成は、この前提を満たさない。起動時からこの条件を成立させる方法（Secure Boot、Lockdown、IMA等の組合せ）は配備プロファイルで別途検証する。

**脆弱性攻撃の取り扱い**：脆弱性の有無だけで一律に防御対象外としない。一般アプリ、sshd、PAM、tealdなどのユーザー空間コンポーネントにおける侵害は、侵害後に攻撃者が何をできるかと、各保護機能に与える影響に分解して評価する。一方、カーネル内で任意コード実行・任意メモリ改変に成功し、LSMを迂回できる状態はTEAL単独の防御保証対象外とする。

#### 1.2.2 攻撃能力別の扱い

| 攻撃能力・状況 | 防御区分 | 保証の意味・限界 |
| --- | --- | --- |
| 非特権ユーザーによる不正操作 | 必須防御 | 定義済みの重要操作をカーネル実行点で拒否する |
| root取得後の任意プロセス起動、操作要求、通常の権限行使 | **必須防御** | rootだけでは保護操作を承認・迂回できない |
| rootによる偽装通知、制御メッセージ送信、ファイル改ざん、プロセス干渉 | **必須防御（機能ごとに対象経路を列挙）** | 実装済みの監視点と信頼境界に限る。未実装の攻撃経路には保証を付けない |
| 正規ユーザー空間サービスの脆弱性によるコード実行 | 条件付き防御 | 侵害サービス自身の権限とTEAL側の独立した検証に応じて、保証できる機能を個別に判定する |
| カーネル攻撃を試みるrootの通常インターフェース利用 | 前提強化・防御対象 | モジュールロード、BPF、`/dev/mem`等の危険経路を構成・追加保護で制限する。全カーネル脆弱性への保証ではない |
| カーネル任意コード実行成功、LSMコード・状態の改変 | **防御保証対象外** | 同一カーネル内のTEALによる独立した防御保証はできない |
| 攻撃者による物理装置・ブート信頼基盤の支配 | **防御保証対象外** | TPM/リモート構成証明等による別信頼境界は追加設計とする |

#### 1.2.3 機能別セキュリティ仕様の必須項目

すべての保護機能（PAM、MPA、Netlink、Policy/Epoch、Ticket/Fast Path、監査・通知等）について、次を明示する。

1. **想定攻撃・攻撃者の能力**：攻撃の開始権限、操作可能な主体・客体、必要な前提。
2. **防御要件と保証内容**：防ぐ操作、完全性／機密性／可用性のどれを保証するか。
3. **防御方法と信頼の起点**：LSM hook、認証、状態管理、初期認定、改変防止。
4. **防げない攻撃と残存リスク**：迂回経路、当該サービス自身の侵害、DoS、カーネル侵害などを区別する。
5. **検証方法・証拠・実装状況**：再現可能な攻撃テスト、正常系、失敗時動作、実測ログ。`実証済み`、`実装済み・未検証`、`設計中`、`対象外`を混同しない。

「検知」「拒否」「迂回耐性」「可用性」は独立の保証項目とする。**AUDITモードでの許可や監査ログの存在を、ENFORCEにおける防御実証として扱わない。** 本番切替前には通常運用が許可されることと、代表的攻撃がENFORCEで拒否されることの双方を検証する。

#### 1.2.4 通常のポリシー判定とセキュリティ基盤保護の区別

通常の操作ポリシーは第2章のAUDIT/ENFORCEおよびFast Pathの規則に従う。一方、PAM通知元のカーネル認証、Trusted Process属性の保護、カーネル制御チャネルの真正性など、**防御基盤そのものを守る必須チェックは独立した強制境界**として設計する。これらを通常のAllowチケット、`SILENT_IO`、AUDITモード、またはdaemon不在によって迂回できてはならない。

本節は**設計上の保証目標**を定義する。保証の成立には個別機能の実装と攻撃テストが必要であり、現時点で全項目の実装完了を主張するものではない。

---

## 2. 動作モード定義

システムは以下の2つのモードを有し、動的に切り替え可能とする。

1. **AUDITモード（学習・監視フェーズ）**
   
   * **通常のポリシー判定対象の**動作を許可する。第1.2.4節に定めるセキュリティ基盤の強制保護は例外とする（当該保護は設計・実装・検証の完了後に保証可能となる）。
   * システムの動作およびアクセス判定イベントをログとして出力する（プロファイリング。意図的な省略や受信・送信欠落があり、全件記録を保証しない）。
   * **特徴:** システムのパフォーマンスに影響を与えないよう、ノンブロッキング（非同期）で動作する。

2. **ENFORCEモード（防御フェーズ）**
   
   * ポリシーに基づき、動作を厳格に制御する。
   * **特徴:** 有効なキャッシュがあればFast Path、それ以外はSlow Pathで判定する。事前承認型MPAの未承認操作は拒否され、自動的に承認待ちを生成するとは限らない。

### 2.1 AUDITモードにおけるログストーム対策（動的Fast Path）

AUDITモードは通常のポリシー判定対象の操作を許可するが、大量のI/Oを行うプロセス（コンパイラ等）によるカーネル・ユーザー間の通信バッファ（Netlink等）のオーバーフローを防ぐため、以下の制御を行う。

* `teald` は、AUDITモードであっても既知の高負荷プロセス（例：`make`, `gcc`）からの初回 `REQ` に対して、明示的に `SILENT_IO` および `INHERIT` フラグを付与したチケットを発行する。
* これにより、当該プロセスおよびその子プロセスが生成する無数のテンポラリファイルへのI/Oログはカーネル内でスキップ（Fast Path）され、通信量を劇的に削減しつつ、大枠のプロファイリングに必要なプロセス起動ログのみを安全に収集する。

### 2.2 AUDIT／ENFORCE移行時の一時状態（C3以降）

START/STOPは管理認可を経て実行する。実際のモード変更は旧mode・Epoch・Guard digestを照合し、新Epochを E+1 とする。既に要求されたmodeなら検証済みno-opであり、Epochや一時状態を変更しない。

遷移gateで新規Ticket発行等を制限し、MODE_SWITCHでREADYを閉じ、旧一時承認・キャッシュを論理失効させる。新snapshotとKernel Guardの整合を確認し、DAEMON_READYを成立させてからgateを開く。ACK不明時は同じTX経路で状態照会し、結果を無条件に再送・ロールバックしない。PAM台帳はモード切替で維持する。

REQの受理Epochは必須。READYでない場合の0を有効な世代として使用しない。旧REQ、旧承認、旧Self-Bakingを新Epochへ読み替えない。意図的な遷移と通常の通信障害時のGuard判定を混同しない。遅延INFOの相関情報はC4の保持期間中は旧Epochのまま保持される。

B05.4のSTOP→START後の旧Ticket利用は旧実装の再現事実であり、C3/C5の検証範囲で修正済み。詳細は [モード遷移仕様](TEAL_開発ドキュメント/mode-transition-ticket-lifecycle-spec.md) と [Epoch運用](TEAL_開発ドキュメント/epoch-transition-operations.md) を参照。

---

## 3. 詳細動作フロー

### 3.1 ENFORCEモード（防御時）

**目的:** 既知の許可済み動作は遅延なく通し、未知・重要操作のみ人間承認（MPA）を強制する。

1. **HOOK (teal_lsm)**
   
   * 対象のシステム動作をフックする。

2. **FAST PATH CHECK (teal_check_ticket_match)**
   
   * カーネル内のチケットキャッシュを確認する。
   
   * **【Hit】有効なチケットがある場合:**
     
     * uses_left を減算する。
   
   * **消費完了判定 (`uses_left == 0`):**
     
     * 当該チケットを「無効（Invalid）」状態にマークし、再利用を即座に防ぐ。
     
     * ユーザー空間へ **`INFO:CONSUMED` メッセージ** を発行（キューイング）する。
     
     * *※メモリ解放はメッセージ送信完了後、またはRCUにより安全に行う。*
       
       * 即座に `return 0` (許可) を返す。
     
     * **【Miss】チケットがない場合:**
       
       * ステップ3 (Slow Path) へ進む。

   * **Fast Path** は、事前に許可された操作を、追加の認証およびポリシー評価を行わずに高速実行するための機構である。

        以上を踏まえて、**有効なチケット**を以下の様に定義する。

        次の条件をすべて満たすチケットを「有効なチケット」とする。

        1. **チケットの照合条件が一致すること**
           - 実行主体の UID が一致する。
           - 実行プログラム、スクリプト、Applet の識別子が、チケットで定義された条件と一致する。
           - 操作種別（`op`）がチケットの許可範囲に含まれる。
           - 操作対象（Device ID + Inode）、RENAME 時の移動先などが、チケットで定義された条件と一致する。
           - `SILENT_IO`、`INHERIT`、`PARENT_MATCH` などの特殊なチケットでは、それぞれのフラグに定義された照合規則を適用する。

        2. **ポリシー世代（Epoch）が有効であること**
           - チケットの `policy_epoch` がカーネルの `current_epoch` と一致する。

        3. **有効期限内であること**
           - 現在時刻が `expires_at` より前である。
           - 無期限チケットについては、その定義に従う。

        4. **使用可能回数が残っていること**
           - `uses_left > 0` である。
           - 使用回数制限を持たない特殊チケットについては、その定義に従う。

        5. **チケットが失効していないこと**
           - 明示的な無効化、Epoch 更新、その他の失効処理によって無効化されていない。

   * **Fast Path における認証・ポリシー評価**

        Fast Path では、チケットの発行時に完了した認証およびポリシー評価を繰り返さない。

        特に、PAM登録状態、Audit Session ID、SSH接続元IP、認証方式、時間帯制約などのログインコンテキストおよび動的ポリシー条件について、実行時の再評価は行わない。

        したがって、ログアウトや再ログインによってログインセッションが変更されても、それ自体は既存チケットの失効理由とならない。

        これらの条件をアクション実行時に毎回検証する必要がある場合は、Fast Path チケットを発行せず、常に Slow Path でポリシー評価を実施する。

        ※ 使用回数無制限の特殊チケット（`ticket_id == 0` 等）およびログストーム抑制用の Fast Path については、4章および8.4節の個別仕様に従う。

3. **REQUEST QUEUING (teal_lsm)**
   
   * 動作リクエスト（プロセスID, 操作内容, 対象ファイル等）を作成し、リストに登録する。
   * 該当プロセスを `wait_event_interruptible` 状態にし、CPUを解放してスリープさせる。

4. **JUDGEMENT (teald)**
   
   * カーネルからのイベントを検知し、リクエストを読み出す。
   * ポリシー判定を行う（Need Approval / Deny / Auto Allow）。

5. **RESPONSE (teald → teal_lsm)**
   
   * ポリシー評価結果のAPPROVEには評価時Epochを付与し、DENYには従来どおりTransaction IDを付与する。
   * カーネルは第3.1.1節に従い認可結果を確定する。APPROVEとTicket登録は独立したコマンドであり、キュー投入を認可確定またはキャッシュ登録成功と同一視しない。

6. **UNBLOCK (teal_lsm)**
   
   * スリープしていたプロセスを起床（Wake up）させる。
   * 確定済み判定を優先し、許可は0、拒否は-EACCES、未決の待機中断は-EINTR等を返す。未決TIMEOUT・送信失敗時は既存Guard障害時方針に従う。

#### 3.1.1 C1：APPROVEのEpoch整合性保証（2026-12-15）

- `PolicySnapshot` による評価時Epochを `PolicyResult.current_epoch` に保持する。通常認可の全APPROVE経路はこれを、個別MPA承認は `entry.policy_epoch` を送信する。送信時の現在Epochで再ラベルしない。古い結果の自動再評価・再送を行わない。
- 正規送信元の検証、現在EpochとREADYの照合および未決REQの認可確定は、`teal_daemon_state_lock` → `teal_ctl_lock` の順序で行う。`req->decision` の書込みを認可確定点とする。Epoch/READY/ownerの公開は同一state lock規約に従う。
- 待機リストへの追加もREADY確認と直列化する。待機終了時はctl lock下でdecisionを取り出し、REQをリストから切り離す。後着応答は終了済みREQの判定を変更できない。

| 正規送信元のAPPROVE | 未決REQの結果 | handler戻り値 |
|---|---|---|
| 非ゼロEpoch一致・READY | ALLOW | 0 |
| Epoch不一致 | DENY（-EACCES） | -ESTALE |
| Epoch欠損または0 | DENY（-EACCES） | -EINVAL |
| Epoch一致・READYなし | DENY（-EACCES） | -EAGAIN |
| ID不存在・既決 | 変更なし | -ENOENT |

不正送信元は認可結果を変更せず拒否する。不正形式のTLVがGeneric Netlink層で拒否されhandlerに到達しない場合は既存待機処理に委ねる。DENYにはEpoch照合を追加しないが、正規送信元・未決IDの条件は必要。

待機終了・送信失敗・FLUSHは既決のALLOW/DENYを上書きしない。未決TIMEOUT（3秒）は既存Guard判定、未決Signalは-EINTR、未決送信失敗は既存障害時方針に従う。FLUSHは未決REQのみDENYに確定してwakeする。既決認可の後追い取消しは行わない。

C1はREQへの世代属性追加、通常APPROVEの同期ACK待機、Fast Pathの追加通信を行わない。全モード遷移の原子性、全Fast Path競合、同一Epoch内でのAPPROVE不成立とTicket発行の整合性はC1の保証範囲外である。

#### 3.1.2 C2：認可と認可キャッシュの責務分離（2026-12-16）

C1のカーネル認可確定条件を維持する。通常認可において、MPA承認は認可の根拠、TicketPayloadは後続操作のための任意のキャッシュである。両者の成否を混同しない。

- `reply_to_kernel()` は評価時 `PolicyResult.current_epoch` をAPPROVEに渡す。`Approved` の承認元Epochが0または評価Epochと不一致ならDENYを送信し、キャッシュも破棄する。キャッシュの有無にかかわらずこの検査を行う。
- キャッシュ用payloadは非ゼロの評価Epochと一致し、`uses_left > 0` であることが必要。無効payloadは捨て、正当な元の認可結果を維持する。現在Epochへの再ラベルは行わない。
- Allow、NotManaged、ApprovedではAPPROVEを先に送信キューへ投入する。その後必要に応じTICKET_ADDを投入する。通常Allowでメタデータ生成不能、PAMの発行条件不成立、遷移gateによる抑止、キュー投入エラー等が発生した場合、キャッシュなしで元の認可応答を維持する。B05.4の発行時PAM検証は変更しない。
- `reply_to_kernel()` の `Ok(true)` はTICKET_ADDのキュー投入成功、`Ok(false)` はキャッシュ投入なし（DENY経路も含む）を意味する。認可応答の投入失敗は `Err` として扱う。APPROVE投入成功後のキャッシュ失敗を `Err` に昇格させず、呼び出し元のフォールバックDENYを誘発しない。成功済みのMPA消費を自動復元しない。
- 個別REQ承認経路にも同様の責務分離を適用する（第4.7節）。

ここでいう「投入成功」はローカル送信キューの受理であって、カーネルでのAPPROVE確定、TICKET_ADD確定、実システムコール成功のいずれも保証しない。通常認可ごとの同期ACK待機、再送・再評価は追加しない。同一EpochでAPPROVEがREQ消滅等により不成立となった場合のキャッシュ発行可否は別途仕様判断を要する。

### 3.2 AUDITモード（監視時）

**目的:** システムを止めずにログを収集する。

1. **HOOK (teal_lsm)**
   
   * システム動作をフックする。

2. **ASYNC LOGGING (teal_lsm)**
   
   * 動作情報をリングバッファまたはNetlinkソケット等の非同期キューに投入する。
   * 通常ポリシー判定ではteald の応答を**待たずに**、即座に `return 0` (許可) を返す。ただしセキュリティ基盤の強制保護は第1.2.4節に従う。

3. **COLLECT (teald)**
   
   * ユーザー空間の都合の良いタイミングでキューからログを回収し、記録する。

### 3.3 Fail-Safe（teald停止・応答不能時）

現行の防御は選択的Kernel Guardであり、daemonを絶対に停止不能にすることを目的としない。ENFORCEで通常認可不能な場合、確定済みの認可を上書きせず、最後に確定したGuard分類に従いPROTECTED/UNKNOWNを拒否し、UNPROTECTEDを許可する。未同期・不正状態の扱いはGuard実装の条件に従う。通常のAUDITは観測モードであり、ENFORCE daemon喪失時と同じ防御ではない。

daemon切断・再登録ではREADYと旧認可の利用境界を更新する。daemon単独再起動とOS全体の再起動を区別し、前者で元のENFORCEを復旧する経路を検証済み。復旧完了はmode、Epoch、Guard READY/digestおよび正常・拒否操作の確認で判断する。

SIGINT/SIGTERMはMPAによるSHUTDOWNではない。正常な終了処理を試み、構造化された警告・終了結果を残す。SIGKILL、電源喪失、カーネル侵害で同じ証跡を保証しない。サービス死亡の検出は独立監視を併用する。

保守・復旧は事前に外部のネットワーク制限と信頼済み管理経路を確保する。将来のTEAL-NETでは許可された管理用SSH接続元・ログインコンテキストに限定する仕組みを検討する。現在、自動ネットワーク封鎖、Deadman Switch、panic/haltは保証しない。

---

## 4. 高速パス（チケットキャッシュ）仕様

TEAL は性能と可用性のため、カーネル内に **「承認済みトークン（Ticket）」の検証済みキャッシュ**を保持し、ホットパスの判定を **ミリ秒未満**で完結させる。
システムパフォーマンスの低下を防ぐため、`teald` が許可した操作のうち発行条件を満たすものをカーネル内でキャッシュ（チケット）として管理し、後続の照合条件を満たす操作はIPC通信をバイパスする（Fast Path）。認可自体とキャッシュ登録は独立する（第3.1.2節）。

### 4.1 チケットの種別とデータ構造

本バージョンより、チケットは対象の性質に応じて以下の2種類を定義し、カーネル内で使い分ける。

1. **客体バインディング型**
   * **用途:** 特定の既存ファイルやディレクトリに対するアクセス許可。
   * **必須識別子:** `object_id` (Device ID + Inode number)
   * **挙動:** 対象となる特定のInodeに対するアクセス時のみFast Pathが適用される。
2. **主体（プロセス）コンテキスト型**
   * **用途:** コンパイラやバッチ処理など、大量のテンポラリファイルや無名ファイルを生成する信頼されたプロセスのI/O許可。
   * **必須識別子:** `subject_id` (PID または Credential ID) ※`object_id` は不要（`0:0` などのAny扱いとする）。
   * **挙動:** このチケットを保持するプロセス（主体）が行う操作は、対象ファイル（客体）が何であれFast Pathが適用される。

### 4.2 プロセス・コンテキストによる判定と継承メカニズム

#### 4.2.1 タスクへの権限フラグ格納（Self-Baking）

現行実装では、主体コンテキスト権限を `struct cred->security` ではなくLSMのタスク用メタデータ `teal_task_meta.privilege_state`（`atomic64_t`）に記録する。上位32bitはEpoch、下位32bitはTEAL権限フラグである。これはLinuxのUID、Capabilityを付与する機構ではない。

`teal_bake_ticket_flags()` は、有効なチケットの利用時に `TEAL_BAKE_FLAGS_MASK`（SILENT_IO、NAMELESS_IPC、INHERIT）に含まれるフラグだけを記録する。同一EpochならOR結合し、異なるEpochなら旧フラグを引き継がず、CASで原子的に更新する。通常チケットでは使用回数の減算成功後に実行する。EXECチケットでは旧タスクへ焼き付けない分岐がある。

権限参照では現在のEpochと保存Epochを比較し、未同期（0）または不一致の旧権限を無効として扱う。元チケットのTTL・残回数はこの64bit状態には保存されないため、チケット期限切れが焼き付け済み権限の即時失効を意味するわけではない。対象操作・リソース・継承等の個別条件および強制保護境界を満たす場合に限りFast Pathを適用する。

C3以降、実モード遷移ではEpoch更新により旧Self-Baking権限が無効となる。C5b5ではCONNECTの対象境界も修正した。

#### 4.2.2 無名ファイルとJITコンパイラ等のメモリ内実行への対応

パス名を持たない一時ファイル（`O_TMPFILE`）やメモリ内ファイル（`memfd_create`）へのアクセス時においても、プロセス（主体）の権限を評価する。

* **メモリ内実行のきめ細かな制御:** Node.jsやJava等の正規のJITコンパイラに対しては、ポリシーにより事前の実行許可チケットを付与することで、正規のファイルレス実行を阻害しない。
* 一方、有効なチケットを持たないプロセス（例：乗っ取られた `nginx`）による未知の `memfd_create` および実行要求は、ポリシーのコンテキスト外とみなされ、即座にフックされ STOPバリア の対象となる。

#### 4.2.3 チケットの継承 (Ticket Inheritance)

`INHERIT` フラグを持つチケットが付与されたプロセス（例：信頼されたビルドプロセス `make` など）が新しいプロセスを生成した場合、所定の継承条件に従い、親の権限フラグが子タスクへ継承される設計である。現行の保存先はタスクメタデータであり、fork／exec時の個別条件と失効は別途検証する。これにより、子プロセスが生成する大量の一時ファイルについてもIPC通信のボトルネックを排除できる。

### 4.3 無名ファイルとIPCの階層的バイパス機構 (Tier 1 / Tier 2)

Linux環境において高頻度で発生する無名ファイル（パイプ、epoll等）や一時ファイル（tmpfs等）に対するI/Oによるログストーム（`ENOBUFS`）とポリシー爆発を防ぐため、カーネル内の Fast Path にはファイルシステムの物理特性（`s_magic`）に基づく「2層のバイパスアーキテクチャ」を実装する。

#### Tier 1: 全プロセス無条件バイパス (Global Fast Path)

* **対象マジックナンバー:** `PIPEFS_MAGIC` (無名パイプ), `ANON_INODE_FS_MAGIC` (epoll, eventfd, timerfd 等)
* **設計意図:** これらはディスクに保存されず、純粋なプロセス内部またはプロセス間のメモリ上通信にすぎない。マルウェアが利用してもシステム破壊や永続化は不可能であるため、システム全体の安定稼働を優先し、**対象プロセスがいかなる権限状態であっても、TEALの監視対象から無条件で除外し即時許可する。**
* **運用上の効果:** ポリシー管理者は、パイプやイベントループに関する名無しの許可ルール（JSON）を一切記述する必要がなくなる。

Tier 1 においては、ファイルシステム種別 (`s_magic`) による判定に加え、
一部の無害なキャラクタデバイスを例外的に許可対象とする。

対象はデバイス番号（Major/Minor）による明示ホワイトリストで定義する。

識別は `S_ISCHR(inode->i_mode)` を満たすキャラクタデバイスに対し、
`imajor(inode)` および `iminor(inode)` により行う。

Tier 1 に含めてよい特殊デバイスは、以下の条件を全て満たすキャラクタデバイスに限る。

1. `S_ISCHR(inode->i_mode)` を満たすこと
2. デバイス番号 (Major, Minor) による明示ホワイトリストに列挙されていること
3. 永続化媒体ではないこと
4. 外部通信または主体間通信の媒体ではないこと
5. システム状態に依存した意味的な出力またはブロック挙動を持たないこと
6. 監査対象から除外しても、攻撃検知・事後解析上の価値が実質的に失われないこと

現時点で Tier 1 に含める特殊デバイスは以下の3つのみとする。

- `/dev/null` (Major 1, Minor 3)
- `/dev/zero` (Major 1, Minor 5)
- `/dev/full` (Major 1, Minor 7)

これ以外の特殊デバイスは、同じ Major 番号を持つ場合であっても Tier 1 に含めてはならない。

※ Major番号による包括許可は禁止する。

#### Tier 2: 主体コンテキスト特権バイパス (SILENT_IO Fast Path)

* **対象マジックナンバー:** `TMPFS_MAGIC` (/tmp, /dev/shm), `SOCKFS_MAGIC` (UNIXドメインソケット), または `O_TMPFILE` フラグ付きファイル
* **設計意図:** 共有メモリやソケットは、Dockerデーモン等への不正アクセスやデータ窃取の温床になり得るため、無条件バイパスは危険である。したがって、これらへの高頻度アクセスは、**タスクメタデータに現在のEpochで有効な `SILENT_IO` 特権フラグを持つプロセス（および `INHERIT` により継承した子プロセス）からの要求であった場合のみ** Fast Path を適用し、監査ログを抑制して即時許可する。
* **運用上の効果:** LibreOfficeやDBエンジンのような、一時ファイルを大量に消費する巨大な正規アプリケーションのパフォーマンス低下と通信バッファ溢れを、ピンポイントで制圧できる。

※対象ファイルが Tier 1 にも Tier 2 にも該当しない通常ファイル（ext4, xfs等）であった場合は、プロセスが `SILENT_IO` を保持していても Fast Path は適用されず、通常の客体バインディング（Slow Path およびチケットキャッシュ）による厳密なゼロトラスト判定へフォールバックする。

### 4.4. 名無しオブジェクト（IPC/パイプ等）に対する超高速バイパスアーキテクチャ

#### 4.4.1 背景と目的

デスクトップ環境の入力メソッド（Mozc等）やコンパイラなど、システム上必須かつ無害なプロセスは、UNIXドメインソケットやパイプなどの「名無しオブジェクト」に対して、1秒間に数百回以上のプロセス間通信（IPC）やI/Oを発生させる。
これらのアクセスに対し、都度カーネル内でパス文字列の構築（`d_path`）およびマッチング評価を行うことは、深刻なパフォーマンス低下（ボトルネック）と監査ログの爆発（ログストーム）を引き起こす。
本アーキテクチャは、文字列評価を完全に排除し、**O(1)の処理量で安全なアクセス制御を実現するフェーズ分離型アルゴリズム**を定義する。

#### 4.4.2 フェーズ分離型アルゴリズムの設計

毎回のI/O時に重いポリシー評価を行うのではなく、評価を「プロセス起動時」と「I/O実行時」の2フェーズに完全に分離する。

##### フェーズ1: 起動時の重い評価と権限付与（Control Plane / Slow Path）

対象のプロセスが起動（`execve`）した最初の1回のみ、`teald` が主体（Subject）を評価する。

1. teald は起動したプロセスの実行ファイルパス（`origin_program`）を取得する。
2. ポリシーと照合し、対象プロセスであれば「名無しオブジェクトへのアクセスを無条件で許可する」という特権フラグ（例: `TEAL_ALLOW_NAMELESS_IPC`）を付与したチケットを発行する。
3. teal_lsm（カーネル）は、このチケットを受信し、プロセス自身の権限構造体（`cred` 等のセキュリティコンテキスト領域）にフラグとしてキャッシュする。

##### フェーズ2: I/O時の超高速判定（Data Plane / Tier 2 Fast Path）

プロセスが実際に大量の通信やI/O（`connect`, `open` 等）を開始した際の処理。

1. teal_lsm（カーネルフック）は、パス文字列の取得を行う**前**に、対象オブジェクトの `inode->i_mode` を確認する。
2. オブジェクトがソケット（`S_ISSOCK`）やパイプ（`S_ISFIFO`）などの名無しオブジェクトである場合、カレントプロセスの `cred` にキャッシュされた `TEAL_ALLOW_NAMELESS_IPC` フラグをビット演算で確認する。
3. フラグがセットされていれば、文字列評価を一切行わず、即座にアクセスを許可（`ALLOW`）する。監査ログも生成しない（Silent IO）。
4. 通常のファイル（`S_ISREG` 等）であった場合のみ、パス文字列を取得し、通常のルールベース評価（Slow Path）へフォールバックする。

#### 4.4.3 ポリシースキーマの拡張（v1.3以降）

上記のアーキテクチャをユーザー空間から制御するため、ポリシースキーマ（`policy_v1_2.schema.json`）を以下のように拡張する。

1. **`rule_type` の新設:**
   オブジェクト（`object`）の指定を強制せず、主体（`subject`）単独で評価を完結させるための宣言として `"rule_type": "subject_only"` を導入する。
2. **`ticket_profile` への特権フラグ追加:**
   発行するチケットの性質を定義するプロファイルに、名無しオブジェクトへのO(1)アクセス権限を示すフラグを新設する。

**【ポリシー記述例：MozcのIPCバイパス】**

```json5
{
  "id": "mozc-nameless-ipc-bypass",
  "rule_type": "subject_only",
  "reason": "Mozcエンジンの高頻度IPCログストーム抑止と文字列評価バイパス",
  "subject": {
    "origin_program": "/usr/lib/ibus-mozc/ibus-engine-mozc"
  },
  "action": {
    "ops": ["connect"]
  },
  "effect": "allow",
  "ticket_profile": {
    "allow_nameless_ipc": true,  // 【新設】名無しオブジェクトのパス評価をスキップ
    "silent_io": true,           // 監査ログの発行を抑制
    "inherit": true              // 生成されるワーカー/スレッドにも権限を継承
  }
}
```

#### 4.4.4 本設計による効果

* **CPU負荷の極小化:** 最も高頻度で呼ばれるLSMフック内での処理が、数回のメモリアクセスとビット演算のみ（サブナノ秒）で完結する。
* **ログ爆発の防止:** 正規プロセスの無害なシステム通信が監査ログのバッファ（NetlinkのENOBUFS等）を枯渇させる事態を未然に防ぐ。
* **ゼロトラストの維持:** 対象をソケットやパイプ等の「永続化されない名無しオブジェクト」に限定しているため、攻撃者がこの仕組みを悪用してディスク上の重要ファイル（`/etc/shadow` 等）にアクセスすることは構造上不可能である。

### 4.5 Ticket 仕様（共通）

#### (1) Ticket に含める必須情報（Key / Value）

**Subject（主体）**

* `uid`: 対象ユーザー
* `origin_program_id`: 実行バイナリ識別子 (Dev + Inode)
* `origin_script_id`: スクリプト識別子 (Dev + Inode, 未使用時は0:0)
* **`origin_applet_hash`**: Multi-call Binary用識別ハッシュ (teald計算値)

**Object（客体）**

* `object_id`: 対象リソース識別子 (Dev + Inode)、主体コンテキスト型の場合は 0:0 とする

**Action（操作）**

* `op`: 論理操作マスク

**Meta（管理情報）**

* `expires_at`: 有効期限（短期）
* `uses_left`: 残り使用回数（原則 1）
* **`ticket_id`**: 失効/監査用ID（u64）
* **`policy_epoch`**: ポリシー評価時の世代。MPAの場合は承認元の世代と一致させ、送信時点の現在世代で再ラベルしない。

#### (2) Intent/Reality ハッシュ

* `intent_hash` / `reality_hash` は監査ログおよびUser空間での照合用に保持するが、Fast Path の照合キーとしては使用しない。

### 4.6 Multi-call Binary 対応フロー

`busybox` のような単一バイナリが、起動名 (`argv[0]`) によって振る舞いを変える場合の対応。

1. **Slow Path:** カーネルは `applet_name` (例: "ls") を `teald` へ送る。
2. **Teald 判定:** ポリシーに基づき `applet_name` を検証し、ハッシュ化 (u64) して Ticket に含める。
3. **Fast Path:** カーネルは実行時の `argv[0]` 等から簡易ハッシュを計算し、キャッシュ内の `origin_applet_hash` と照合する。
   * appletの適用可否は実際のTicket発行・照合条件に従う。未取得の識別子を正規の照合成功と同一視しない。

### 4.7 事前承認チケットの遅延バインディング (Strict Context Lazy Binding、C2改訂)

オペレーターの事前申請と人間承認（MPA）により得られた承認を、実際のREQで得たDev/Inode等の情報に束縛する。事前承認時点で対象のinodeを決め打ちせず、JIT Hydrationを用いる。これにより対象識別子の古さによる問題を抑制するが、全TOCTOU競合や監査完全性の保証を意味しない。

#### (1) データ構造と格納先

| 状態 | 格納先 | 意味 |
|---|---|---|
| 承認待ち `PreApprovalDraft` | `state.fast.drafts` | Rule ID、Draft ID、評価・作成Epoch、MPA状態 |
| 承認済み未実体化 `ApprovedTicket` | `state.fast.approved` | 承認元Epochを保持する一回の承認選択元 |
| Ticket監査レコード | `TICKET_AUDIT_RECORDS` | EpochとIDによる監査相関用メタデータ。カーネル認可の正本ではない |
| カーネルTicket | カーネル内キャッシュ | カーネル側でEpoch等の登録・使用条件を検証する |

#### (2) 作成・承認確定

1. `teal-cli ticket <rule-id>` は取得したルールとそのsnapshotのEpochでDraftを作る。管理操作の既存認証、重複、遷移gateの検査に加え、`register_draft_locked()` はEpoch 0・Rule ID不一致を拒否する。
2. `teal-cli approve <draft-id>` は既存の署名・PAM認証・公開鍵再検証を経て承認を記録する。`MpaState::insert_approver()` は記録済み承認のEpochを確認し、`try_aggregate_for_epoch()` は承認対象と全 `ApproverAction.epoch` が同一非ゼロEpochである場合のみ既存BLS集約を許す。Draft、個別REQ、管理操作の確定経路で適用する。BLS署名対象メッセージの形式は変えない。
3. しきい値成立後、`ApprovedTicket::from_draft()` はDraftの非ゼロEpochと取得したルールのEpochを照合する。`publish_approved_draft_locked()` は管理権限を再検証し、Draft ID・承認元Epochと一致する場合にのみ `state.fast.approved` に登録する。`MGMT_EXEC_LOCK` の既存排他を維持する。

#### (3) 承認の利用・実体化

- NeedApprovalの評価時に `FastState::take_approved_for_epoch()` をAppStateロック下で呼ぶ。評価Epochが非ゼロで現在snapshotのEpochに一致し、Rule IDと承認元Epochがともに一致する承認だけを取り出して消費する。古い承認は選択しない（この関数では不一致のエントリを消去しない）。古い評価によって新しい承認を消費しない。
- 承認がなければ即DENYとし、そのREQを後から承認できる `pending_requests` として登録しない。事前承認を新たに取得して別REQを発生させる。
- 正常な承認をREQの実コンテキストでHydrationする。payloadのEpochは承認元Epochのままとし、`reply_to_kernel()` でも認可元Epochを照合する。
- 送信順序は **APPROVE → 任意のキャッシュ準備と監査メタデータ登録 → TICKET_ADDの公開**。キャッシュ失敗時も正当な一回の認可応答を維持し、追加DENYを誘発しない。MPA承認の自動復元は行わない。

#### (4) 既存の個別REQ承認経路

`finalize_entry_approval()` は `entry.policy_epoch`、管理承認Epoch、現在snapshotの一致、MPA成立・全署名Epochを検証する。キュー容量を予約後に権限を再検証し、元のEpochでAPPROVEを投入する。`PendingEntry::prepare_cache()` はRule ID・各Epoch・TTL・回数・ticketable条件等を検査し、任意のpayloadとメタデータを返す（グローバルマップを変更しない）。`queue_prepared_entry_cache()` はID・Epoch・Rule IDを照合し、元のREQのPAM認証情報による既存発行条件を適用する。TX公開前に相関メタデータを登録し、送信結果を追跡する。AUDITでは認可応答やこのキャッシュを送らない。現在の通常NeedApproval経路を後承認方式へ変更するものではない。

#### (5) INFO・失効・回収

消費・失効通知は `TICKET_AUDIT_RECORDS` を元のEpochとIDで照合する。発行前の承認済みDraftとは別であり、退役・欠落・回収は第7.12節に従う。

### 4.8 PAT (Post-Approval Ticketing)

Slow Path で同一操作が短時間に再発するケース（I/Oリトライ等）を高速化する任意拡張機能。

* 照合キーは IBTC と同様に `Dev + Inode` のみとし、コンテンツハッシュ検証は行わない。
* `pat_enabled`: false（デフォルト無効）

### 4.9 失効・GC・世代管理

#### 無効化・削除フロー

認可状態と監査メタデータは独立して回収する。INFOはbest effortであり、監査ファイルへの書き込み完了とカーネルキャッシュの削除は同期しない。

1. **消費完了 (Consumption):** `uses_left == 0` になった瞬間、カーネルは `INFO:CONSUMED` イベントを生成する。
2. **期限切れ (Expiration):** アクセス時に `expires_at` 切れを検知した場合、設定により `INFO:EXPIRED` を発行する。
3. **メモリ解放:** カーネルのキャッシュ回収と監査相関情報の保持は別管理とする（第7.12節）。

### 4.10 ポリシー世代管理 (Epoch) の運用モデル

`policy_epoch` は、システム全体の権限状態を **O(1)** で瞬時に転換する機構である。

1. **基本メカニズム:**
   
   * カーネルはグローバル変数 `current_epoch` を保持。
   * Fast Path 判定時、`ticket_epoch != current_epoch` ならば即時無効（Cache Miss）とする。

2. **推奨ユースケース:**
   
   * **ポリシー更新時:** 設定リロード時に Epoch をインクリメントし、古いルールのチケットを一括無効化する。
   * **一時認可の失効:** `teal-cli flush` は管理認可後にEpochを更新し、旧キャッシュ・Draft・承認済み未実体化Ticket・未決承認を無効にする。modeは維持し、ネットワーク封鎖や既存FDの取消ではない。is_flushedは成功したFLUSHでtrue、実際のAUDIT→ENFORCE STARTでfalseとなる（同一modeのno-opでは更新しない）。
   * **定期再審査:** 1日1回などの定期更新で、権限の永続化（メモリリーク）を防ぐ。

3. **C1の世代整合性（実装済み）:**
   * APPROVE、評価結果に基づくTicketは同じ評価時Epochを保持する。AUDIT NotManagedのTicket生成にも評価時Epochを明示して渡す。
   * カーネルの既存TICKET_ADD処理は有効回数を持つ登録対象について、READY・非ゼロEpoch・現在Epochとの一致を検証する。旧EpochのTICKET_ADDは登録されない。`uses_left=0` のTicketは登録せずに処理する。
   * 認可確定は第3.1.1節に従う。世代更新は論理的な失効と物理的な回収を区別し、全処理が瞬時またはO(1)で終了することを保証しない。

4. **C2の世代整合性・発行条件（実装済み）:**
   * 通常Allowは `pre_approval.ttl_sec > 0` かつ（`max_uses > 0` または明示的SILENT_IO）を満たす場合にpayloadを準備する。生成後も `uses_left=0` を除外する。SILENT_IOの既存Prefixディレクトリ包括化（ディレクトリ実体取得成功時に `uses_left=u32::MAX`）は維持する。通常の `max_uses=0` ではTicket ID採番、payload・相関情報の生成、TICKET_ADDを行わない。
   * MPAは承認元Epochを認可の根拠とし、ゼロ利用回数等で再利用キャッシュが不要でも、正当な承認に基づく一回の認可は可能とする。旧承認の利用拒否はキャッシュ条件とは独立する（第4.7節）。
   * AUDITのMatched経路は Allow/AuditOnly、非ゼロ `ticket_profile.flags`、正のTTL、正の `max_uses`、非ゼロ評価Epochをすべて満たす場合にpayloadを準備する。flags=0のAllow、NeedApproval等ではこのキャッシュを生成しない。AUDITの実操作は通常ポリシー評価によりブロックしない。NotManagedの予約ID `T-000000000` は従来の特殊な抑止キャッシュとして扱い、評価Epochを保持する。通常の相関メタデータを登録しない。
   * `TicketPayload::is_cacheable_for_epoch()` で非ゼロ・評価Epoch一致・正の回数を確認し、`send_ticket_add()` でもゼロEpochとゼロ回数を拒否する。既存の遷移gate、送信時snapshot照合、カーネルREADY/Epoch検査を維持する。キュー投入済みでも後段で登録されないことがある。
   * 正式実装と試験専用バイナリによる検証結果は `C2-verification-report.md` を参照。START/STOPの世代更新はC3、INFO相関の寿命管理はC4で実装・検証済み。同一Epoch内のAPPROVE不成立とキャッシュ発行の関係は別途仕様判断を要する。

### 4.11 スクリプト実行主体のキャッシュ最適化 (Script Identity Optimization)**

スクリプト（例: `python app.py`）実行時の Fast Path 判定において、毎回パス文字列から Inode を解決することは、I/O負荷および TOCTOU (Time-of-Check Time-of-Use) 脆弱性の観点から推奨されない。
そのため、以下のキャッシュ機構を実装する。

1. **メタデータ生成時のキャッシュ (`bprm` Hook):**
   プロセス生成時（`bprm_check_security` 等）、インタープリタ経由の実行を検知した場合、そのスクリプトファイルの `Dev:Inode` を取得し、タスク構造体（`teal_task_meta`）に保存する。
2. **O(1) 判定:**
   `teal_file_open` 等の Fast Path 判定時は、ファイルシステムへのアクセスを行わず、Ticket 内の `origin_script_id` と、タスク構造体にキャッシュされた `script_id` を整数比較するだけで判定を完了させる。

---

## 5. カーネルモジュール制御フックおよびアクション定義

### 5.1 現行LSMフック・操作の対応

| 操作文字列 | LSM hook | Event bit | Policy engine ActionのJSON表記 |
|---|---|---:|---|
| READ | file_open | 1 | READ |
| WRITE | file_open | 2 | WRITE |
| EXECUTE | bprm_check_security | 4 | EXECUTE |
| DELETE | path_rmdir | 8 | FILE_DELETE |
| UNLINK | path_unlink | 16 | FILE_UNLINK |
| RENAME | path_rename | 32 | FILE_RENAME |
| CHMOD | inode_setattr | 64 | FILE_CHMOD |
| CHOWN | inode_setattr | 128 | FILE_CHOWN |
| CONNECT | socket_connect | 256 | NET_CONNECT |

READ/WRITEはopen時の制御であり、個々のread/write syscall、既に開かれたFDの再認可を意味しない。task_alloc、bprm_committed_credsはタスク状態管理等に使用する。対象のパス・inodeの取得は万能なResource Identity Managementではない。

### 5.2 カーネル内部イベントとポリシーアクションのマッピング定義

REQは実操作を `TEAL_ATTR_ACTION` の文字列で伝える。上表のbitはカーネルイベントおよび対応する操作マスクの識別に用い、`TEAL_ATTR_OP` はTicket登録の操作マスク、`TEAL_ATTR_GUARD_OP_MASK` はGuardの操作マスクとして区別する。C5b5でEVENT_UNLINKをUNLINKへ修正し、ディレクトリ削除のEVENT_DELETEはDELETEのままとした。

C5c6のGuardコンパイルでは明示された複数操作の正確な和集合を使用する。例えばWRITEとUNLINKはREAD/EXECUTE等を追加しない。空・wildcard・未対応操作は保守的に処理する。RENAMEの旧・新対象は区別して照合する。Guard digest一致はコンパイル済み正規化Guardデータの照合であり、カーネルのエントリ直接dumpではない。

### 5.3 CONNECTの認可境界（C5b5）

名前付きAF_UNIXソケットの接続先指定ルールはSlow Pathで正確に評価する。MPA許可と利用回数は別の名前付きソケットへ伝播しない。汎用ファイルTicketによるCONNECTキャッシュを使用しない。

抽象UNIXソケットの高速化は明示的な客体非依存の主体権限（SubjectOnly ALLOW、SILENT_IOまたはNAMELESS_IPC）と安全な適用条件に限定する。スクリプト・applet・ログインコンテキスト・時間等の制約を無視して高速化しない。カーネルでも抽象UNIXの場合に限定する。pathlessは意図された属性欠如であって、別のパスを復元しない。

IP接続、ポート、ネットワーク名前空間、名前付き・抽象UNIXソケットの統一エンドポイント識別はTEAL-NETの設計課題である。現行の名前付きUNIXソケット検証をIP通信制御や別名耐性の保証に拡張しない。

---

## 6. インターフェース実装仕様 (TLV/バイナリ通信プロトコル)

**【変更の背景】**
従来採用していたコロン（`:`）およびスペース区切りのプレーンテキスト通信は、プロセス名（`APPLET`）やファイルパス（`PROGRAM`, `TARGET`）に区切り文字が含まれた際にパースエラーやプロトコル破壊を引き起こす脆弱性が判明した。これを解決し、かつシリアライズ/デシリアライズのCPUオーバーヘッドを削減するため、**Generic Netlinkを用いたTLV（Type-Length-Value）バイナリ通信**へと仕様を移行する。

**実装ノート:** `INFO` メッセージには可変長の `args` 文字列を含めない。これはメモリアロケーションのオーバーヘッドとNetlink帯域を節約するためである。Fast Path においては I/O 負荷回避のため**この処理を行わない**ことを標準とする。

#### 通信チャネル

**Generic Netlink Socket (必須)**

* Family Name: `teal_ctrl`

-----

### 6.1 Netlink コマンド定義 (Message Types)

カーネル・ユーザー空間間でやり取りされるメッセージ種別（Command）を以下の通り定義する。

| コマンド名                 | 方向            | 役割                     | 従来の文字列コマンド       |
|:--------------------- |:------------- |:---------------------- |:---------------- |
| `TEAL_CMD_REQ`        | Kernel → User | Slow Path における承認要求     | `REQ:...`        |
| `TEAL_CMD_INFO`       | Kernel → User | Fast Path の消費/失効・Epoch不一致拒否通知 | `INFO:...`       |
| `TEAL_CMD_INFO_STATUS` (16) | User ↔ Kernel（登録済みTX） | 任意read-only統計、schema v1 | — |
| `TEAL_CMD_APPROVE`    | User → Kernel | 評価Epoch付き許可要求・カーネル側確定       | `APPROVE <id>`   |
| `TEAL_CMD_DENY`       | User → Kernel | 判定結果（拒否）とWake up       | `DENY <id>`      |
| `TEAL_CMD_TICKET_ADD` | User → Kernel | Fast Path キャッシュの登録     | `TICKET_ADD ...` |

-----

### 6.2 Netlink 属性定義 (Attributes / TLV)

メッセージに付与される個々のデータフィールド（TLVのType/インデックス定義）を以下に定める。
これにより、**可変長文字列にコロンやNUL文字以外の任意のバイナリが含まれても安全に伝送可能**となる。
（※下表は既存の主要属性一覧であり、全属性の完全な列挙ではない。wire番号・型の正本はカーネル内 `teal_nl_attrs` / `teal_nl_policy` と対応するteald定義とする。C1関連属性を追記する。）

| 属性 (Attribute)             | データ型     | 格納されるデータ・用途                                                |
| -------------------------- | -------- | ---------------------------------------------------------- |
| `TEAL_ATTR_UNSPEC`         | -        | 未使用 (0)                                                    |
| `TEAL_ATTR_TRANS_ID`       | `u64`    | Transport ID (カーネル・User間の一意な通信ID)                          |
| `TEAL_ATTR_PID`            | `u32`    | プロセスID (`current->tgid`)                                   |
| `TEAL_ATTR_PPID`           | `u32`    | 親プロセスID                                                    |
| `TEAL_ATTR_SESSIONID`      | `u32`    | セッションID                                                    |
| `TEAL_ATTR_UID`            | `u32`    | 実効ユーザーID (`euid`)                                          |
| `TEAL_ATTR_GID`            | `u32`    | 実効グループID (`egid`)                                          |
| `TEAL_ATTR_PROG_DEV`       | `u32`    | 実行バイナリのデバイス番号 (Major:Minor結合値)                             |
| `TEAL_ATTR_PROG_INO`       | `u64`    | 実行バイナリのInode番号                                             |
| `TEAL_ATTR_PROGRAM`        | `String` | 実行バイナリの絶対パス (NUL終端)                                        |
| `TEAL_ATTR_ACTION`         | `String` | 操作種別 (`file_open`, `task_exec` 等)                          |
| `TEAL_ATTR_TARGET_DEV`     | `u32`    | 操作対象オブジェクトのデバイス番号（`dev_t`）                                 |
| `TEAL_ATTR_TARGET_INO`     | `u64`    | 操作対象オブジェクトのInode番号（`ino_t`）                                |
| `TEAL_ATTR_TARGET`         | `String` | 操作対象オブジェクトの絶対パス                                            |
| **`TEAL_ATTR_OP`**         | `u32`    | **操作フラグのビットマスク（ポリシー評価用、新設）**                               |
| **`TEAL_ATTR_EXPIRES_AT`** | `u64`    | **キャッシュチケット等の有効期限タイムスタンプ（新設）**                             |
| `TEAL_ATTR_SCRIPT_DEV`     | `u32`    | スクリプトのデバイス番号 (未使用時0)                                       |
| `TEAL_ATTR_SCRIPT_INO`     | `u64`    | スクリプトのInode番号 (未使用時0)                                      |
| `TEAL_ATTR_SCRIPT`         | `String` | スクリプトの絶対パス                                                 |
| `TEAL_ATTR_APPLET`         | `String` | マルチコールバイナリ用識別名 (`current->comm`) ※区切り文字衝突問題はTLV化により解消      |
| `TEAL_ATTR_LSM_LABEL`      | `String` | SELinux等のラベル ※バイナリ化に伴い16進数エンコードは不要とし、生文字列を送信               |
| `TEAL_ATTR_ARGS_HEAD`      | `String` | 引数の先頭部分 （最大128 bytes, Optional） ※正規化文字列の先頭のみを格納する軽量要約フィールド |
| `TEAL_ATTR_FLAGS`          | `u32`    | リクエスト属性ビットマスク                                              |
| `TEAL_ATTR_INFO_EVT`       | `u8`     | INFOイベント種別 (`0`: CONSUMED, `1`: EXPIRED, `2`: EPOCH_MISMATCH)                   |
| `TEAL_ATTR_USES_LEFT`      | `u32`    | 残り使用回数                                                     |
| `TEAL_ATTR_TICKET_ID`      | `u64`    | 監査・失効指定用のユニークID                                            |
| `TEAL_ATTR_EPOCH`          | `u32`    | ポリシー世代番号                                                   |
| `TEAL_ATTR_AUDIT_FLG`      | `u32`    | 監査挙動フラグ (`0x0`: Std, `0x1`: Silent, `0x2`: Strict)         |
| `TEAL_ATTR_APPLET_HASH`    | `u64`    | Multi-call Binary用識別ハッシュ                                   |

C1関連の属性番号（既存番号は変更しない）:

| 属性 | 番号 | 型 | 用途 |
|---|---:|---|---|
| `TEAL_ATTR_EPOCH` | 26 | u32 | APPROVEの評価Epoch、EPOCH_MISMATCH INFOの評価Epoch |
| `TEAL_ATTR_READY_VERSION` | 59 | u16 | REGISTER応答で要求するREADY protocol version=8 |
| `TEAL_ATTR_KERNEL_EPOCH` | 60 | u32 | EPOCH_MISMATCH確定時のKernel Epoch |
| `TEAL_ATTR_EVENT_TIME_NS` | 61 | u64 | Kernel INFOイベント時刻（CLOCK_REALTIME ns） |
| `TEAL_ATTR_REQ_EPOCH` | 62 | u32 | REQ受理時のEpoch（必須、未READYの場合0） |

新旧kernel/tealdの混在をサポートしない。REGISTER応答の版を厳密に検証し、不一致で通常稼働へ進まない。対応版を対で配備する。

#### 6.2.1 破壊的変更（DELETEアクション）時における客体コンテキスト抽出仕様

ファイル削除（UNLINK）およびディレクトリ削除（DELETE）は、操作完了後に「対象がVFS上から抹消される」という破壊的変更の特性を持つ。そのため、LSMフック（`path_unlink` / `path_rmdir`）が実行されるタイミング（削除の実行直前）において、カーネルモジュールは以下のルールに従って客体コンテキストを凍結の上、Netlink属性へパッキングしなければならない。

* **`TEAL_ATTR_ACTION` の設定**: path_unlinkはUNLINK、path_rmdirはDELETEを通知する。
* **`TEAL_ATTR_TARGET` の抽出**: 削除フックに渡された `const struct path *dir` と `struct dentry *dentry` から `struct path` を再構成し、カーネル内関数（`d_path` 等）を用いてヌル終端の絶対パス文字列（最大 `PATH_MAX`）を安全にバッファへ展開・格納する。
* **`TEAL_ATTR_TARGET_DEV` の抽出**: 削除対象オブジェクトを保持するファイルシステムのスーパーブロックからデバイス番号を取得（`dentry->d_sb->s_dev`）し、`u32` 型のネットワークバイナリデータとして格納する。
* **`TEAL_ATTR_TARGET_INO` の抽出**: 対象 `dentry` が有効な inode を保持していることを確認の上、`d_inode(dentry)->i_ino` から inode 番号を `u64` 型として抽出・格納する。

-----

### 6.3 メッセージ構成要件

#### 6.3.1. REQ（承認依頼: `TEAL_CMD_REQ`）

カーネルがSlow Path時に送信する。従来文字列として結合していた25フィールドの情報を、個別のAttributeとしてNetlinkメッセージにパッキング（`nla_put`）して送信する。

* **必須属性:** `TRANS_ID`, `PID`, `UID`, `PROG_DEV`, `PROG_INO`, `PROGRAM`, `ACTION`, `APPLET` 等、対象特定に必要なメタデータ。受理時の `REQ_EPOCH` は必須で、現行Epochに読み替えない。

#### 6.3.2. INFO（状態通知: `TEAL_CMD_INFO`）

`INFO_EVT` によりpayloadを区別する。従来のTicket消費・失効は0/1。C1の実際のEpoch不一致拒否は2。識別子欠損・重複・不正種別は受信側で拒否する。

- 0/1: Ticket INFO（元の `EPOCH`、`EVENT_TIME_NS`、`TICKET_ID`, `UID`, `USES_LEFT`, `PROG_DEV`, `PROG_INO`, `TARGET_DEV`, `TARGET_INO` 等）。
- 2: `TRANS_ID`, `EPOCH`, `KERNEL_EPOCH`, `EVENT_TIME_NS`、確定時に採取したUID/PID/PROGRAM/ACTION/TARGET/NEW_TARGETと対応するdevice/inode。Ticket INFOとして解釈しない。

EPOCH_MISMATCHは正規送信元の未決REQが実際にEpoch不一致でDENYに確定した場合のみ通知する。既決・終了済みIDは対象外。送信は既存RX経路を使用するbest effortとし、通知失敗は確定結果を覆さない。カウンタとrate-limited診断を保持する。欠損/0・READYなしは別の運用診断とする。

#### 6.3.2a APPROVE / DENY（C1）

- APPROVE: `TRANS_ID` (u64) + `EPOCH` (u32、非ゼロの評価Epoch)。
- DENY: `TRANS_ID` (u64)。Epoch照合は追加しない。
- 判定・errno・ロック順序は第3.1.1節を参照。tealdは通常応答の同期ACK待機を追加しない。

#### 6.3.2b INFO_STATUS（C5e）

登録済みTXを通じてKernel INFO統計を取得する任意のread-only診断である。コマンド番号16、独立schema version 1、属性63〜88（version、RX port、registration generation、取得開始/終了の単調時刻ns、3種別×7個のu64カウンタ）および既存のEpoch/READY属性を使用する。wire順序・型の正本はカーネルの属性定義とtealdのinfo_status.rs。INFO自体のwireやREADY protocol v8は変更しない。

送信元、family、sequence、command、schema、属性の長さ・重複・必須項目、登録情報、取得時刻範囲を検証し、期限内に正規応答を取得できない場合は統計取得不能と扱う。旧カーネルに対する未対応診断は認可プロトコルの不一致とは区別し、0の統計を返したものとみなさない。統計応答をINFO laneへ投入しない。

#### 6.3.3. TICKET_ISSUE (許可応答とキャッシュ発行: `TEAL_CMD_TICKET_ADD`）

`teald` からカーネルへFast Path用キャッシュ（チケット）の登録を指示する。待機REQの認可確定はAPPROVE/DENYの責務であり、TICKET_ADDはそれと別の処理である。ENFORCEの通常認可応答ではAPPROVEを先に投入し、必要な場合のみTICKET_ADDを投入する。評価Epochを保持し、カーネルで登録条件を検証する（第3.1.2節、第4.10節）。C2によるwire形式変更はない。

* **属性の必須要件:**
  * **客体バインディング型**チケットを発行する場合: `TARGET_DEV`, `TARGET_INO` を必須とする。
  * **主体コンテキスト型**チケットを発行する場合: `TARGET_PID` または `TARGET_CRED_ID` を必須とする。この場合、特定の実体ファイルに依存しないため、`TARGET_DEV`, `TARGET_INO` は**省略可（またはゼロ埋め）**として扱う。
* **フラグ定義 (Ticket Flags):**
  * `0x01 (SILENT_IO)`: このプロセスが行うテンポラリファイルや無名ファイルへのI/Oについて、`teald` への `REQ` 送信と監査ログ生成を抑制し、カーネル内で自動許可する。
  * `0x02 (INHERIT)`: `fork` および `exec` 時に、このチケットの権限（有効期限および `SILENT_IO` 等のフラグ）を子プロセスへ自動的に継承させる。

-----

### 6.4 構造体定義 (C言語) のアップデート

カーネル内の構造体 `struct teal_request` は変更不要だが、文字列フォーマット化（`snprintf`）処理はすべて削除され、代わりに Netlink 用のパッキング関数群（`nla_put_u32`, `nla_put_string`, `nla_put_u64` 等）へ置き換えられる。

これにより、カーネル内の処理において\*\*「文字列バッファの長さ計算」や「区切り文字のエスケープ」といった不要なオーバーヘッドが消滅\*\*する。

-----

#### 6.5 データ取得責務分界 (Data Responsibility Matrix)

競合状態（TOCTOU）の回避とシステムパフォーマンスの最適化のため、各情報の取得責務を以下のように規定する。

| データ項目                          | 取得場所             | 理由・実装方針                                                                                                                                                               |
| ------------------------------ | ---------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **PID, UID, GID**              | **Kernel**       | プロセス属性の基本情報であり、後から変更される可能性があるため。                                                                                                                                      |
| **PPID, SessionID**            | **Kernel**       | 親プロセスの消失やセッション離脱による追跡不能リスクを回避するため。                                                                                                                                    |
| **Target Inode (および関連デバイス番号)** | **Kernel**       | **【必須】** パス解決時のTOCTOU攻撃（シンボリックリンク差し替え）を完全に防ぐため。**`teald` (ユーザー空間) は、いかなる場合（事前承認時を含む）もファイルシステムにアクセスして `inode` の自己解決を行わない。**必ずカーネルがフックした瞬間の絶対不変の識別子（REQ経由で受信したもの）を使用する。 |
| **LSM Label**                  | **Kernel**       | プロセスの `exec` 等によるドメイン遷移前の状態を正確に記録するため。                                                                                                                                |
| **Applet Name**                | **Kernel**       | BusyBox等のマルチコールバイナリにおいて、実行された瞬間の機能名 (`comm`) を特定するため。                                                                                                                 |
| **Arguments (head)**           | **Kernel**       | 重要コマンドに限り、実行時の引数をカーネル内でキャプチャする（戦略的選別）。                                                                                                                                |
| **File Hash**                  | **User (teald)** | カーネル内でのハッシュ計算負荷を回避するため、通知受信後に `teald` が計算する（リスク受容）。                                                                                                                   |
| **SSH/Env Context**            | **User (teald)** | 環境変数のパース負荷をカーネルから排除するため、`SessionID` をキーに `teald` が解決する。                                                                                                               |

---

## 7. 監査ログと証跡管理 (Audit & Evidence)

### 7.1 リクエストID体系と役割 (Identity Strategy)

TEALシステムでは、カーネル通信の効率性と監査ログの追跡性を両立するため、以下の2種類のIDを使い分ける。

1. **Transport ID (Kernel Space: `u64`)**
   
   * **定義:** REQ メッセージ（`TEAL_CMD_REQ`）に含まれる **`TEAL_ATTR_TRANS_ID` 属性**。
   * **生成:** デバイスドライバー（teal_lsm）が内部カウンタ (`atomic64_inc`) を用いて生成する連番。
   * **役割:** カーネルと `teald` 間での通信ハンドシェイク用。ホストの稼働期間（ドライバーロード中）のみ一意性が保証される。
   * **ログ:** 原則として監査ログには記録しない（デバッグ用トレースを除く）。

2. **Audit ID (User Space: `UUID`)**
   
   * **定義:** 監査ログ（JSON）の `id` フィールド。
   * **生成:** `teald` が `REQ` を受信し、内部でリクエスト構造体を生成した瞬間に発行する。
   * **形式:** **UUID v7 (Time-ordered)** または v4。
   * **役割:** 分散環境および長期保存における一意な識別子。SIEMや外部システムでの検索キーとして使用する。

**実装要件:**
`teald` は受信した `Transport ID` と生成した `Audit ID` をメモリ上で紐付けて管理し、カーネルへの応答（Allow/Deny）には必ず `Transport ID` を使用すること。

### 7.2 パス解決とログエンリッチメント (Path Resolution Strategy)

カーネルから受信する `INFO` メッセージにはファイルパスが含まれないため、`teald` はログ保存時に以下のロジックでパス情報を復元（Enrichment）する。

1. **Intent Binding (推奨・高速):**
   
   * 受信した `ticket_id` (u64) を **システム標準ID形式 (`T-<seq>`) に変換** し、これをキーとして、`teald` がメモリ内に保持している「発行済みチケット台帳（Intent Ledger）」を検索する。
   * チケット発行時に使用したパス（例: `/etc/shadow`）をログの `path` フィールドに転記する。
   * **メリット:** 高速であり、チケット発行時の「意図（Intent）」と実際の「結果（Reality）」を正確に紐付けられる。

2. **Inode Reverse Lookup (補完・低速):**
   
   * チケット情報が見つからない場合（再起動後など）、または監査専用モードの場合、`find` やファイルシステム走査を用いて `inode` からパスの逆引きを試みる。
   * ※負荷が高いため、必要最小限の利用に留める。

### 7.3 データ構造 (A) Fast Path Log Schema (Ticket Consumed)

Fast Path ログは、カーネルキャッシュ（チケット）に基づいて自動許可された操作の記録である。
**設計思想（案B - Performance Optimized）:**
頻繁に発生するイベントであるため、カーネルからの通信オーバーヘッドを最小化する。したがって、可変長のコマンド引数（args）や環境変数はカーネルから送信せず、ログ上では**チケット発行時の意図（Intent）**への参照、または省略とする。

* **目的:** 「いつ、誰が、どのチケットの権利を行使したか」の記録 (Proof of Use)
* **特徴:** 軽量、高頻度、引数はチケット発行時に検証済みとみなす

```json5
{
  "ver": "1.5",
  "id": "UUID-fast-...",        // Log Entry ID
  "type": "TICKET_CONSUMED",    // Fast Path
  "ts": "2026-02-09T10:10:00Z",
  "host": "prod-db01",

  // 1. Reality (実行事実)
  "syscall_context": {
    "uid": 1000,
    "pid": 4530,
    "action": "exec", // または open, unlink 等

    // Subject (実行主体)
    "subject": {
      "path": "/usr/bin/cat",   // inodeから解決
      "hash": "sha256:e3b0c44...", // tealdがバイナリから事後計算（改変検知用）

      // 【注意】Fast Pathではパフォーマンス優先のため、
      // 実行時の生引数（Raw Args）は記録しない。
      // 具体的な引数制限は Ticket ID に紐付く Slow Path ログを参照する。
      "args": null 
    },

    // Object (操作対象)
    "object": {
      "path": "/etc/shadow",    // inodeから解決
      "inode": 9999
    }
  },

  // 2. Authorization Reference (承認の根拠)
  "ticket_context": {
    "ticket_id": 1001,          // ← Slow Path (Ticket Issued) ログとの紐付けキー
    "uses_left": 0,             // 残り回数
    "policy_rule": "admin_ops_01"
  }
}
```

### 7.4 リクエストID生成と管理 (Request ID Strategy)

システム全体の追跡性（Traceability）とカーネル通信の効率性を両立するため、内部処理用IDと監査用IDを明確に分離して実装する。

1. **Transport ID (Kernel Space: `u64`)**
   
   * 定義: struct teal_request 内の `id` メンバ。
   * 生成: カーネルモジュール内で `atomic64_inc_return` 等を用いて生成される単調増加整数。
   * 役割: カーネルと `teald` 間での一時的なリクエスト/レスポンスの紐付け（ハンドシェイク）にのみ使用する。
   * スコープ: ホストの稼働期間中のみ一意（再起動によりリセットされる）。

2. **Audit ID (User Space: `UUID`)**
   
   * 定義: 監査ログ（JSON）内の `id` フィールド。
   * 生成: teald が `REQ` メッセージを受信し、内部でイベントオブジェクトを生成した瞬間に発行する。
   * 形式: **UUID v7 (Time-ordered)** の採用を推奨する。これにより、分散環境での一意性と時系列ソート性能を両立させる。
   * 役割: ログ解析、SIEM連携、および長期的な監査証跡の識別子。

**実装要件:**
`teald` はメモリ上で `Transport ID` と `Audit ID` のマッピングを管理し、カーネルへの応答（`APPROVE/DENY`）には `Transport ID` を使用し、外部へのログ出力には `Audit ID` を使用すること。

### 7.5 データ構造 (B) Slow Path Log Schema (Interactive Decision)

Slow Path（同期承認時）のログは、`teald` が下した判定結果およびキャッシュ戦略に応じて、以下の3種類の `type` を使用する。
特に **`ACCESS_DENIED` は攻撃検知における最重要イベント** として扱われる。

**C1の監査上の区別:** 以下の従来ログの「許可」「発行」はポリシー評価・承認完了・発行処理を表す。通常のAPPROVE送信はカーネル認可確定の同期証明ではない。`ACCESS_ALLOWED` はTicketを伴う場合もある。`TICKET_ISSUED` はLazy Bindingの事前承認完了時にも記録される。実際のEpoch不一致拒否は独立した `EPOCH_MISMATCH` で記録する（第7.11節）。

1. **`TICKET_ISSUED` (承認完了・発行処理):**
   
   * Lazy Bindingの事前承認完了時にも出力する。カーネルへの登録確定を単独では示さない。
   * 後続の `TICKET_CONSUMED` (Fast Path) ログとの相関に用いる。
   * ticket_context を持つ。

2. **`ACCESS_ALLOWED` (評価・許可応答の記録):**
   
   * キャッシュを伴う場合と伴わない場合がある。C2では投入失敗・NoCacheの場合に通常Ticket IDを付与しない。
   * AUDITでは実操作が許可されてもRESULTにNEEDAPPROVAL等のポリシー評価が記録され得る。
   * 通常のキャッシュなし認可では後続の同一操作も再度Slow Pathで評価する（他の有効なキャッシュ等がない場合）。

3. **`ACCESS_DENIED` (拒否):**
   
   * ポリシー違反または承認者による否決が発生した状態。
   * **対象操作の実行およびチケットの発行が共にブロックされる。**

**JSONスキーマ例 (ACCESS_DENIED の場合):**

```json5
{
  "ver": "1.5",
  "id": "UUID-deny-...",            
  "type": "ACCESS_DENIED",          // ★重要: アクセス拒否ログ
  "ts": "2026-02-09T10:05:00Z",
  "host": "prod-db01",

  // 1. 拒否された操作内容 (Reality)
  "syscall_context": {
    "uid": 1000,
    "pid": 4523,
    "action": "exec",           
    "subject": { 
        "path": "/usr/bin/curl",
        "hash": "sha256:bad_hash..." 
    },
    "object": { 
        "path": "192.168.1.50",
        "kind": "network"
    }
  },

  // 2. 拒否の根拠 (Policy Eval)
  "policy_eval": {
    "rule_id": "block_outbound_traffic",
    "decision": "DENY",
    "cache_policy": "none"

    // 発行されたチケット情報 (キャッシュ有効時のみ存在)
    "issued_ticket": {
      "ticket_id": "T-a1b2c3d4e5f6",  // 発行された動的チケットID
      "ttl_sec": 3600                  // 有効期限
    }
  },

  // 3. 拒否理由詳細 (Denial Reason)
  "denial_reason": {
    "code": "POLICY_VIOLATION",
    "message": "Outbound connection to unauthorized IP is blocked."
  }
}
```

**JSONスキーマ例 (teal-cli start許可 の場合):**

```json5
{
  "timestamp": "2026-02-15T10:00:00Z",
  "req_id": "550e8400-e29b-41d4-a716-446655440000",
  "type": "INTERACTIVE_DECISION",
  "log_version": "1.0",
  "syscall_context": {
    "subject": {
      "pid": 4021,
      "uid": 1000,
      "comm": "teal-cli",
      "exe_path": "/bin/teal-cli",
      "args": ["start"]
    },
    "object": {
      "path": "system:mode/enforce",  // ★仮想パス
      "inode": 0,
      "fs_type": "none"
    }
  },
  "policy_eval": {
    "rule_id": "admin_change_mode_01",
    "rule_description": "Enforceモードへの移行承認",
    "matched_file": "00-admin.json",
    "mpa_level_required": 2,
    "decision": "ALLOW"
  },
  "mpa_proof": {
    "threshold": "2-of-3",
    "approvers": [ ... ]
  }
}
```

#### 7.5.1 ログ種別定義 (Log Types)

監査ログのトップレベルフィールド `type` には、イベントの発生要因と処理経路（Path）を識別するため、以下の列挙値（SCREAMING_SNAKE_CASE）を使用する。

| ログ種別 (type)                | 分類        | 説明・発生タイミング                                                                          |
| -------------------------- | --------- | ----------------------------------------------------------------------------------- |
| **`INTERACTIVE_DECISION`** | Slow Path | **承認判定**                                                                            |
|                            |           | 承認フローを経て許可されたログ。**チケットが発行された場合、そのIDとTTL情報を含む。**                                     |
| **`ACCESS_ALLOWED`**       | Slow Path | **自動許可**                                                                            |
|                            |           | ポリシーにより即時許可されたログ。**`ttl_sec > 0` の設定によりチケットが発行された場合、その情報を含む。**                      |
| **`ACCESS_DENIED`**        | Slow Path | **アクセス拒否**                                                                          |
|                            |           | ポリシー評価の結果、拒否（`deny`）された場合、または不正なリクエストとして破棄された時点で記録される。                              |
| **`TICKET_CONSUMED`**      | Fast Path | **チケット使用**                                                                          |
|                            |           | 発行済みチケットがカーネル内の Fast Path キャッシュでヒットし、ユーザ空間 (`teald`) を介さずに高速処理されたイベント。              |
|                            |           | ※ カーネルからの `INFO` 通知に基づき非同期で記録される。                                                   |
| **`TICKET_EXPIRED`**       | Internal  | **チケット期限切れ**                                                                        |
|                            |           | 発行されたチケットが一度も使用されないまま TTL (Time To Live) を経過し、ガベージコレクション（Sweeper）によって破棄された時点で記録される。 |

`EPOCH_MISMATCH` はカーネルが確定した世代不一致DENYの独立種別であり、通常のポリシーDENYとは区別する。

### 7.6 監査チェーン (Audit Chain) と正規化モデル

TEALシステムの監査ログは、ストレージ効率と検証可能性を両立するため、リレーショナルな「監査チェーン」モデルを採用する。

1. **正規化 (Normalization):**
   
   * 重厚な承認情報（BLS署名、承認者のMFAコンテキストなど）は、**Slow Path ログ（チケット発行時）** にのみ記録する。
   * その後の繰り返し実行（Fast Path）は、`ticket_id` を介してこの親ログを参照する。

2. **検証プロセス (Verification):**
   
   * 監査ツールは、Fast Path ログの `ticket_context.ticket_id` をキーとして、対応する Slow Path ログを検索しなければならない。
   * **完全な証跡 = Fast Path ログ (実行事実) + Slow Path ログ (承認の正当性)**
   * これにより、数千回のバッチ処理実行（Fast Path）に対し、署名データ（Slow Path）を1つだけ保持すれば良いため、ログ容量を大幅に削減できる。

3. **ToCToU (Time-of-Check to Time-of-Use) 対策:**
   
   * Fast Path ログにも `syscall_context.subject.hash` を記録することで、承認時点（Slow Path）と実行時点（Fast Path）でバイナリが改変されていないことを事後検証可能にする。

### 7.7 コンテキスト解決とハッシュ検証 (Context Resolution)

`teald` は、カーネルからの `REQ` を受信した際、判定前に以下のロジックを用いて情報を補完（Enrichment）しなければならない。

1. **SSH / Login コンテキストの解決:**
   
   * pid から `/proc/<pid>/environ` を読み取り、`SSH_CLIENT`, `SSH_CONNECTION` 環境変数を抽出する。
   * または、`utmp`/`wtmp` データベースを参照し、`session_id` に紐付くログイン元 IP を特定する。
   * この処理は `Decision Worker` スレッド内で行い、承認者の UI に「誰がどこから接続しているか」を表示するために使用する。

2. **LSMラベルのデコード:**
   
   * `REQ` メッセージ内の `LSM_LABEL_HEX` フィールドを16進デコードし、元の文字列（例: `system_u:system_r:sshd_t:s0`）に復元する。
   * これにより、プロトコル上の区切り文字競合を回避しつつ、正確なコンテキストを記録する。

3. **実行バイナリのハッシュ計算:**
   
   * syscall_context.subject.hash は、`teald` が対象の `program` パスを `open()` し、SHA-256 を計算して付与する。
   * **TOCTOU対策:** カーネル側でバイナリがロックされているわけではないため、厳密には実行時点と乖離する可能性があるが、監査情報としては `teald` 視点でのハッシュを正とする。

4. **BLS 署名の集約:**
   
   * mpa_proof 内の `approvers` から個別の署名を集め、MPA Engine が BLS 署名集約（Signature Aggregation）を行う。
   * 集約された `aggregated_signature` のみが、最終的に発行される Ticket に含まれる署名と数学的に等価となる。

5. **TTY の特定:**
   
   * `/proc/<pid>/fd/0`, `1`, `2` のいずれかのシンボリックリンク先が `/dev/pts/` または `/dev/tty` で始まる場合、それを TTY とする。
   * デーモン等で TTY がない場合は `?` または `none` とする。

6. **SSH 接続情報の特定 (Ancestry Walk):**
   
   * 対象プロセスが `sudo` 等で環境変数を保持していない場合を考慮し、プロセスツリーを親 (`PPID`) 方向へ遡る。
   * 各プロセスの `/proc/<n>/environ` を解析し、最初に発見された `SSH_CLIENT` または `SSH_CONNECTION` 環境変数の値を採用する。

7. **認証方式 (Login Method) の特定:**
   
   * 環境変数 `SSH_USER_AUTH` が存在する場合、指定されたファイルを読み取り、認証方式（`publickey`, `password` 等）を記録する。
   * 取得できない場合（`sshd` 設定未対応時など）は、`unknown` を記録する。

### 7.8 コマンドライン引数の記録戦略 (Selective Argument Audit)

監査ログの完全性とシステムパフォーマンスのトレードオフを最適化するため、
コマンドライン引数 (`args`) の記録は「全件記録」ではなく、
以下の**「戦略的選別 (Targeted Audit Strategy)」**を採用する。

本仕様では、完全な引数列はカーネルから送信せず、
代わりに軽量な要約情報である `TEAL_ATTR_ARGS_HEAD` を用いる。

1. **デフォルト動作 (Applet Only):**
   
   * 一般的なコマンド（`ls`, `cat`, 自作アプリ等）については、
     **`<APPLET>` (プロセス名) のみを記録し、引数情報は送信しない。**
   * **理由:**
       ファイルアクセス制御においては Subject（誰が）と Object（何に）の情報で
       十分なケースが大半であり、不定長データを送るコストを回避するため。

2. **重要コマンドの選別記録 (Target List):**
   
   * 以下のカテゴリに属する「セキュリティ上重要なコマンド」に限り、
     **引数の先頭部分 (`ARGS_HEAD`)** をカーネルから抽出し、記録する。
   
   * `ARGS_HEAD` は完全な引数列ではなく、引数の要約情報である。
   
   * **対象例:**
     
     * **特権昇格・ID変更:** `sudo`, `su`, `doas`
     * **インタプリタ・シェル:** `python`, `perl`, `bash`, `sh`
     * **コンテナ・構成管理:** `docker`, `kubectl`, `systemctl`
   
   * **理由:**
       これらのコマンドは、引数によって挙動が大きく変化するため、
       先頭部分のみでも監査および異常検知に有効な情報となる。
     
     * **実装方式:**
       * **Phase 1:** カーネルモジュール内の静的配列（Allowlist）で対象を定義。
       * **Phase 2/3:** ユーザー空間 (`teald`) からの設定注入により、
         対象リストを動的に更新可能とする。

### 7.9 管理操作の監査 (Auditing Administrative Operations)

`teal-cli` を用いたシステムの状態変更（モード遷移やポリシー更新）は、セキュリティ上の最重要イベントである。したがって、これらのコマンド実行はカーネル空間のファイルアクセスと同様に、必ず `teald` のポリシー評価（Slow Path）を経由し、監査ログとして記録されなければならない。

#### 7.9.1. 監査対象コマンド

管理操作には設定された署名・ロール・信頼済みログインコンテキスト・MPAを適用する。START、STOP、FLUSH、POLICY_UPDATE、SHUTDOWN、およびGUARD_VERIFYの結果を各操作の実装に従って記録する。STATUS等の参照操作とは区別する。ログ種別や項目の有無は実際のschema・処理結果を参照する。

SHUTDOWNはAUDITでのみ非rootの所定管理者が要求でき、独立した非root承認者のMPAを要する。STOPから自動的にSHUTDOWNせず、SHUTDOWNから暗黙のSTOPを行わない。管理認可の成功は実際の終了完了を保証しない。

#### 7.9.2. ログ記録仕様

管理操作のログは、6.5節で定義された **Slow Path Log Schema** に準拠して出力する。ただし、`syscall_context` 内のフィールドは以下のようにマッピングする。

* **Subject (主体):**
  
  * `uid`: コマンドを実行した管理者ユーザーのUID。
  * `comm`: "teal-cli"

* **Object (対象):**
  
  * `path`: 実行されたサブコマンドを仮想パスとして記録する（例: `system:mode/enforce`, `system:policy/reload`）。
  * または、操作対象の実体パス（例: `/etc/teal/policy.json`）。

* **Policy Eval:**
  
  * `rule_id`: 管理操作専用のルールID（例: `admin_change_mode`）を記録する。

### 7.10 B05.4検証で判明した監査上の注意事項

- 現行MPAの `TICKET_ISSUED` は事前承認の完了時にも出力される。カーネルキャッシュの実体化・登録成功を単独では証明しない。`TICKET_CONSUMED`、アクセス結果、発行抑止ログと照合する。
- `ACTIVE_TICKETS` 消去後の遅延INFOはunknown ticket WARNとなり、相関情報が欠落する事象を実証した（第2.2節）。これは当時の事象であり、C3/C4で認可寿命と監査相関寿命を分離した。欠落自体の計測はC5e（B18対象範囲完了）で追加した。
- 通常運用では保護された監査ログを正規の `teal-logview` 経由で調査する。DENYは攻撃確定ではない。誤拒否・攻撃疑い・侵害を区別し、必要に応じて証拠保全、隔離、代替システムへの切替を組織のインシデント対応方針に従って実施する。調査のための安易なENFORCE解除は避ける。

### 7.11 C1のカーネル認可結果と評価証跡（2026-12-15）

`EPOCH_MISMATCH` のJSONは `ver: "1.6"`、`type: "EPOCH_MISMATCH"`、`epoch`（評価時Epoch）、`transaction_id`（稼働カーネル内のTransaction ID）、`ts`（カーネル確定時刻）、`syscall_context` および次の認可情報を持つ。

```json
{
  "kernel_rejection": {
    "reason": "EPOCH_MISMATCH",
    "decision_epoch": 1,
    "kernel_epoch": 2,
    "verdict": "deny"
  }
}
```

上記は認可情報部分の例。実際に取得した主体・対象・操作を使用し、ポリシー評価やTicket情報を捏造しない。`teal-logview` のdeny-only対象とする。通常のポリシーDENYメールやAI判定対象に混入させない。通常のポリシー評価記録とカーネル拒否証跡は別の事実であり、矛盾ではない。通知の遅延・欠落があっても認可は確定済みであり、通知成功は永続化完了を保証しない。

検証で確認した継続課題:
- STOP/FLUSH後のunknown ticket INFOと監査相関情報の欠落、Ticket発行時コンテキストと実アクセスの区別（C2〜C4）。
- Guardフォールバック認可は通常のポリシー評価ログを経由しない場合がある。RECOVERING中の20件の監査件数差はGuard ALLOWとの整合性を確認したが個別追跡は未証明。認可をブロックしない証跡取得・欠落計数をC4関連で検討する。
- C5eで合成統計・userspace障害・決定的backpressureを検証した。実kernelでのINFO送信障害注入は未実施。C1の試験範囲・性能評価・残存条件は `C1-verification-report.md` を参照。

---

### 7.12 C4/C5の認可・監査相関

- Ticketの監査メタデータはTX公開前に登録し、同一boot内のEpochとTicket IDを相関キーとする。認可状態の無効化と相関情報の回収を分離する。退役後の猶予期間は120秒、キュー滞留の回収境界は300秒、sweepは10秒間隔、上限65536件。任意の無期限保持ではない。
- INFOが相関不能でも取得済みのKernel情報を残し、欠落を明示する。別Ticketのパスで補完しない。予約ID 0による抑止は通常の発行・消費相関とは異なる。
- Slow PathのResolvedイベントは評価時Epoch、評価ルール属性、実操作、判定完了時刻、MPA要求と実承認証跡を保存する。監査時点の最新ルールを再検索して置き換えない。
- ポリシー決定、応答キュー投入結果、fallback DENY、MPA世代拒否、カーネル確定拒否（EPOCH_MISMATCH）、Ticket発行・消費は異なる事実。ACCESS_ALLOWEDは必ずしもsyscallの完了を証明しない。
- 応答異常を通常のポリシーDENYとして通知・AI分析・自動ルール生成へ転用しない。通常DENY通知は監査キュー投入後に行うが、それは監査ファイルへの同期完了やメール配送完了と同義ではない。
- INFO時刻はカーネルイベント時点、Slow Path時刻は判定完了時点を保持する。再起動をまたぐIDの一意性や全イベント配送、任意クラッシュ時の証跡保持は保証しない。
- C4、C5c4、C5c6、C5eでの実証範囲と残課題はBacklogを参照。

### 7.13 C5e INFO欠落計測・監査健全性

TICKET_CONSUMED、TICKET_EXPIRED、EPOCH_MISMATCHの生成対象のみを母集団とする。SILENT、予約ID 0、STANDARDの非終端消費、Epoch失効による非生成その他意図的抑止は欠落としない。REQ/Resolved/PAM/管理操作は別集計。Kernel INFOは認可点の観測でありsyscall完了の証明ではない。

| 段階 | 観測内容 |
|---|---|
| Kernel | eligible、sent_ok、context_alloc_failed、no_receiver、skb_alloc_failed、encode_failed、unicast_failed |
| RX | 種別識別、受付、引渡し、失敗、abandoned、受付境界後の観測。malformed/overrun等は別集計 |
| Audit | 受付、相関成功/不能、Evidence queue引渡し、処理失敗/abandoned |
| Evidence | 受付、queue公開、write成功/失敗、abandoned。同期・永続化は既存の独立した結果 |

Kernelのカウンタはboot中累積、ユーザー空間はWorker lifetime。比較は有効な同一boot/daemon/registrationの端点で行う。Epoch変更だけではリセットしない。静止条件のKernel保存則は eligible = sent_ok + 5分類の既知失敗合計。ライブsnapshotは同時固定ではなく、符号付きの送受信差・handoff差・pendingをそのまま欠落確定数にしない。段階間の失敗を合算しない。overrunやDropsはINFO個数ではなく、metadata相関不能は書き込み失敗とは異なる。

Supervisorは10秒周期で任意診断を既存TXに投入する（混雑・遷移・終了時は抑止、期限付き）。統計のbaseline、latest_valid、last_attempt、interval、since_baselineを保持し、取得失敗時は最新の有効値を保存しつつ状態を明示する。管理CLI `info-health` は明示的なguard_verify権限と非rootの登録済み管理ログインを要求するread-only操作であり、MPAなし、問い合わせに伴う新規Kernel取得なし。freshは有効状態・20秒以内・現行Epochとの一致を必要とする。baselineがfreshでも区間値がない場合がある。

Fast Pathに追加の待機・ACK・再送・動的確保を導入しない。計測は認可の成否を変更しない。完全配送、個別イベントとsyscallの一意対応、任意の異常時の永続化や全期間のログ一意性を保証しない。writtenはfsync完了ではない。専用の監査健全性通知は未実装であり、既存診断・運用監視と併用する。詳細・検証の限界はC5e総合検証報告書を参照する。

---

## 8. 並行処理アーキテクチャ

本システムは、セキュリティ強度（Guard）とシステム性能（Performance）を両立させるため、カーネルおよび `teald` 内部において、制御フローと監査フローを明確に分離し、並行実行するアーキテクチャを採用する。

### 8.1 デュアルレーン・アーキテクチャ (Kernel-User Communication)

カーネル（teal_lsm）とユーザー空間（teald）の間には、特性の異なる2つの通信レーンを設け、用途に応じて使い分ける。

| レーン名称            | 通信方式               | 特性      | 用途                                           |
|:---------------- |:------------------ |:------- |:-------------------------------------------- |
| **Control Lane** | 同期 (Blocking)      | 高優先・低遅延 | **ENFORCEモードの判定**<br>承認依頼、ポリシー問い合わせ          |
| **Audit Lane**   | 非同期 (Non-blocking) | 高スループット | **AUDITモードのログ送出**<br>統計情報、Telemetry、Bulk Log |

* **Control Lane:** プロセスの実行を一時停止（Wait）させ、厳密な判定結果（Allow/Deny）を受け取るための経路。
* **Audit Lane:** リングバッファ等を使用し、プロセスの実行を阻害せずに一方的に情報を投げ込む経路。

### 8.2 Teald 内部スレッドモデル

`teald` デーモン内部では、ガード機能とAUDIT機能を異なるスレッド（または非同期タスク）で並行処理し、互いの遅延が干渉しない設計とする。

```text
[ Kernel Space ]            [ User Space: teald Process ]
      |                                   |
(1) Control Lane  ----------------->  [ Decision Worker (高優先度) ]
    (Request)                             | ・ポリシー照合
      |                                   | ・Allow/Deny 即時判定
      |<----------------------------------| ・Cache登録判断
      | (Response)                        |
      |                                   v
      |                               (内部Queue: 判定ログ)
      |                                   |
(2) Audit Lane    ----------------->  [ Audit Worker (バックグラウンド) ]
    (Log Stream)                          | ・BLS署名計算 (高負荷)
                                          | ・ディスクI/O (JSONL書き込み)
                                          | ・SIEM転送
```

* **Decision Worker (Guard):**
  
  * メモリ上のポリシーのみを参照し、**可能な限り最速で**カーネルへ応答を返す。
  * ディスクI/Oや重い暗号計算（署名）は行わず、Audit Workerへタスクを委譲（Fire-and-Forget）する。

* **Audit Worker (Log):**
  
  * 判定結果ログやAudit Laneからのログをバッファリングし、まとめて署名・保存する。
  * この処理が遅延しても、カーネル側のプロセス実行（Guard）には影響を与えない。

### 8.3 ハイブリッド運用（Selective Audit in Enforce Mode）

ENFORCEモード（防御）での稼働中であっても、特定の操作のみを「防御対象外」または「監視対象」とするハイブリッドな制御が可能である。

#### ケースA: 特定重要ファイルの常時監視 (No-Cache Audit)

* **シナリオ:** `/etc/shadow` へのアクセスは許可するが、いつ誰がアクセスしたか毎回必ず記録したい。
* **動作:**
  1. ポリシーで当該ファイルへのアクセスを `decision: audit` と定義。
  2. カーネルは毎回 Slow Path (Control Lane) で問い合わせる。
  3. teald はログを記録し、ステータス `TEAL_DECISION_AUDIT` (許可・キャッシュ不可) を返す。
  4. **結果:** プロセスはブロックされることなく実行されるが、キャッシュが効かないため**全アクセスの完全な証跡**が残る。

#### ケースB: 新規アプリの並行導入 (Partial Audit Mode)

* **シナリオ:** 既存システムは厳格に防御（ENFORCE）しつつ、新規導入するアプリXだけは動作検証のためログのみ取りたい（AUDIT）。
* **動作:**
  1. アプリX（`comm="new_app"`）に対するポリシーを `mode: audit` (または `allow_log`) に設定。
  2. 当該アプリの操作は Control Lane を経由するが、`teald` は即座に `ALLOW` を返しつつ、Audit Worker にログを流す。
  3. **結果:** システム全体のセキュリティレベル（ENFORCE）を下げずに、特定アプリの挙動学習が可能となる。

### 8.4 カーネル側のキャッシュ判定順序

**Fast Path におけるキャッシュ評価順序:**
カーネル（`teal_lsm`）はキャッシュヒット時、以下の順序で厳密な評価を行い、パフォーマンスとセキュリティ（ポリシー更新時の即時無効化）を両立する。

1. **Epoch (世代) の検証:**
    キャッシュエントリの `epoch` と、カーネルが保持するグローバルな `current_epoch` を比較する。不一致の場合は直ちにキャッシュミス（無効）とみなし、ユーザー空間(`teald`)へ評価をフォールバックする。これにより、ポリシー変更時の安全性が担保される。
2. **有効期限 (`expires_at`) の検証:**
    現在時刻がチケットの `expires_at` を超過していないか確認する。超過している場合はキャッシュミスとする。（※ `ticket_id = 0` の場合でも、定期的な再評価を担保するために有効期限のチェックは行われる）
3. **uses_left の減算**: チケットの残り回数を 1 減算。（※ `ticket_id = 0` の場合、uses_leftは減算しない）
4. **Silent & Unlimited モード (`ticket_id == 0`) の判定:**
    `ticket_id` が `0` の場合、`uses_left` の減算処理、および `INFO:CONSUMED` メッセージの生成・送信を完全にスキップし、即座に操作を許可（Allow）する。
5. **通常チケットの消費処理:**
    `ticket_id > 0` の場合は、`uses_left` が残っているか確認の上で 1 減算し、消費を通知するための `INFO` メッセージを Netlink キューにエンキューした上で操作を許可する。（`uses_left` が 0 になった場合はキャッシュから削除する）
6. **監査通知の送出判断**:
   * **Standard (0x0)**: `uses_left` が 0 になった場合、`INFO:CONSUMED` を生成。
   * **Silent (0x1)** または **`ticket_id == 0`**: 通知をスキップ。
   * **Strict (0x2)**: 無条件で `INFO:CONSUMED` を生成。

---

## 9. 管理インターフェース UX 規定

管理者が `TICKET` コマンドを使用した際のエラー応答を規定する。

### (1) エラー応答の原則

`teald` は、単なる `ERR` ではなく、**「どのリソースが解決できなかったか」** を具体的に特定できるエラーメッセージを返却しなければならない。

### (2) エラーメッセージ仕様（例）

* **パス解決エラー:**
  
  * `ERR_RESOLVE_FAILED: origin_program path '/usr/bin/custom_tool' not found`
  * `ERR_RESOLVE_FAILED: object path '/etc/secure/config.toml' not found`

* **ルール制約違反:**
  
  * `ERR_NOT_TICKETABLE: rule 'rule_web_01' contains glob pattern in object path, explicit path required`
  * `ERR_AMBIGUOUS_SUBJECT: rule 'rule_admin_any' matches multiple uids`

### (3) 実装への反映

* **CLI ツール:** 上記エラーをパースし、管理者に修正アクション（ファイル確認、ルール修正）を提示すること。
* **teald ログ:** 失敗した `stat()` 結果（ENOENT, EACCES 等）を詳細に記録すること。

---

## 10. ポリシー設定とパス照合ロジック (Policy Matching)

`teald` が管理者定義のポリシーファイル（JSON等）を読み込み、カーネルからのパス（REQ）と照合する際の仕様を規定する。
本ロジックは **Slow Path（ユーザー空間）** でのみ使用され、カーネル内の Fast Path（Inode判定）とは区別される。

### 10.1 パスマッチング種別

ポリシー設定におけるパス指定は、以下の3種類のマッチングモードをサポートする。文字列のプレフィックス（スキーム）によりモードを識別する。

| モード        | プレフィックス      | 記述例                      | 動作仕様                                                |
| ---------- | ------------ | ------------------------ | --------------------------------------------------- |
| **Exact**  | なし (Default) | `/usr/bin/vim`           | パス文字列が完全一致する場合のみマッチする。正規化（Normalization）後のパスで比較を行う。 |
| **Prefix** | `prefix:`    | `prefix:/opt/myapp/`     | 指定されたパスで始まる全てのファイルにマッチする（ディレクトリ配下すべて）。              |
| **Glob**   | `glob:`      | `glob:/var/log/**/*.log` | シェルワイルドカードパターン（`*`, `?`, `**` 等）を使用してマッチングを行う。      |

### 10.2 判定優先順位

同一のファイルパスに対して複数のルールがマッチする場合の優先順位は、以下の通りとする。

1. `object.path`、`subject.origin_program`、`subject.origin_script` のすべてが **Exact（完全一致）** となるルールを最優先とする。
2. 次に、`object.path` が **Exact（完全一致）** となるルールを優先する。
3. 最後に、それ以外のルールを評価する。

同一優先度のルール間では、設定ファイル内の記述順（上から下）を維持する。

※ パス指定が存在しない項目については、Exact（完全一致）ではないものとして扱う。

優先順位付けは各ポリシーファイル内で行い、複数のポリシーファイル間では `bundle.json` の `policy_files` に記述された順序を維持する。

### 10.3 実装要件

* **コンパイル:** `teald` は起動時に設定ファイルをパースし、Globパターン等の正規表現エンジン（または `globset` 等のオートマトン）を事前にコンパイル済み状態（`PathMatcher` 構造体）でメモリに保持しなければならない。
* **正規化:** カーネルから受信したパス、および設定ファイルのパスは、判定前に必ず正規化（`..` の削除、重複スラッシュの削除）を行うこと。

### 10.4 キャッシュと有効期限設定 (Caching & TTL Strategy)

各ルールには、許可判定後の「Fast Path（カーネルキャッシュ）」の有効期間を制御する `ttl_sec` パラメータを指定できる。

| パラメータ名        | 型       | 必須  | 説明                                                                |
| ------------- | ------- | --- | ----------------------------------------------------------------- |
| **`ttl_sec`** | Integer | 任意  | **Fast Path 有効期限 (秒)**                                            |
|               |         |     | ・`0` (または省略): **キャッシュ無効**。毎回ユーザー空間 (`teald`) で監査と判定を行う。           |
|               |         |     | ・`1` 以上: **キャッシュ有効**。指定秒数有効なチケット (`T-xxx`) を発行し、期間内はカーネル内で高速処理する。 |

**設定例 (policy.json):**

```json5
  "rules": [
    {
      "id": "backup_daemon_allow",
      "reason": "バックアップ処理（頻繁なファイルアクセスがあるため1時間キャッシュ）",
      "effect": "allow",
      "ttl_sec": 3600,
    },

    {
      "id": "critical_config_change",
      "reason": "重要設定変更（1アクセスごとに監査ログを残すためキャッシュしない）",
      "effect": "allow",
      "ttl_sec": 0,
    }
  ]
```

### 10.4.1 監査レベル（Audit Level）のポリシー定義

ポリシー設定における各レベルの解釈は以下の通り。

| レベル            | `audit_flags` | `ttl_sec` の推奨 | ユースケース                         |
| -------------- | ------------- | ------------- | ------------------------------ |
| **`standard`** | `0x0`         | 1 以上          | 一般的なユーザー操作（デフォルト）。             |
| **`silent`**   | `0x1`         | 1 以上          | 大量 I/O が発生する信頼済みバッチ処理。         |
| **`strict`**   | `0x2`         | 1 以上 (高速)     | パフォーマンスを維持しつつ、全アクセスの証跡が必要な作業。  |
| **`strict`**   | N/A           | 0 (同期)        | 1回たりとも未承認実行を許さない超重要ファイルへのアクセス。 |

### 10.5 キャッシュと監査戦略

#### 10.5.1 監査レベル（Audit Level）の定義

システムのパフォーマンスとセキュリティレベルのバランスを最適化するため、以下の3つの監査レベルを導入する。

| レベル         | 名称           | `audit_flags` | `ticket_id` の扱い | 内部挙動                   |
| ----------- | ------------ | ------------- | --------------- | ---------------------- |
| **Level 0** | **Standard** | `0x0`         | **一意のID**       | 完了時のみ通知。               |
| **Level 1** | **Silent**   | `0x1`         | **一意のID**       | **ログ通知を抑制。** 管理・失効は可能。 |
| **Level 2** | **Strict**   | `0x2`         | **一意のID**       | アクセスごとに毎回通知。           |

#### 10.5.2 設定パラメータ

ポリシーファイル（`policy.json`）で以下のパラメータを使用して制御する。

* **`pre_approval.ttl_sec`**: 通常ルールのFast Path有効期限（秒）。
  
  * `0`: 通常の再利用キャッシュを生成しない。
  * `1` 以上: 他の発行条件を満たす場合のみ生成可能。
* **`max_uses`**: 通常の再利用回数。`0` は通常NoCache。明示的SILENT_IO Prefixの既存例外、NotManagedの特殊キャッシュ、AUDITの追加条件は第4.10節を参照。`audit_level=strict` 自体はキャッシュ無効を意味しない。

* **`audit_level`**: **ログ出力強度**
  
  * `standard`: 通常の事後監査（Level 0）。
  * `silent`: audit_flags = 0x1 によるログ抑制（管理・失効は可能）。メッセージの抑制による高速化（Level 1）。
  * `strict`: 毎回のリアルタイム監査（Level 2）。

#### 10.5.3 設定例 (policy.json)

```json5
{
  "version": "1.3",
  "ttl_minutes": 60,
  "sweep_minutes": 10,
  "rules": [
    {
      "id": "rule-001",
      "subject": { "origin_program": "/usr/bin/backup" },
      "object": { "path": "/data/backup/*" },
      "action": { "ops": ["read"] },
      "effect": "allow",
      "audit_level": "silent",
      "ttl_sec": 3600
    },
    {
      "id": "rule-002",
      "subject": { "user": "admin" },
      "object": { "path": "/etc/shadow" },
      "action": { "ops": ["read"] },
      "effect": "allow",
      "audit_level": "strict",
      "ttl_sec": 0
    }
  ]
}
```

### 10.6 Resource Identity Management v1.0（2026-11-30策定・実装予定）

#### 10.6.1 背景・適用範囲

2026-11-30のQEMU検証（No.7）では、ENFORCEモードで `/run/teal/teald.sock`、`/run/teal/teal_pam.sock`、`/run/teal/teal-notify.sock` の正規パスへのrootプロセスのCONNECTは拒否された一方、`/./`、`/../`、二重スラッシュ、ソケット自身のシンボリックリンク、親ディレクトリのシンボリックリンクを用いた接続が成功した。18件中、正規パス3件が拒否され、別名パス15件が接続できた。**No.7はFAIL、修正・再検証待ち**とする。CONNECTの成功は、アプリケーション層の認証突破を意味しない。

原因候補は、`socket_connect`における未解決の`sun_path`の文字列比較と、管理ソケットと認識されなかった際のFast Path／Self-Bakingバイパスである。どの分岐が実際に使用されたかは実装時に検証する。

本節は**合意済み設計方針であり、実装・検証済みの保証ではない**。第1.2.4節のセキュリティ基盤保護、4章のチケット、6.5節の情報取得責務、10.1～10.3節のポリシー照合、および11.8節のPAM通知元保護と整合させる。

#### 10.6.2 設計原則（必須）

1. **Path-based Policy Definition**：ポリシーは従来どおりパスを基本として記述し、Exact／Prefix／Globの意味と優先順位を維持する。
2. **Identity-based Runtime Enforcement**：カーネルが操作時に取得した解決済みの実体識別子（通常ファイルではデバイスIDとinode番号の組）を併用する。未解決の入力パス文字列のみをセキュリティ判断の根拠にしない。
3. **Alias-resistant Protection**：既知の保護対象実体は、シンボリックリンク、ハードリンク、パス表記の揺れなどの別名経由でも保護する。ただし、あるパスに固有のALLOW権限を別名へ無条件に伝搬してはならない。
4. **Resource Replacement Tracking**：保護対象パスの実体が変更されても、そのパスに対する保護を維持する。Exact指定では親ディレクトリの実体とエントリ名の組などを補助的に利用する。
5. **Cache Invalidation and Revalidation**：RENAME、UNLINK、CREATE、LINKなどの変更イベントを対応表の無効化・再検証の契機に利用する。ただし、イベントの完全な捕捉や操作成功を前提にしない。
6. **Fail-Closed on Uncertainty**：対応情報の不一致・陳腐化・解決失敗時は、旧キャッシュを根拠としたALLOWを禁止する。安全に対象外と確定できない保護対象候補は拒否する。

#### 10.6.3 対応表と状態遷移

ポリシーのパス定義と、実行時の実体ID対応表は分離する。対応表の状態は以下を基本とする。

| 状態 | 意味 | 許可判定時の扱い |
| --- | --- | --- |
| `VALID` | 操作対象との対応が信頼可能な方法で確認され、失効条件が管理されている | カーネルが提示する実体IDと照合して評価可能 |
| `STALE` | 変更イベント・置換疑いなどにより対応が変わった可能性がある | 旧IDだけでは許可せず、実体とポリシーを再評価 |
| `UNKNOWN` | 初期化前、ID取得不能、通知欠落・再同期失敗等 | 安全に照合できなければ拒否 |

`VALID`は「以前statした」ことだけを意味しない。変更の見逃し、名前空間の差異、inode再利用等を考慮し、実際の操作対象との整合性を確認できる場合に限り信頼する。`ino == 0` は未解決・非該当・新規作成先・主体限定型チケットなど複数の意味を持つため、**`ino == 0`なら無条件にパス照合して許可する、という実装は禁止**する。識別子の有効性／対象種別を別途表現する。

変更を示すLSMフックは通常、操作前の認可点である。そこで得たRENAME／UNLINK等の要求を「操作完了」と見なして対応表を確定更新してはならない。変更検出時には保守的に`STALE`へ遷移させ、成功確認・再取得が可能な段階で`VALID`に戻す。補助的なファイルシステム通知・再走査は、未検出や遅延があるため唯一の正当性保証にしない。Fast Pathで通知されない変更・teald自身のバイパス・同時更新・daemon再起動も考慮する。

#### 10.6.4 カーネル・daemonの責務

- **Kernel／LSM**：実際の操作点で対象を識別し、Fast Path・`SILENT_IO`等による許可より前に必須保護境界を適用する。利用可能なフック情報から対象の実体ID・パス・対象種別・識別妥当性を取得し、Slow Path要求に添付する。ソケット接続時にはファイルシステム上のソケットinodeとカーネル内部のソケットオブジェクトの違い、および寿命・再生成を考慮する。
- **teald**：パスを基本とするポリシー、ManagedScopeIndex、実体ID対応表とその状態を保持する。カーネル由来の同一操作に関する識別情報で評価する。独立したユーザー空間パス解決の結果のみをもって進行中のアクセス対象を確定しない。
- **共通の整合性**：ManagedScopeIndexと`matchers.rs`、ポリシーコンパイラ、MPA Guardは同じ対象解釈を使用する。字句的正規化（`.`・`..`・重複スラッシュ）とファイルシステムでの名前解決を区別し、シンボリックリンクを含むパスの`..`を単純除去して実体解決の代わりにしない。
- **ポリシー更新／チケット**：Epoch変更、対応表の失効、保護対象の置換時には関連する許可キャッシュを適切に失効させる。別名の保護判定がSubject-only CONNECTチケット等によってスキップされないようにする。再評価の途中のTOCTOUおよび更新競合を許容しない。

#### 10.6.5 フック別の実装・確認項目

| 対象 | 検討内容 | 優先度 |
| --- | --- | --- |
| `socket_connect`／`unix_stream_connect`等 | 解決済みのAF_UNIX接続先を識別し、teald/PAM/notifyソケットを別名でも強制保護する。TCP/IPのCONNECT制御は維持する | P0 |
| `file_open` | `file->f_path`による解決済みパスと実体IDの整合。ハードリンク、bind mount、置換ファイルの試験 | P1 |
| `bprm_check_security` | 実行対象の実体IDとSubject側パス／実体IDの整合。別名実行の試験 | P1 |
| `path_unlink`／`path_rmdir`／`path_rename` | 対象名、親ディレクトリ、既存／新規エントリ、移動先、`RENAME_EXCHANGE`を区別。更新の予告と成功を混同しない | P1 |
| CREATE／LINK／SYMLINK／MOUNT経路 | 現行の捕捉不足と失効漏れを点検。必要に応じてフックと補助同期を追加 | P1 |
| `inode_setattr` | `current->fs->root.mnt`を対象マウントとして使う構成を再検討する | P1 |
| MPA Guard | タイムアウト・通信断時に別名とUNKNOWNが不正なALLOWへ転換されないことを試験 | P1 |

`unix_stream_connect`の採用は候補であり、Linux 6.8.12の呼出順序、取得可能なオブジェクト、sleep可能性を確認して確定する。FD移譲（SCM_RIGHTS等）はCONNECT時の別名問題とは別の信頼境界として扱う。

#### 10.6.6 No.7 回帰試験とシステム検証再開条件

- **現状**：No.6（正規パスの実拒否）はPASS。No.7（別名パスによる回避耐性）はFAIL、修正待ち。
- **基本回帰**：管理ソケット3種 × 正規パス、`/./`、`/../`、`//`、ファイルシンボリックリンク、親ディレクトリシンボリックリンク＝18件をENFORCEで再試験し、不正rootプロセスのCONNECTがすべて拒否されることを確認する。拒否理由はTEAL監査証跡と突合する。
- **追加攻撃試験**：ハードリンク可能な通常ファイル、bind mount、mount namespace、対象の削除・再生成、RENAME上書き／交換、キャッシュ状態遷移、inode再利用、Fast Path許可と変更の競合、daemon不在・再起動、Guard障害時判定。
- **正常系回帰**：正規の`teal-cli`管理操作、PAMログイン／ログアウト通知、DENYメール通知、モードSTART／STOP、SSH／QEMUコンソールによる復旧経路を維持する。
- **完了条件**：修正コミットと再現可能なテスト結果を記録し、No.7の全必須ケースをPASSにした後、保留していたTEALシステムの総合検証へ戻る。現段階では完了を主張しない。

---

## 11. ログイン環境および時間軸によるアクセス制御

本章では、従来の「誰が（UID）」「何に（Object）」という静的なアクセス制御に加え、カーネル・認証経路との照合によって真正性を高める「どこから（Login Context）」および「いつ（Temporal Context）」という多次元的なリアルタイム検証を強制する仕様を定義する。これにより、rootクレデンシャルの盗難やマルウェアによるバックグラウンド悪用（Webシェル、リバースシェル、cron等）を構造的に遮断する。

### 11.1. 概要

本仕様の核心は、OSログイン時の最上流イベントを捕捉する**PAMモジュール（pam\_teal.so）**と、Linuxカーネル内のプロセス構造体から直接ファクトを抽出する**LSMフック（teal\_lsm）**の緊密な二層バインディングにある。これにより、特権昇格操作や管理ツール（teal-cli）への依頼に対し、改ざん不可能なコンテキストベースのゼロトラスト制御を適用する。

### 11.2. サブジェクト定義の拡張（Subject Enrichment）


ポリシーエンジンの判定対象となる subject オブジェクトに対し、カーネルおよびPAMから得られるコンテキスト属性をリアルタイムにバインド（Enrich）する。

リアルタイム属性評価に先立ち、ポリシー最上位に定義される **`system_type`（マシンプロファイル）** に基づき、システム全体のセキュリティ制約レベル（ガードレール）を決定する。これは、環境ごとの対話型TTY検証の厳格度およびPAMセッション台帳の評価ロジックを動的に切り替える最上位のメタデータである。

| モード (System Type) | 対象環境の前提 | ターミナル検証のセキュリティ制約（ガードレール） |
| --- | --- | --- |
| **`server`** *(既定・Fail-Safe)* |  本番サーバー WORMストレージ等 | 物理コンソール（`tty`）およびSSH（`pts`）のみを正当な対話型セッションとして認める。グラフィカルスタック経由の要求（`:0` 等）は、特権偽装やバックドア、X11ハイジャックとみなし一律でマッチ失敗（拒否）とする。 |
| **`workstation`** GUIデスクトップ環境 | 開発者端末 | CUI仮想端末に加え、X11/Wayland等のローカルグラフィカルセッション（ディスプレイ名 `:0`, `:1` 等）を起点としたプロセスの実行についても対話型操作として安全に救済・許容する。 |

カーネルおよびPAMから得られるコンテキスト属性、および属性情報の信頼境界（Trust Boundary）は下表の通り定義される。

| 属性名 (Attribute)   | データソース (Source) | 説明と防御効果 (Description & Security Impact)                                    |
| ----------------- | --------------- | -------------------------------------------------------------------------- |
| **tty\_device**   | カーネル LSM層       | current-\>signal-\>tty から直接抽出されるTTY名（例: pts/1）。ユーザー空間からの偽装・隠蔽が不可能なカーネルが取得した状態値。ただしTTYの存在だけでは認証済みログインの証拠とはならない。 |
| **source\_ip**    | PAMセッション層       | SSH等の接続元IPv4/v6アドレス。ログイン確立時に pam\_teal.so がデーモンへ直接動的登録する。                  |
| **auth\_method**  | PAMセッション層       | ログイン時の認証方式（publickey, password, fido2 等）。将来的な認証強度ベースの動的制御の基盤となる。           |
| **request\_time** | teald 評価層       | teald が Generic Netlink 経由でリクエストを受信した信頼できるシステム時刻。時間窓（Time-Window）検証に使用。    |

### 11.3. ログインコンテキストの解決および検証（B05.4）

PAM通知を受ける `teald` がセッション台帳を管理する。D4によりカーネル側のPAMセッション台帳と `PAM_SESSION_ADD/DEL` 同期・ACKを廃止した。カーネルは要求元の監査SID、Login UID、TTY等を提供するが、PAM台帳の参照はteald側で行う。

- LOGIN／LOGOUT通知は `/run/teal/teal_pam.sock` で受信し、通知元のroot UID、Peer Identity、サービスと実行主体、監査SID・Login UID等を照合する。pidfdを用いて通知元の寿命を追跡し、登録直前に再検証する。単なるUID、TTY名、数値PIDの一致だけを認証の証拠としない。
- 管理操作はManagement Login Contextによる検証を行い、署名・ロール等の別の認証条件を維持する。サーバー試験では未登録セッション、TTY分離プロセス、再起動前のセッションからの管理操作が拒否された。
- 各ルールの `login_context` が要求するTTY・登録済みセッション等の条件はSlow Pathで評価する。要求される条件が不成立なら当該ルールにマッチしない。最終拒否は他のルールとデフォルト判定による。UIDやTTYが一致しても、PAM台帳が失われた状態を認証済みとは扱わない。
- 通常のAllow判定とチケット発行は独立する。検証できない対話型ログイン由来の操作でAllowなら個別操作は許可し、キャッシュ発行を抑止する。Silent I/O・Nameless IPC・サービス等の別分類はこの一般化の対象外とする。
- MPAは明示的な事前承認要求（`teal-cli ticket`）と承認を行い、最初の合致する操作でJIT Hydrationする。未承認操作はENFORCEで拒否し、既に拒否したREQを承認待ちに残さない。実体化時にログインコンテキストが未検証なら承認済みの個別操作だけ許可し、再利用可能なカーネルチケットは発行しない。
- 発行済みチケットはPAMセッションそのものには束縛されない。UID、主体・客体識別、操作、Epoch、TTL、使用回数等の照合条件で再利用する。ログアウト後の同一UID別セッションでの再利用を実証した。セッション失効は管理認証・新規発行境界に作用し、既発行チケットの即時失効ではない。事前承認Draftも要求元ログアウトだけでは破棄されない。

上記はserverプロファイルのSSH／コンソール統合試験で確認された範囲である。workstation、GUI・TTYなしの運用を含む全経路の保証はB11で評価する。

### 11.4. 時間軸による制御と猶予期間（Time-Window & Grace Period）

重要ファイル操作（chmod/chownを含む）やMPA（多人数承認）を伴うアクションに対し、運用上の破綻を防ぎつつ厳格な時間制約を課す仕組みを導入する。

* **Time-Window 判定**: ポリシーに記述された「曜日 ＋ 時間帯」の積集合で判定を行う。
* **一律猶予期間（Uniform Grace Period）の導入**:トラブル対応や緊急メンテナンスにおける作業の整合性を保つため、**一律 60分** の猶予期間を自動付与する。
- **動作仕様:**
  1. 「許可時間内」に開始された操作に対し、teald は正当なアクセスチケットを発行する。
  2. チケットの有効期限（TTL）は、ポリシー指定の秒数に一律 60分（3,600秒）を加算した値、または業務終了時刻から 60分後を上限として自動設定される。
  3. 一度発行されたチケットは、カーネル内のRCU爆速検索キャッシュ（Fast Path）に載っている限り、業務時間外（タイムウィンドウ外）になっても当該プロセスの継続実行（既存ファイルの書き込み等）を許可する。
  4. 業務時間外に、新たに開始（file\_open, chmod 等の新規システムコール呼び出し）を試みるプロセスについては、キャッシュにヒットしないためデーモン（Slow Path）へ回り、一律で DENY となる。

### 11.5. ポリシー例（重要ファイルのMPA制御）

以下に、環境コンテキスト（対話型TTYの強制、PAMセッション完全一致ルール）および時間軸制御を組み込んだ、最新のポリシーエンジンスキーマ（json5形式）の定義例を示す。

```json5
{
  "id": "critical-ops-with-lockdown-context",
  "subject": {
    "uid": 0,
    "program": "/usr/bin/teal-cli",
    "login_context": {
      "source_ip": "192.168.1.0/24",
      "auth_method": "publickey",
      "require_interactive_tty": true, // 非対話型プロセス（Webシェル等）からの要求を即時Deny  
      "bind_registered_session": true  // PAMが登録した最新の有効セッション（TTY名）との完全一致を強制  
    }
  },
  "time_constraints": [
    {
      "days": ["Mon", "Tue", "Wed", "Thu", "Fri"],
      "window": { "start": "09:00", "end": "18:00" }
    }
  ],
  "object": { "path": "/etc/shadow" },
  "action": { "ops": ["CHMOD", "CHOWN", "WRITE"] },
  "effect": "need_approval",
  "threshold": 2,
  "grace_period_sec": 3600
}
```

### 11.6. 例外処理（Break-Glass）

システム障害時等の緊急対応において、時間外かつ環境外からのアクセスが必要な場合は、以下のいずれかのルートで対応する。

1. **物理コンソール（ローカル制御）:** /dev/tty1 〜 /dev/tty6 などの物理端末、またはハイパーバイザ直結の仮想コンソールからの操作は、リモート攻撃の文脈から外れるため、環境チェックの一部（source\_ip等）をスキップするようデフォルトのビルトインルールで安全に定義。
2. **緊急延長申請（多人数承認の強制）:** teal-cli を用い、あらかじめ指定された異なるロールを持つ管理者2名以上の暗号署名（MPA）が揃うことを条件に、特定のUID、あるいは特定のアクティブチケットの有効期限を動的に延長・例外許可する。

### **11.7. 将来の認証拡張性（パスキー / FIDO2等への発展ロードマップ）**

本章で確立した「PAM（ログインイベント通知）── teald（ユーザー空間頭脳）── teal\_lsm（カーネルセンサー）」の3層連携モデルは、将来的な**パスキー（Passkeys / FIDO2 / WebAuthn）**や生体認証への拡張性をネイティブに内包している。

- **認証方式のプラグイン化:** 将来、FIDO2対応のPAMモジュール（pam\_u2f.so等）を導入する際、本システムのアーキテクチャを変更する必要はない。PAMモジュールがログイン成功時に「デバイスの公開鍵識別子」や「ユーザー検証（生体認証通過フラグ）」を teald の AppState に動的登録するだけで拡張が完了する。
- **安全な署名検証境界の維持:** パキーが求めるチャレンジ・レスポンス等の複雑かつ重量級の非対称鍵暗号処理は、カーネル空間ではなく、ユーザー空間の安全なRustデーモン（teald）側で非同期に処理される。これにより、LSM側のFast Path（O(1)キャッシュ）の超高速性を一切阻害せず、カーネルパニックのリスクをゼロに抑えたままモダンな認証制限を組み込むことが技術的に担保されている。

### 11.8 PAM通知経路の脅威モデルとTrusted Process保護（2026-11-21改訂）

#### 11.8.1 防御目的、対象と信頼の前提

目的は、**root権限を持つ不正なユーザー空間プロセスが、正規ログインを経ずにPAMセッションを登録・削除したり、正規送信元を乗っ取って通知を偽造したりすることを防ぐ**ことである。保護対象は、`pam_teal.so` → `/run/teal/teal_pam.sock` → `teald` 内セッション台帳（B05.4 D4以降）の一連の経路とする。

`SO_PEERCRED`に基づくUID/PID確認と、接続プロセスの`/proc/<pid>/sessionid`・`loginuid`と通知内容の照合は既存の多層検証として維持する。ただし、**これらはPAMが実際に成功した証明ではない**。同一監査SID/Login UIDを持つ不正rootプロセスによる偽通知については、独立した通知元認定が必要である。

信頼境界はカーネルのLSM強制機構と保護された信頼状態に置く。正規のsshd・PAM・tealdのユーザー空間コードまで無条件に信頼するものではない。sshd内部で任意コード実行された場合には、当該sshdからの通知の真正性を保証できない可能性がある。teald自身の侵害は、PAMソケット入口を保護するだけでは解消しない。

#### 11.8.2 攻撃別防御マトリクス

| ID | 攻撃シナリオ | 防御範囲・要求 | 状況（2026-11-21時点） | 残存リスク・限界 |
| --- | --- | --- | --- | --- |
| PAM-01 | 非rootユーザーがPAMソケットへ偽通知 | ソケット権限＋`SO_PEERCRED`で拒否 | **既存実装**。非root拒否のテスト実績あり | 正規rootのなりすましは別問題 |
| PAM-02 | rootが通知JSONに別のSID/Login UIDを設定 | 接続プロセスのaudit identityと照合し拒否 | **実証済み**（不一致通知を拒否） | 同じSID/Login UIDを使う偽装は防げない |
| PAM-03 | rootが自分の正しいSID/Login UIDで偽通知 | カーネルが認定したTrusted送信元のみソケット接続を許可 | **設計中・未実装** | 認定手順の偽装、既存FD流用に別対策が必要 |
| PAM-04 | rootが別の`sshd`を起動して正規送信元を装う | 実行パス・UIDだけでなく、改変不能な初期信頼と生成履歴で識別 | **設計中・未実装** | 正規listenerの認定をrootが偽造可能なら保証不成立 |
| PAM-05 | rootが正規sshdへptrace、`process_vm_writev`、`/proc/*/mem`等で干渉 | 対象プロセスへの不正なコード・データ操作をLSM等で遮断 | **設計中・未実装** | カーネルが捕捉しない操作経路、侵害前に確立されたFD等は追加評価 |
| PAM-06 | rootがPAMモジュール、sshd本体、依存ライブラリ・設定を差し替え | 読込み時・変更時の完全性検証、保護された更新経路 | **設計中・未実装** | ファイル名やdev/inode比較だけでは完全性保証にならない |
| PAM-07 | rootが接続済みPAMソケットFDを取得・移譲して通知 | `SCM_RIGHTS`、`pidfd_getfd`、既存FDの再利用を含めた制御 | **設計中・未実装** | `unix_stream_connect`単独では不十分 |
| PAM-08 | 正規sshdの脆弱性を突いてその内部から偽通知 | プロセス間攻撃を止めても、侵害済み正規プロセスの意味的な通知を必ず識別できない | **条件付き防御・保証対象外の部分あり** | 他の重要操作に対するTEALの独立制御は維持し得る |
| PAM-09 | teald自体が侵害され、登録済みNetlink権限を悪用 | teald保護、カーネルでの意味的な要求検証、制御経路の分離を別途評価 | **未解決・個別評価** | 送信元認証だけでは登録済みtealdの悪用を防げない |
| PAM-10 | カーネル脆弱性によりLSM・セッション台帳を改変 | 第1.2節の信頼前提を逸脱 | **防御保証対象外** | 別のハードウェア・起動信頼境界を検討 |
| PAM-11 | rootがsshd/tealdを停止・枯渇させるDoS | セッション真正性と可用性を分離し、fail-closedと復旧方法を検証 | **可用性保証は別途評価** | 偽通知を防止してもログイン可用性は保証されない |

#### 11.8.3 SSH実測から得られたプロセス分離上の要件

2026-11-20～21のVM観測では、`PAM_PEER`ログにより、同一SSHセッションのLOGINとLOGOUTがroot権限の`sshd: <user> [priv]`（例：PID 915）から送信されたことを確認した。別のfork/UIDトレースでは、listener→特権側sshd→認証分離プロセス・ユーザー側sshd→シェルという分岐を観測した。

- 特権側sshdは`setreuid`による一時的なReal UID変更、および`setfsuid`切替を繰り返した。**UID/FSUID変更を理由にTrusted権限を一律失効させてはならない**。
- 分離した子は`setresuid(109,109,109)`または`setresuid(1000,1000,1000)`を呼び、root復帰の試行が失敗した。**PAM通知権限をfork子へ無条件に継承させてはならない**。UID変更前にrootで動作する短い期間も保護対象とする。
- forkの親子関係・UID・実行ファイル名だけでは正規の特権側sshdと偽装起動を十分に区別できないため、**listenerの初期認定、特権側子の昇格条件、exec後の失効条件は未確定の設計事項**とする。

#### 11.8.4 実装原則と保証成立条件

1. カーネル側でTrusted Process認定状態を管理することを設計目標とする。通常のFast Pathチケット、`SILENT_IO`、管理者UID、AUDIT/ENFORCEの切替だけで通知権限を取得できないこと。
2. PAMソケットについて`unix_stream_connect`等で接続元を検証する。接続先はパス文字列だけでなく、登録済みソケット実体の識別・寿命・差替えを考慮する。
3. 正規listenerと特権側子の信頼付与には、rootが任意に偽装できない起点が必要である。**これを実装・検証できない段階では「root侵害耐性を実現した」と表示しない**。
4. 保護対象への外部メモリ改変、デバッグ、FD移譲、実行コード・PAM関連ファイルの改ざん経路を洗い出す。利用可能なLSM hookの存在だけをもって迂回不能とは判断しない。
5. `pam_server.rs`側の`SO_PEERCRED`、監査SID/Login UID照合を維持し、pidfdによるPeer生存監視と再検証を組み合わせる。D4以降、PAMセッションのNetlink ACK確認は行わない。Trusted属性認定の包括的保証は別途検証する。
6. `teald`再起動、セッション登録の喪失、ソケット再作成、未登録状態では、不正セッションの新規登録を拒否する。可用性・復旧は第3.3節および第12章と整合させる。

#### 11.8.5 検証計画と合格条件

| テスト | 手順・観測項目 | 合格条件 |
| --- | --- | --- |
| 正常SSHログイン・ログアウト | `PAM_PEER`、`SESSION_LOGIN/LOGOUT`、PIDFDとセッション台帳を照合 | 正規送信元だけが登録・削除できる |
| root偽装通知 | 同一SID/Login UIDを含めて非Trusted rootプロセスから送信 | カーネル入口で拒否、台帳変化なし |
| 偽sshd起動 | rootが同じバイナリを別経路で起動 | Trusted属性を取得できない |
| 分離子プロセス | fork直後・UID変更前後・exec後に接続を試す | ユーザー側・認証分離子・シェルに通知権限がない |
| 外部干渉 | ptrace、process_vm、`/proc/*/mem`、FD取得・受渡しを試す | 保護対象への不正な操作が拒否される |
| コード改ざん | sshd、PAMモジュール、ライブラリ等の差替えを試す | 保護対象コードが実行・読込されないか、更新経路で拒否される |
| 再起動・障害 | teald再起動、ソケット差替え、通知失敗を起こす | 偽セッション登録を許さず、復旧経路が確認できる |
| AUDIT/Fast Path | AUDIT中および無制限チケットありで偽通知を試す | PAM保護の強制判定を迂回できない |

**完了判定**：設計上の攻撃を列挙しただけでなく、個々の合格条件をVMで実証し、根拠ログとソースコミットを対応付けたときに限り「防御実証済み」とする。未実装項目は未実装のまま明記する。

### 11.9 B05.4の実装仕様・検証範囲（2026-12-13）

| 項目 | 現行実装・要求 |
|---|---|
| Peer Identity | pidfdを用いる生存・同一性検証。通知の登録直前に再検証。世代番号で古いwatchの終了が置換済み登録を消さないようにする。 |
| セッション状態 | `active_login_sessions`、`session_watches`とwatch taskの対応を管理。正常LOGOUTまたはPeer終了で該当登録を削除。再起動時には旧登録を復元しない。 |
| 排他 | PAMイベント→watch→AppStateのロック順。LOGINの獲得待ちは共通の絶対期限5秒。LOGOUT・Peer失効にはこのLOGIN期限を適用しない。 |
| PAMクライアント | connect 2秒、write 2秒、reply 20秒。connectはブロッキングAF_UNIXとSO_SNDTIMEO、EINTR時は残予算内で新しいFDを利用、CLOEXEC/RAIIで解放。期限はハードリアルタイム保証ではない。 |
| acceptエラー | 750msの待機後再試行。連続エラーの初回・回復時に集約ログを出し、待機中に必要なロックやpermitを保持しない。 |
| 起動時の既存ソケット | nonblocking connectで確認。ECONNREFUSEDの場合のみ所有者・種別・dev/inodeを再確認して削除。その他のエラーは起動を失敗させる。再確認とunlinkは不可分ではなく、同時起動やbind直後の競合は残る。 |
| 管理・チケット発行 | 第11.3節。セッションの登録・生存と管理権限、既発行チケット利用を区別する。 |

検証はQEMU／Ubuntu 24.04、Linux 6.8.12-teal-b054 #5、serverポリシーで実施した。Workspace回帰393件合格・27件ignored（別途対象のignored試験を実行）。SSH、コンソール、同一UIDのセッション分離、Peer SIGKILL、再起動、MPAポリシー更新、Guard整合性、通常・MPA発行境界とログアウト後の再利用を確認した。詳細は `B05.4-verification-report.md` を参照。

B05.4の完了は当該範囲の検証結果に限定する。第11.8節の攻撃別保証（正規sshd内部侵害、外部メモリ改変、FD移譲、信頼起点・ソケット実体同一性等）を一括して合格に変更しない。GUI、Secure Boot／本番構成、DoS全般は未保証。第2.2節のモード遷移問題は未修正であり、実運用移行は保留とする。

---

## 12. 信頼性とリカバリ設計（C5c5/C5c6）

### 12.1 正常終了の管理と状態

Supervisorの終了状態は認可runtime modeと独立する。最初に確定した終了原因・MPA認可情報・共通monotonic deadline（30秒）を保持する。外部信号・Worker異常を正規MPA認可と混同しない。途中の失敗や期限超過を成功へ上書きしない。

### 12.2 Workerの終了順序

1. Admin/PAMの新規受付およびNetlink REQ受付を閉じ、受付済み処理をdrainする。
2. DecisionとAudit REQ等の応答producerを完了させ、PAMセッション監視を必要な境界まで維持する。
3. Netlink TXをdrainしてからRX INFO受付を閉じる。両方のWorkerをjoinするまでsocketを保持する。
4. Audit INFO/InternalEventを含む全laneを完了させ、audit sweepを停止・joinする。
5. Evidence受付を閉じ、書き込みと最終同期を確認する。AIの新規provider分析を停止し、未分析分を計上、取得済み結果の処理を完了する。
6. Notificationの受付を閉じ、送信Workerと集約sweepを停止し、未送信・不確定配送状態を永続化する。

受付、キュー投入、処理完了、永続化、配送結果を別の境界として記録する。前段の完了が確認されない場合は後段の正常完了を宣言しない。具体的な所有権と境界は [Supervisor設計](TEAL_開発ドキュメント/C5c5f2a-shutdown-supervisor-design.md) に従う。

### 12.3 systemdによる復旧

参照unitはRestart=always、RestartSec=2、TimeoutStopSec=45s、SuccessExitStatus=42、RestartPreventExitStatus=42。MPA認可済みかつ全終了条件を満たしたSHUTDOWNのみ42で終了し、自動再起動しない。外部終了はこれと区別する。自動再起動はsystemdの制限や明示的stop等に従い、常に成功するとは限らない。

### 12.4 保守と障害対応

通常の保守は外部ネットワーク制限、信頼済み管理ログイン、独立MPA、監査保全、再開前の認可・Guard確認を必須手順とする。daemon強制停止時にも最後のGuardが対象操作を選択的に保護するが、全通信遮断・全資源保護・全証跡保存の保証ではない。独立した死活監視が必要である。将来のTEAL-NETでは計画保守と異常復旧に共通のネットワーク・ログイン制限を検討する。

現行では旧構想の段階的panic/haltや無制限の内部再接続を保証しない。詳細は運用ガイドおよびC5c6報告を参照する。

---

## 13. 実装フェーズと暫定措置 (Alpha Scope)

Alpha/PoCの呼称はEpoch=0等を許容する意味ではない。C1〜C5でEpoch・操作マスク・承認利用回数・Ticket監査相関・READY v8を強制する。旧Alpha仕様の固定値例は現行仕様として使用しない。

実装済みと実証済みの範囲は対応する報告書に限定する。Workstationの総合試験、長期運用、負荷・性能、RIM、全信頼基盤の配備と異常終了時の完全な証跡は追加検証を要する。開発Backlogを正本とする。

---

## 14. 将来の拡張に向けた補足 (Future Roadmap & Extensions)

本セクションでは、v1.5 以降の実装において予定されている拡張機能、およびデータ構造の将来的な予約値について定義する。これらは現行バージョンでの実装は必須ではないが、データスキーマの互換性を維持するために考慮する必要がある。

### 14.1 認証方式識別子の予約 (Authentication Methods)

`ApproverAction` 構造体等の `method` フィールドにおいて、将来サポート予定の認証方式を以下の通り定義・予約する。これにより、監査ログ上で「強固な認証を経た承認」と「簡易的な承認」を区別可能にする。

| 識別子 (`method`)      | 分類     | 説明                                                                  | 実装フェーズ              |
|:------------------- |:------ |:------------------------------------------------------------------- |:------------------- |
| **`local_ed25519`** | 鍵ファイル  | ローカルファイルシステム上の秘密鍵による署名（現在のCLI実装）。                                   | **Alpha (Current)** |
| **`ssh_agent`**     | 公開鍵認証  | SSH Agent (`ssh-rsa`, `ssh-ed25519`) への署名要求による承認。秘密鍵はメモリ上またはHSMに存在。 | Beta                |
| **`fido2`**         | ハードウェア | YubiKey 等の FIDO2/WebAuthn デバイスを使用した、物理的接触を伴う承認。                     | Future              |
| **`mfa_totp`**      | 多要素    | 管理画面等でパスワードに加え、Time-based OTP (Google Authenticator等) を確認した場合。      | Future              |
| **`passkey`**       | 生体認証   | プラットフォーム認証（TouchID, Windows Hello）を利用した Passkey 署名。                 | Future              |

### 14.2 閾値暗号と分散承認 (Threshold Cryptography)

現在は `teald` が各承認者の署名を検証・集約しているが、将来的に **t-of-n 閾値署名 (Threshold BLS Signature)** への移行を想定する。

* **目的:** 単一の `teald` サーバーが侵害された場合でも、秘密鍵（または署名権限）全体が漏洩しない構造にする。
* **拡張方針:**
  * 承認者（Approver）は、分散鍵生成 (DKG) プロトコルにより生成された「秘密鍵シェア」を持つ。
  * ApproverAction.signature は署名シェア (Signature Share) として扱われる。
  * teald は署名シェアが閾値 ($t$) に達した時点で、それらを合成して単一の有効な署名を復元する。
  * これにより、監査ログ (`TICKET_ISSUED`) には「誰が承認したか」のリストと、「数学的に正当な単一署名」のみが記録される。

### 14.3 ポリシーエンジンの Wasm 化

現在の静的 JSON 設定に加え、複雑な条件判定（時刻、外部API連携、カスタムロジック）を可能にするため、ポリシーエンジンの **WebAssembly (Wasm) プラグイン対応** をロードマップに含める。

* **インターフェース:** OPA (Open Policy Agent) 互換、または Proxy-Wasm に準じたABIを策定する。
* **サンドボックス:** ユーザー定義ポリシーは Wasm ランタイム内で実行され、`teald` 本体のメモリ安全性と安定性を脅かさない設計とする。

### 14.4 ハードウェア Root of Trust (TPM Integration)

システムの完全性を物理層から保証するため、TPM 2.0 (Trusted Platform Module) との連携を設計に含める。

1. **鍵のシール (Sealing):**
   * teald が使用する秘密鍵、および承認者のローカル鍵を TPM 内に生成・保管し、外部への持ち出しを不可能にする。
2. **リモート構成証明 (Remote Attestation):**
   * カーネル (`teal_lsm`) および `teald` のバイナリハッシュを PCR (Platform Configuration Registers) に測定する。
   * 承認者は承認操作を行う際、サーバーから送られた PCR 値を検証し、「改竄されていない正しい TEAL システムからの要求であること」を確認してから署名を行うフロー（Machine Identity 認証）を導入する。

### 14.5 真のゼロトラストと運用自動化を実現する

本仕様書（v1.x系列）の「プロセスベース・チケット継承モデル」を基盤とし、将来のバージョンで真のゼロトラストと運用自動化を実現するために、以下の機能を次期版のスコープとして定義する。

#### 14.5.1 ハッシュ値による厳密な実行制御と改ざん防止

ファイルパスの偽装やすり替え（正規バイナリへのマルウェア上書き）を見破るため、実行時のハッシュ値検証機構を導入する。

* **TLV通信の拡張:** カーネルからの `REQ` メッセージ、および `teald` からの `TICKET_ISSUE` メッセージの属性に、ファイルの完全性を示す `TARGET_HASH` (例: SHA-256) を追加する。
* **IMA連携:** カーネル内でのハッシュ計算は、Linux標準の IMA (Integrity Measurement Architecture) サブシステムから測定値を取得する方式を第一候補とする。
* teald は受信したハッシュ値と、自身が保持する正しいバイナリのハッシュ（ホワイトリスト）を突き合わせ、不一致の場合は実行を強制遮断（Deny）する。

#### 14.5.2 カーネル内ログ重複排除・レートリミット（AUDITモードのフェイルセーフ）

未知のスクリプト等がバグや攻撃によって意図せず無限ループに陥り、ミリ秒単位でI/Oログを生成した場合のセーフティネットをカーネル空間（`teal_lsm`）に実装する。

* 同一PIDが同一操作を短時間（例：1秒以内）に連続して行った場合、2回目以降の `teald` への `REQ` 送信を間引き、カーネル内でドロップまたはカウントアップのみを行う機構（`printk_ratelimit` 相当）を追加する。

#### 14.5.3 プロファイリングとポリシーの自動生成機能**

管理者の運用負荷を下げ、正確なホワイトリストを構築するため、`teald` に学習・分析エンジンを実装する。

* OSのパッケージマネージャ（`dpkg`, `rpm`等）と連携し、システム標準バイナリのハッシュ値ホワイトリストを自動構築する。
* AUDITモードで収集したプロセスのアクティビティログを分析し、「どのプロセスに `SILENT_IO` や `INHERIT` を付与すべきか」という最適化されたJSONポリシーのドラフトを自動生成し、管理者に提案する機能を実装する。

### 14.6 ネットワーク接続状態に連動したリカバリ制御

* **外部コンテキストの統合**: リカバリループにおいて、ネットワーク接続の有無を監視条件に含める。
* **条件付きプロセスの停止**: 「LSM 通信断 かつ ネットワーク断」が長時間続く場合、外部承認が不可能であることを考慮し、設定に応じてデーモンを安全に休止（Halt）させるオプションを提供する。

### 14.7 環境に応じたパラメータの動的チューニング

* **対策時間の最適化**: `fatal_timeout_min` をシステム毎の運用要件（開発/本番）に合わせて変更可能なプリセットとして管理する。
* **死因究明の強化**: `kdump` や `pstore` と連携し、パニック直前の `teald` 内部状態を永続ストレージにダンプして、再起動後の解析（Post-mortem analysis）を可能にする。

### 14.8 ログ管理の高度化と外部連携（将来拡張）

#### 14.8.1 ログファイル命名規則の標準化

将来的なクラウドストレージ（S3等）への自動転送や、長期アーカイブ時の検索性を高めるため、ローテーション後のファイル名にメタデータを付与する。

* **推奨形式**: `audit.jsonl.[YYYYMMDD].[POLICY_EPOCH].gz`
* **各項目の意味**:
  * `[YYYYMMDD]`: ログがローテーション（切り出し）された日付。
  * `[POLICY_EPOCH]`: そのログファイルが閉じられた時点での `current_epoch`（ポリシー世代）。これにより、ログ内容を解析する際に適用すべき正確なポリシーバージョンを即座に特定可能とする。

#### 14.8.2 ログの整合性保護

アーカイブされたログの改ざん検知のため、ローテーション完了時にファイル全体のハッシュ値（SHA-256）を計算し、署名付きメタデータファイルとして保存する機能を検討する。

---

## 付録：TEAL Policy Schema v1.3.1 (抜粋)

`audit_level` をサポートする JSON スキーマの定義。

```json5
{
  "properties": {
    "version": { "const": "1.3.1" },
    "rules": {
      "items": {
        "properties": {
          "audit_level": {
            "type": "string",
            "enum": ["silent", "standard", "strict"],
            "default": "standard"
          }
        }
      }
    }
  }
}
```
