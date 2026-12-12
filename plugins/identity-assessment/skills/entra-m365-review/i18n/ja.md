<!-- translation: lang=ja source=plugins/identity-assessment/skills/entra-m365-review/SKILL.md source-sha256=e196fae17374 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Entra ID / M365 のレビュー

クラウドの ID は、現代のテナントで最も重要な資産です。Entra ID は、メールボックス、ファイル、
シングルサインオンの背後にあるすべての SaaS アプリへのアクセスを仲介します。常設の Global Admin が
1 人いるだけで、あるいは保護されていないレガシー認証の経路や不正な OAuth の同意が 1 つあるだけで、
気付かないうちにテナントを乗っ取られることがあります。このレビューは、そうした不備を防御の視点で
見つけ、それぞれに修正方法を組み合わせます。

**前提条件：** スコープの確認が完了し、対象のテナントが `engagement/scope.md` に記載され、
`safety-ruleset` のもとで作業していること。最小権限の閲覧者ロールによる Microsoft Graph と管理
ポータルでの読み取り専用のレビューは Tier 1（自律実行）です。ポリシーの変更、ロールの有効化、
資格情報/MFA のテストは、すべて Tier 2（人による明示的な承認、ロックアウトに配慮、読み取り専用の
証明を優先）です。破壊的な操作、サービス妨害、データの持ち出しは、どの Tier でも禁止されています。
ハイブリッドのテナントはオンプレミスと相互に影響するため、`active-directory-review` と組み合わせて
ください。

## 特権ロールと条件付きアクセス

- 特権ロールの割り当てを確認します。Global Admin の人数を数え（少人数の名前の分かる担当者を目標に）、
  ロールが **常設** か、承認と有効化の制限が付いた PIM による **資格のある（eligible）** 割り当てかを
  確認します。修正：常設の管理者を eligible/JIT に移し、有効化時に MFA を必須にし、Global Admin は
  2 ～ 4 人にします。
- 条件付きアクセスの適用範囲に抜けがないかを評価します：あらゆる場所で MFA が必須（一部のアプリ
  だけではない）、レガシー認証がブロックされている、デバイスのコンプライアンス / 管理デバイスの要件、
  リスクベースのサインインポリシー、うっかり「全ユーザー」を除外していないこと。修正：レポートのみや
  割り当てのないポリシーを解消し、適用範囲に穴がないことを確認します。
- セキュリティの既定値か独自の条件付きアクセスかを確認します。どちらも使っていないテナントは危険に
  さらされています。修正：独自の条件付きアクセスを使っていない場合は、セキュリティの既定値を有効に
  します。

## 認証方法、緊急用アカウント、レガシー認証

- 登録されている MFA/パスワードレスの方法を確認し、SMS/音声通話から、フィッシング耐性のある方法
  （FIDO2/パスキー、Windows Hello、証明書ベース）へ移行を促します。修正：認証方法ポリシーで、
  フィッシング耐性のある要素を優先するよう設定します。
- 緊急用（break-glass）アカウントがあり、締め出される可能性のある条件付きアクセスから除外され、長い
  一意の資格情報を使い、監視されていることを確認します。修正：クラウド専用の緊急用アカウントを 2 つ
  用意し、その使用時に通知します。
- レガシー認証のプロトコル（IMAP/POP/SMTP AUTH、古い Office）を検出します。これらは MFA を
  回避します。修正：条件付きアクセスでレガシー認証をブロックし、プロトコルを無効にします。

## ゲスト、アプリ、同意、ハイブリッド同期

- ゲスト/外部（B2B）アクセスとテナント間の設定を確認します。広すぎるゲスト招待の権限や、古い
  ゲストがないか。修正：招待できる人を制限し、外部コラボレーションの設定を見直し、古いゲストを
  期限切れにします。
- アプリの登録とサービスプリンシパル、そして OAuth の同意について、不正な同意のリスク（委任/
  アプリケーションの権限を持つ、権限が多すぎる、または未確認のアプリ）を確認します。修正：危険な
  スコープには管理者の同意を必須にし、ユーザーの同意を制限します。
- Entra Connect / クラウド同期の露出を確認します。同期サーバーは tier-0 の資産です。パスワード
  ハッシュ同期かパススルー認証かを確認し、オンプレミスの管理者がクラウドへ移動できないことを
  確認します。修正：同期ホストを強化し、tier-0 として保護します。

チームが認可のもとで実行する読み取り専用のツールの例：Microsoft Secure Score、Maester、ScubaGear
（CISA SCuBA のベースライン）、Graph の読み取り専用のクエリ。ツール + バージョンを記録します。
実際にロールを有効化したり資格情報をテストしたりするのは Tier 2 です。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（アカウント/
アプリの識別子はマスクする）、証拠（ポータル/Graph の出力またはツールの ID とあなたのメモ）、
ビジネスへの影響、対処（具体的な設定）、フレームワークの参照（Essential Eight の「Multi-factor
authentication」と「Restrict administrative privileges」、CIS Controls 5 & 6、NZISM、NZ PSR、
NIST CSF 2.0 の Protect/Detect）。NZ の政府機関は、関連する M365 のハードニングのベースラインにも
合わせてください。見つかった資格情報は `safety-ruleset` に従って扱います：マスクし、決して貼り付け
ないでください。

## Axoltek で実行する

対象範囲についてユーザーに正直に伝えてください：**現在、このレビューの大部分は手法の説明のみです。**
Axoltek はまだ、条件付きアクセス、PIM、認証方法、ゲスト、OAuth の同意、レガシー認証のサインイン、
緊急用アカウント、Entra Connect の設定を読み取りません。これらのチェックは上記の読み取り専用の
ツールで手作業で行い、指摘事項として自分で記録してください。

**Axoltek が自動化するもの（Tier 2、読み取り専用）。** クラウドの収集ツール
（`axoltek.cloud.cloud_posture`）は、Microsoft Entra / Azure がエンゲージメントのスコープで認可され、
閲覧者の情報が提供されている場合に、Tier-2 の実行のフェーズ 5 で動作します。収集ツールは次のことを
行います：

- 閲覧者のアクセスが機能することを確認する読み取り専用のプローブを 1 回実行し、該当する情報が
  得られる場合にのみ 2 つの初期ルール（セキュリティの既定値も条件付きアクセスの MFA もない、
  Global Administrator が 5 人を超える）を適用します。
- Resource Graph と Defender for Cloud を通じて Azure のサブスクリプションのリソースを読み取ります
  （例：ストレージの共有キーアクセス、Web アプリの基本発行資格情報、公開された管理ポート）。
- 「診断設定によってエクスポートされる Entra ID のサインインログと監査ログ」
  （`D0-ENTRA-DIAG-SETTINGS`）は、読み取り専用の許可リストでは読み取れないため、**未評価** として
  記録します。Entra 管理センターで確認してください。

収集ツールは Azure CLI（`az`）を使います。`az` がインストールされ、オペレーター自身のターミナルで、
閲覧者ロールのみで認可済みのテナントにサインインしていることを確認してください。

**資格情報はチャットに入れません。** アプリ登録のクライアントシークレットは GUI にだけ入力します。
その実行のためだけに渡され、保存されることはありません。**シークレット、パスワード、トークンを
チャットに入力するようユーザーに求めてはいけません**。また、コマンドラインに書いてもいけません。
ユーザーが共有しようとしたら止めて、GUI の入力欄を案内してください。

**GUI での手順**（`python tools/gui_server.py`、または `easy-gui.bat` / `easy-gui.sh`）：

1. カード `gui.card_scope`（「01 · スコープ & エンゲージメント」、help `scope`）：エンゲージメントを
   設定し、認可します（`gui.btn_apply_auth`、help `scope.authorize`）。
2. カード `wiz.cw_title`（「コンピューターの中を確認（認証付きチェック）」、help `cred.wizard`）：
   `gui.env_cloud_detected`（「クラウド / ハイブリッド環境を検出しました」、help `cloud.cloud`）が
   表示されない場合は、`gui.env_more_summary`（help `cloud.manual`）を開き、`gui.env_opt_entra`
   （「Microsoft Entra / Azure」）にチェックを入れます。「Microsoft Entra / Azure の読み取り専用の
   探索を承認する」にチェックを入れ、**閲覧者専用** のアプリ登録の Azure Client ID、Azure Tenant ID、
   Azure Client Secret を入力します。
3. カード `gui.card_tier`（「02 · 実行 Tier & ガバナンス」、help `tier`）：Tier 2 を選びます。
4. `gui.btn_run`（「セキュリティ評価を実行」）を押し、カード `gui.card_deliverables`（help
   `deliverables`）を確認します。

ハイブリッドのテナントでは、`active-directory-review` も実行してください。Entra Connect サーバーは
tier-0 の資産です。

**CLI**（`tools` フォルダーから。Python のモジュールはパッケージとしてインストールされていないため、
エンゲージメントフォルダーは 1 つ上の階層になります。Tier 2 以上で、テナントが `scope.json` の
`credentialedScope.cloudTenants` で認可され、閲覧者の情報がプロセスの環境変数にある場合にのみ実行
されます。環境変数は GUI が 1 回の実行のために設定します）：

```
cd tools

python -m axoltek.cloud.cloud_posture ../engagement --tier 2

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

閲覧者の情報がない場合、モジュールは「skipped」（スキップ）の注記を表示し、何も書き込みません。
これは安全で、想定どおりの動作です。

**出力の保存先**（エンゲージメントフォルダー内）：

| ファイル | 内容 |
|---|---|
| `assets/cloud-tenant-posture.json` | 正規化されたコントロールプレーンの結果（出どころの情報付き） |

| `findings/F-CLOUD-*.md` | 情報がある場合の初期の ID ルール（基本の MFA、Global Admin の人数） |

| `findings/F-CPOST-*.md` | Azure のコントロールプレーンの指摘事項 |

| `findings/telemetry-prereqs.json` | ログの前提条件（未評価の Entra の診断設定を含む） |

| `report/posture-report.html` | フレームワークのギャップ表示を含むレポート |

**確認済みと潜在的。** テナントから読み取った設定は確認済みの事実です。収集ツールが読み取れなかった
チェックは「未評価」であり、「合格」ではありません。手作業で追加する指摘事項には、どのツールと
バージョンが証拠を作成したかを記載してください。

**フレームワークと証拠。** `wiz.fw_title`（「レポートに含めるフレームワーク」、help `frameworks`）で
フレームワークを選びます。監査人への引き渡しは `wiz.pack_title`（「監査人向け証拠パック」、help
`auditorpack`）で作成するか、`tools` フォルダーから
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022` で作成します。

**結果の確認方法。** `assets/cloud-tenant-posture.json` を開き、Entra/Azure のテナントがエラーの注記
なしで表示されていることを確認します。実行ログに「no authorized cloud tenants in scope」（スコープ内に
認可されたクラウドテナントがない）や「no credentials in environment」（環境に資格情報がない）と
表示された場合は、認可または閲覧者の情報を修正して再実行してください。

## 安全上の注意

- 既定では最小権限の閲覧者による読み取り専用のレビューを行います。レビュー中に条件付きアクセスの
  ポリシー、ロール、テナントの設定を変更してはいけません。
- Tier 2 の承認とロックアウトに配慮した計画（スマートロックアウトを守り、速度を抑える）がない限り、
  資格情報や MFA のテスト、パスワードスプレーは行いません。
- テナントのデータやトークンを持ち出してはいけません。すべての操作を `activity-log.md` に記録し、
  判断に迷う手順は `engagement-orchestrator` を通じてエスカレーションしてください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `gui.btn_apply_auth` | Apply Authorization | 認可を適用 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `gui.env_cloud_detected` | Cloud / hybrid environment detected | クラウド / ハイブリッド環境を検出しました |
| `gui.env_more_summary` | My environment also includes… (reveal manually if not auto-detected) | 自分の環境には次のものも含まれる…（自動検出されない場合は手動で表示） |
| `gui.env_opt_entra` | Microsoft Entra / Azure | Microsoft Entra / Azure |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
<!-- labels:end -->
