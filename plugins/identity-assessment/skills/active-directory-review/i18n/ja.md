<!-- translation: lang=ja source=plugins/identity-assessment/skills/active-directory-review/SKILL.md source-sha256=453035bd4400 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Active Directory のレビュー

Active Directory は最も重要な資産です。ユーザーを認証し、ほかのすべてが信頼する権限を与えます。
権限が多すぎるアカウントや設定を誤った ACL が 1 つあるだけで、攻撃者にドメイン全体を渡してしまう
ことがあります。このレビューは、悪意のある誰かが先に見つける前に、そうした経路を防御の視点で
見つけ、それぞれに修正方法を組み合わせます。

**前提条件：** スコープの確認が完了し、対象のドメイン/フォレストが `engagement/scope.md` に記載され、
`safety-ruleset` のもとで作業していること。最小権限のアカウントによる読み取り専用の列挙は Tier 1
（自律実行）です。資格情報のテスト、パスワードスプレー、実際の権限昇格の検証は、すべて Tier 2
（人による明示的な承認、ロックアウトに配慮、読み取り専用の証明を優先）です。破壊的な操作、
サービス妨害、データの持ち出しは、どの Tier でも禁止されています。ホスト単位の状況については
`internal-network-pentest` と連携してください。

## 特権グループと管理者の階層（tier）の衛生管理

- Domain Admins、Enterprise Admins、Schema Admins、Administrators、Account/Backup Operators の
  メンバーを列挙します。多すぎるもの、使われていないもの、権限を外せる個人のアカウントを指摘します。
  修正：tier-0 のグループはほぼ空にし、ジャストインタイムで付与します。
- 入れ子のグループもたどります。Domain Admins に入れ子になった無害に見えるグループは、隠れた経路です。
- 管理者の階層を確認します。tier-0（ドメイン/DC の制御）の管理者は専用のアカウントと **クリーンな
  端末**（特権アクセス用ワークステーション）を使い、資格情報を収集される可能性のある tier-1/2 の
  ホストには決してログオンしてはいけません。修正：ログオンの制限と認証ポリシーのサイロを強制します。

## アカウント、サービスアカウント、Kerberos の露出

- 古い/使われていないアカウント（90 日を超えてログオンなし）、無効だが特権を持つアカウント、
  持ち主のいないアカウント（所有者なし/退職者）を特定します。修正：無効にしてから削除します。
- サービスアカウントを確認します。SPN を持つアカウントは Kerberoasting の対象になり、「事前認証を
  必要としない」アカウントは AS-REP roasting の対象になります。これらのアカウントの弱いパスワードや
  古いパスワードが本当のリスクです。修正：グループ管理サービスアカウント（gMSA）、長いランダムな
  パスワードを使い、不要な SPN / 事前認証の例外を削除します。
- 委任：**制約なし** の委任（最もリスクが高い）を指摘し、制約付きの委任とリソースベースの制約付き
  委任（RBCD）について、対象が広すぎないかを確認します。修正：制約なしの委任を削除し、tier-0 の
  アカウントを機密/委任不可に設定します。

## ACL、GPO、ローカル管理者

- 特権ユーザー、グループ、OU に対する危険なオブジェクト ACL（GenericAll/WriteDACL/WriteOwner）を
  探します。これにより低い権限のアカウントが権限を書き換えられるため、よくある目立たない昇格の経路に
  なります。修正：最小権限に戻し、AdminSDHolder を監査します。
- GPO のセキュリティを確認します。リンクされた GPO を誰が編集できるか、弱い設定やパスワードを
  配布している GPO がないか。修正：編集権限を制限し、埋め込まれた秘密情報を削除します。
- LAPS（または Windows LAPS）がホストごとにローカル管理者のパスワードをランダム化し、読み取り
  アクセスが制限されていることを確認します。修正：LAPS を導入し、共有のローカル管理者パスワードを
  なくします。

昇格の経路は、攻撃に使える手順としてではなく、設定の誤りと対処のレベルで説明してください。チームが
認可のもとで実行する読み取り専用のグラフ/設定ツールの例：攻撃経路のグラフ化には BloodHound/
SharpHound、スコア付きの状態チェックには PingCastle と Purple Knight。ツール + バージョンを
記録します。実際に昇格して経路を検証するのは Tier 2 です。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（アカウント/
ホスト数はマスクする）、証拠（列挙の出力またはツールの ID とあなたのメモ）、ビジネスへの影響、
対処（具体的な設定の変更）、フレームワークの参照（Essential Eight の「Restrict administrative
privileges」と「Multi-factor authentication」、CIS Controls 5 & 6、NZISM のアクセス制御、NZ PSR、
NIST CSF 2.0 の Protect）。見つかった資格情報は `safety-ruleset` に従って扱います：マスクし、
決して貼り付けないでください。

## Axoltek で実行する

Axoltek はこのレビューの一部を自動化します。何が対象で何が対象外かを、ユーザーにはっきり伝えて
ください。

**自動で実行されるもの（Tier 1、読み取り専用）。** すべてのフル実行のフェーズ 3b
（`tools/Invoke-ExpandedDiscovery.ps1`、Module 2）が LDAP でディレクトリを読み取ります：使われて
いないアカウント、期限切れにならないパスワード、「パスワード不要」のアカウント、SPN を持つユーザー
アカウント（Kerberoasting の対象）、制約なしの委任、古い `adminCount=1` のアカウント、LAPS のない
コンピューター、AD CS の ESC1 テンプレート、既定以外の DCSync 権限、Protected Users に入っていない
tier-0 のアカウント、gMSA の使用状況。これは **評価用 PC にサインインしている Windows ユーザーとして**
実行され、次の場合にのみ実行されます：

- 評価用 PC がドメインに参加していること、そして
- そのドメインが `engagement/scope.json` の `identityScope.adDomains` に記載されていること
  （例：`"identityScope": { "adDomains": ["corp.example.test"] }`）。現在、GUI はこの一覧を入力
  しないため、`scope.json` に手作業で追加してください。記載されていないドメインはスキップされ、
  実行ログに「not in scope」（スコープ外）と表示されます。

ドメインコントローラーのレジストリの読み取り（LDAP 署名、チャネルバインディング、NTLM の監査）には、
`scope.json` に `identityScope.readDcRegistry: true` も必要です。ドメインコントローラーには、明示的に
有効にしない限り決して触れないためです。

**Tier 2 が必要なもの。** メンバーコンピューターの設定の読み取り（LAPS の使用、ローカル管理者の
メンバー、WDigest、LSA 保護、LM/NTLMv1、SMB 署名、DC 上の Print Spooler）は、WinRM による認証付きの
Windows チェックです。これは Tier 2 です。オペレーターが GUI で有効にし、サービスアカウントの情報は
GUI にだけ入力します。**パスワード、秘密情報、ハッシュをチャットに入力するようユーザーに求めては
いけません。** ユーザーが入力しようとしたら止めて、GUI の入力欄を案内してください。スコープ内の OU
でローカル管理者権限を持つ専用のサービスアカウント（Domain Admin ではない）を使い、スキャンが
終わったら無効にしてください。

**GUI での手順**（`python tools/gui_server.py`、または `easy-gui.bat` / `easy-gui.sh`）：

1. カード `gui.card_scope`（「01 · スコープ & エンゲージメント」、help `scope`）：エンゲージメントを
   設定し、認可します（`gui.btn_apply_auth`、help `scope.authorize`）。
2. カード `wiz.cw_title`（「コンピューターの中を確認（認証付きチェック）」、help `cred.wizard`）：
   `wiz.cw_domain_label`（「Windows ドメイン」、help `cloud.domain`）にチェックを入れ、
   `wiz.cw_2a_title`（「Windows コンピューター」、help `cred.windows_depth`）を入力し、フル実行の前に
   「1 台でテスト」を使います。
3. カード `gui.card_tier`（「02 · 実行 Tier & ガバナンス」、help `tier`）：認証付きのホストチェック
   には Tier 2 を選びます。`gui.legend_t2`（help `tier.tasks`）の下で、承認者がローカルの資格情報の
   状態チェックに同意した場合にのみ `T2-CRED-AUDIT-01` にチェックを入れます。Tier-3 の ITDR
   カナリア `T3-IAM-CANARY-01`（`gui.tier3_heading` の下、help `tier.tier3`）は計画のみで、何も送信
   されません。オペレーターがカナリアを起動し、SIEM の結果を記録します。
4. `gui.btn_run`（「セキュリティ評価を実行」）を押します。
5. カード `gui.card_deliverables`（help `deliverables`）と `wiz.cw_res_title`（「認証付きチェックの
   結果」、help `cred.results`）で結果を確認します。

**CLI**（リポジトリのルートから）：

```
# Tier 1 run (directory reads happen in Phase 3b)
tools/easy-run.ps1 -Tier 1

# Tier 2 run with the approved local credential-posture task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-CRED-AUDIT-01"

# Directory reads on their own (same scope rules)
tools/Invoke-ExpandedDiscovery.ps1 -EngagementDir ./engagement -ScopePath ./engagement/scope.json
```

Python のモジュールは `tools` フォルダーから実行します（パッケージとしてインストールされていない
ため）。そのため、エンゲージメントフォルダーは 1 つ上の階層になります：

```
cd tools

# Re-check the Windows hardening rules against host settings already collected (offline)
python -m axoltek.patch.hardening_rules ../engagement

# Re-render the report with identity-relevant framework views
python -m axoltek.report.cli render ../engagement --frameworks ASD-Essential-Eight,CIS-Controls-v8,ISO-27001-2022
```

認証付きのホスト収集（WinRM）は、GUI またはランナーからのみ実行されます。パスワードをコマンド
ラインで渡してはいけないためです。

**出力の保存先**（エンゲージメントフォルダー内）：

| ファイル | 内容 |
|---|---|
| `assets/ad-identity-posture.json` | ディレクトリの件数とマスクされたサンプル。`queryErrors` と `skippedReason` に、評価されなかったものが示されます |

| `assets/host-config.json` | WinRM で読み取ったホストごとの設定（Tier 2） |

| `assets/tier23-validation-results.json` | Tier-2/3 のタスクの結果（`GAP_CONFIRMED`、`CONTROL_VERIFIED`、`NOT_EXECUTED`） |

| `findings/F-*.md` | AD の指摘事項（Kerberoasting の危険、使われていないアカウント、期限切れにならないパスワード、制約なしの委任、ESC1、DCSync、Protected Users、LDAP 署名）と、`AXH-WIN-009`（LAPS）、`AXH-WIN-013`（余分なローカル管理者）、`AXH-WIN-014`（WDigest）、`AXH-WIN-015`（LSA 保護）、`AXH-WIN-016`（LM/NTLMv1）などの `F-HARDEN-*` のホストのルール |

| `report/posture-report.html` | フレームワークのギャップ表示を含むレポート |

**確認済みと潜在的。** ディレクトリから直接読み取った件数（例：「制約なしの委任を持つアカウントが
12 件」）は確認済みの事実です。「Kerberoasting の対象」とは、そのアカウントがオフラインで攻撃される
*可能性がある* という意味です。Axoltek は何も解読しないため、承認された Tier-2 のテストで示された
場合を除き、パスワードが弱いと主張してはいけません。件数が `null` であったり `queryErrors` に項目が
あったりする場合は「評価されていない」という意味で、「問題なし」という意味ではありません。

**フレームワークと証拠。** `wiz.fw_title`（「レポートに含めるフレームワーク」、help `frameworks`）で
フレームワークを選びます。結果を監査人に渡すには、`wiz.pack_title`（「監査人向け証拠パック」、help
`auditorpack`）でパックを作成するか、`tools` フォルダーから
`python -m axoltek.report.cli auditor-pack ../engagement --frameworks ISO-27001-2022` を実行します。

**結果の確認方法。** `assets/ad-identity-posture.json` を開き、`domainJoined` が `true` で
`skippedReason` が空であることを確認します。ドメインがスキップされた場合は、
`identityScope.adDomains` を修正して再実行してください。各指摘事項には証拠ファイルが記載されて
います。報告する前に、件数の 1 つを Active Directory Users and Computers または PingCastle と照らし
合わせてください。

## 安全上の注意

- 既定では最小権限のアカウントによる読み取り専用の列挙を行います。レビュー中に AD のオブジェクト、
  GPO、グループのメンバーを変更してはいけません。
- Tier 2 の承認とロックアウトに配慮した計画（アカウントロックアウトのしきい値を守り、速度を大きく
  抑える）がない限り、パスワードスプレーや資格情報のテストは行いません。
- ディレクトリのデータベースや資格情報を持ち出してはいけません。すべての操作を `activity-log.md` に
  記録し、判断に迷う手順は `engagement-orchestrator` を通じてエスカレーションしてください。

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
| `wiz.cw_domain_label` | Windows domain | Windows ドメイン |
| `wiz.cw_2a_title` | Windows computers | Windows コンピューター |
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 二重承認ガバナンス & 監査記録 |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `wiz.cw_res_title` | Credentialed results | 認証付きチェックの結果 |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
<!-- labels:end -->
