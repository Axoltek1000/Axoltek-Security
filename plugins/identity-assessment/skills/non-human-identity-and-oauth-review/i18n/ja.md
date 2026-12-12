<!-- translation: lang=ja source=plugins/identity-assessment/skills/non-human-identity-and-oauth-review/SKILL.md source-sha256=8912c7cdb344 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 人以外の ID（NHI）と OAuth の同意に関する態勢レビュー

現代の大企業や中堅企業では、人以外の ID（サービスアカウント、Entra のアプリ登録、AWS IAM ロール、
Kubernetes のサービスアカウント、CI/CD のトークン、OAuth の連携）の数が、従業員の 10 倍から 50 倍に
なります。NHI は対話型の MFA を使えず、資格情報が変更されることもめったにないため、クラウドや
ハイブリッド環境の侵害（Midnight Blizzard や Scattered Spider の攻撃キャンペーンなど）において、
永続化と権限昇格の主な経路になっています。

**前提条件：** `scope-and-authorization` が完了し、`safety-ruleset` のもとで作業していること。

## Tier 1：自律実行の読み取り専用の NHI と OAuth のインベントリ
1. **Entra ID / M365 と Google Workspace の OAuth アプリの同意：**
   - すべてのエンタープライズアプリケーション（`ServicePrincipal`）と `OAuth2PermissionGrants` を
     列挙します。
   - 未確認の発行元やサードパーティの発行元に与えられた、リスクの高い委任/アプリケーションの権限を
     指摘します：`Mail.ReadWrite`、`Mail.Send`、`Files.ReadWrite.All`、`Directory.ReadWrite.All`、
     `RoleManagement.ReadWrite.Directory`、`AppRoleAssignment.ReadWrite.All`。
   - **ユーザーの同意** が無効になっているか、管理者の承認ワークフローを伴う確認済みの発行元に制限
     されているかを確認します（`CIS M365 5.1.5`）。
2. **サービスプリンシパルとアプリ登録の資格情報の衛生管理：**
   - 有効期限が 365 日を超える有効なパスワード資格情報（クライアントシークレット）や証明書を持つ
     アプリ登録とサービスプリンシパル、または一度も変更されない重複した複数のシークレットを特定
     します。
   - Tier-0 のディレクトリロール（`Global Administrator`、`Application Administrator`、
     `Cloud Application Administrator`、`Privileged Role Administrator`）を割り当てられた
     サービスプリンシパルを指摘します。
3. **オンプレミスの AD のサービスアカウント：**
   - サービスアカウントとして使われている対話型のユーザーアカウント（`servicePrincipalName` が
     設定され + `DONT_EXPIRE_PASSWORD`）を特定します。**グループ管理サービスアカウント（gMSA）** または
     **委任管理サービスアカウント（dMSA）** への移行を推奨します。
4. **クラウドのワークロード ID フェデレーション（AWS / Azure / GCP）：**
   - 静的な IAM ユーザーのアクセスキー（`AKIA...`）、GCP のサービスアカウントの JSON キー、Azure の
     ストレージアカウントキーを監査します。GitHub Actions、GitLab CI、AKS/EKS/GKE のポッドについて、
     静的な秘密情報を短期間有効な **OIDC ワークロード ID フェデレーション** に置き換えることを推奨
     します。

## Tier 2：オペレーターが承認するトークンとスコープの検証
`approvals.json` でのオペレーターの明示的な承認が必要です。
1. **使われていない NHI と権限が多すぎる NHI の検証：**
   - サインインとアクティビティのログ（Entra のサービスプリンシパルのサインイン、AWS IAM Access
     Advisor、GCP Policy Analyzer）を付与された権限と照合し、取り消してよい未使用の高い権限を特定
     します。

## Tier 3：厳しく制限された ID の脅威検知（ITDR）の検証
管理者 + CISO の二重の承認、SOC への通知、変更期間が必要です。
1. **OAuth の同意とトークンの再利用に関するアラートの検証：**
   - 本番以外/カナリアのテナントに無害なテストアプリケーションを登録するか、想定外の ASN からの
     異常なサービスプリンシパルのトークン要求をシミュレートして、Microsoft Defender for Cloud Apps /
     SIEM がすぐに重大度の高いアラートを出すことを確認します（`MITRE T1528`、`T1098.001`）。

## フレームワークの参照
- **MITRE ATT&CK:** `T1528`（Steal Application Access Token）、`T1550.001`（Use Alternate
  Authentication Material: Application Access Token）、`T1098.001`（Additional Cloud Credentials）
- **OWASP Non-Human Identities Top 10 (2025):** NHI1（Improper Offboarding）、NHI2（Secret
  Leakage）、NHI3（Vulnerable Third-Party NHI）、NHI5（Overprivileged NHI）
- **CIS Controls v8 と CISA SCuBA:** Control 5.2、5.3、6.8、CISA MS.AAD.5.1v1

## Axoltek で実行する

対象範囲についてユーザーに正直に伝えてください。現在、Axoltek が自動化するのは、このレビューの
オンプレミスの部分だけです。**サービスプリンシパル、アプリ登録、クライアントシークレット、OAuth の
同意、Google Workspace、クラウドのアクセスキー、ワークロードのフェデレーションは手法の説明のみ**
です。読み取り専用のツールで手作業でレビューし、指摘事項を自分で記録してください。

**自動化されているもの。**

- **Tier 1、読み取り専用：** すべてのフル実行のフェーズ 3b（`tools/Invoke-ExpandedDiscovery.ps1`、
  Module 2）が、SPN を持つユーザーアカウント（gMSA や dMSA にすべきサービスアカウント）の数と、
  gMSA の数を数えます。これには、評価用 PC がドメインに参加し、そのドメインが
  `engagement/scope.json` の `identityScope.adDomains` に記載されている必要があります。
  `active-directory-review` を参照してください。
- **Tier 2、`T2-NHI-OAUTH-01`：** そのディレクトリの証拠を再利用します。新たに何かを送信することは
  ありません。`GAP_CONFIRMED` は SPN を持つユーザーアカウントがあることを意味し、
  `CONTROL_VERIFIED` は **そのチェックに限って** 見つからなかったことを意味します。その概要には、
  サービスプリンシパルと OAuth の同意は評価されていないと記載されます。レポートでも同じことを
  伝えてください。
- **Tier 3、`T3-NHI-CANARY-01`：** 計画のみで、`NOT_EXECUTED` として記録され、何も送信されません。
  オペレーターが承認された変更期間にカナリアのワークロード ID によるサインインを行い、SIEM が
  どう反応したかを記録します（下の CLI を参照）。
- **コードと設定の中の秘密情報：** リポジトリ内に漏れたキーやクライアントシークレットについては、
  `secrets-and-exposure-scanning` を参照してください。

**秘密情報はチャットに入れません。** クライアントシークレット、アクセスキー、トークン、パスワードを
チャットに入力するようユーザーに求めてはいけません。また、コマンドラインに書いてもいけません。
秘密情報については ID、所有者、有効期限だけを、`safety-ruleset` に従ってマスクして記録します。

**GUI での手順**（`python tools/gui_server.py`、または `easy-gui.bat` / `easy-gui.sh`）：

1. カード `gui.card_scope`（「01 · スコープ & エンゲージメント」、help `scope`）：エンゲージメントを
   設定し、認可します（`gui.btn_apply_auth`、help `scope.authorize`）。
2. カード `gui.card_tier`（「02 · 実行 Tier & ガバナンス」、help `tier`）：Tier 2 を選び、
   `gui.legend_t2`（help `tier.tasks`）の下で `T2-NHI-OAUTH-01` にチェックを入れます。Tier 3 の場合、
   二重の承認は `gui.tier3_heading`（help `tier.tier3`）の下にあり、そこで `T3-NHI-CANARY-01` に
   チェックを入れられます。
3. `gui.btn_run`（「セキュリティ評価を実行」）を押し、カード `gui.card_deliverables`（help
   `deliverables`）を確認します。

**CLI**（リポジトリのルートから）：

```
# Tier 2 run with the approved NHI task
tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-NHI-OAUTH-01"

# After the operator ran the Tier-3 canary by hand: record the SIEM result
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemAlertId "<SIEM case ID>" -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
#   ...or, if no alert fired:
tools/Invoke-Tier2And3Validation.ps1 -DomainTask T3-NHI-CANARY-01 -Tier 3 -SiemNoAlert -SiemAnalyst "<analyst name>" -SiemObservedUtc "<ISO 8601 UTC time>"
```

Python のモジュールは `tools` フォルダーから実行します（パッケージとしてインストールされていない
ため）。そのため、エンゲージメントフォルダーは 1 つ上の階層になります：

```
cd tools

# Re-render the report with framework views
python -m axoltek.report.cli render ../engagement --frameworks CIS-Controls-v8,ISO-27001-2022
```

Tier-3 のタスクを先に実行していない場合、証明（attestation）は拒否されます。また、既存の証明が
知らないうちに上書きされることはありません。

**出力の保存先**（エンゲージメントフォルダー内）：

| ファイル | 内容 |
|---|---|
| `assets/ad-identity-posture.json` | SPN を持つユーザーアカウントと gMSA の数 |

| `assets/tier23-validation-results.json` | `T2-NHI-OAUTH-01` と `T3-NHI-CANARY-01` の結果と証明 |

| `findings/F-*.md` | 「サービスアカウントに gMSA ではなく SPN を持つユーザーアカウントを使っている」と、関連する ID の指摘事項 |

| `report/posture-report.html` | レポート |

**確認済みと潜在的。** ユーザーアカウントの SPN は確認済みの事実です。そのパスワードが弱いかどうかは、
承認されたテストで示されない限り分かりません。`TELEMETRY_VERIFIED` はオペレーターの証明からのみ
得られ、プローブだけで得られることはありません。

**フレームワークと証拠。** `wiz.fw_title`（「レポートに含めるフレームワーク」、help `frameworks`）で
フレームワークを選び、監査人への引き渡しは `wiz.pack_title`（「監査人向け証拠パック」、help
`auditorpack`）で作成するか、`tools` フォルダーから
`python -m axoltek.report.cli auditor-pack ../engagement` で作成します。

**結果の確認方法。** `assets/tier23-validation-results.json` で `T2-NHI-OAUTH-01` を探します。結果が
`NOT_EXECUTED` の場合、ディレクトリは読み取られていません。`identityScope.adDomains` を修正して
再実行してください。どの NHI の領域を手作業でレビューし、どの領域をまったくレビューしていないかが、
レポートにはっきり書かれていることを確認してください。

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `gui.tier3_heading` | Tier-3 Dual-Approval Governance & Audit Record | Tier-3 二重承認ガバナンス & 監査記録 |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
<!-- labels:end -->
