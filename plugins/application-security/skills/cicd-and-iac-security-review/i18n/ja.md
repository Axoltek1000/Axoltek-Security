<!-- translation: lang=ja source=plugins/application-security/skills/cicd-and-iac-security-review/SKILL.md source-sha256=129b9f7eea06 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# CI/CD パイプライン、IaC、開発者環境のセキュリティレビュー

現代の攻撃者は、開発のパイプラインと開発者の端末を狙います。侵害された GitHub Action が 1 つ、
Terraform の状態ファイルの改ざん、盗まれた `.kube/config` のトークンが 1 つあるだけで、本番の
クラウドインフラを完全に管理できてしまうためです。

**前提条件：** `scope-and-authorization` が完了し、`safety-ruleset` のもとで作業していること。

## Tier 1：自律実行の読み取り専用のパイプライン、IaC、端末の監査
1. **CI/CD のワークフローとパイプラインの状態（OWASP CI/CD Top 10）：**
   - `.github/workflows/*.yml`、`.gitlab-ci.yml`、`azure-pipelines.yml`、`Jenkinsfile` の定義を
     確認します。
   - 信頼できないフォークのコードをチェックアウトする（PR の head ref を指定した
     `actions/checkout`）、または信頼できない入力を `run:` のシェルブロックに直接渡す（コマンド
     インジェクション）`pull_request_target` のワークフローを指摘します。
   - 変更できない 40 文字の完全なコミット SHA ではなく、変更可能なタグ（`@main`、`@v3`）で固定された
     サードパーティの GitHub Actions を指摘します。
   - ワークフローの `permissions:` ブロックが最小権限を強制していることを確認します（すべて書き込み
     可能な `GITHUB_TOKEN` ではなく、既定で `contents: read`）。
   - セルフホストのランナーを監査します：公開と非公開のリポジトリで共有される、永続的なセルフ
     ホストのランナーを指摘します。
2. **Infrastructure-as-Code（IaC）の静的な状態（`trivy config` / `checkov` / `semgrep`）：**
   - Terraform（`.tf`）、Bicep、ARM、CloudFormation、Dockerfile、Kubernetes の YAML マニフェストを
     スキャンし、公開のストレージバケット、ワイルドカードの IAM ポリシー、暗号化されていない
     ディスク、ネットワークポリシーの欠如、`root` で動作するコンテナー（`privileged: true`）を
     探します。
   - Terraform の状態のバックエンド（`terraform.tfstate`）が、状態のロックを備えた暗号化された
     リモートストレージに保存され、Git にコミットされたり一般の開発者が読めたりしないことを確認
     します。
3. **開発者の端末の資格情報の衛生管理：**
   - 開発者のローカル環境の状態を監査します（読み取り専用のメタデータのチェック）：
     `~/.aws/credentials`、`~/.azure/`、`~/.config/gcloud/`、`~/.kube/config`、`~/.npmrc`、
     `~/.pypirc`、`.env` ファイルに平文で保存された資格情報や、暗号化されていない SSH の秘密鍵
     （パスフレーズのない `id_rsa`、`id_ed25519`）を検出します。

## Tier 2：オペレーターが承認するパイプラインの検証
`approvals.json` でのオペレーターの明示的な承認が必要です。
1. **ブランチ保護と秘密情報のマスクの検証：**
   - リポジトリの API の設定を（読み取り専用のトークンで）照会し、本番のデプロイ用ブランチで、
     必須のプルリクエストのレビュー、署名付きコミット、ステータスチェック、環境の承認ゲートが
     設定されていることを確認します。

## Tier 3：厳しく制限されたパイプラインのテレメトリとカナリアの検証
管理者 + CISO の二重の承認、SOC への通知、変更期間が必要です。
1. **カナリアの秘密情報と CI/CD のハニートークンの検証：**
   - 隔離されたテスト用のワークフローで無害なカナリアのトークンの読み取りを起動し、SIEM/
     GitGuardian/Defender のアラートが SLA 内に発生することを確認します。

## フレームワークの参照
- **OWASP Top 10 CI/CD Security Risks:** CICD-SEC-1（Insufficient Flow Control）、CICD-SEC-2
  （Inadequate Identity & Access Management）、CICD-SEC-4（Poisoned Pipeline Execution - PPE）、
  CICD-SEC-6（Insufficient Credential Hygiene）、CICD-SEC-8（Ungoverned Usage of 3rd Party Services）
- **SLSA (Supply-chain Levels for Software Artifacts) v1.0 と NIST SSDF (SP 800-218)**
- **CIS Software Supply Chain Security Guide v1.0**

## Axoltek で実行する

**Tier：** 静的な読み取りは Tier 1 です。自動化されているのは次の 2 つです。
1. AI エージェントの設定スキャナーは、リポジトリから危険なエージェントやエディターの設定を読み
   取ります（例：`.claude/settings*.json`、MCP の設定、`.vscode/tasks.json`、`.github/copilot*`、
   devcontainer と compose のファイル）。ファイルを解析するだけで、読み取ったものを実行することは
   決してありません。
2. Trivy の `config` モードが、ガードを通じて Terraform、CloudFormation、Dockerfile、Kubernetes の
   YAML、Helm をチェックします。

ワークフローのレビュー（`pull_request_target`、固定されていない Actions、`permissions:`）、Checkov、
Semgrep、ブランチ保護のチェックは **手法の説明のみ** です。`T2-APPSEC-SCAN-01` は nuclei の Web の
結果を報告するもので、パイプラインはレビューしません。`T3-APPSEC-CANARY-01` は `deception/` に
ハニートークンを計画するだけです。オペレーターがそれを設置して SOC の結果を記録するまで、
`NOT_EXECUTED` のままです。

**GUI での手順：** リポジトリのスキャン用のカードはまだありません。エージェントの設定のスキャンは、
`scope.json` の `aiConfigScan.paths` にフォルダーが記載されているか、このコンピューターがスコープ内に
ある場合に、通常の評価（「セキュリティ評価を実行」、`gui.btn_run`、help id `run.controls`）の中で
実行されます。スキャンは `aiConfigScan.paths` に記載されたフォルダーを読み取ります。
`aiConfigScan.userProfile` が `true` の場合、またはこの設定を省略した場合はこのコンピューター自体が
スコープ内にあるときに、このコンピューターのユーザーごとのエージェントの設定も読み取ります。
それらをスキップするには `aiConfigScan.userProfile` を `false` にします。それ以外の場合は CLI を
使ってください。

**CLI**（Python は `tools` フォルダーから実行します）：
- `python -m axoltek.aiconfig.scanner --engagement <engagement> --path <repo folder>`
  （リポジトリごとに `--path` を繰り返します。このコンピューターのユーザーごとのエージェントの
  設定も読み取るには `--user-profile` を追加します）。
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （フォルダーは `inScopePaths` に記載します）。

**結果の保存先：** エージェントの設定のスキャンは `findings/ai-config-scan.json`（平文の資格情報は、
キーの名前と短いフィンガープリントとしてのみ表示されます）、Trivy の JSON は
`evidence/defensive/trivy/`、レポートは `report/posture-report.html` です。証拠を追加した後は、
指摘事項とレポートを作り直してください：`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`、
次に `tools/build-report.ps1 -EngagementDir <engagement>`。

**ガードで実行したツールの結果について（既知の制限）。** ガードは各ツールの JSON を
`evidence/defensive/<tool>/` に保存しますが、`tools/ConvertTo-Findings.ps1` は現在、`evidence/` の
直下にあり、かつファイル名にツール名を含むツールの JSON だけを読み取ります（例：
`evidence/gitleaks-repo.json`、`evidence/trivy-image.json`、`evidence/osv-scanner.json`、
`evidence/testssl-host.json`）。これが修正されるまでは、ファイルを 1 つ上の階層にコピーし、名前に
ツール名を残してから、指摘事項とレポートを作り直してください。これを行ったことはユーザーに伝え、
隠さないでください。移動ではなくコピーします。`evidence/defensive/<tool>/` にある元のファイルが、
マニフェストに記録された証拠のままです。コピーしたことを、その SHA-256（`Get-FileHash`）とともに
`activity-log.md` に記録してください。

**確認方法：** `findings/ai-config-scan.json` を開きます。各項目には、パス、問題、短く伏せ字にした
証拠の行が記載されています。記載されていないフォルダーはスキャンされておらず、実行ログには
「not assessed」（未評価）と表示されます。すべてを対象にしたかのように示さず、そのことを伝えて
ください。

指摘事項を ISO 27001、SOC 2、PCI DSS、プライバシー法に対応付けるには、カード「04 · 成果物 &
エグゼクティブハブ」（`gui.card_deliverables`、help id `deliverables`）の「レポートに含める
フレームワーク」（`wiz.fw_title`、help id `frameworks`）を使います。監査人向けには「監査人向け証拠
パック」（`wiz.pack_title`、help id `auditorpack`）を作成するか、`tools` フォルダーから
`python -m axoltek.report.cli auditor-pack <engagement> --frameworks ISO-27001-2022,PCI-DSS-4.0.1` を
実行します。この対応付けは手引きであり、認証やコンプライアンスとして説明してはいけません。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->
