<!-- translation: lang=ja source=plugins/application-security/skills/container-and-kubernetes-security/SKILL.md source-sha256=e747d3bd4405 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# コンテナーと Kubernetes のセキュリティ

クラウドの態勢レビューはコントロールプレーンまでしか見ません。コンテナーと Kubernetes の層は、
組織のワークロードが実際に動いている場所であり、特権付きのポッド、ワイルドカードの RBAC ロール、
フラットなポッドネットワーク、イメージに焼き込まれた秘密情報など、独自の失敗の仕方をします。
このスキルは、所有するイメージとクラスターを公認のベンチマークに照らしてレビューし、攻撃者が
それらを足がかりにする前に、実行時の不備を明らかにします。これは読み取り専用のレビューであり、
クラスターへの攻撃ではありません。

**前提条件：** スコープの確認が完了し、スコープ内のレジストリ/クラスター/名前空間が
`engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。最小権限の監査用
アカウントによる読み取り専用のレビュー（イメージのスキャン、クラスターのオブジェクトの `get`/
`list`、ベンチマークのチェック）は Tier 1 で、自律実行です。テスト用のワークロードのデプロイ、
リソースの変更、設定の誤りの悪用は Tier 2（人による承認）です。サービス妨害、破壊的な操作、データの
持ち出しは、どの Tier でも禁止されています。

## イメージをレビューする

1. **脆弱性と設定の誤り。** イメージをスキャンし、OS/ライブラリの CVE と、悪い慣行（root での実行、
   ダイジェストで固定されていない、大きすぎるベースイメージ、埋め込まれた秘密情報）を探します。
   依存関係の詳細は `software-supply-chain-review` に渡します。
2. **IaC。** Dockerfile、Kubernetes のマニフェスト、Helm チャートをコードとしてレビューします：
   最小権限の `securityContext`、削除されたケーパビリティ、読み取り専用のルートファイルシステム、
   リソースの制限。

## クラスターをレビューする

1. **RBAC の最小権限。** ロール/バインディングを列挙し、ワイルドカードの動詞やリソース、
   `cluster-admin` の広がり、必要以上の権限を持つサービスアカウントを探します。
2. **危険なポッドの状態。** `privileged` のコンテナー、`hostPath`、`hostNetwork`/`hostPID`、
   allow-privilege-escalation を指摘し、Pod Security Standards / アドミッション制御で強制します。
3. **ネットワークポリシー。** フラットで全体に到達できるポッドネットワークではなく、名前空間の間が
   既定で拒否（default-deny）になっていることを確認します。
4. **秘密情報とアドミッション制御。** 秘密情報の保存とマウントの方法（外部の秘密情報管理か、通常の
   Kubernetes Secret か）、etcd の暗号化、アドミッションコントローラー（例：OPA/Gatekeeper、
   Kyverno）がポリシーを強制していることを確認します。

## ツール（チームで実行、読み取り専用、例示）

Trivy（イメージ、IaC、Kubernetes、KBOM、秘密情報のスキャン。非推奨になった kube-hunter の後継）、
kube-bench（CIS Kubernetes Benchmark のチェック）、Falco（実行時の検知、監視の用途で）。ツール +
バージョン + ベンチマークのバージョンを記録します。CIS Kubernetes と CIS Docker の Benchmark、
NSA/CISA の Kubernetes Hardening Guide に照らして評価します。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（クラスター/
名前空間/イメージはマスクする）、証拠（マニフェストのパスまたは `kubectl`/API の読み取り + どの
ベンチマークのチェックに失敗したか）、ビジネスへの影響、対処（具体的なマニフェスト、RBAC、
ポリシーの変更）、フレームワークの参照（CIS Kubernetes/Docker Benchmark の管理策 ID、NSA/CISA の
Kubernetes Hardening Guide、CIS Controls v8（4 Secure Configuration、6 Access Control）、NZISM、
NIST CSF 2.0）。根本原因で重複を除き（30 個のポッドにまたがる 1 つの悪いベースイメージは、影響件数を
付けた 1 つの指摘事項です）、未検証の検出は確認するまで `candidate`（もっともらしい）とします。

## 安全上の注意

- 既定では読み取り専用です。影響を示すために、証明用のポッドをデプロイしたり、RBAC を変更したり、
  設定の誤りを悪用したりしてはいけません。Tier 2 を待ち、読み取り専用の証明を優先してください。
- 露出を証明するために、コンテナーやボリュームから実際のデータをコピーしてはいけません（禁止）。
  設定から説明してください。
- 見つかった秘密情報はマスクし、`secrets-and-exposure-scanning` に渡します。監査用の資格情報は
  `safety-ruleset` に従って扱い、決して貼り付けないでください。
- 触れたクラスター/レジストリはすべて `activity-log.md` に記録します。周辺のクラウドのコントロール
  プレーンについては `cloud-posture-review` と関連付け、`risk-scoring` でスコアを付け、
  `engagement-orchestrator` に報告し、ツールは `tool-installer` でインストールします。

## Axoltek で実行する

**Tier：** スコープ内のイメージと IaC のフォルダーを Trivy でスキャンするのは、ガードを通じた
Tier 1 です。`T2-K8S-BENCH-01` は Tier 2 のタスクですが、まだベンチマークは実行しません。
kubescape または Trivy がインストールされているかを記録し、`TOOL_MISSING` または `NOT_EXECUTED` を
記録するだけで、合格や不合格を記録することはありません。kube-bench、kubescape のクラスターの
スキャン、RBAC のレビュー、Falco は、現時点では **手法の説明のみ** です。`T3-K8S-CANARY-01`
（Tier 3）には自動のプローブはありません。オペレーターが承認されたテストを実行し、SOC の結果を
記録します。

**GUI での手順：** Tier 2 の記録の場合：カード「02 · 実行 Tier & ガバナンス」（ラベルキー
`gui.card_tier`、help id `tier`）で「管理された能動的検証」（`gui.tier2_desc`）を選び、「承認する
Tier-2 タスク（デフォルトでは何も承認されません）」（`gui.legend_t2`、help id `tier.tasks`）の下で
`T2-K8S-BENCH-01` にチェックを入れます。「セキュリティ評価を実行」（`gui.btn_run`、help id
`run.controls`）を押します。イメージと IaC のスキャン用のカードはまだありません。下の CLI を
使ってください。

**CLI：**
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <image reference> -ToolArgs image -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （先にイメージを `scope.json` の `inScopeImages` に記載します）。
- Dockerfile、Kubernetes の YAML、Helm チャートには
  `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <manifests folder> -ToolArgs config -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （フォルダーは `inScopePaths` に記載します）。
- Tier 2：`tools/easy-run.ps1 -Tier 2 -AdminName "<approver full name>" -ApproveTasks "T2-K8S-BENCH-01"`。

**結果の保存先：** Trivy の JSON は `evidence/defensive/trivy/`、Tier 2/3 の記録は
`assets/tier23-validation-results.json`、指摘事項は `findings/`、レポートは
`report/posture-report.html` です。証拠を追加した後は、指摘事項とレポートを作り直してください：
`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`、次に
`tools/build-report.ps1 -EngagementDir <engagement>`。

**ガードで実行したツールの結果について（既知の制限）。** ガードは各ツールの JSON を
`evidence/defensive/<tool>/` に保存しますが、`tools/ConvertTo-Findings.ps1` は現在、`evidence/` の
直下にあり、かつファイル名にツール名を含むツールの JSON だけを読み取ります（例：
`evidence/gitleaks-repo.json`、`evidence/trivy-image.json`、`evidence/osv-scanner.json`、
`evidence/testssl-host.json`）。これが修正されるまでは、ファイルを 1 つ上の階層にコピーし、名前に
ツール名を残してから、指摘事項とレポートを作り直してください。これを行ったことはユーザーに伝え、
隠さないでください。移動ではなくコピーします。`evidence/defensive/<tool>/` にある元のファイルが、
マニフェストに記録された証拠のままです。コピーしたことを、その SHA-256（`Get-FileHash`）とともに
`activity-log.md` に記録してください。

**確認方法：** Trivy の指摘事項には、イメージまたはファイルと、チェックの ID が表示されます。
`T2-K8S-BENCH-01` の結果が `NOT_EXECUTED` や `TOOL_MISSING` の場合、クラスターは **評価されて
いません**。そのことをはっきり伝え、クラスターが強化済みであると報告してはいけません。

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
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `gui.tier2_desc` | Controlled Active Validation | 管理された能動的検証 |
| `gui.legend_t2` | Tier-2 tasks you approve (none are approved by default) | 承認する Tier-2 タスク（デフォルトでは何も承認されません） |
| `help.tier.tasks.title` | Tier 2 / Tier 3 task approval | Tier 2 / Tier 3 タスクの承認 |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->
