<!-- translation: lang=ja source=plugins/application-security/skills/software-supply-chain-review/SKILL.md source-sha256=1386717a8f78 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# ソフトウェアサプライチェーンのレビュー

組織が実行しているコードのほとんどは、ほかの誰かが書いたものです。Log4Shell は、奥深くに埋もれた
間接的な依存関係が 1 つあるだけで、それを取り込むすべてのサービスにまたがる全体的なリスクになる
ことを示しました。このスキルは、組織のアプリケーションが実際に何に依存しているかを洗い出し、
それらのコンポーネントを既知の脆弱性と照合し、ソフトウェアのビルド方法をレビューします。これにより、
侵害された依存関係や更新されていない依存関係を、悪用される前に見つけます。これは読み取り専用の
分析です。

**前提条件：** スコープの確認が完了し、スコープ内のリポジトリ/成果物/ビルドシステムが
`engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。SBOM の生成、CVE の
照合、パイプラインの設定のレビューは、すべて読み取り専用で Tier 1 です。ここには侵入的な手順は
ありません。ビルドを変更したりコンポーネントを悪用したりするものは、このスキルの範囲外です（ほかの
スキルの Tier 2/3）。

## インベントリを作る

1. **SBOM を生成します。** アプリケーション/イメージごとに CycloneDX または SPDX の部品表を作成し、
   直接と間接の両方のコンポーネントを、バージョンとライセンスとともに完全に一覧にします。一覧に
   していないものは評価できません。
2. **既知の脆弱性と照合します。** SBOM を脆弱性データベースと照合し、公開された CVE のある
   コンポーネントを明らかにします。生の CVSS ではなく、CISA KEV、到達可能性、露出で優先順位を
   付けます。
3. **間接的な依存関係の深さをたどります。** 最もリスクの高い依存関係は、たいてい開発者が直接選んだ
   ものではありません。依存関係のツリーを把握し、3 階層下で取り込まれた Log4j のようなコンポーネントも
   見えるようにし、どこから来たかを特定できるようにします。
4. **健全でないコンポーネントを指摘します。** 古い、保守されていない、放棄された、保守者が 1 人だけの
   パッケージや、タイポスクワッティングに近い名前は、現在 CVE がなくてもサプライチェーンのリスク
   です。

## ビルドとパイプラインの完全性をレビューする

レビューのレベルで、SLSA に照らして出所（provenance）を評価します：検証可能なビルドの手順があるか、
成果物は信頼できる改ざんに強いパイプラインで作られているか、依存関係は固定され完全性が確認されて
いるか、各成果物をそのソースまでたどれるか。現在の SLSA のレベルと、次のレベルまでの差を記録します。

## ツール（チームで実行、例示）

Syft（CycloneDX/SPDX の SBOM の生成）、Grype と OWASP Dependency-Check（既知の脆弱なコンポーネントの
照合）、Trivy（SBOM + 脆弱性 + 設定）、OWASP Dependency-Track（SBOM の継続的な監視）。ツール +
バージョン + 勧告フィードの日付を記録します。すべて読み取り専用です。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容（コンポーネント +
バージョン）、場所（どのアプリ/イメージ/サービスか、直接か間接か）、証拠（CVE の ID と SBOM の
パス、または保守の状況）、ビジネスへの影響、対処（修正済みのバージョンへのアップグレード、放棄
されたパッケージの置き換え、固定と検証）、フレームワークの参照（SLSA のビルドレベル、NTIA/EO 14028 の
SBOM の最小要素の手引き、CIS Controls v8（16 Application Software Security、2 Software Asset
Inventory）、NZISM、NIST CSF 2.0）。根本原因で重複を除きます。12 個のサービスにまたがる 1 つの脆弱な
コンポーネントは、影響件数を付けた 1 つの指摘事項です。

## 安全上の注意

- 読み取り専用の分析のみです。洗い出して評価するだけで、修正を「証明する」ためにビルドを変更したり、
  その場でアップグレードしたりしてはいけません。
- SBOM はコンポーネントの一覧です。見つかった埋め込みの秘密情報は `secrets-and-exposure-scanning` の
  案件として扱い、マスクしてください。
- 分析した成果物は `activity-log.md` に記録します。スコープは `asset-discovery` から取得し、
  イメージ/実行時の問題は `container-and-kubernetes-security` と連携し、`risk-scoring` でスコアを
  付け、`engagement-orchestrator` に報告し、ツールは `tool-installer` でインストールします。

## Axoltek で実行する

**Tier：** Tier 1 です。OSV-Scanner と Trivy は、ガードを通じてローカルのスコープ内のフォルダーと
イメージに対して実行されます。ビルドシステムには何も送信されません。Syft による SBOM の生成、Grype
による照合、Dependency-Track は **手法の説明のみ** です。Axoltek は「セキュリティツール」のカードに
それらを一覧表示しますが、実行も解析もしません。SLSA の出所のレビューは手法の説明のみです。

**GUI での手順：** 専用のカードはまだありません。「セキュリティツール」のカード（`gui.card_tools`、
help id `tools`）に、OSV-Scanner、Trivy、Syft、Grype がインストールされているかが表示されます。
スキャンは下の CLI で実行し、この部分は現在コマンドラインのみであることをユーザーに伝えてください。

**CLI：** フォルダーを `scope.json` の `inScopePaths` に（イメージは `inScopeImages` に）記載してから：
- `tools/runner/Invoke-SafeScan.ps1 -Tool osv-scanner -Target <repo folder> -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
- `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <repo folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （または `-ToolArgs image`、既存の SBOM ファイルには `-ToolArgs sbom`）。

**結果の保存先：** JSON は `evidence/defensive/osv-scanner/` と `evidence/defensive/trivy/`、
指摘事項は `findings/`、レポートは `report/posture-report.html` です。証拠を追加した後は、指摘事項と
レポートを作り直してください：`tools/ConvertTo-Findings.ps1 -EngagementDir <engagement>`、次に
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

**確認方法：** OSV-Scanner は勧告ごとに 1 つの指摘事項を出します（ファイルごとに重大度の高い 30 件まで）。
Trivy は Critical と High の脆弱性を指摘事項にし、残りを対象範囲の注記として一覧にします。どちらも、
到達可能なコードではなく宣言されたバージョンを照合しているため、`candidate` として始まります。
これらを、Axoltek のサインインしたホストのチェック（OS の未適用の更新を確認済みとして記録できる
もの。network-assessment の `vulnerability-content-and-correlation` を参照）と混同しないでください。
このスキルによる依存関係の指摘事項が、それだけで「確認済み」になることはありません。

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
| `gui.card_tools` | Security Tools | セキュリティツール |
| `wiz.fw_title` | Frameworks in the report | レポートに含めるフレームワーク |
| `help.frameworks.title` | Frameworks in the report | レポートに含めるフレームワーク |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `wiz.pack_title` | Findings pack for an auditor | 監査人向け所見パック |
| `help.auditorpack.title` | Auditor evidence pack | 監査人向け証拠パック |
<!-- labels:end -->
