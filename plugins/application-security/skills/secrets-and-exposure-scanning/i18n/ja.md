<!-- translation: lang=ja source=plugins/application-security/skills/secrets-and-exposure-scanning/SKILL.md source-sha256=fc4147f7ca04 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 秘密情報と露出のスキャン

コミットされた AWS のキーやデータベースのパスワードが 1 つあるだけで、ほかのすべての管理策が無駄に
なることがあります。秘密情報は Git の履歴、忘れられた設定ファイル、CI のログ、コンテナーの
レイヤーに漏れ出し、表に見えるファイルが「修正」された後も長く残ります。このスキルは、組織自身の
リポジトリと保存場所を調べて秘密情報を見つけ、ほかの誰かに使われる前に変更（ローテーション）
できるようにします。

**前提条件：** スコープの確認が完了し、スコープ内のリポジトリ/共有フォルダー/レジストリ/CI の
システムが `engagement/scope.md` に記載され、`safety-ruleset` のもとで作業していること。所有する
コード、共有フォルダー、イメージのスキャンは Tier 1 で、自律実行です。見つかった資格情報が有効か
どうかの検証（それを使って認証付きの呼び出しを行うこと）は Tier 2（人による承認）です。最小限の
有効性のチェックを超えて、見つかった資格情報を使ってデータにアクセスしたり移動したりすることは、
どの Tier でも禁止されています。

## 情報源をスキャンする

1. **HEAD だけでなく履歴もスキャンします。** 現在のファイルから削除された秘密情報も Git の履歴には
   残っており、ローテーションされるまで有効です。すべての履歴とすべてのブランチをスキャンして
   ください。ファイル共有、設定のリポジトリ、IaC、CI/CD の変数とログ、コンテナーのイメージも対象に
   します。
2. **パターンの一致より検証済みのものを優先します。** エントロピーや正規表現による検出はノイズが
   多くなります。秘密情報が有効かどうかを検証するツールを優先し、期限切れの値や例の値より、実際の
   露出を上位にしてください。
3. **影響範囲で分類します。** 本番のクラウドのキー、ドメインのサービスアカウント、署名鍵は、古い
   開発用のトークンより上位です。その秘密情報がどこへのアクセスを与えるか、まだ有効かを記録します。

## ツール（チームで実行、例示）

TruffleHog（履歴をスキャンし、事業者に対して資格情報が有効かを検証）、Gitleaks（履歴全体の高速な
パターン + エントロピーの検出）、秘密情報モードの Trivy（リポジトリ、ファイルシステム、コンテナーの
イメージ）。ツール + バージョン + ルールセットの日付を記録します。イメージの指摘事項は
`container-and-kubernetes-security` に渡します。

## 見つかった秘密情報の取り扱い

`safety-ruleset` に従います：メモやレポートの中のすべての秘密情報をマスクし（例：`AKIA****`、末尾
4 文字のみ）、秘密情報の全体をどこにも貼り付けず、値ではなく場所と種類で指摘事項を証明します。
有効性の確認は Tier 2 で、最小限でなければなりません。認証付きのメタデータ/ID の呼び出しを 1 回だけ
で、それ以上は行いません。有効な本番のキーが見つかった場合は、レポートを待たずに、すぐにエンゲージ
メントの責任者にエスカレーションし、別の経路でローテーションしてもらってください。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容（秘密情報の種類、
マスク済み）、場所（リポジトリ + パス + コミット、または共有フォルダー/イメージ）、証拠（検出器の名前、
検証済み/未検証、マスクした一致）、ビジネスへの影響（何にアクセスできるようになるか）、対処（まず
資格情報をローテーションし、次に履歴から削除して秘密情報の管理ツールに移す）、フレームワークの参照
（CIS Controls v8（3 Data Protection、5 Account Management、6 Access Control）、NZISM の鍵/資格情報の
管理、NIST CSF 2.0 の Protect）。根本原因で重複を除きます。ローテーションしたキーは、無効になった
ことを確認して初めて完了になります。

## 安全上の注意

- 修正方法は削除ではなくローテーションです。ファイルを削除しても、履歴と有効なアクセスはそのまま
  残ります。
- 有効な秘密情報を平文で保存、貼り付け、送信してはいけません。すべての成果物でマスクしてください。
  有効性の検証は Tier 2 で、それを超えるものは禁止されています。
- スキャンした情報源はすべて `activity-log.md` に記録します。スコープは `asset-discovery` から取得し、
  `risk-scoring` でスコアを付け、`engagement-orchestrator` に報告し、ツールは `tool-installer` で
  インストールします。

## Axoltek で実行する

**Tier：** スコープ内のフォルダーとリポジトリを gitleaks、trufflehog、Trivy（秘密情報モード）で
スキャンするのは、ガードを通じた Tier 1 です。ガードは trufflehog に `--no-verification` を追加し、
秘密情報の有効性のチェックを無効にします。見つかった秘密情報がまだ有効かを確認するには、次の 3 つが
すべて必要です：Tier 2、`scope.json` の `liveSecretVerification.enabled = true`、正確なコマンドに
結び付いた承認。このチャットで秘密情報やパスワードを入力したり共有したりするようユーザーに求めては
いけません。報告するのは、マスクした値と見つかった場所だけです。

**GUI での手順：** 秘密情報のスキャン用の GUI のカードはまだありません。GUI が実行するのは通常の
評価（「セキュリティ評価を実行」、`gui.btn_run`、help id `run.controls`）だけです。下の CLI を使い、
この部分は現在コマンドラインのみであることをユーザーにはっきり伝えてください。

**CLI：** スキャンしてよいフォルダーを `scope.json` の `inScopePaths` に記載します（ローカルのパスのみ。
URL やネットワーク共有は拒否されます）。そのうえで、ガードを通じて実行します：
- `tools/runner/Invoke-SafeScan.ps1 -Tool gitleaks -Target <repo folder> -ToolArgs git -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （ガードが `--redact` と JSON 出力を追加します）。
- `tools/runner/Invoke-SafeScan.ps1 -Tool trufflehog -Target <repo folder> -ToolArgs git -OutputFile <engagement>/evidence/trufflehog-<name>.jsonl -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  （trufflehog は JSON の行をコンソールに出力するため、`-OutputFile` で指摘事項の手順が読み取る
  場所に保存します。ガードは秘密情報の `Raw` と `RawV2` のフィールドを空にします）。
- ファイルには `tools/runner/Invoke-SafeScan.ps1 -Tool trivy -Target <folder> -ToolArgs fs -EngagementDir <engagement> -ScopePath <engagement>/scope.json`
  を使い、`inScopeImages` に記載したイメージには `-ToolArgs image` を使います。

**結果の保存先：** gitleaks と Trivy の JSON は `evidence/defensive/<tool>/`、trufflehog のファイルは
`-OutputFile` で指定した場所です。すべての実行は `activity-log.md` とハッシュチェーンの
`evidence/evidence-manifest.jsonl` に記録されます。指摘事項に記録されるのは、ルールまたは検出器、
ファイル、行だけです。秘密情報の値が保存されることはありません。証拠を追加した後は、指摘事項と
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

**確認方法：** 秘密情報の各指摘事項には、ツール、ルール、場所と、ツールが有効と報告したかどうかが
記載されています。指摘事項は、資格情報がローテーションされ、古い値が使えなくなるまで未解決の
ままです。ファイルを削除しても修正にはなりません。有効な本番の資格情報は、レポートとは別に、すぐに
エンゲージメントの責任者にエスカレーションしてください。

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
