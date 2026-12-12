<!-- translation: lang=ja source=plugins/assessment-tooling/skills/tool-installer/SKILL.md source-sha256=c18f91d172a1 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# ツールインストーラー

プレイブックの各スキルは特定のツールを名指ししています。このスキルは、それらのツールを評価者の
マシンに再現可能な方法で導入します。データ駆動型で、`tools/tools.json` が唯一の一覧であり、
インストーラーのスクリプトはこれを読み込むため、ツールの一覧とインストールの処理がずれることは
ありません。

**ツールは、ユーザーが管理し、評価に使うことを認められているマシンにだけインストールして
ください。** 会社のデバイスにセキュリティツールをインストールすること自体に承認が必要な場合が
あり、EDR が反応することもあります。実行する前に確認し、評価専用の作業用コンピューターを
使うことをおすすめします。

## 自動でインストールされるもの、されないもの

- **自動インストール可能：** `cost: free`（オープンソースまたは無料）とされ、その OS で使える
  パッケージ方式があるすべてのツール。
- **自動ではインストールしない：** 商用ツールや利用条件付きのフリーウェア（Nessus、Qualys、
  Rapid7、Burp Pro、PingCastle、Purple Knight）。インストーラーは代わりに案内と URL を表示します。
  これらは、ユーザーが自分で適切なライセンスのもとで入手します。

## 実行方法

必ず **一覧表示 → ドライラン → インストール** の順に、カテゴリーごとに行ってください。

**Windows (PowerShell):**
```powershell
cd "<repo>/tools"
./install.ps1 -List                       # see everything
./install.ps1 -Category core -DryRun       # preview exact commands
./install.ps1 -Category recon,cloud,identity
./install.ps1 -Category all -DryRun        # preview the full set
```

**Linux / macOS (bash, needs jq):**
```bash
cd "<repo>/tools"
./install.sh --list
./install.sh --category core --dry-run
./install.sh --category recon,cloud,identity
```

インストーラーはパッケージマネージャーを自動検出し（Windows では winget/scoop/choco/pipx/
PowerShell モジュール/go、Linux/macOS では apt/brew/pipx/snap）、最初に見つかったものを使います。
どれもない場合は、ユーザーにいずれかをインストール（Windows では scoop または chocolatey）して
再実行するよう伝えます。何もせずに黙って終わることはありません。

## カテゴリー（評価のワークストリームに対応）

`core`（nmap + 基本ツール）· `recon` · `vuln` · `web` · `cloud` · `container` ·
`identity` · `wireless` · `cred` · `phishing` · `emulation` · `detection` ·
`hardening` · `secrets` · `supplychain` · `dfir`。無料ツール一式には `all` を使います。

エンゲージメントのスコープで実際に必要なカテゴリーだけをインストールしてください。使わない
マシンに資格情報の解読ツールやフィッシングのツールを入れないでください。

## ガードレール

- 迷ったら **既定でドライラン** を行います。インストールはユーザーのシステムを変更するため、
  実行前にコマンドをユーザーに見せてください。
- 一部のツールは性質上 **Tier 2** です（Hashcat、Gophish、CALDERA、aircrack-ng）。インストール
  すること自体は問題ありませんが、環境に対して *使用する* ことは引き続き `safety-ruleset` の
  ゲートの対象で、承認が必要です。
- 機密性の高いものは、パッケージ ID と署名を確認してください。手動ダウンロードが必要な項目
  （BloodHound、Gophish、Velociraptor）にはマニフェストに注記があります。公式のリリースから
  入手し、署名を確認してください。
- `tools.json` を信頼できる情報源として保ってください。ツールを追加・修正するときは、スクリプト
  ではなくマニフェストを編集します。
- バージョンが固定されていない pip / pipx の項目（および Windows の PowerShell モジュールの
  項目）は、オペレーターが `-AllowUnpinned`（Linux/macOS では `--allow-unpinned`）を指定しない
  限り拒否されます。この指定は「公開レジストリの最新リリース」を受け入れることを意味します。
  ユーザーがその得失を理解している場合にだけ提案してください。

## 認証付きチェックに追加のツールは不要です

認証付きのホストチェック（Windows や Linux のコンピューターにサインインして資産情報や設定を
読み取る）はエージェントレスで、`tools.json` のツールではなく、評価者のコンピューターにすでにある
クライアントを使います。

- **Windows の対象：** Windows に組み込まれた PowerShell / WinRM クライアント。
- **Linux の対象：** システムの OpenSSH クライアント（バージョン 8.0 以降）。Windows では、組み込みの
  `OpenSSH` オプション機能がこれを提供します。見つからない場合は、認証付きウィザードがわかりやすく
  伝え、追加方法を示します。

「SSH を簡単にする」ためにパスワード補助ツールをインストールしないでください。また、ユーザーに
パスワードをチャットへ入力したり貼り付けたりするよう求めないでください。サインイン情報は、
ユーザーが GUI のウィザードでのみ入力します。その収集は Tier 2 であり、このスキルではなく
`credentialed-host-collection` と `safety-ruleset` のスキルが扱います。

## Axoltek で実行する

**GUI での操作。** GUI を開き（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）、
**セキュリティツール** カード（ラベルキー `gui.card_tools`、help id `tools`）に進みます。

1. **状態を更新**（`gui.tools_refresh`）を押して、どのツールがインストール済みかを確認します。
2. **Install** ボタンは、このコンピューターで実際にそのツールをインストールできる場合にのみ表示
   されます。正確なコマンドとパッケージマネージャーを表示し、何かを実行する前に確認を求めます。
3. すべてのツールに、この OS での手動手順を示す **i** ボタンがあります。有料ツールは公式サイトへの
   リンクのみです。
4. 「authorized use only」と表示されたツールは Tier 2 の攻撃ツールです。ユーザーが実施を認められた
   エンゲージメントのためにだけインストールしてください。

**監査環境のプリフライト** カード（`gui.card_preflight`、help id `preflight`）で、主要なツール一式が
準備できているかをひと目で確認できます。

**CLI。**

| タスク | コマンド |
|---|---|
| 一覧を表示する | `./tools/install.ps1 -List` / `./tools/install.sh --list` |
| カテゴリーをプレビューする | `./tools/install.ps1 -Category core -DryRun` / `./tools/install.sh --category core --dry-run` |
| ID を指定してツールを 1 つインストールする | `./tools/install.ps1 -Tool nuclei -DryRun`、その後 `-DryRun` なしで実行 / `./tools/install.sh --tool nuclei --dry-run` |
| 別のツールフォルダーを使う | `-ToolsHome <folder>` / `--tools-home <folder>`（リポジトリの外である必要があります） |
| Linux での apt / snap によるインストール | `--allow-sudo` を追加します。付けない場合、コマンドは案内として表示されるだけです |
| 読み取り専用の準備状況チェック | `./tools/check-prereqs.ps1`（何も変更しません） |
| ガイド付き実行中に不足している無料ツールをインストールする | `./tools/easy-run.ps1 -Tier 1 -AutoInstall` |
| ツールとテンプレートの更新を確認する | `./tools/Update-Utilities.ps1 -Check`、その後 `-UpdateTemplates` または `-UpgradeTool <name>` |

脆弱性データ（MSRC、OSV、endoflife.date）はツールのインストールではありません。認証付き
ウィザードの「確認と実行」ステップ、または `./tools/Update-Utilities.ps1 -UpdateVulnContent` で
更新します。`vulnerability-content-and-correlation` スキルを参照してください。

**出力の保存先。** インストールはエンゲージメントフォルダーではなく、このコンピューターを変更
します。パッケージマネージャーによるインストールは、そのマネージャーの既定の場所に入ります。
バージョン固定の git クローンと検証済みのリリースのダウンロードは `~/.axoltek-tools` に入ります
（リリースのバイナリは `~/.axoltek-tools/bin` に置かれ、ランチャーが `PATH` に追加します）。
リポジトリの中には何も書き込まれません。

**Tier。** インストールは評価の操作ではなく、対象にも接触しないため、独自の Tier ゲートは
ありません。ただしユーザーのシステムを変更するため、必ずドライランを見せ、先に了承を得て
ください。Tier 2 のツール（Hashcat、Gophish、CALDERA、aircrack-ng）を環境に対して *使用する*
ことは、引き続き `safety-ruleset` のゲートの対象です。

**確認方法。** セキュリティツールカードで **状態を更新** を押す（ツールが「installed」と表示
されます）か、`./tools/install.ps1 -List` または `./tools/check-prereqs.ps1` を再実行します。
Windows では、更新された `PATH` を反映させるために新しい端末を開いてください。一覧モードや
カテゴリーモードでは、どれか 1 つでもインストールに失敗すると、どちらのインストーラーも 1 で
終了します。`-Tool` / `--tool` を指定した場合は、`AXOLTEK_RESULT {json}` の行を 1 行出力し、
0（インストール済みまたはドライラン）、1（失敗）、2（手動の手順が必要で、何もインストール
されていない）、3（拒否。例：バージョンが固定されていない）で終了します。ゼロ以外のコードは
「インストールされていない」と扱い、セットアップが完了したと言うのではなく、どのツールがなぜ
インストールされなかったかをユーザーにはっきり伝えてください。ドライランの終了コード 0 も、まだ
何もインストールされていないことを意味します。結果の行の `status` フィールドを確認してください。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_tools` | Security Tools | セキュリティツール |
| `help.tools.title` | Security Tools | セキュリティツール |
| `gui.tools_refresh` | Refresh status | 状態を更新 |
| `gui.card_preflight` | Audited Environment Pre-Flight | 監査環境のプリフライト |
| `help.preflight.title` | Environment pre-flight | 環境のプリフライト |
<!-- labels:end -->
