<!-- translation: lang=ja source=INSTALL.md source-sha256=94ba05be0626 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# インストール

「インストール」するものは 2 つあります：**プレイブックのスキル**（Claude Code に入れるもの）と、**評価ツール**（オペレーターのコンピューターに入れるもの）です。どちらか一方だけでも使えますが、両方を組み合わせるとすべての機能を利用できます。

## 通常の利用: インストーラーとアプリ

Axoltek はインストーラーでインストールするか、Axoltek フォルダーで `easy-gui.bat`（Windows）をダブルクリックするか、`./easy-gui.sh`（macOS、Linux）を起動します。アプリでは、**セキュリティツール** カードの **インストール** でスキャンツールをインストールでき、各ツールの手順はその **i** ボタンで確認できます。また、認証情報を使ったチェックのウィザードの手順 5 で脆弱性データをダウンロードします。以下の「詳細設定」と書かれた節は、コンソールからインストールや確認を行うためのものです。

対策会議室、9 つの警告チェック、Axoltek 自身の安全チェックには追加のものは要りません。アプリの一部です
（**防御コンソール** タブ）。任意の **AI アシスタント** には、ローカルのモデルサーバー（Ollama）とモデルが必要です。
アプリの **AI アシスタント** カードは、このコンピューターと AI ポリシーに合うモデルの大きさを示し、確認のうえで
インストールします。モデルがなくても、組み込みのやさしい文章ですべて動きます。電話やタブレットは、同じローカル
ネットワーク上で通知サービスを通じて対策会議室に参加します（完全ガイドの [通知サービスと電話での承認](../../GUIDE.md#alert-service-and-phone-approvals) を参照）。
電話にアプリは入れません。

## 詳細設定: 前提条件 <!-- advanced -->

- スキルを使うための **Claude Code**（CLI、デスクトップ版、または IDE）。
- **Windows PowerShell 5.1+**（5.1 以上）（7 以上を推奨）— スクリプトが主に使うシェルです。Linux/macOS のオペレーターは `.sh` 版を使えます（`jq` が必要です）。Windows で「running scripts is disabled on this system」（このシステムではスクリプトの実行が無効になっています）と表示される場合は、`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` を一度実行し（または `powershell -ExecutionPolicy Bypass -File <script>` でスクリプトを起動し）、リポジトリをダウンロードした ZIP から取り出した場合は、スクリプトに `Unblock-File` を実行してください。
- Web GUI（`easy-gui`）とレポートエンジン用の **Python 3.11+**（3.11 以上）（3.11、3.12、3.13 でテスト済み）。GUI のランチャーは Python 3.8+（3.8 以上）で起動しますが、レポートエンジンは 3.11 未満ではテストされていません。Windows では、python.org から、または `winget install Python.Python.3.12` でインストールしてください。Microsoft Store の `python` エイリアスのスタブでは不十分です。
- ツールを自動インストールするための **パッケージマネージャー**：winget（Win11）、scoop、または chocolatey。一部のツールには pip/git も使います。
- レポートエンジンと、GUI の trust/intel パネル用の **Python パッケージ**（jinja2、jsonschema、cryptography。ハッシュで固定）。一度インストールしてください。仮想環境の中にインストールするのが理想的です：

  ```powershell
  py -3.12 -m venv .venv            # optional; macOS/Linux: python3 -m venv .venv
  .venv\Scripts\Activate.ps1        # macOS/Linux: source .venv/bin/activate
  python -m pip install --require-hashes -r tools/axoltek/requirements.txt
  ```

  ランチャー（`easy-gui`、`check-prereqs`）は、仮想環境が有効になっている場合、その環境の Python を使います。そのため GUI は、パッケージをインストールしたインタープリターで動作します。
- `tools\check-prereqs.ps1` を実行すると、何がそろっていて何が足りないかを確認できます（上記の Python パッケージを読み込めるかどうかも報告します）。

### 任意：認証付きチェック（コンピューターの内側を読み取る）

Axoltek にコンピューターへサインインさせて、インストール済みのソフトウェア、更新プログラム、設定を読み取らせたい場合にだけ必要です（Tier 2 以上で、書面による認可記録が必要です）。チェックされるコンピューターに追加でインストールするものはありません。

- **Windows コンピューター（WinRM）：** チェックされるコンピューターで WinRM が有効になっている必要があります。できれば **HTTPS リスナー**（ポート 5986）を使うか、ドメイン内で **名前を使った Kerberos** で接続できるようにしてください。対象のコンピューターだけでローカル管理者権限を持つ **スキャン専用のアカウント** を作成してください（たとえば、その OU に対する制限されたグループのポリシーを使います）。**Domain Admin は使わないでください**。サインインできる場所を制限し、スキャンしていないときは無効にしてください。Axoltek が TrustedHosts、WinRM の設定、ファイアウォール、サービスを変更することは決してなく、CredSSP、Basic、暗号化されていない接続を使うこともありません。Axoltek を実行するコンピューターでは、接続に Windows PowerShell 5.1 または PowerShell 7 が使われます。
- **Linux / Unix サーバー（SSH）：** Axoltek を実行するコンピューターに **OpenSSH クライアントのバージョン 8.0 以降** が必要です（Windows 10/11：*設定 > システム > オプション機能 > OpenSSH クライアント*、Linux：`openssh-client` パッケージ、macOS には標準で組み込まれています）。Axoltek はこのシステムのクライアントだけを使い、追加の Python パッケージは使いません。サインインは **鍵のみ** です（SSH エージェント、鍵ファイル、または GUI が `~/.ssh/axoltek_scan_ed25519` に作成できるスキャン用の鍵）。対応する公開鍵をサーバー管理者に渡してください。**sudo は任意で、初期設定ではオフ** です。使う場合、管理者は GUI に表示される 5 つの読み取り専用コマンドだけを許可します。

手順を追った説明は GUI と [`docs/user/`](../README.md) にあります。技術的な仕様は [`docs/CREDENTIALED-DEPTH-DESIGN.md`](../../CREDENTIALED-DEPTH-DESIGN.md) です。

### 任意：脆弱性データ

ベンダーの脆弱性データ（Microsoft MSRC、Linux ディストリビューション向けの OSV.dev、endoflife.date）は Axoltek に **同梱されていません**。必要なときに、GUI の脆弱性データのボタンから、または次のコマンドでダウンロードしてください：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```

データは `data/intel-cache/msrc/`、`data/intel-cache/osv/`、`data/intel-cache/eol/` に保存され（git の管理対象外で、エクスポートやインストーラーに含まれることは決してありません）、HTTPS 経由で `api.msrc.microsoft.com`、`osv-vulnerabilities.storage.googleapis.com`、`endoflife.date` からのみダウンロードされます。ネットワークで許可リストを使っている場合は、これらのホストを許可してください。ダウンロード後の照合はオフラインで行われます。

### 対応プラットフォーム

| 機能 | Windows | Linux | macOS |
|---|---|---|---|
| GUI とレポートエンジン | 対応 | 対応 | 対応 |
| 評価ランナー（`easy-run`） | 対応（PowerShell 7 を推奨） | 対応（`pwsh` が必要） | 対応（`pwsh` が必要） |
| USB シリアル経由のデバイス接続 | 対応（標準で組み込み） | 任意の `pyserial` パッケージが必要（`pip install pyserial`）。ない場合、ブリッジはデバイスの Wi-Fi ペアリング用 AP に切り替え、警告を表示します | Linux と同じ |
| 保存されたシークレットの保護 | Windows DPAPI（ユーザーごと） | パスフレーズによる保護 | パスフレーズによる保護 |
| ネイティブのインストーラー | `.exe`（Inno Setup） | `.deb` | `.pkg` |

動作を変更する環境変数は [docs/CONFIGURATION.md](../../CONFIGURATION.md) に記載されています。通常の使用ではどれも必要ありません。

## 1. プレイブック（スキル）をインストールする

このリポジトリを Claude Code のプラグインマーケットプレイスとして追加し、まずルーターを、続いて必要なプラグインをインストールします：

```
/plugin marketplace add <path-or-url-to-this-repo>

/plugin install security-router@axoltek
/plugin install assessment-orchestrator@axoltek
/plugin install assessment-tooling@axoltek
/plugin install network-assessment@axoltek
/plugin install identity-assessment@axoltek
/plugin install cloud-assessment@axoltek
/plugin install application-security@axoltek
/plugin install purple-team@axoltek
/plugin install security-architecture@axoltek
/plugin install resilience-and-response@axoltek
/plugin install reporting-and-benchmark@axoltek
/plugin install ai-adversary-defense@axoltek
```

`security-router` を最初にインストールしてください — すべてのタスクを適切なスキルに振り分け、認可の関門を守らせます。残りは必要に応じて追加してください（アイデンティティだけのエンゲージメントであれば、ルーター + オーケストレーター + identity-assessment + レポートだけで十分です）。

## 詳細設定: 2. 評価ツールをインストールする <!-- advanced -->

```powershell
cd <repo>
tools\install.ps1 -List
tools\install.ps1 -Category core -DryRun
tools\install.ps1 -Category core
```

自動でインストールされるのは、無料/オープンソースのツールだけです。商用/フリーウェアのツール（Nessus、Burp Pro、PingCastle、Purple Knight）は案内とともに一覧に表示されます — 適切なライセンスのもとで、ご自身で入手してください。*（Linux/macOS：`tools/install.sh`）*

インストーラーが入手方法を選ぶ仕組み（GUI の **インストール** ボタンも同じルールを使います）：

- Windows での順序：winget（`--version` で固定）、GitHub の公式リリース（`release` エントリー：専用の一時フォルダーにダウンロードし、アーカイブを開く **前に**、ロックした同じファイルハンドルを通じて固定された SHA-256 を確認し、指定されたバイナリだけを `~/.axoltek-tools/bin` に展開します。何も実行しません）、発行元の公式インストーラー（`installer` エントリー）、Scoop、Chocolatey（管理者のセッションからのみ）、pipx、pip、PowerShell Gallery、Go（`@vX.Y.Z` で固定）、git。
- **Windows の Nmap** には、nmap.org の公式の `nmap-7.993-setup.exe` を使います（winget には 2019 年の Nmap 7.80 しかありません）。インストーラーは、nmap.org のダイジェストファイルで公開されている SHA-256 **と** Authenticode 署名（*Nmap Software LLC*）を確認してから、Nmap 自身のインストーラーのウィンドウを開きます。このウィンドウではあなたのクリックと **管理者の承認（UAC）** が必要です。**Npcap** にはチェックを入れたままにしてください。許可を求める画面やインストーラーをキャンセルすると、*cancelled*（キャンセル済み）と報告されます。
- **Windows の ZAP** は winget（ZAP 2.17.0）でインストールします。管理者の承認が求められ、必要な Java 17 ランタイムも一緒にインストールされます。GUI は開始前にその旨を表示します。管理者権限がない場合は、代わりに Scoop の Extras バケットを使ってください（`scoop bucket add extras; scoop install extras/zaproxy`。Java 17 以降が必要です）。Axoltek が Scoop のバケットを代わりに追加することは決してありません。あなたが自分で `extras` を追加するまで、計画には *Needs Scoop extras bucket*（Scoop の extras バケットが必要）と表示され、そのコマンドが示されます。
- 一部の Python ツールは、最新の Python にまだ対応していません。`tools.json` には、それらのツールのために pipx が使う Python のバージョンが記載されています（`pipx install --python 3.13 prowler==5.53.0`）。インストールする前に、そのバージョンの Python をインストールしておいてください（python.org）。
- `~/.axoltek-tools/bin` は、GUI、`easy-run.ps1`、`run-engagement.ps1`、`check-prereqs.ps1` の PATH の末尾に追加されます。自分のターミナルでそれらのツールを使うには、自分で追加してください。たとえば PowerShell では `$env:PATH += ";$HOME\.axoltek-tools\bin"` を実行します（または Windows の設定でユーザーの PATH に追加します）。
- Linux/macOS：apt / snap はすでに root の場合にのみ使います（sudo のパスワードを求めることはありません。root でない場合は、正確な `sudo apt install ...` コマンドが表示されます）。続いて Homebrew、pipx、pip、Go、git。
- ツールは、`tools.json` の `"prefer"` によって、特定のオペレーティングシステムでその順序の先頭にマネージャーを移すことができます（その OS の順序にある名前だけが有効で、それ以外は無視されます）。**Linux の Nikto と testssl.sh** は `"prefer": ["git"]` を使います：**インストール** ボタンは、固定されたアップストリームのタグ（Nikto 2.6.1、testssl.sh 3.2.5）を `~/.axoltek-tools/<tool>` にクローンし、クローンが固定されたコミット（`git_commit`）と完全に一致することを確認し（一致しない場合はクローンを削除します。そのため、移動されたタグや同じ名前のブランチから別のコードがインストールされることはありません）、`~/.axoltek-tools/bin` に小さなランチャー（`nikto`、`testssl.sh`）を書き出します。どちらも識別情報が確認されるので、GUI とスキャンランナーの両方が、まずそのフォルダーを探します。ディストリビューションのパッケージ（たとえば Debian の Nikto 2.1.5）は、git が使えない場合にのみ使われます。インストール中にクローンの中身が実行されることはありません。git 版には実行に必要な部品があります：Nikto には `XML::Writer` を含む Perl（Debian / Ubuntu：`libxml-writer-perl`）、testssl.sh には bash、OpenSSL、`hexdump`（`bsdextrautils`）です。どれかが足りない場合はインストーラーが警告し、ツールのパネルには、別のプログラムを報告する代わりに、そのツールが「does not start yet」（まだ起動できません）と表示されます。クローンが通常のユーザーの所有である間は、ランチャーは root での実行を拒否します。Nikto のランチャーは Nikto のプログラムフォルダーを固定するため、Nikto が起動されたフォルダーからプラグインを読み込むことは決してありません。macOS では引き続き Homebrew を使います。
- **Linux の Lynis はディストリビューションのパッケージ**（`apt`）**からのみインストールされ**、git からは決してインストールされません：Lynis の監査は root で実行されるため、あなたのユーザーが所有するクローンやランチャーは、あなたの権限で動く任意のプロセスにすり替えられるおそれがあるからです。GUI は root で実行されることがないため、*Needs apt*（apt が必要）と正確なコマンド `sudo apt-get install -y lynis` を表示します（`install.sh --tool lynis --allow-sudo` で代わりに実行できます）。新しいアップストリームのリリース（Lynis 3.1.7）については、**i** ガイドに任意の手動手順があります：root で `git clone --depth 1 --branch 3.1.7` を実行して新しい `/opt/lynis`（root だけが変更できるフォルダー）にクローンし（クローンに失敗した場合や、フォルダーがすでに存在する場合は中止してください）、root だけが所有し変更できることを確認し（`sudo find /opt/lynis ! -type l \( ! -user root -o -perm /022 \) -print` が何も表示しないこと）、`git -C /opt/lynis rev-parse HEAD` が `2e99f92265760b73fd6b139868eb8d4116624030` を表示することを確認してから、そのフォルダーで root として `./lynis audit system` を実行します。Lynis にはランチャーは作成されません。GUI はディストリビューションのパッケージを検出します（Debian が通常のユーザーの `PATH` に含めていない `/usr/sbin` にある場合も検出します）。
- **GitHub の公式リリースファイルのワンクリックダウンロードは Windows のみ** です（Nuclei、Subfinder、httpx、naabu、TruffleHog、Amass、そして Linux での Gitleaks）。macOS と Linux では、**インストール** は、コンピューターにある場合 Homebrew、apt、snap、pipx、Go を使い、セキュリティツールカードの上部にその旨が表示されます。これらのツールについては、**i** ボタンにお使いのプロセッサー（amd64 または arm64）向けの正確な公式ファイルと、短い手順も表示されます：`curl` でアーカイブと発行元のチェックサムファイルをダウンロードし、`sha256sum -c`（Linux）または `shasum -a 256 -c`（macOS）で、固定された SHA-256 と発行元のチェックサムファイルの両方に照らして確認し（どちらも `OK` と表示される必要があります）、バイナリだけを展開して、`~/.local/bin` にコピーします。`~/.local/bin` が `PATH` に含まれていることを確認してください。
- 足りないパッケージマネージャーが **代わりにインストールされることは決してありません**：そのツールは *Needs Go / Scoop*（Go / Scoop が必要）と報告され、GUI の **i** ボタンに手動の手順が表示されます。
- 1 つずつインストールする場合：`tools\install.ps1 -Tool nuclei`（または `tools/install.sh --tool nuclei`）は `AXOLTEK_RESULT {...}` を表示し、インストール成功なら 0、失敗なら 1、何もインストールしなかった場合は 2、サプライチェーンのルールで拒否された場合は 3 で終了します。

すべてのツールとオペレーティングシステム向けの手動の手順は、`tools/tool-install-guides.json` と、`tools/tools.json` のインストール方法にあります。インストールは公式の発行元か、表示されている正確なパッケージ ID からのみ行い、チェックサムや署名を検証し、スクリプトは実行する前に読み、ダウンロードしたものをシェルに直接パイプで渡さないでください。また、ベンダーが求める場合を除き、管理者権限は避けてください。

オープンなレジストリ（pip、pipx、PowerShell Gallery）のパッケージは、`tools.json` でバージョンが固定されている場合にのみインストールされます。同梱されているすべての winget、pip/pipx、PowerShell Gallery、Go、git、リリース、インストーラーのエントリーはバージョンが固定されているため（すべてのバージョンは 2026-11-27 に公式リリースと照合済みです）、インストール時に追加の確認を求められることはありません。apt、snap、brew、Chocolatey、Scoop は、それぞれのチャネルが提供するバージョンをインストールします。Linux では、apt のパッケージが古いため、Nikto と testssl.sh はまず固定された git タグからインストールされます。apt は git が使えない場合の代替手段にすぎず、(i) の注記にもそう記載されています。Linux の Lynis はディストリビューションのパッケージだけを使います（監査を root で実行するため）。固定された git タグは、(i) にある手動の選択肢です。Gophish には公式のチェックサムファイルがないため、ワンクリックでインストールされることはありません。固定せずに追加したエントリーは、`-AllowUnpinned`（`install.ps1`）または `--allow-unpinned`（`install.sh`。`--category` モードでも同様）を指定しない限り拒否されます。GUI では代わりに確認を求めます。このスイッチを使うと、レジストリにある最新のリリースが受け入れられます。

バージョンの固定は、レビュー済みの基準です。新しいリリースに移行するには、発行元のリリースノートを確認し、発行元のチェックサムファイル（または GitHub API のアセットのダイジェスト）から新しい SHA-256 を取得して、意図的に `tools/tools.json` を更新してください。`tools/axoltek/tests/test_tool_pins_and_platforms.py` のテストで、すべてのエントリーが固定されたままであることを確認します。

これらのツールは、それぞれのライセンスに従う第三者のソフトウェアです（`tools/tools.json` の `license` フィールド。`THIRD-PARTY-NOTICES.md` のセクション 4 を参照）。Axoltek はこれらを配布していません。あなたが発行元からインストールし、そのライセンスに従う必要があります。

**評価専用のワークステーション** の使用をおすすめします — 管理されている企業のデバイスにセキュリティツールをインストールするには承認が必要な場合があり、EDR が反応することもあります。

**エンゲージメントのデータは同期されるフォルダーに置かないでください。** 同期されない、暗号化されたローカルのクローン（たとえば `C:\work\security-playbook`）をおすすめします。クローンが OneDrive（Windows の「既知のフォルダーの移動」でドキュメントやデスクトップを移動している場合を含む）、Dropbox、iCloud Drive、Google Drive の下にある場合、GUI は代わりにユーザーごとの専用フォルダー（Windows では `%LOCALAPPDATA%\Axoltek\engagements`）にエンゲージメントを保存し、エンゲージメントフォルダーが同期されている実行をすべてブロックします。そして、ワンクリックで直せる **ローカルフォルダーを使う** を表示します。[docs/DATA-HANDLING.md](../../DATA-HANDLING.md) を参照してください。

## 詳細設定: 3. 確認する <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```

その後、[QUICKSTART.md](quickstart.md) に従って最初の評価を実行してください。わかりやすい言葉で書かれたユーザーガイドは [`docs/user/`](../README.md) にあります。

### ダウンロードしたインストーラーを検証する

> **今後のバイナリリリースに適用されます。** 最初のコミュニティリリースはソースのみです：ダウンロードできるビルド済みのインストーラーや `SHA256SUMS-*` ファイルはまだありません。インストーラーが必要な場合は、`tools/packaging/` を使って自分でビルドしてください。

各バイナリリリースには、チェックサムファイル（`SHA256SUMS-windows.txt`、`SHA256SUMS-deb.txt`、`SHA256SUMS-pkg.txt`）が付属します。ダウンロードしたファイルは、実行する前に確認してください：

```powershell
(Get-FileHash .\Axoltek-Setup-<version>.exe -Algorithm SHA256).Hash.ToLower()   # must match SHA256SUMS-windows.txt
Get-AuthenticodeSignature .\Axoltek-Setup-<version>.exe                          # Status must be Valid
```

```bash
sha256sum -c SHA256SUMS-deb.txt && gpg --verify SHA256SUMS-deb.txt.asc SHA256SUMS-deb.txt
shasum -a 256 -c SHA256SUMS-pkg.txt && pkgutil --check-signature Axoltek-<version>.pkg
```

チェックサムまたは署名を検証できないインストーラーは実行しないでください。

## 注意事項

- このリポジトリは公開されています。実際のエンゲージメントのデータを含むクローンやフォークは、非公開にしてください（[SECURITY.md](../../../SECURITY.md) を参照）。
- `engagement/` の下にある実際のエンゲージメントのデータは git の管理対象外で、決してコミットしてはいけません。保存期間、終了処理、廃棄のルールは [docs/DATA-HANDLING.md](../../DATA-HANDLING.md) にあります。
- メンテナーとしてリポジトリ自体（JSON とスキルの構造）を検証する場合、チェックは単純な `python -c "import json"` とフロントマターの grep です — [完全ガイド](../../GUIDE.md#-repository-structure) にあるプラグインの構成を参照してください。
