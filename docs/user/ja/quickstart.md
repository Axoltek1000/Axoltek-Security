<!-- translation: lang=ja source=QUICKSTART.md source-sha256=436b497b95b5 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# クイックスタート — 最初の評価

何もない状態から最初のレポートまでを案内します。これはガイド付きの手順です。すべての詳細は [完全ガイド](../../GUIDE.md) にあり、わかりやすい言葉で書かれたユーザーガイドは [`docs/user/`](../README.md) にあります。**認可を得ずに能動的な手順を実行しないでください** — ステップ 3 が、このルールを守らせる関門です。

通常の利用では、コンソールもファイルもコマンドも必要ありません。`easy-gui.bat`（Windows）をダブルクリックするか、`./easy-gui.sh`（macOS、Linux）を起動します。承認、テスト対象、テスト期間、Tier 3 の確認はすべてアプリで入力します。アプリは非公開のサインインリンク（`http://127.0.0.1:PORT/?auth=...`）で開きます。このリンクは 1 回だけ使え、5 分で期限切れになります。もう一度サインインするとき（ブラウザーを閉じた、またはリンクを使用済み・期限切れのとき）は、`easy-gui.bat` をもう一度ダブルクリック（または `./easy-gui.sh` を起動）してください。アプリがサインインした状態でブラウザーに開きます。以下の「詳細設定」と書かれた番号付きの節は、Axoltek をスクリプトで操作する人向けのコンソール手順です。

**始める前に：データの保存場所。** エンゲージメントのデータ（スキャン、証拠、レポート）は、エンゲージメントフォルダーに書き込まれます。このリポジトリが OneDrive（Windows の「既知のフォルダーの移動」でドキュメントやデスクトップを移動している場合を含む）、Dropbox、iCloud Drive、Google Drive の中にある場合、GUI は代わりに専用のローカルフォルダーを使います（Windows では `%LOCALAPPDATA%\Axoltek\engagements\...`、macOS では `~/Library/Application Support/Axoltek/engagements/...`、Linux では `~/.local/share/axoltek/engagements/...`）。そして **対象エンゲージメントフォルダ** に *Local: ...* と表示します。実行が *エンゲージメントフォルダーがクラウド同期されています* でブロックされた場合は、**ローカルフォルダーを使う** を押す（ワンクリック）か、契約でそのクラウドが認められている場合に限り、理由を記録して上書きしてください。[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md) を参照してください。

**GUI からスキャンツールをインストールする。** **セキュリティツール** カードに **インストール** が表示されるのは、このコンピューターで実際にそのツールをインストールできる場合だけです（たとえば winget 経由、または `tools/tools.json` でバージョンが固定されたものがあるツールでは、チェックサムを検証した公式リリース。こちらが Scoop よりも優先されます）。進行状況、結果、ログはツールの下に表示され、完了するとツールが再検出されます。どのツールにも **i** ボタンがあり、お使いのオペレーティングシステム向けのコピーして貼り付けられる手順、公式の入手元、ツールのライセンス、サプライチェーンの安全性チェックリストが表示されます。Axoltek がパッケージマネージャーを代わりにインストールすることは決してありません。リリースのバイナリは `~/.axoltek-tools/bin` に置かれ、Axoltek 自身のスクリプトはこれを PATH に追加します。ターミナルでそれらのツールを実行したい場合は、自分の PATH にも追加してください。winget、pipx/pip、PowerShell Gallery、Go、git、公式ダウンロードのすべてのエントリーはレビュー済みのバージョンに固定されているため、インストール時に「未固定」の追加確認を求められることはありません（apt、snap、brew、Chocolatey、Scoop は、それぞれのチャネルが提供するバージョンをインストールします）。Windows では、**Nmap** は署名が確認された公式のインストーラーからインストールされます。そのウィンドウではあなたのクリックと管理者の承認が必要です（Npcap にはチェックを入れたままにしてください）。また **ZAP**（winget）も管理者の承認を求めます。GUI はどちらの場合も事前に警告します。ワンクリックでのリリースのダウンロードは **Windows のみ** です。macOS と Linux ではカードにその旨が表示され、**インストール** は Homebrew、apt、snap、pipx、Go を使います。**i** ボタンでは、チェックサムを検証するダウンロード手順が表示されます（`INSTALL.md` を参照）。Linux では、Nikto と testssl.sh はまず固定された git タグからインストールされます（`~/.axoltek-tools/bin` にランチャーが置かれます）。apt は git が使えない場合の代替手段にすぎません。Linux の Lynis は、監査を root で実行するため、ディストリビューションのパッケージからのみインストールされます。root 権限がない場合は、`sudo apt-get install -y lynis` を自分で実行してください（**i** ボタンには、新しいリリースを root で `/opt/lynis` に手動でインストールする任意の方法も表示されます）。

---

## 通常の利用: アプリで行う

1. **01 スコープ & エンゲージメント**: 利用規約に同意し、「テストする対象」でテストするネットワークやコンピューターを追加し（または「保留中のスコープ提案」で承認し）、決して触れてはいけないものを追加し、「テスト期間」を選んで確定してから、承認者の氏名を入力し、チェックを入れて **承認を適用** を押します。
2. **実行の準備はできていますか？** に、まだ足りないものが表示されます。各項目には適切な場所へ移動するボタンがあり、一覧がそろうまで開始ボタンはオフのままです。
3. **02 実行ティア**: 初回の実行では Tier 1 のままにします。Tier 2 では承認するタスクをそれぞれチェックします。Tier 3 にはアプリでの 3 つの記名確認が必要です。
4. **セキュリティ評価を実行** を押します。リスクの高い手順の前に評価が確認を求めたら、**承認待ち** で氏名を入力して判断します。
5. **04 成果物**: レポートを開きます。**2 回の実行を比較** で、前回の実行からの変化を確認できます。

ほかのコンピューター用のコマンド（たとえば、認証情報を使ったチェックのために Windows コンピューターを準備するコマンド）は、アプリが値を入力済みの状態で作成し、そのままコピーできます。

## 詳細設定: 0. コンピューターを確認する <!-- advanced -->

```powershell
tools\check-prereqs.ps1
```
PowerShell のバージョン、パッケージマネージャー、インストール済みのツール、そしてレポートエンジンが必要とする Python パッケージ（jinja2、jsonschema、cryptography）を読み込めるかどうかを報告します。パッケージマネージャーがない場合はインストールし（scoop または chocolatey）、Python パッケージを一度インストールしてください（仮想環境は任意ですが、おすすめです）：

```powershell
python -m pip install --require-hashes -r tools/axoltek/requirements.txt
```

> **「running scripts is disabled on this system」（このシステムではスクリプトの実行が無効になっています）と表示される場合** Windows は初期設定で、署名されていないローカルのスクリプトをブロックします。自分のユーザーだけに許可するには
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` を実行します。ポリシーを変更せずに 1 つのスクリプトだけを実行するには
> `powershell -ExecutionPolicy Bypass -File tools\check-prereqs.ps1` を実行します。
> ファイルをダウンロードした ZIP から取り出した場合は、このフォルダーで
> `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File` も一度実行してください。

## 詳細設定: 1. 必要なツールをインストールする <!-- advanced -->

```powershell
tools\install.ps1 -List                     # see the catalogue
tools\install.ps1 -Category core -DryRun     # preview (changes nothing)
tools\install.ps1 -Category core             # nmap + baseline
```
スコープに応じてカテゴリーを追加してください（`recon`、`cloud`、`identity` など）。自動でインストールされるのは、無料/オープンソースのツールだけです。*（Linux/macOS：`tools/install.sh --list`）*

## 詳細設定: 2. 認可を得て、エンゲージメントのひな形を作る <!-- advanced -->

署名された認可があることを確認してから（`scope-and-authorization` スキルを参照）、次を実行します：

```powershell
tools\new-engagement.ps1 -Name "Q3 internal posture assessment"
```
これにより、`scope.json`、`scope.md`、`state.md`、各フォルダー、空の指摘事項テンプレートを含む `engagement/` が作成されます。**次に `engagement\scope.json` を編集してください** — 例として入っている値をすべて、実際に認可されたスコープ内/スコープ外の範囲、実施期間、レート上限、開示ポリシーに置き換えます。

> `engagement/` は意図的に git の管理対象外にしています — そのデータは決してコミットしてはいけません。
> `scope.md` の「Data handling, retention & AI processing」（データの取り扱い、保存期間と AI 処理）の欄にも記入してください。

## 詳細設定: 3. スコープを検証する（安全のための関門） <!-- advanced -->

```powershell
tools\Test-Scope.ps1 -ScopePath engagement\scope.json
```
先に進む前に、すべての **FAIL** を修正してください（無効な CIDR、過去の実施期間、承認者の名前がない `values`/`full` 開示モードなど）。警告は参考情報です。

**公開されている対象には所有権の証明が必要です**（プライベートや自宅の範囲には必要ありません）：

```powershell
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -NewToken   # adds ownership.token to scope.json
# publish ONE DNS TXT record:  axoltek-verify=<token>  at your domain (or _axoltek-verify.<domain>)
tools\Test-Ownership.ps1 -ScopePath engagement\scope.json -Verify     # checks only names listed in scope
```
証明は 30 日間キャッシュされます。nuclei の帯域外チェックを使う場合は、自分の interactsh サーバーを運用し（`tools\runner\Start-Interactsh.ps1 -Domain oast.example.org -PublicIp <ip>` で計画が表示されます）、`scope.json` に `"oast": {"server": "https://oast.example.org"}` を追加してください。これがない場合、ガードが `-ni` を追加するため、第三者のコールバックサーバーが使われることはありません。

## 詳細設定: 4. 計画を立ててから、読み取り専用の偵察を実行する <!-- advanced -->

```powershell
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement            # PLAN (dry-run)
tools\runner\run-engagement.ps1 -ScopePath engagement\scope.json -EngagementDir engagement -Execute    # RUN Tier 1
```
すべてのコマンドはスコープガードを通過します。スコープガードは、スコープ外の対象、破壊的なフラグ、期限切れの実施期間、`STOP` ファイルを拒否します。結果は `engagement\assets\` に保存され、すべての操作は `engagement\activity-log.md` に記録されます。

> **緊急ブレーキ：** `engagement\` に `STOP` という名前のファイルを置く（または GUI で
> **緊急停止** を押す）と、すべてが停止します。このフラグは人が削除するまで残り、存在する間は新しい実行が拒否されます。何も実行中でないことを確認してから、
> 削除してください（または GUI で **STOP フラグをクリア** を使います）。

### 近道：ガイド付きランチャー（`tools\easy-run.ps1`）

`easy-run.ps1` はステップ 2〜7 をまとめて行います。*提案用の* `scope.json` を自動作成するのは、まだ存在しない場合だけです（あなたのファイルを上書きすることは決してありません）。`scope.json` を作成または置き換えた場合（自動作成または `-ScopeTemplate`）は、何も実行する前に停止します。内容を確認して `authorizedBy` を記入してから、`-ScopeTemplate` を付けずにもう一度実行してください。`scope.json` がすでに存在する場合、自動作成の提案は代わりに `scope.proposed.json` に書き込まれます。比べてみて、必要なものを手作業でコピーしてください。AI による統合は **初期設定ではオフ** です（`-AiProvider none`。`auto` = ローカルの Ollama のみ。クラウドのプロバイダーには、さらに `scope.reporting.aiProcessing` の同意と `-IAcknowledgeThirdPartyTransfer` が必要です）。

引数なしで `easy-run.bat` をダブルクリック（または `./easy-run.sh` を実行）すると、このコンソールランチャーではなく Axoltek アプリが開きます。承認、対象、対象外リスト、テスト期間、Tier 3 の確認はすべてアプリで入力し、「**実行の準備はできていますか？**」の一覧に足りないものが **修正** ボタンとともに表示されます。ここで説明するコンソールランチャーを使うには、`--console`（例: `easy-run.bat --console -Tier 1`）または `-Tier 2` などのランチャーのパラメーターを渡します（`tools\easy-run.bat` も同じ動作で、古いショートカットのために残しています）。コンソールでの実行が問題で止まった場合は、メッセージを読めるようウィンドウが開いたままになります。拒否のたびに `AXOLTEK-BLOCK: <rule-id>` の行も表示されます。これはアプリの一覧と同じ ID です。

ランチャーの終了コード（と GUI のステータス）の意味：

| 終了コード | GUI のステータス | 意味 / 次の手順 |
|---|---|---|
| `0` | `COMPLETED` | 実行が完了しました。概要を読んでください：拒否されたタスクやテストされていない分野は、隠されずに一覧で示されます。 |

| `2` | `FAILED` | 何かが実行される前にポリシーによって拒否されました。たとえば、エンゲージメントが `retention.json` の廃棄期限を過ぎている場合です。`tools\new-engagement.ps1 -EngagementDir <dir> -Archive -ArchiveDestination <non-synced folder>` で終了処理をしてください。`destroyBy` を変更できるのは人だけで、それも契約で認められている場合に限られます。 |

| `3` | `STOPPED` | `STOP` フラグによって実行が停止しました。AI による統合とレポート作成はスキップされました。何も実行中でないことを確認してから、フラグをクリアしてください。 |

| `4` | `NEEDS_REVIEW` (*SCOPE REVIEW NEEDED*) | `scope.json` が作成または置き換えられました（自動作成またはプリセット）。対象、除外、実施期間を確認し、`authorizedBy` を設定してから、もう一度実行してください。 |

| `5` | `FAILED` | エンゲージメントフォルダーがクラウド同期されているフォルダーの中にあります（DOM-15）。ローカルのエンゲージメントフォルダーを使う（GUI：**ローカルフォルダーを使う**、コマンドライン：`docs/DATA-HANDLING.md` に記載のユーザーごとのフォルダーの下にある `-EngagementDir`）か、契約でそのクラウドが認められている場合は `-AllowCloudSync "<reason, 10+ characters>"` を指定してください。リポジトリが同期されているだけではブロックされません。 |
| その他の 0 以外 | `FAILED` | 関門または手順のいずれかが失敗しました。メッセージにどれかが表示されます（たとえば、仮の承認者名や、Tier-3 のフラグが足りない場合）。 |

実行中、スコープガードが拒否したタスクは `DENIED` と表示されます（ガードの終了コード `2`）。ツール自体が 2 で終了した場合は `FAILED (tool exit 2)` と表示されます（ガードの終了コード `10`）。そのため、使い方の誤りがポリシーによる拒否として報告されることはありません。

Tier 2 と 3 では、**名前を指定したタスクだけ** を承認します。まず計画を立て、承認者が確認したタスク ID を、カンマ区切りの 1 つの文字列として渡してください（`ALL` は拒否されます。不明な ID があると実行が停止します。対話モードでは既知の ID が表示され、確認を求められます）：

```powershell
# Plan: executes and approves nothing, needs no -AdminName, writes the bannered
# report\posture-report.dryrun.html and keeps the last real report (not for Tier 3)
tools\easy-run.ps1 -Tier 2 -NonInteractive -PlanOnly

# Tier 2 with two approved tasks
tools\easy-run.ps1 -Tier 2 -NonInteractive -AdminName "Jane Smith" `
  -ApproveTasks "T2-VLAN-ISOLATION-01,T2-CRYPTO-CIPHERS-01"
```

タスク ID を指定しない場合、新たに承認されるものはなく、`approvals.json` ですでに承認済みでまだ期限切れになっていないタスクだけが実行されます（Tier 2：24 時間、Tier 3：4 時間）。

Tier 3 には初期値がありません。すべての承認を明示的に渡してください — 管理者と CISO は別々の人でなければなりません — そして Tier-3 のタスクを名前で指定します：

```powershell
tools\easy-run.ps1 -Tier 3 -NonInteractive -ChangeTicket "CHG-2026-4410" `
  -AdminName "Jane Smith" -CisoName "Alex Chen" `
  -RollbackPlan "Create engagement\STOP and revert the temporary canary allow-list" `
  -ApproveTier3Tasks "T3-HARDENING-FINAL-01"
```
その前に、人が `engagement\scope.json` を編集して、`tier3Governance.enabled`、`socNotified`、`isolatedOrHardenedTargetConfirmed` を `true` に設定する必要があります — ランチャーはこれらを確認するだけで、満たされていなければ安全側に倒して失敗します。ランチャーが書き出す印刷用の記録は *オペレーターが申告した* 承認記録であり、検証済みの署名やコンプライアンスの証明書ではありません。また、この記録はランナーが Tier-3 の承認を受け付けた後にのみ書き出されます（拒否された承認では記録は残りません）。

### 任意：脆弱性データをダウンロードする（実行前がおすすめ。その後はオフラインで動作します）

コンピューターに修正が足りないかどうかを確実に判断するために、Axoltek は Microsoft（MSRC）、OSV.dev（Linux ディストリビューション）、endoflife.date のベンダーデータを使います。このデータは Axoltek には同梱されていません。あなたが選んだときにダウンロードします。GUI では、脆弱性データのダウンロードボタンを押します（状態の行に、各データソースがどれだけ古いかが表示されます）。コマンドラインでは次のとおりです：

```powershell
tools\Update-Utilities.ps1 -UpdateVulnContent
```
ファイルはこのコンピューターの `data\intel-cache\msrc\`、`osv\`、`eol\` に保存され、コミットやエクスポートされることは決してありません。ダウンロードされるのは一括ファイルだけなので、あなたのコンピューターやソフトウェアの一覧が送信されることはありません。その後の照合は **オフライン** で行われます。どのコンピューターにも接続せずに、以前のスキャンを新しいデータで再チェックするには、GUI の再チェックか `tools\runner\run-engagement.ps1 ... -RematchOnly` を使います。

### 任意：コンピューターの内側を確認する（認証付きチェック、Tier 2 以上）

外側からのスキャンでは、バージョン表示から推測することしかできません。あなたが用意したアカウントを使えば、Axoltek はサインインして、インストール済みのソフトウェア、更新プログラム、セキュリティ設定を **読み取る** ことができます。何も変更せず、実行したすべてのコマンドは証拠ログに記録されます。GUI では、認証付きチェックの手順（許可、アカウント、サーバーの識別情報、任意の sudo、確認）に従ってください。必要なものは次のとおりです：

1. エンゲージメントの認可記録として記録された **書面による許可**（誰が認可したか、署名済み文書の参照番号と SHA-256、有効期間、対象のコンピューター）。テンプレート：[`docs/templates/authorization-credentialed-access.md`](../../templates/authorization-credentialed-access.md)。有効な記録がなければ、どこにも接続しません。
2. **Windows コンピューター：** WinRM が有効になっていること。理想的には **HTTPS** 経由、または名前を使った **Kerberos** で接続できること。そして、対象のコンピューターだけでローカル管理者権限を持つ **スキャン専用のアカウント**（Domain Admin ではないもの）。Axoltek が TrustedHosts や WinRM の設定を変更することは決してありません。
3. **Linux サーバー：** このコンピューターの **OpenSSH クライアント**（Windows：*設定 > システム > オプション機能 > OpenSSH クライアント*）と **鍵**（SSH エージェント、鍵ファイル、または GUI が作成するスキャン用の鍵）。パスワードは使いません。各サーバーの識別用フィンガープリントを一度承認してください。後でそれが変わった場合、あなたが意図的に置き換えるまで、そのサーバーはブロックされます。**sudo は初期設定ではオフ** です。オンにした場合も、固定された 5 つの読み取り専用コマンドだけが使われます。

パスワードと鍵が保存されることは決してありません。詳細：完全ガイドのセクション [Credentialed checks, vulnerability data and framework evidence](../../GUIDE.md#credentialed-checks-vulnerability-data-and-framework-evidence)（認証付きチェック、脆弱性データ、フレームワークの証拠）。

## 5. さらに深く調べる（スキル）

判断を伴う、より深い作業には、関連するスキルを読み込むよう Claude に依頼してください — たとえば *「セキュリティプレイブックを使って Active Directory をレビューして」* のように依頼します。アイデンティティ、クラウド、アプリケーションセキュリティ、WiFi、検知などを扱えます。侵入を伴うもの（エクスプロイト、認証情報のテスト、WiFi の無線）は、あなたの承認を待って一時停止します（Tier 2）。

## 6. 指摘事項を記録する

`engagement\findings\_TEMPLATE.md` を、指摘事項ごとに新しいファイル（たとえば `F-0001-...md`）にコピーして記入します。`risk-scoring` スキルで、それぞれにスコアを付けてください。

## 詳細設定: 7. レポートを作成する <!-- advanced -->

```powershell
tools\build-report.ps1 -EngagementDir engagement
```
重大度ごとの件数と、順位付けされたリスク登録簿が記入された `engagement\report\posture-report.md` を生成します。`-Variant board,itadmin`（または `regulator`、`insurer`、`all`）を追加すると、同じデータから読み手別の版が作成されます（`report\variant-*.html`）。文章のセクション（エグゼクティブサマリー、攻撃経路、成熟度ベンチマーク、ロードマップ）は、`posture-report-generator` と `maturity-benchmark` のスキルを使って仕上げてください。

**確認済みか、潜在的か？** 脆弱性に関する指摘事項には、それぞれバッジが付きます。*確認済み（認証付き）* は、Axoltek がインストール済みのソフトウェアを読み取り、ベンダーのデータで修正が足りないことが示されているという意味です。*潜在的（バージョン表示に基づく）* は、外側からの推測にすぎません。認証付きチェックで修正がインストール済みであることが証明されると、潜在的な指摘事項は消えるのではなく、**「認証付きチェックで問題なしと確認」** の付録に移ります。

**フレームワークと監査人向け証拠パック。** フレームワーク（たとえば ISO 27001、SOC 2、PCI DSS、ニュージーランドの Privacy Act）は、GUI または `scope.json` の `reporting.frameworks` で選びます。すると、レポートにはフレームワークごとのギャップの表示が加わり、監査人向けの zip を作成できます：

```powershell
$env:PYTHONPATH = 'tools'
python -m axoltek.report.cli auditor-pack engagement --frameworks ISO-27001-2022,SOC2-TSC
```
これは整合性を示す証拠であり、認証、監査意見、適用宣言書（Statement of Applicability）では **ありません**。

組織プロファイル（`data/org-profiles.json`：home、small-office、smb、msp、enterprise、regulated）は、スキャンの深さとレポートの版を提案します。GUI で 1 つを選ぶか、`python -m axoltek.profiles recommend --help` を実行してください。（Python モジュールは、先に `$env:PYTHONPATH='tools'`（PowerShell）または `PYTHONPATH=tools`（bash）を設定してから、リポジトリのルートで実行してください。）**ai-adversary-defense** プラグインは、AI 攻撃者への備えのチェック、管理者パック（`docs\templates\ADMIN-PACK.md`）、あなた自身の AI ツールのハードニングを追加します。

## 詳細設定: 8. ベンチマークと仕上げ <!-- advanced -->

`maturity-benchmark` を使って、NZISM / NZ PSR / CIS v8 / Essential Eight / NIST CSF に照らして分野ごとにスコアを付け、何をテストし、何をテストしなかったかを正直に記載してください。レポートはその分類に従って扱ってください。開示レベルが `masked` より上の場合、レポートは機密情報です — アクセスを制限し、決してコミットしないでください。

### 任意：スマートフォンへのアラート

```powershell
$env:PYTHONPATH = 'tools'                                      # from the repository root
python -m axoltek.alerting status --engagement engagement       # what is configured
python -m axoltek.alerting test-notify --engagement engagement  # send a test to each approver
python -m axoltek.alerting serve --engagement engagement        # listen on 127.0.0.1:8711
```
LAN のアドレスを使うことを選ばない限り、アラートサービスはこのコンピューター上にとどまります。封じ込めには、常に **2 人の別々の人** がそれぞれ自分のスマートフォンのリンクで承認する必要があり、`alerting.json` で `execution.live: true` を設定するまではドライランです。自動で行われる唯一の操作は、**オプトイン** のおとり対応です：登録したおとりが使われると、そのおとりが無効になり、外部の送信元 IP が 1 時間ブロックされます。実際のアカウント、ホスト、内部アドレスが自動的に操作されることは決してありません。詳細は完全ガイドの [Alert service and phone approvals](../../GUIDE.md#alert-service-and-phone-approvals) にあります。

### 任意: 対策会議室（何かおかしいときに一緒に判断する）

アプリで **防御コンソール** タブを開きます。

1. **警告チェック**: 9 つのチェックをオンのままにし、ログを取り込んだ後に **今すぐチェック** を押します。
   指摘事項があると、**対策室** カードにインシデントが開きます。
2. **対策室**: インシデントを選び、カード（何が起きているか、身近なたとえ、承認すると何が起きるか、
   リスク）を読み、氏名を入力します。2 人目の承認者を呼ぶには、**対策室のリンクを電話に送る** でその人を選びます。
   リンクはその人自身の通知チャンネルにだけ届き、その人の登録済みの電話でだけ使えます。
3. それぞれが自分の端末で **賛成** または **反対** を押します。別々の 2 人が別々の 2 台の端末で
   承認するまで、何も実行されません。
4. **Axoltek 自身の安全チェック**: **もう一度チェック** を押し、問題や確認が必要と表示された項目を直します。
5. **AI アシスタント**（任意）: ローカルのモデルが入っている場合は **対策室で AI アシスタントを使う** にチェックを入れます。
   説明や質問への回答をしますが、承認や実行は一切しません。

やさしい言葉のガイドは [`docs/user/en/user-guide.md`](user-guide.md)（「対策室」）にあります。

### 任意：Axoltek ハンドヘルドデバイス

LAN Tripwire、New-Device Watch、ネットワーク診断、WireGuard、トラベルルーター、オフライン音声、Sub-GHz のスペクトル、赤外線リモコン、USB モードについては、デバイスのチュートリアル [`docs/axoltek-tutorial`](../../axoltek-tutorial/README.md) で、10 の言語で順を追って説明しています。デバイスの状態を変更する操作は、USB ケーブル経由でのみ行えます。デバイスとそのファームウェアはプロプライエタリであり、このリポジトリには含まれていません。ファームウェアは非公開で、Apache License 2.0 の対象外です。

GUI のすべてのカードには、わかりやすい言葉で説明するヘルプの **?** ボタンがあります。また、GUI のラベル、ヘルプ、メッセージは、サポートしている 10 の言語すべてに翻訳されています。一部の文字は英語のまま表示されます：ツール名とその出力、AI チャットのプロンプト、ガイドのスクリーンショット、そしてローカルモデルが翻訳しない言語でのレポート本文です。

---

### 全体の流れ

```
check-prereqs → install → new-engagement → (edit scope) → Test-Scope
    → [download vulnerability data] → [credentialed checks, Tier 2+]
    → run-engagement (plan → execute) → [skills for deeper work]
    → record findings → build-report → [frameworks + auditor pack]
    → maturity-benchmark → close out
```

完了した状態がどのようになるかは、[`examples/sample-engagement/`](../../../examples/sample-engagement/) の完成した（架空の）例で確認できます。この例は読み取り専用です：GUI はそのレポートを開くだけで、例示用の記録は、ツールに `-DemoMode` を明示的に指定した場合にのみ受け付けられます。実際の実行で `examples/` を指定しないでください。

## 9. 終了処理

レポートを納品したら、[`docs/DATA-HANDLING.md`](../../DATA-HANDLING.md) の終了手順に従ってください：エンゲージメントフォルダーをまとめてハッシュを取り、引き渡し、作業用のコピーを廃棄し（認証情報に関わるものから先に）、短い廃棄記録を残します。
