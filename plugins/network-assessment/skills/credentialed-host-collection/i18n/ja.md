<!-- translation: lang=ja source=plugins/network-assessment/skills/credentialed-host-collection/SKILL.md source-sha256=39be4bd30fc7 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 認証付きホスト収集

外部からのスキャンでは、バナーからバージョンを推測するしかありません。ホストにサインインすれば、
実際にインストールされているもの、適用済みのパッチ、構成の状態を読み取れます。これにより
「潜在的」な指摘事項が確認済みになり、誤検知を除外でき、そもそもハードニングのチェックが可能に
なります。同時に、これは Axoltek が行う中で最も機微な操作であるため、すべての手順にゲートがあり、
読み取り専用で、記録されます。

**前提条件：** スコープの確認が完了し、ホストが `engagement/scope.json` に含まれ、実行が
**Tier 2** で、書面による認可レコードがすべてのホストを対象にしており、`safety-ruleset` のもとで
作業していること。対象の何かが変更されることは決してありません。すべてのコマンドは読み取り専用で、
証拠ログに記載されます。

## 会話での鉄則

- **チャットでパスワード、秘密鍵、パスフレーズを求めないでください。** また、それらをコマンド
  ライン、ファイル、指摘事項に書かないでください。ユーザーは Windows のサインイン情報を GUI の
  ウィザードにだけ入力します。その情報は 1 回の実行に使われ、保存されることはありません。
- **Linux は鍵のみを使います。** SSH エージェント（推奨）または鍵ファイルです。Linux には
  設計上、パスワードの選択肢はありません。
- **何を読み取るかをユーザーに伝えます。** ウィザードには、すべてのプローブとコマンドが一覧で
  表示されます。一覧にないものが実行されることはありません。
- **拒否はわかりやすく説明します。** ゲートが拒否した場合（認可レコードがない、期間が終了して
  いる、ホストが対象外、サインイン方法が誤っている、サーバーの識別情報が信頼されていない、STOP
  フラグがある）、どこにも接続していません。原因の解消を手伝い、回避する方法を探さないで
  ください。

## 収集を計画する

1. **まず書面による許可を得ます。** 認可レコードを入力します：誰が許可したか、所有者本人か代理か
   （代理の場合はその参照番号）、署名済み文書の参照番号・日付・SHA-256 フィンガープリント、
   開始日と終了日、対象となる Windows と Linux のホストの範囲、スキャン用アカウントの名前（パスワード
   は決して記載しません）、サインイン方法。他者が運用しているシステム（IT プロバイダー、
   クラウド事業者、スタッフ個人のデバイス）には、その当事者の同意も必要です。
2. **専用の最小権限アカウントを使います。** プラットフォームごとに読み取り専用のスキャン用
   アカウントを用意し、個人のアカウントやドメイン管理者のアカウントは使いません。
3. **Windows（WinRM）。** 暗号化された HTTPS（推奨）、Kerberos、Negotiate のいずれかを選びます。
   Axoltek は Basic 認証、暗号化されていない WinRM、CredSSP、TrustedHosts の変更を決して使い
   ません。ホストごとに 3 つの読み取り専用のプローブを実行します：パッチレベル、インストール済み
   ソフトウェア（アンインストール用のレジストリキー、修正プログラムの ID）、セキュリティ設定
   （ウイルス対策、ディスク暗号化、ファイアウォール、リモートデスクトップ、PowerShell のログ記録、
   ローカル管理者）。パスワードは、コマンドラインではなく標準入力でローカルの PowerShell
   プロセスに渡されます。
4. **Linux/Unix（SSH）。** Axoltek はシステムの OpenSSH クライアントを、ちょうど 1 つの鍵で
   使います。選択したエージェントの鍵、または鍵ファイルです。ウィザードはスキャン用の鍵を作成でき、
   サーバー管理者向けに（このコンピューターに制限された）`authorized_keys` の行を示します。
   許可リストにある読み取り専用のコマンドだけが実行されます。
5. **各サーバーの識別情報を承認します。** Linux にサインインする前に、サーバーを確認し、それぞれの
   識別用フィンガープリントを、管理者がサーバー上で確認した値と比べます。信頼済みのサーバーにだけ
   接続します。識別情報が変わったサーバーはただちに停止され、明示的に置き換えない限り再び信頼される
   ことはありません。
6. **管理者権限でのチェックは任意です。** 一部の Linux の設定（実際に有効な SSH の設定、
   ファイアウォールのルール、監査ルール）には sudo が必要です。スコープが sudo を許可し、
   **かつ** その実行で有効にした場合にのみ、一覧にある読み取り専用のコマンドだけが `sudo -n` で
   実行されます。オフのままでも安全です。その場合、それらの設定は「評価されていません」と表示
   されます。

## 結果を読む

- **ホストごと：** 各コンピューターに、どの方法で到達したか（WinRM、SSH、SSH+sudo）と結果が
  表示されます：`ok`、`auth_failed`、`hostkey_mismatch`、`timeout`、`error`、`not_attempted`。
  わかりやすい「対処方法」のヒントも付きます。
- **データの行き先：** `vulnerability-content-and-correlation` はソフトウェアの一覧をベンダーの
  データと照合し、`patch-and-eol-review` はパッチレベルとサポート終了の情報を使い、ハードニングの
  ルールは収集した設定を評価します。コレクター自身が指摘事項を書くことはありません。
- **わからない事実は合格ではありません。** 読み取れなかった設定は「評価されていません」であり、
  決して「準拠」ではありません。サインインに失敗したホストも含め、カバレッジを正直に報告して
  ください。

## 指摘事項を記録する

指摘事項は照合処理から `risk-scoring` のスキーマで作られます：`f-vuln-cred-*`（不足している
修正）、`f-eol-*`（サポート終了）、`f-patch-remote-*`（Windows のパッチの古さと保留中の更新）、
`f-harden-*`（不合格のハードニングルールごとに 1 件）。それぞれ `confidence: confirmed
(credentialed)` または `likely (credentialed version)` が付きます。フレームワークの参照には、
CIS Control 4「Secure Configuration」と Control 7「Continuous Vulnerability Management」、
Essential Eight のパッチ適用、NZISM、レポート用に選んだフレームワークが含まれます。スコアは
`risk-scoring` で付け、順序は `engagement-orchestrator` で決めます。

## ガードレール

- Tier 2 のみです。Tier、認可レコード、スコープへの所属、テスト期間、保持期間、除外、STOP
  フラグ、（SSH の場合）信頼済みのサーバーの識別情報は、各ホストと各コマンドの前に改めて確認されます。
  どれかに失敗すれば、接続する前に停止します。
- 常に読み取り専用です。どの対象にも、インストール、サービスの変更、再起動、書き込みは行いません。
- シークレットは記録に残しません。記録された出力にシークレットが含まれていた場合、その証拠
  ファイルは `[redacted: secret detected]` に置き換えられます。
- スコープ外のシステムや決して触れてはいけないシステムには触れません。実行は `activity-log.md` に
  記録します。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では
`./easy-gui.sh`）。

1. **02 · 実行 Tier & ガバナンス**（ラベルキー `gui.card_tier`、help id `tier`）で Tier 2 を
   選びます。
2. **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`、help id `cred.wizard`）を
   開き、5 つの手順に従います。
   - **手順 1/5：許可**（`wiz.cw_s1_title`、help id `cred.permission`）：許可された
     コンピューターの種類にチェックを入れ、**書面による許可（認可記録）**
     （`wiz.cw_auth_legend`、help id `cred.authrecord`）を入力し、**許可の記録を保存**
     （`wiz.cw_auth_save`）を押します。
   - **手順 2/5：サインイン情報**（`wiz.cw_s2_title`）：**Windows コンピューター**
     （`wiz.cw_2a_title`、help id `cred.windows_depth`。ドメインの help id は `cloud.domain`）と
     **Linux / Unix サーバー**（`wiz.cw_2b_title`、help id `cred.linux`）。まず **1 台でテスト**（`wiz.cw_test_btn`）を使ってください。安全のため、テストの後に Windows の
     パスワード欄は空になります。
   - **手順 3/5：サーバーの識別情報を確認**（`wiz.cw_s3_title`、help id
     `cred.hostkeys`）：**サーバーを確認**（`wiz.cw_ks_btn`）でフィンガープリントを比べ、
     **信頼するサーバーを保存**（`wiz.cw_pins_save`）を押します。
   - **手順 4/5：管理者チェック（任意）**（`wiz.cw_s4_title`、
     help id `cred.sudo`）。
   - **手順 5/5：確認と実行**（`wiz.cw_s5_title`、help id `cred.review`）：脆弱性データ
     （help id `vulndata`）を確認し、**セキュリティ評価を実行**（`gui.btn_run`、help id
     `run.controls`）を押します。
3. **認証付きチェックの結果**（`wiz.cw_res_title`、help id `cred.results`）を確認します。

**CLI。** GUI での操作をおすすめします。コマンドラインでの実行は `./tools/easy-run.ps1 -Tier 2`
です。コレクターが起動するのは、実際に実行される Tier 2 または 3 の実行で、かつ
`docs/CONFIGURATION.md` に記載された 1 回限りのサインイン用の変数が設定されている場合だけです。
これらの変数はユーザーが自分の端末で設定します。ユーザーの代わりに設定したり、読み取ったり、
表示したりしないでください。Linux には `AXOLTEK_SSH_USER` に加えて、`AXOLTEK_SSH_KEY`（鍵
ファイルのパス）、または `AXOLTEK_SSH_AGENT=1` と `AXOLTEK_SSH_AGENT_PUB` が必要です。Linux 用の
パスワード変数は存在しません。個別の手順は `tools` フォルダーから実行します。

| タスク | コマンド |
|---|---|
| Linux の収集のみ | `python -m axoltek.patch.linux_ssh ../engagement --tier 2` |
| Windows の収集のみ（サインインは GUI の実行経路で設定） | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| 収集した設定にハードニングのルールを適用する（オフライン） | `python -m axoltek.patch.hardening_rules ../engagement` |
| ハードニングのルールファイルだけを確認する | `python -m axoltek.patch.hardening_rules --validate-only` |

**出力の保存先（エンゲージメントフォルダー）。**

- `assets/software-inventory.json` と `assets/host-config.json`（WinRM と SSH の結果を IP
  アドレスで統合）、`assets/remote-patch-results.json`（Windows）。
- `credentialed/ssh-host-keys.json`（信頼済みのサーバーの識別情報）と、そのスナップショットの
  `evidence/credentialed/pins/`。
- `evidence/credentialed/<run_id>/commands.jsonl`：ホストごとに実行したすべてのコマンド。
- `evidence/check-results.jsonl`：合格したチェックの肯定的な証拠。
- `scope.json`：認可レコードと、許可されたプラットフォーム。

**Tier。** サインインを伴うものはすべて Tier 2 です。オフラインのハードニング評価は Tier 1 です。

**確認方法。** **認証付きチェックの結果** で、スコープ内のすべてのホストが `ok` または理由を表示して
いることを確認します。`evidence/credentialed/<run_id>/commands.jsonl` を開き、一覧にある読み取り
専用のコマンドだけが実行されたことを確認します。エンゲージメント内のどのファイルにもパスワードが
含まれていないことを確認してください。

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
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
| `wiz.cw_s1_title` | Step 1 of 5: Permission | 手順 1/5：許可 |
| `help.cred.permission.title` | Permission | 許可 |
| `wiz.cw_auth_legend` | Written permission (authorization record) | 書面による許可（認可記録） |
| `help.cred.authrecord.title` | Written permission record | 書面による許可の記録 |
| `wiz.cw_auth_save` | Save the permission record | 許可の記録を保存 |
| `wiz.cw_s2_title` | Step 2 of 5: Sign-in details | 手順 2/5：サインイン情報 |
| `wiz.cw_2a_title` | Windows computers | Windows コンピューター |
| `help.cred.windows_depth.title` | Windows sign-in | Windows へのサインイン |
| `help.cloud.domain.title` | Windows domain login | Windows ドメインへのログイン |
| `wiz.cw_2b_title` | Linux / Unix servers | Linux / Unix サーバー |
| `help.cred.linux.title` | Linux sign-in | Linux へのサインイン |
| `wiz.cw_test_btn` | Test on one computer | 1 台でテスト |
| `wiz.cw_s3_title` | Step 3 of 5: Confirm your servers' identity | 手順 3/5：サーバーの識別情報を確認 |
| `help.cred.hostkeys.title` | Server identity | サーバーの識別情報 |
| `wiz.cw_ks_btn` | Check servers | サーバーを確認 |
| `wiz.cw_pins_save` | Save trusted servers | 信頼するサーバーを保存 |
| `wiz.cw_s4_title` | Step 4 of 5: Administrator checks (optional) | 手順 4/5：管理者チェック（任意） |
| `help.cred.sudo.title` | Administrator checks (sudo) | 管理者チェック（sudo） |
| `wiz.cw_s5_title` | Step 5 of 5: Review & run | 手順 5/5：確認と実行 |
| `help.cred.review.title` | Review before you run | 実行前の確認 |
| `help.vulndata.title` | Vulnerability data | 脆弱性データ |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.cw_res_title` | Credentialed results | 認証付きチェックの結果 |
| `help.cred.results.title` | Credentialed results | 認証付きチェックの結果 |
<!-- labels:end -->
