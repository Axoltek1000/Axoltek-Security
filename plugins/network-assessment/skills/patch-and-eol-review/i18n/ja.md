<!-- translation: lang=ja source=plugins/network-assessment/skills/patch-and-eol-review/SKILL.md source-sha256=ee3b94141c51 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# パッチとサポート終了（EOL）のレビュー

更新されていないシステムやサポートが終了したシステムは、どの環境でも最も確実に悪用される弱点です。
巧妙だからではなく、どこにでもあり、簡単に見つかるからです。このスキルは、生のバージョン情報を、
何が遅れているか、何がもう修正できないか、何から対処すべきかが分かる明確な全体像に変えます。

**前提条件：** スコープの確認が完了し、対象が `engagement/scope.md` に記載され、認証付きスキャンの
結果と `asset-discovery` のインベントリがそろっており、`safety-ruleset` のもとで作業していること
（このレビューは Tier 1 の読み取り専用の分析です）。

## パッチの状態の全体像を作る

1. **認証付きのデータから始めます。** `vulnerability-scanning` の認証付きスキャンと
   `asset-discovery` のインベントリは、実際にインストールされているバージョンとパッチレベルを
   示します。リモートからの推測よりはるかに信頼できます。
2. **最新とインストール済みを比較します。** OS と主要なアプリケーションごとに、インストールされて
   いるバージョン/パッチレベルを、現在サポートされている基準と比較します。根本原因ごとにまとめて
   ください。「60 台のホストで今月の累積更新プログラムが未適用」は、影響台数を付けた 1 つの指摘事項
   です。

## サポート終了とサポート対象外を特定する

- **OS、ソフトウェア、ファームウェア、アプライアンス。** ベンダーのサポート終了（end-of-life /
  end-of-support）を過ぎたものを指摘します。セキュリティ更新が提供されないため、今後の脆弱性を
  ふさぐパッチは出ません。見落としがちなネットワーク機器、ハイパーバイザー、組み込み/OT の
  アプライアンスも含めてください。
- **EOL と単なる更新の遅れを区別します。** 遅れていてもサポート中のシステムは更新できます。EOL の
  システムには、置き換え、隔離、または文書化されたリスク受容が必要です。対処方法が違うため、
  指摘事項にはどちらなのかを明記してください。

## 遅延を測定し、優先順位を付ける

- **パッチの遅延と SLA の比較。** パッチ適用までの時間を、組織の SLA と Essential Eight の期限と
  比較します。全体的な遅延は、個々の未適用パッチとは別の、プロセスに関する指摘事項です。
- **露出と KEV で優先順位を付けます。** CVSS だけでなく、実際の露出（インターネットに公開か、
  分離されているか）と、未適用のパッチが CISA KEV / 実際に悪用されている CVE に対応するかどうかで
  順位を付けます。露出した EOL の機器にある悪用済みの欠陥が、リストの最上位です。

## 確認済みと潜在的、そしてデータの新しさ

- **各結果の確からしさを示します。** ネットワークのバナーから読んだバージョンは `potential`
  （潜在的）です。バナーに表示されないバックポートで、サービスが修正済みの可能性があります。ホストに
  サインインして読んだバージョンは `likely (credentialed version)` または `confirmed (credentialed)`
  です。そのとおりに報告し、潜在的な一致を、未適用パッチとして確認済みであるかのように示しては
  いけません。
- **認証付きの結果は以前の推測を置き換えます。** 認証付きチェックで同じホストに同じ CVE が
  見つかると、潜在的な指摘事項はそれに統合されます。ベンダーのデータで修正がインストール済みと
  分かると、潜在的な指摘事項は削除され、「認証付きチェックで問題なしと確認」に一覧表示されます。サインインできなかったホストは潜在的な指摘事項がそのまま残り、理由を
  説明する注記が付きます。
- **EOL には認証付きのバージョンが必要です。** Axoltek は、サインインできたホストについてのみ
  （endoflife.date のデータから）サポート終了の指摘事項を作成します。認証なしのホストが EOL と
  判定されることはありません。
- **まずデータの新しさを確認します。** パッチと EOL の判定は、ダウンロードした脆弱性データ（Windows
  は MSRC、Linux ディストリビューションは OSV、endoflife.date）の新しさまでしか正確になりません。
  データがない、または古い場合は、環境が最新であると主張せず、そのことをレポートに書いてください。

## 指摘事項を記録する

それぞれを `risk-scoring` のスキーマで `engagement/findings/` に書きます：内容、場所（影響台数は
マスクする）、証拠（スキャンの参照、バージョン、EOL の日付）、ビジネスへの影響、対処（具体的な
更新、アップグレードの経路、置き換え、または隔離）、フレームワークの参照（Essential Eight の
「Patch Operating Systems」と「Patch Applications」の成熟度、CIS Control 7「Continuous
Vulnerability Management」、NZISM のパッチ適用、NIST CSF の Identify と Protect に対応）。入力は
`asset-discovery` と `vulnerability-scanning` から取得し、`risk-scoring` でスコアを付け、
`engagement-orchestrator` で順序を決めます。

## 安全上の注意

- このレビューは、すでに収集したデータの読み取り専用の分析（Tier 1）です。パッチの適用、変更、
  再起動は一切行いません。対処は組織の変更管理プロセスで行います。
- 認証付きのデータがある場合は、リモートのバージョンバナーだけで EOL を判定しないでください。
  サポート対象外と判断する前に確認します。
- EOL やパッチの不足の詳細（特定の弱いホスト名を含む）は `safety-ruleset` に従って扱い、分析の
  実行を `activity-log.md` に記録してください。

## Axoltek で実行する

**GUI での手順。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **このコンピューター。** **更新プログラムの状態**（ラベルキー `gui.patch_title`、help id
   `patch`）で **今すぐ更新状態を確認**（`gui.patch_check`）を押します。このコンピューター自身の
   パッチレベルと、適用待ちの更新を読み取ります。読み取り専用で、何もインストールしません。
2. **ほかのコンピューター（Tier 2）。** **コンピューターの中を確認（認証付きチェック）**
   （`wiz.cw_title`、help id `cred.wizard`）を使います。`credentialed-host-collection` を参照して
   ください。Windows ホストからはビルド、最後の更新、適用待ちの更新が、Linux ホストからはパッケージの
   バージョンが得られます。
3. **脆弱性データ。** このウィザードの手順 5 にある **このコンピューター上の脆弱性データ**
   （`wiz.cw_vuln_title`、help id `vulndata`）に、MSRC、OSV、endoflife.date のデータがどれだけ古いかが
   表示されます。**最新の脆弱性データをダウンロード**（`wiz.cw_vuln_download`）で更新し、
   **もう一度確認**（`wiz.cw_vuln_refresh`）で状態を読み直します。
   `vulnerability-content-and-correlation` を参照してください。
4. **ホストに接続せずに再チェックします。** **認証付きチェックの結果**（`wiz.cw_res_title`、
   help id `cred.results`）の **最新の脆弱性データで再チェック**（`wiz.cw_rematch_btn`）で、
   オフラインの照合とレポートをやり直します。

**CLI。** リポジトリのルートから実行します。`python -m` のモジュールは `tools` フォルダーから
実行します。

| 作業 | コマンド |
|---|---|
| このコンピューターのパッチの状態 | `python -m axoltek.patch.os_patch --engagement ../engagement`（`--now YYYY-MM-DD` は任意） |
| 脆弱性データのダウンロード（ネットワーク使用、公開フィードのみ） | `./tools/Update-Utilities.ps1 -UpdateVulnContent` |
| データの新しさを表示（ネットワーク不使用） | `python -m axoltek.intel.vuln_content_sync --status` |
| サポート終了のチェック（オフライン） | `python -m axoltek.intel.eol ../engagement`（先に endoflife.date のデータをダウンロードするには `--sync` を追加） |
| オフラインの照合とレポートをすべてやり直す | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -RematchOnly` |

**出力の保存先（エンゲージメントフォルダー）。**

- `assets/patch-posture.json` と `findings/F-PATCH-*.md`：このコンピューター。
- `assets/remote-patch-results.json` と `findings/f-patch-remote-*.md`：WinRM で接続した Windows
  ホスト（チェック id `credentialed-os-patch-age`、`credentialed-pending-updates`）。
- `findings/f-eol-*.md`：ベンダーのサポート終了（チェック id `credentialed-eol`）。
- `assets/host-vuln-status.json` と `findings/f-vuln-cred-*.md`：ホストごとの未適用の修正。
- ダウンロードしたデータ自体は、このコンピューターの `data/intel-cache/` に、エンゲージメントの外に
  保存され、配布されることはありません。

**Tier。** このコンピューターの読み取りと、収集したデータの分析は Tier 1 です。ほかのホストへの
サインインは Tier 2 で、書面の認可記録が必要です。パスワードや鍵をチャットに入力するようユーザーに
求めてはいけません。GUI はサインイン情報を 1 回の実行のためだけに受け取ります。

**確認方法。** 各指摘事項には `confidence` の行があります。潜在的な指摘事項が確認済みとして説明
されていないことを確認してください。`python -m axoltek.intel.vuln_content_sync --status` を実行し、
`as_of` の日付をレポートに引用します。レポートの「認証付きチェックで問題なしと確認」の一覧で、消えた
潜在的な指摘事項がすべて説明されます。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.patch_title` | Patch & Update Status | 更新プログラムの状態 |
| `help.patch.title` | Patch & Update Status | 更新プログラムの状態 |
| `gui.patch_check` | Check my patch status now | 今すぐ更新状態を確認 |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | このコンピューター上の脆弱性データ |
| `help.vulndata.title` | Vulnerability data | 脆弱性データ |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | 最新の脆弱性データをダウンロード |
| `wiz.cw_vuln_refresh` | Check again | もう一度確認 |
| `wiz.cw_res_title` | Credentialed results | 認証付きチェックの結果 |
| `help.cred.results.title` | Credentialed results | 認証付きチェックの結果 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 最新の脆弱性データで再チェック |
<!-- labels:end -->
