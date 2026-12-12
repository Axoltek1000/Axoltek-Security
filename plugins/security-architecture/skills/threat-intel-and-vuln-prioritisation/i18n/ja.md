<!-- translation: lang=ja source=plugins/security-architecture/skills/threat-intel-and-vuln-prioritisation/SKILL.md source-sha256=02a7d90eaa27 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 脅威インテリジェンスと脆弱性の優先順位付け（`threat-intel-and-vuln-prioritisation`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

CVSS の基本スコアは、欠陥が理論上どれだけ深刻になりうるかを示しますが、誰かがそれを悪用しているか
どうかは何も示しません。このスキルは、環境の指摘事項に脅威インテリジェンス（既知の悪用の状況と悪用の
確率）を加えます。これにより組織は、攻撃者が誰も触れていない高い CVSS の数字を追いかけるのではなく、
重要なものから先にパッチを当てられます。

**前提条件：** スコープの確認が完了し、`vulnerability-scanning` と `patch-and-eol-review` の指摘事項が
`engagement/findings/` にあること。これは `safety-ruleset` の下での、収集済みデータの読み取り専用の
分析（Tier 1）です。

## 指摘事項に情報を加える

1. **まず CISA KEV。** Known Exploited Vulnerabilities カタログにあるものは、実際に悪用されています。
   CVSS に関係なく、最優先でパッチを当てるものとして扱います。
2. **EPSS を加えます。** FIRST の Exploit Prediction Scoring System は、CVE が近いうちに悪用される確率を
   示します。KEV に（まだ）載っていない多数の項目の順位付けに使います。
3. **NVD の推測より先にベンダーの修正データ。** ホストを認証付きで読み取った場合は、ベンダー自身の修正
   データを使います。Windows には Microsoft Security Response Center（MSRC）、Linux のパッケージには
   OSV.dev のディストリビューションのアドバイザリー（Linux のパッケージに NVD は決して使いません。
   ディストリビューションは修正をバックポートするため、NVD のバージョン範囲では誤検知が出ます）、もう
   修正が提供されない製品には endoflife.date を使います。
4. **任意のインテリジェンス共有。** 組織が共有コミュニティに参加している場合、MISP で IOC とコミュニティの
   インテリジェンスを取り込み、相関付けできます。ここでのツールはチームが実行する例です。

## 各指摘事項の確かさを考慮する

悪用の状況だけでなく、証拠の強さでも優先順位を付けます。Axoltek は CVE の指摘事項ごとに確信度の
ラベルを付けます。

- **確認済み（認証付き）**：インストールされているバージョンをホスト上で読み取り、ベンダーの
  データで脆弱と判断されたもの。これを最初に対処します。
- **可能性が高い（認証付きで取得したバージョン）**：バージョンはホスト上で読み取りましたが、一致の正確さが劣るもの
  （例：ユーザーごとのインストールや、ゆるい製品の対応付け）。
- **potential (version-based)**：ネットワークのバナーだけから推測したもの。決して確認済みと呼ばないで
  ください。後の認証付きの読み取りで、確認される（1 つの指摘事項に統合）、否定される（削除されず、
  レポートの否定された項目の付録に掲載）、または未解決のまま残る、のいずれかになります。

KEV に載っている CVE が「potential」にすぎない場合でも、*確認* は急ぎます。ただし、取るべき行動は
「ホスト上で確認する」であり、「このホストは侵害されている」ではありません。

## SSVC 型の考え方で判断する

1 つの数字ではなく、3 つの軸を組み合わせて判断します。

- **悪用** — 活発（KEV）／EPSS が高い／確認されていない。
- **露出** — インターネットに面している／分離されている／内部のみ。
- **ビジネスへの影響** — 影響を受けるシステムとデータの重要度。

組み合わせを **今すぐ対処／予定を立てる／先送り** に対応付けます。露出した重要システム上の既知の悪用が
ある欠陥は、CVSS が中程度でも今すぐ対処です。EPSS がほぼゼロの、隔離された価値の低いホスト上の CVSS の
高い問題は、予定を立てるか先送りにできます。

## 指摘事項を記録する

追加した情報を `risk-scoring` のスキーマで `engagement/findings/` に書き戻します。影響を受ける各指摘
事項に KEV の状況、EPSS のパーセンタイル、SSVC 型の判断とその理由を加え、重大度を適宜調整します。
フレームワーク参照：CISA KEV、FIRST EPSS、SSVC、NIST CSF の Identify、CIS Control 7「Continuous
Vulnerability Management」。このスキルは `risk-scoring` を明確に補完し、それに情報を渡します。重大度と
順序を変えるもので、別の指摘事項のセットを作るものではありません。`engagement-orchestrator` で順序を
決めます。

## ガードレール

- これは既存の指摘事項の分析だけです（Tier 1）。悪用可能性を確かめるためにスキャン、探査、悪用を行う
  ことはありません。
- 脅威インテリジェンスはすぐに古くなります。KEV/EPSS のスナップショットの日付を記録し、古い情報が最新と
  誤解されないようにします。7 日より古いインテリジェンスを最新と説明してはいけません。
- 公開された概念実証（PoC）があるというだけで、優先度を上げたり期限を短くしたりすることは決してありません。
  判断は KEV、EPSS、露出、影響に基づいて行います。
- どのシステムが悪用されている欠陥を抱えているかは機密として扱い、`safety-ruleset` に従って扱い、分析の
  実行を `activity-log.md` に記録します。

## Axoltek で実行する

この大部分は自動で行われます。レポートを作成するたびに、オフラインのインテリジェンスキャッシュ
（`data/intel-cache/`）から、各 CVE の指摘事項に CISA KEV の状況、EPSS のスコア、SSVC 型の判断が加え
られます。あなたの役割は、データを新しく保ち、結果を正直に読むことです。

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **AI 攻撃者への防御** カード（`aad.title`、help id `aad`）の **INTEL** ピルを確認します。FRESH は
   24 時間未満、STALE は 7 日まで、NOT CURRENT はそれより古いことを示します。FRESH でない場合は、
   順位付けを頼りにする前に更新してください。
2. 認証付きチェックのウィザードのステップ 5 に **このコンピューター上の脆弱性データ**
   （`wiz.cw_vuln_title`、help id `vulndata`）が表示されます。**最新の脆弱性データをダウンロード**
   （`wiz.cw_vuln_download`）で公開の MSRC、OSV、endoflife.date のデータを取得します。ダウンロード
   されるのは公開データだけで、ネットワークに関する情報は何も送信されません。
3. ダウンロードの後、**認証付きチェックの結果**（help id `cred.results`）の下にある **最新の脆弱性データ
   で再チェック**（`wiz.cw_rematch_btn`）を押します。新たにサインインせずに、オフラインで再照合します。
4. **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）から
   レポートを開きます。指摘事項には KEV、EPSS、SSVC の判断、確信度のバッジが表示されます。

KEV ファストレーンと政府のアドバイザリーのフィードには、GUI のボタンはまだありません。下の CLI を使って
ください。

**CLI。** リポジトリのルートから実行します。`python -m axoltek...` のコマンドの前に、PowerShell では
`$env:PYTHONPATH='tools'`、bash では `PYTHONPATH=tools` を設定してください。

| タスク | コマンド |
|---|---|
| KEV、Tor の出口リスト、abuse.ch Feodo を更新する | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| EPSS と NVD 製品インデックスを更新する | `./tools/Update-Utilities.ps1 -UpdateCveFeed` |
| MSRC、OSV、endoflife.date を更新する | `./tools/Update-Utilities.ps1 -UpdateVulnContent` または `python -m axoltek.intel.vuln_content_sync` |
| 脆弱性データの鮮度を表示する（ネットワークなし） | `python -m axoltek.intel.vuln_content_sync --status` |
| エンゲージメントをオフラインで再照合する | `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| 期限付きの KEV 緊急リスト（オフライン） | `python -m axoltek.intel.kev_fastlane <eng>`。前回の KEV スナップショット以降に追加された CVE だけなら `--delta-only` を付けます |
| 政府のアドバイザリーを取得し、インベントリと照合する | `python -m axoltek.intel.advisories --update`、その後 `python -m axoltek.intel.advisories --engagement <eng>` |
| 新しい情報でレポートを作り直す | `python -m axoltek.report.cli render <eng>` |

ダウンロードは明示的に行うもので、インターネット接続が必要です。照合とレポートの作成はオフラインです。

**出力の保存先。** フィードのキャッシュ：`data/intel-cache/`（実行時のみで、同梱されることはありません。
鮮度は `data/intel-cache/manifest.json`）。エンゲージメントごと：`<eng>/assets/host-vuln-status.json`
（ホストごと、CVE ごとの状態）、`<eng>/findings/f-vuln-cred-*.md`（認証付き）、
`<eng>/findings/f-vuln-*.md`（潜在的、バナーに基づく）、`<eng>/findings/f-eol-*.md`（サポート終了）、
`<eng>/intel/kev-emergency.json` と `<eng>/intel/kev-version-checks.json`（ファストレーン）、
`<eng>/intel/advisory-matches.json`（アドバイザリー）。情報を加えた結果は `<eng>/report/` にあります。

**Tier。** Tier 1 です。公開フィードのダウンロードはどの対象にも接触せず、照合はすべてローカルです。

**確認方法。** `vuln_content_sync --status` と INTEL ピルで各フィードの古さがわかります。ファストレーンは
`KEV emergency items: N` と表示し、各項目には時間単位の期限があります（既定では、ランサムウェアに関連する
KEV は 24 時間、インターネットに面したものは 48 時間、内部は 7 日）。レポートでは、KEV に載っている
指摘事項に KEV のマークが付いていること、「potential」の指摘事項が確認済みと説明されていないことを確認
します。フィードがない場合は、関連するチェックは未評価であると伝えてください。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `aad.title` | AI-Adversary Defence | AI 攻撃者への防御 |
| `help.aad.title` | AI-Adversary Defence | AI 攻撃者への防御 |
| `wiz.cw_vuln_title` | Vulnerability data on this computer | このコンピューター上の脆弱性データ |
| `help.vulndata.title` | Vulnerability data | 脆弱性データ |
| `wiz.cw_vuln_download` | Download the latest vulnerability data | 最新の脆弱性データをダウンロード |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 最新の脆弱性データで再チェック |
| `help.cred.results.title` | Credentialed results | 認証付きチェックの結果 |
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
<!-- labels:end -->
