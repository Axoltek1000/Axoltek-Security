<!-- translation: lang=ja source=plugins/network-assessment/skills/remote-patch-and-rollout-rings/SKILL.md source-sha256=769266c94f31 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# リモートパッチ適用と展開リング

何が足りないかを知るのは仕事の半分です。残りの半分は、業務を止めずにパッチを適用することです。
まず小さなグループに適用し、待って、確認し、それから範囲を広げます。合意したメンテナンス時間内で、
元に戻す方法も用意します。このスキルはその計画を作ります。計画を実行することはありません。

**前提条件：** スコープの確認が完了し、パッチの指摘事項（`patch-and-eol-review`、
`vulnerability-scanning`、`credentialed-host-collection` から）があり、`safety-ruleset` のもとで
作業していること。計画は Tier 1 です。システムへの変更はすべて Tier 2（自動では決して触れない資産は
Tier 3）で、人による承認の手順を通ります。

## 測定する

1. **このコンピューター：** ローカルの OS のパッチレベル、最後の更新からの日数、適用待ちの更新。
2. **ほかの Windows ホスト：** 認証付きの WinRM 収集で、ビルド、最後の修正プログラム、適用待ちの
   Windows Update を読み取ります（Windows Update は *検索* するだけで、インストールはしません）。
   Tier 2 です。`credentialed-host-collection` を参照してください。Linux ホストも同じように SSH で
   パッケージのバージョンを報告します。

## KEV の優先レーンで優先順位を付ける

- スコープ内の資産にある、悪用が確認された（CISA KEV）CVE は、SLA の期限付きの緊急項目になります：
  ランサムウェアでの使用が知られているものは 24 時間、インターネットに公開されているものは 48 時間、
  内部のものは 7 日間（最も短いものが適用され、所有者が変更できます）。期限は項目が最初に検出された
  時点から始まり、再実行しても維持されます。
- 公開された概念実証（PoC）だけで優先度が上がることはありません。
- 自動では決して触れない資産（ドメインコントローラー、バックアップサーバー、ハイパーバイザー、OT）は、
  すべての項目で明示されます。

## 展開を計画する

- **リング。** 既定のリングは `pilot`（24 時間の様子見、失敗は許容しない）、`broad`（48 時間の
  様子見、成功率 95%）、`prod` です。資産は、明示的な選択、タグ、資産の種類のいずれかでリングに
  入り、どれにも当てはまらなければ最後のリングに入ります。
- **メンテナンス時間。** 各リングには時間帯があります（既定は毎日 02:00 UTC から 3 時間）。
  タイムゾーンがない、または不明な場合は、時間帯が閉じているものとして扱います。
- **項目ごとの判定。**
  - `auto_eligible`：次の **すべて** を満たす場合のみ。KEV または重大であること、資産の種類が
    オペレーターの許可リストにあること（既定では空なので、誰かが低リスクの種類を指定するまで何も
    自動の対象になりません）、時間帯が開いていること、資産が自動では決して触れない資産でないこと。
    その場合でも、署名されたポリシーの承認のもとで Tier 2 のランナーを通してのみ実行され、AI の
    判断で実行されることはありません。
  - `approval_required`：それ以外のすべて。名前の分かる担当者が Tier 2 で承認します。自動では決して
    触れない資産は、変更チケットと 2 人目の承認を伴う Tier 3 です。
  - `blocked`：選んだカタログのコマンドを安全に使えない場合（カタログが署名されていない、または
    改変されている、パラメーターが無効、ロールバックの手順を準備できない）。理由が一覧表示されます。
    カタログのコマンドがない項目には、代わりにベンダーの勧告に基づく文書の手引きが作成されます。
- **すべての手順はあらかじめ書かれています。** スナップショットまたは復元ポイント、事前チェック、
  ドライラン、コマンド、事後チェック、ロールバックは、署名された対処カタログから取得します。
  事後チェックに失敗したらロールバックします。リングは、様子見の時間と成功率を満たした後にのみ
  次の段階に進みます。

## 指摘事項を記録して引き継ぐ

パッチの不足は `risk-scoring` 形式の指摘事項として残します。展開計画は、所有者の変更管理プロセスで
使う付録です。項目ごとにリング、時間帯、承認者を記載し、何もインストールしていないことをはっきり
書いてください。承認された変更は `remediation-plans-and-change-tickets` に引き継ぎ、Essential Eight の
「Patch Applications」と「Patch Operating Systems」、CIS Control 7 に対応付けます。

## 安全上の注意

- 計画によってシステムが変更されることはありません。インストール、再起動、ロールバックは、
  正確なコマンドに結び付いた名前付きの承認を伴う Tier 2 です。自動では決して触れない資産には
  Tier 3 が必要です。
- 承認には有効期限があり（24 時間、Tier 3 では 4 時間）、承認後にコマンドやカタログが変わると
  無効になります。
- 署名されていない、または改変されたカタログでも文書の手引きは作成されますが、実行の経路はすべて
  拒否されます。

## Axoltek で実行する

**GUI での手順。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

- **更新プログラムの状態**（ラベルキー `gui.patch_title`、help id `patch`）：このコンピューターに
  ついては **今すぐ更新状態を確認**（`gui.patch_check`）を使います。
- ほかのホストについては **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`、help id
  `cred.wizard`）を使います（Tier 2）。
- **04 · 成果物 & エグゼクティブハブ**（`gui.card_deliverables`、help id `deliverables`）：
  **対処プラン（Tier 1 & 2）**（`gui.deliv_remediation`）に修正の手順が表示されます。
- リング計画用の **GUI のボタンはまだありません**。GUI サーバーには読み取り専用のエンドポイントが
  ありますが、使っているカードはありません。下の CLI を使ってください。

**CLI。** リポジトリのルートから実行します。`python -m` のモジュールは `tools` フォルダーから
実行します。

| 作業 | コマンド |
|---|---|
| このコンピューターのパッチの状態 | `python -m axoltek.patch.os_patch --engagement ../engagement` |
| WinRM での Windows ホスト（Tier 2、サインインは GUI の実行手順から） | `python -m axoltek.patch.remote_patch ../engagement --tier 2` |
| CISA KEV とその他の脅威インテリジェンスを更新 | `./tools/Update-Utilities.ps1 -UpdateThreatIntel` |
| SLA の期限付きの KEV 緊急項目（オフライン） | `python -m axoltek.intel.kev_fastlane ../engagement`（新しく追加された KEV の項目だけなら `--delta-only` を追加） |
| リング計画のプレビュー（JSON を表示し、計画ファイルは書かない） | `python -c "import json; from axoltek.patch.rings import plan_from_engagement; from axoltek.remediation.catalogue import load_catalogue; e='../engagement'; print(json.dumps(plan_from_engagement(e, catalogue=load_catalogue(engagement_dir=e), write=False), indent=2))"` |
| 署名された対処コマンドの一覧 | `python -m axoltek.remediation list` |
| カタログの署名を確認 | `python -m axoltek.remediation verify --engagement ../engagement` |

リング、時間帯、自動パッチの許可リストを変更するには、エンゲージメントフォルダーに
`patch/rings.json` を書きます。例：
`{"windows": [{"name": "default", "timezone": "Pacific/Auckland", "days": ["sat"], "start": "22:00", "duration_minutes": 240}], "auto_patch": {"allowed_asset_classes": []}}`。
ファイルの形式が正しくない場合は安全な既定値に戻り、計画にそのことが記載されます。

**出力の保存先（エンゲージメントフォルダー）。**

- `assets/patch-posture.json`、`assets/remote-patch-results.json`、`findings/F-PATCH-*.md`、
  `findings/f-patch-remote-*.md`。
- `intel/kev-emergency.json`（緊急項目と SLA の期限）と `intel/kev-version-checks.json`。
- `patch/rings.json`（あなたの設定）、`patch/remediation-map.json`（任意：どのカタログのコマンドが
  どの CVE を修正するかを人が選んだもの）、`patch/rollout-plan.json`（計画を保存した場合のみ）、
  `patch/rings-audit.jsonl`（ハッシュチェーンのログ）。注意：プレビューでも、このログに
  `plan_generated` の行が 1 行追加されます。
- `approvals.json`：Tier 2 と Tier 3 の承認。

**Tier。** このコンピューターの測定、KEV のレーン、計画は Tier 1 です。認証付きの収集は Tier 2 です。
パッチ、再起動、ロールバックの実行は、名前付きの承認を伴う Tier 2、自動では決して触れない資産は
Tier 3 です。パスワードをチャットに入力するようユーザーに求めてはいけません。

**確認方法。** 計画は `REVIEW-BEFORE-RUN` のバナーと概要（`auto_eligible`、`approval_required`、
`blocked`、`never_auto_touch`）から始まります。自動では決して触れない資産がすべて
`required_tier: 3` になっていること、誰かが変更を承認する前に `catalogue_signed` が true であること、
`patch/rings-audit.jsonl` に各計画が記録されていることを確認してください。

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
| `gui.card_deliverables` | 04 · Deliverables & Executive Hub | 04 · 成果物 & エグゼクティブハブ |
| `help.deliverables.title` | 04 · Deliverables (reports) | 04 · 成果物（レポート） |
| `gui.deliv_remediation` | Remediation Plan (Tier 1 & 2) | 対処プラン（Tier 1 & 2） |
<!-- labels:end -->
