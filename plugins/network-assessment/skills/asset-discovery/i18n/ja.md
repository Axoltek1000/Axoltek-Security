<!-- translation: lang=ja source=plugins/network-assessment/skills/asset-discovery/SKILL.md source-sha256=4ef245af7427 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 資産の発見

自分が持っていると知らないものは、評価することも、パッチを当てることも、守ることもできません。
資産の発見は、後続のすべてのスキルが頼りにする事実（すべてのホスト、サービス、公開された
インターフェース）を確定させます。サブネットや忘れられた機器を黙って見落とした資産一覧からは、
自信満々に間違った評価が生まれます。

**前提条件：** スコープの確認が完了し、スコープ内の範囲とクラウドアカウントが
`engagement/scope.md` に記載されていること。`safety-ruleset` のもとで作業していること（パッシブな
棚卸しと安全なレートでの能動的な発見は Tier 1、侵入的なものは Tier 2 です）。

## まずパッシブに：記録の情報源を突き合わせる

1. **まず信頼できる保管元から取得します。** DHCP のリース、社内 DNS のゾーン、Active Directory の
   コンピューターオブジェクト、CMDB から、ホストに一切触れずに「存在するはずのもの」の一覧が
   得られます。
2. **クラウドの資産一覧を加えます。** AWS Config / Resource Explorer、Azure Resource Graph、
   GCP Asset Inventory に加え、SaaS やコンテナレジストリも含めます。クラウドの資産は、
   オンプレミスの CMDB と最もずれやすいものです。
3. **突き合わせて確認し、単一の情報源を信用しないでください。** 情報源にはそれぞれ異なる方向の
   誤りがあります。DHCP は一時的なデバイスを、CMDB は廃止済みのデバイスを示します。情報源の間の
   食い違いそのものが指摘事項です。

## 次に能動的な発見：実際に何があるかを確認する

1. **承認されたレートでのホスト発見。** スコープ内の範囲を、稼働中のホストを探してスイープします
   （ICMP、ARP、TCP/UDP のプローブ）。スコープファイルの最大強度と変更凍結の期間を守ってください。
2. **ポートとサービスのスキャン。** 開いている TCP/UDP ポートと待ち受けているサービスを列挙します。
   ツール（チームが実行、例示）：慎重なサービス/バージョン検出には `nmap`、詳細は少ないが広範囲の
   スイープを抑えたレートで行うには `masscan`。
3. **OS とサービスのバージョンを特定します。** 製品、バージョン、バナーの詳細を取得します。これは
   `vulnerability-scanning` と `patch-and-eol-review` に直接渡されるため、速さよりも正確さが重要
   です。
4. **管理されていないものを探します。** AD/CMDB/クラウドの一覧にない稼働中のホストは、不正な
   機器、シャドー IT、忘れられたデバイスの候補です。フラグを付けてください。実際のリスクは
   こうした場所に潜んでいます。

## 資産一覧を作る

統合した資産一覧を `engagement/assets/` に書き込みます：ホスト、発見したアドレス（スコープの
要件に従ってマスク）、開いているサービスとバージョン、OS の特定結果、どの記録の情報源に現れたか、
管理済み/未管理/不明のフラグ。カバレッジを正直に記録してください。どの範囲に到達でき、どの範囲に
到達できなかったか、その理由も記載します。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます：何が、どこで
（件数はマスク）、証拠（どの情報源が食い違ったか、スキャンの詳細）、業務への影響、対処（管理下に
置く、廃止する、または文書化する）、フレームワークの参照（CIS Control 1「Inventory of Enterprise
Assets」と Control 2「Inventory of Software Assets」、NZISM の資産管理、NIST CSF の Identify に
対応）。バージョンと EOL の詳細は `vulnerability-scanning` と `patch-and-eol-review` に、管理されて
いないネットワークの足がかりは `internal-network-pentest` に渡します。スコープの調整は
`engagement-orchestrator` を通じて行います。

## ガードレール

- 能動的な発見は承認されたレートで行い、壊れやすいホストや回線に負荷がかかっている様子があれば
  すぐに強度を下げてください。壊れやすい / OT のセグメントは、承認を得たうえで（Tier 2）穏やかに
  スキャンします。
- パッシブな収集でも、照会を認められたシステムにだけ触れます。スコープ内のアカウントや範囲の外に
  手を伸ばさないでください。
- 能動的なスイープはすべて、時刻、範囲、レートとともに `activity-log.md` に記録し、どのような影響も
  追跡できるようにしてください。
- カバレッジの不足は不足として報告してください。部分的な資産一覧を完全なものとして示しては
  いけません。

## Axoltek で実行する

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では
`./easy-gui.sh`）。

1. **01 · スコープ & エンゲージメント**（ラベルキー `gui.card_scope`、help id `scope`）：スコープ内の
   範囲を入力し、認可を適用します。Axoltek が自分でスコープを広げることはありません。スコープ外で
   見つかった稼働中のホストは **保留中のスコープ提案**（`gui.proposals_title`、help id
   `scope.proposals`）に表示され、人が承認するまでスキャンされません。
2. **スキャン速度プロファイル**（`gui.lbl_scan_profile`、help id `ai.profile`）を選びます：Quick、
   Standard（既定）、Deep。Deep では、サービスとバージョンの最も詳しい情報が得られます。
3. **セキュリティ評価を実行**（`gui.btn_run`、help id `run.controls`）を押します。同じ行にある
   緊急停止で、すべてのスキャンを止められます。
4. **より詳しい資産一覧（任意、Tier 2）。** **コンピューターの中を確認（認証付きチェック）**
   カード（`wiz.cw_title`、help id `cred.wizard`）は、所有者が書面で承認した Windows と Linux の
   ホストにサインインし、インストール済みのソフトウェアとセキュリティ設定を読み取ります。環境に
   必要な場合にだけ役立つものとして表示され、ドメインのない家庭のネットワークでは簡単な注記が
   表示されます。`credentialed-host-collection` を参照してください。

**CLI。** リポジトリのルートから実行します。`python -m` のモジュールは `tools` フォルダーから
実行します。

| タスク | コマンド |
|---|---|
| ガイド付きの Tier 1 実行（発見、サービススキャン、指摘事項、レポート） | `./tools/easy-run.ps1 -Tier 1 -ScanProfile Standard` |
| スキャンせずにプレビューする | `./tools/easy-run.ps1 -Tier 1 -PlanOnly` |
| ランナーを直接使う | `./tools/runner/run-engagement.ps1 -ScopePath engagement/scope.json -EngagementDir engagement -Execute` |
| ガード付きのコマンドを 1 つ実行する | `./tools/runner/Invoke-SafeScan.ps1 -Tool nmap -Target <ip> -ToolArgs @('-sV','-T3') -ScopePath engagement/scope.json -EngagementDir engagement` |
| スコープ提案を決定する | `./tools/Resolve-ScopeProposal.ps1` |
| 環境を分類する（オフライン） | `python -m axoltek.discovery.environment_profile ../engagement` |
| ルーター、プリンター、カメラ、NAS を特定する（オフライン） | `python -m axoltek.patch.device_fingerprint ../engagement`（任意で `--oui <file>`） |

**出力の保存先（エンゲージメントフォルダー）。**

- `assets/inventory.json`：後続のすべての手順が読む、正規化されたホストとサービスの一覧。
- `assets/environment-profile.json`：家庭、ドメイン、クラウド、ハイブリッドのいずれか、とその理由。
- `assets/software-inventory.json` と `assets/host-config.json`：認証付きの実行後のみ。WinRM と SSH
  からの項目は IP アドレスで統合されます。
- `evidence/`：スキャナーの生の出力（例：nmap の XML）と `evidence/evidence-manifest.jsonl`。
- `scope-proposals.json`、`activity-log.md`、ネットワーク機器についての `findings/F-DEV-*.md`。

**Tier。** パッシブな棚卸しと安全なレートでの発見は Tier 1 です。ホストへのサインイン（認証付き
収集）は Tier 2 で、`scope.json` に書面による認可レコードが必要です。ユーザーにパスワード、鍵、
パスフレーズをチャットへ入力するよう求めないでください。GUI のウィザードはサインイン情報を
1 回の実行のためだけに受け取り、保存することはありません。

**確認方法。** `assets/inventory.json` を開き、ホストの数を記録の情報源と比べます。
`activity-log.md` で各スイープ（時刻、範囲、レート）を確認します。レポートにはカバレッジの不足が
記載されます。到達できなかった範囲は、問題なしではなく不足として表示されなければなりません。

---

**言語。** ユーザーの言語で回答してください。コマンド、フラグ、ファイル名、スキル名は英語の
ままにします。英語の `SKILL.md` が正式な内容です。

## GUI ラベル

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_scope` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `help.scope.title` | 01 · Scope & Engagement | 01 · スコープ & エンゲージメント |
| `gui.proposals_title` | PENDING SCOPE PROPOSALS | 保留中のスコープ提案 |
| `help.scope.proposals.title` | Pending Scope Proposals | 保留中のスコープ提案 |
| `gui.lbl_scan_profile` | Scan Speed Profile | スキャン速度プロファイル |
| `help.ai.profile.title` | Scan Speed Profile | スキャン速度プロファイル |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
<!-- labels:end -->
