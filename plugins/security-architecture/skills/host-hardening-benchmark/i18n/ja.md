<!-- translation: lang=ja source=plugins/security-architecture/skills/host-hardening-benchmark/SKILL.md source-sha256=fd8f0caa4d72 status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# ホスト強化のベンチマーク（`host-hardening-benchmark`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

パッチが当たってサポート中であることと、強化されていることは同じではありません。パッチが完全に適用
されたホストでも、安全でない既定値（不要なサービス、弱いプロトコル、広すぎるローカル管理者権限、
不十分なログ記録）のまま動いていることがあります。このスキルは、設定を認知されたベンチマークと照らし
合わせて測定し、その差を採点された指摘事項にします。これは `patch-and-eol-review`（設定ではなく
バージョンの新しさを扱います）を補うものです。

**前提条件：** スコープの確認が完了し、対象のホストとベースラインが `engagement/scope.md` にあり、
認証付きのアクセスまたはエクスポートされた設定が利用でき、`safety-ruleset` の下で作業していること。
組織がすでにエクスポートした設定の採点と、すでに収集した証拠の再評価は Tier 1 です。ホストにサイン
インして設定を読み取ること（Axoltek の WinRM/SSH による認証付き収集）は **Tier 2** です。書面による
承認記録と承認された Tier 2 の実行が必要です（`credentialed-host-collection` を参照）。設定を変更する
ことは、このスキルの範囲外です。

## ベンチマークに照らして採点する

1. **プラットフォームごとに権威あるベースラインを選びます。** OS や役割については CIS Benchmarks または
   DISA STIG を使います。組織独自のゴールドイメージがあればそれも使います。どのベンチマーク、
   バージョン、プロファイル（例：CIS Level 1 と Level 2）で採点したかを記録します。
2. **読み取り専用で評価を実行します。** ツールの例（チームが実行）：CIS-CAT（Lite は無料、Pro は会員
   向け）、Unix/Linux 向けの Lynis、SCAP コンテンツを使う OpenSCAP、Windows の GPO を Microsoft の
   ベースラインと比較する Microsoft Security Compliance Toolkit と Policy Analyzer。
3. **合格／不合格の一覧だけでなく、ベンチマークのスコアを報告します。** ホストの分類ごとの適合率と、
   根本原因ごとにまとめた不合格の管理策です。

## よくある弱い設定を探す

- 不要なサービスや古いプロトコルが有効（SMBv1、TLS 1.0/1.1、LLMNR/NBT-NS）。
- 過剰な、または管理されていないローカル管理者権限。LAPS のようなローカル管理者パスワードの管理がない。
- ログ記録／監査ポリシーが不十分または存在しない。コマンドライン／PowerShell のログ記録がない。
- 画面ロックとアイドルタイムアウトが強制されていない。セキュアブート／メジャードブートが無効。
- アプリケーションと OS の強化の不足：制限のないスクリプトホスト、Office マクロがブロックされていない、
  または信頼済み／署名済みのソースに限定されていない。

## 指摘事項を記録する

各指摘事項を `risk-scoring` のスキーマで `engagement/findings/` に書き込みます。内容は、何か、どこか
（マスクしたホスト分類ごとの数）、証拠（ベンチマークの管理策 ID と測定値）、ビジネスへの影響、対処
（変更すべき具体的な設定や適用すべきベースライン）、フレームワーク参照（CIS Benchmarks と CIS
Control 4「Secure Configuration」、DISA STIG、ASD Essential Eight の「User Application Hardening」／
「Configure Microsoft Office Macro Settings」／OS の強化、NZISM のシステム強化、NIST CSF の
Protect）です。適合率のスコアは `maturity-benchmark` に渡し、`risk-scoring` で採点します。

## ガードレール

- このスキルは設定の評価だけを行います。設定の適用、元に戻すこと、設定の効果のテストは行いません。
  収集した証拠の評価は Tier 1、ホストにサインインして収集するのは Tier 2 です。対処は、組織自身の
  ベースラインに基づき、組織の変更手続きを通じて行います。
- リモートからの推測より、認証付きのローカルの読み取りを優先します。設定を確認できなかった場合は、推測
  せずにその旨を記録してください。
- ベンチマークの出力には特定の弱いホストの名前が含まれます。`safety-ruleset` に従って扱い、スキャンの
  実行をすべて `activity-log.md` に記録してください。

## Axoltek で実行する

Axoltek には独自の読み取り専用の強化ルール（Windows 21 件、Linux 16 件、Axoltek 独自の文言）が
`data/hardening/windows.json` と `data/hardening/linux.json` に同梱されています。これらは、認証付きの
コレクターが読み取った設定に対して評価されます。ルール内のベンチマーク参照（`refs`）は識別子にすぎず、
未検証のまま同梱されています。ライセンスを受けたベンチマークの写しと照合されるまで、指摘事項には
「(unverified cross-reference)」と表示されます。結果を CIS-CAT のスコアや認証されたベンチマークの
結果として示さないでください。

**GUI での操作。** GUI を開きます（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）。

1. **02 · 実行 Tier & ガバナンス**（`gui.card_tier`、help id `tier`）：Tier 2 を選びます。ホストへの
   サインインは Tier 2 の操作です。
2. **コンピューターの中を確認（認証付きチェック）**（`wiz.cw_title`、help id `cred.wizard`）：5 つの
   ステップに従います。ステップ 1 で書面による許可を記録します（`cred.permission`、
   `cred.authrecord`）。ステップ 2 で Windows の深さ（`cred.windows_depth`）と Linux のサインイン
   （`cred.linux`）を設定します。ステップ 3 では、各 Linux サーバーの ID のフィンガープリントを確認する
   ようユーザーに求めます（`cred.hostkeys`）。ステップ 4 は任意で既定ではオフの sudo の許可リストです
   （`cred.sudo`）。ステップ 5 で実行内容を確認します（`cred.review`）。
3. **セキュリティ評価を実行**（`gui.btn_run`、help id `run.controls`）を押します。
4. コンピューターごとの結果を **認証付きチェックの結果**（`wiz.cw_res_title`、help id
   `cred.results`）で確認します。**最新の脆弱性データで再チェック**（`wiz.cw_rematch_btn`）は、新たに
   サインインせずに、強化ルールをオフラインで再実行します。

サインイン情報は GUI の入力欄にだけ入力します。パスワード、鍵、パスフレーズをチャットに入力したり貼り
付けたりするよう、ユーザーに決して求めないでください。Linux では鍵によるサインインが推奨され、
パスワードの選択肢はそもそもありません。

**CLI。** リポジトリのルートから実行します。`python -m axoltek...` のコマンドの前に、PowerShell では
`$env:PYTHONPATH='tools'`、bash では `PYTHONPATH=tools` を設定してください。

| タスク | コマンド |
|---|---|
| Tier 2 の実行中に設定を収集する | `./tools/easy-run.ps1 -EngagementDir <eng> -Tier 2 -AdminName "<approver name>"`（Tier 2 の実行で認証付きコレクターがオンになります。サインイン情報は、運用者が自分のシェルで設定する環境変数から取得され、チャットやコマンドラインからは決して取得されません） |
| ルールをオフラインで再評価する（対象への接触なし） | `python -m axoltek.patch.hardening_rules <eng>` |
| 別のルールフォルダを使う | `python -m axoltek.patch.hardening_rules <eng> --rules-dir <folder>` |
| ルールファイルだけを確認する | `python -m axoltek.patch.hardening_rules --validate-only` |
| すべて（脆弱性、サポート終了、強化）をオフラインで再照合する。runner の形式ではレポートも作り直します | `./tools/runner/run-engagement.ps1 -EngagementDir <eng> -ScopePath <eng>/scope.json -RematchOnly` または `python -m axoltek.intel.host_vuln_match <eng> --rematch` |
| レポートを生成する | `python -m axoltek.report.cli render <eng>` |

**出力の保存先。** 収集した設定：`<eng>/assets/host-config.json`。コレクターが実行したすべての
リモートコマンド：`<eng>/evidence/credentialed/<run_id>/commands.jsonl`。不合格のルールごとに
まとめた指摘事項：`<eng>/findings/f-harden-NN-*.md`（`F-HARDEN-NN`、
`confidence: confirmed (credentialed)`）。合格も含むルールごとの結果：
`<eng>/evidence/check-results.jsonl`。レポートでは、`<eng>/report/` のエンドポイントのワーク
ストリームに表示されます。

**Tier。** 収集は Tier 2 です（書面による承認、承認された実行、Linux ではホストキーの承認、sudo は
二重のオプトインがある場合のみ）。ルールの評価は Tier 1 で、オフラインです。

**確認方法。** コマンドは `hardening: N finding(s)` と表示します。`evidence/check-results.jsonl` を
開き、すべてのルールに結果があることを確認します。設定を読み取れなかったルールは `not_evaluated` と
表示されます。それは「未確認」として報告し、決して合格として報告しないでください。ホストが
`host-config.json` にない場合は、サインインに失敗しています。理由は **認証付きチェックの結果** に
表示されます。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `gui.card_tier` | 02 · Execution Tier & Governance | 02 · 実行 Tier & ガバナンス |
| `help.tier.title` | 02 · Execution Tier | 02 · 実行 Tier |
| `wiz.cw_title` | Look inside your computers (credentialed checks) | コンピューターの中を確認（認証付きチェック） |
| `help.cred.wizard.title` | Look inside your computers | コンピューターの中を確認 |
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
| `wiz.cw_res_title` | Credentialed results | 認証付きチェックの結果 |
| `help.cred.results.title` | Credentialed results | 認証付きチェックの結果 |
| `wiz.cw_rematch_btn` | Re-check with latest vulnerability data | 最新の脆弱性データで再チェック |
<!-- labels:end -->
