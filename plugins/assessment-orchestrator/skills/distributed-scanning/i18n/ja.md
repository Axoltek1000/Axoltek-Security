<!-- translation: lang=ja source=plugins/assessment-orchestrator/skills/distributed-scanning/SKILL.md source-sha256=a98bcdb3ebbb status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 分散スキャン（複数拠点、1 つのレポート）

1 か所からは見渡せないネットワークがあります。たとえば本社、データセンターの VLAN、支店が、
それぞれ独自のファイアウォールの内側にある場合です。分散スキャンでは、各セグメントの内部に
小さな **コレクター** コンピューターを置き、中央に 1 台の **アグリゲーター** を置きます。
各コレクターは、スコープのうち自分の担当部分について、通常のガード付きエンゲージメントを
実行します。アグリゲーターはコレクターから送り返されたものを読むだけで、途中で何も変更されて
いないことを確認し、1 つのレポートを作成します。

**前提条件：** **環境全体** について `scope-and-authorization` が完了しており、マスタースコープに
人間が署名していること。すべてのコレクターは、ローカル実行とまったく同じように
`safety-ruleset` に従います。

## 安全の考え方をひと言で

分散は、認可されたスコープを **分割** するだけで、決して **拡大** しません。マスタースコープの
外にあるアドレスを 1 つでも含むスライスがあれば、分割全体が拒否され、部分的な出力も作られません。
その後、各コレクターのガードは、ローカルのスコープと同様に自分のスライスを強制します。

すべてのコレクターにそのまま引き継がれるもの：スコープ外の一覧、レート上限、テスト期間と
ブラックアウト、保持期間、Tier-3 ガバナンス、`STOP` フラグ（コレクターごと）、認証付き収集の
ゲート（`credentialedScope`、`authorization` レコード、フレームワークの選択）、追記専用で
ハッシュチェーン化された証拠の記録。

スライスやバンドルに決して含まれないもの：パスワード、鍵、パスフレーズ。各コレクターの
オペレーターは、自分の実行用のサインイン情報を GUI または自分の端末で入力します。チャットで
これらを求めないでください。

## 仕組み

1. **分割を計画します。** `scope.master.json`（スキーマ `axoltek.distributed-scope/1`）を
   作成します。認可された環境全体に加えて、各コレクターに `id`、`site` ラベル、
   `inScopeCidrs` / `inScopeHosts` を割り当てる `collectors` 一覧を記載します。人間が
   内容を確認します。
2. **サーバーの識別情報を中央で一度だけ承認します（Linux の認証付きチェックのみ）。**
   SSH のホストキーはマスターのエンゲージメントで承認します。分割時には、各コレクターに自分の
   ホストの承認済みキーだけを渡し、そのファイルを署名済みスライスに結び付けます。そのため、
   転送中にキーファイルが差し替えられると SSH コレクターは停止します。キー付きでスライスを
   受け取ったコレクターは、ローカルで新しいキーを承認できません。マスターで承認し、もう一度
   分割してください。
3. **分割して署名します。** `New-CollectorScope.ps1` はコレクターごとに 1 つの
   `<id>/scope.json` を書き出し、`-SignWith` を付けるとオペレーターの鍵でそれぞれに署名します。
   コレクターのガードは実行前に署名を確認します。必ず署名してください。署名のないスライスの
   フォルダーは、転送中に改ざんされるおそれがあります。
4. **各コレクターで実行します。** スライスをコレクターにコピーし、そこで通常の
   エンゲージメント（GUI または `run-engagement.ps1`）を実行します。Tier のルールはコレクター
   ごとに適用されます。Tier-2 のタスクには、そのコレクター自身の人間による承認が必要です。
5. **署名付きバンドルをエクスポートします。** `Export-CollectorBundle.ps1` は、完了した
   エンゲージメント（スコープのスライス、証拠チェーンとファイル、資産、指摘事項、
   アクティビティログ）を 1 つの `.tgz` にまとめ、そのマニフェストにコレクターの鍵で署名します。
   クラウド同期フォルダーへの書き込みは拒否します。
6. **バンドルをオフラインで移動します。** `.tgz` ファイルを、リムーバブルメディアまたは承認済みの
   別のファイル転送手段でアグリゲーターにコピーします。コレクターとアグリゲーターの間の
   ネットワーク転送はまだ実装されていません。
7. **集約します。** `Invoke-Aggregator.ps1` は、各バンドルの署名をそのコレクター用に固定された
   公開鍵で確認し、コンテンツのハッシュを再確認し、証拠のハッシュチェーンをたどり、すべての
   ファイルのハッシュを再計算します。いずれかの確認に失敗したバンドルは **隔離** されて
   レポートから除外され、終了コードはゼロ以外になります。問題のないバンドルはコレクターごとに
   統合され（`evidence/collectors/<id>/`、`assets/<id>/`、`findings/<id>__<name>` ファイル）、
   各コレクターのチェーンはバイト単位でそのまま保持され、アグリゲーターはその上に独自の
   ポインターチェーンを書き込みます。その後、統合データに対してオフラインの脆弱性照合を行い
   （対象には接触しません）、コレクター別のカバレッジのセクションを含む 1 つのレポートを
   作成します。

## 正直な報告

- どのコレクターが受け入れられ、どれが隔離されたか、その理由とともに伝えてください。隔離された
  拠点は、このレポートでは **評価されていません**。「問題なし」ではありません。
- 統合された「評価済みの範囲」は、コレクターが実際に実行した範囲の和集合です。既定で
  マスタースコープ全体になることはありません。
- コレクターが自分のスライスの外で見つけたホストは、そのコレクター上で **提案** のままです。
  それらを対象にするには、人間がマスターを広げ、もう一度分割します。
- 署名は、バンドルがそのコレクターの鍵の保有者から送られ、その後変更されていないことを示します。
  コレクターのコンピューター自体が信頼できたことまでは証明しません。

## Axoltek で実行する

**GUI での操作。** GUI にはまだ分散スキャン用のカードはありません。各コレクターは、自分の実行に
通常の GUI を使います（**01 · スコープ & エンゲージメント**、`gui.card_scope`、help id `scope`。
**セキュリティ評価を実行**、`gui.btn_run`、help id `run.controls`）。その際、スライスを
エンゲージメントの `scope.json` としてコピーしておきます。分割、エクスポート、集約は、現時点では
コマンドラインの手順です。

**CLI。** リポジトリのルートから実行します（`python -m` コマンドは `tools/` から実行します）。

| 手順 | コマンド |
|---|---|
| マスタースコープを分割し（フェイルクローズ）、各スライスに署名する | `./tools/runner/New-CollectorScope.ps1 -MasterPath <master>/scope.master.json -OutDir <slices folder> -SignWith <operator key PEM> -PromptPassphrase` |
| 署名なしで同じ分割を行う（ラボ専用） | `python -m axoltek.distributed.scope_split <master>/scope.master.json <slices folder>` |
| 各コレクターで実行：計画してから実行する | `./tools/runner/run-engagement.ps1 -EngagementDir <folder> -ScopePath <folder>/scope.json`、その後 `-Execute` を追加 |
| 各コレクターで署名付きバンドルをエクスポートする | `./tools/runner/Export-CollectorBundle.ps1 -EngagementDir <folder> -CollectorId <id> -OutDir <bundle folder> -Site <site label> -KeyPath <collector key PEM> -PromptPassphrase` |
| 送信前にバンドルを 1 つ確認する | `python -m axoltek.distributed.bundle verify --bundle <file>.tgz --collector-id <id> --pubkey <collector public key PEM>` |
| 集約して 1 つのレポートを作成する | `./tools/aggregator/Invoke-Aggregator.ps1 -TrustFile <collectors.trust.json> -MergedDir <merged folder> -RenderHtml <bundle1>.tgz <bundle2>.tgz` |
| 任意の証拠チェーンを検証する | `python -m axoltek.distributed.chain_verify <folder>/evidence/evidence-manifest.jsonl` |
| 架空のデータで練習する（スキャンなし、成果物ではありません） | `python -m axoltek.distributed.demo <empty practice folder>` |

トラストファイルには各コレクターの公開鍵を記載します：
`{"schema": "axoltek.collector-trust/1", "collectors": [{"id": "<id>", "pubkey": "<path to .pem>"}]}`。
鍵を生成するコマンドはまだありません。コレクターとオペレーターの Ed25519 鍵は、組織で通常使って
いる鍵管理ツールで作成し、秘密鍵は共有フォルダーや同期フォルダーに置かないでください。実際の
エンゲージメントで `-AllowUnsigned` や `-DemoMode` を使わないでください。

**出力の保存先。** スライス：`<slices folder>/<id>/scope.json`（加えて `scope.json.sig`、
マスターでキーを承認した場合は絞り込まれた `credentialed/ssh-host-keys.json`）。バンドル：
`<bundle folder>/collector-<id>-<engagement>-<time>.tgz`。統合されたエンゲージメント：
`<merged folder>/evidence/collectors/<id>/evidence-manifest.jsonl`（元の各チェーン）、
`<merged folder>/evidence/evidence-manifest.jsonl`（アグリゲーターのポインターチェーン）、
レポートは `<merged folder>/report/` にあります。

**Tier。** 分割、エクスポート、検証、集約は対象に接触しないため、Tier は不要です。各コレクターの
実行は、それぞれのスライスと承認のもとで Tier 1、2、3 のいずれかになります。

**確認方法。** いずれかのスライスがマスターを超える場合、`New-CollectorScope.ps1` は何も出力
せずに拒否します。いずれかのバンドルが隔離された場合、`Invoke-Aggregator.ps1` はゼロ以外で
終了します。その JSON 出力（`accepted` と `quarantined`。隔離された各項目には `errors` が
記載されます）を読んでください。レポートの証拠の完全性セクションには、受け入れられた各
コレクターのチェーンが損なわれていないことが表示されます。`chain_verify` と `bundle verify` は、
すべての確認に合格した場合にのみ `0` で終了します。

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
| `gui.btn_run` | Run Security Assessment | セキュリティ評価を実行 |
| `help.run.controls.title` | Run, Emergency Stop and Start Fresh | 実行、緊急停止、最初からやり直す |
<!-- labels:end -->
