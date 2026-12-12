<!-- translation: lang=ja source=plugins/resilience-and-response/skills/alerting-and-approved-auto-response/SKILL.md source-sha256=1cf5dd0ef97b status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# アラートと承認済みの自動対応（`alerting-and-approved-auto-response`）

> 機械翻訳です（ネイティブによるレビュー待ち）。正式な内容は英語の `SKILL.md` です。コマンド、フラグ、
> ファイル名、スキル名は英語のままにしています。GUI の正確な表示名は末尾の「GUI ラベル」の表を
> 参照してください。本文と表が異なる場合は表を優先してください。

誰も見ないアラートは無駄であり、オフィスのゲートウェイを止めてしまう自動ブロックは攻撃よりも悪い結果を
招きます。このスキルは小さなアラートサービスを設定します。適切な人にすばやく知らせ、そのうち 2 人が
スマートフォンから対応を承認できるようにし、自ら動くのは、名前のある人がオンにした、狭く元に戻せる
1 つのケースだけです。

**前提条件：** スコープの確認が完了し、エンゲージメントフォルダがあり、`safety-ruleset` の下で作業
すること。状態の読み取り、監査ログの検証、テスト通知の送信は Tier 1 です。アラートを受け取るために
サービスを実行するのは Tier 2 です（ネットワークで待ち受け、メッセージを送信します）。実際の資産の
封じ込めはすべて Tier 3 で、`containment-and-dfir` を通じて行います。

## 仕組み

- **受け付け。** SIEM とカナリアのソースは、各リクエストに署名します（タイムスタンプとノンス付きの
  HMAC）。ハンドヘルドは自身のデバイス鍵で署名します。署名のないもの、再送されたもの、大きすぎるもの、
  形式の誤ったリクエストは拒否されます。レート制限が適用されます。
- **通知** に含まれるのはちょうど 5 つの項目です：エンゲージメントの短い ID、重大度、イベントの種類、
  パッケージ ID、リンク。ホスト名、ユーザー名、IP アドレス、デコイの値がサードパーティのチャネルに
  届くことは決してありません。SMTP は常に STARTTLS を使います。
- **承認。** 封じ込めの提案は、SHA-256 付きのパッケージになります。各承認者は自分専用の 1 回限りの
  リンクを受け取ります（既定は 2 時間で、4 時間のパッケージの期限を超えることはありません）。リンクを
  開いても確認ページが表示されるだけです。承認には承認者が入力した名前と理由が必要で、3 回間違えると
  リンクは無効になります。名前のある 2 人の別々の人が承認するとパッケージは APPROVED になり、その後は
  封じ込めのゲートが判断します。作成されるのは、せいぜい人が送り出すための実行パッケージだけです。
- **起動時の 2 人ルール。** 承認者が 2 人の別々の実在の人でない場合や、チャネルを共有している場合、
  サービスは起動を拒否します。
- **デコイへの自動対応（既定ではオフ）。** 名前のある人が、名前と日付とともに `scope.json` または
  `alerting.json` で有効にした場合に限ります。できることは 2 つだけです。欺瞞の登録簿に記載された
  デコイのオブジェクトを無効にすること（アラートに記載されたアカウントやホストは決して対象にしません）、
  そして外部の送信元アドレスを 1 時間ブロックすること（1 回だけ延長でき、2 時間を超えることはありません）。
  ゲートウェイ、DNS サーバー、ドメインコントローラー、決して触れてはいけないホスト、承認者のネット
  ワーク、プライベートアドレスやループバックアドレスは決してブロックされません。期限切れのブロックは
  解除され、解除が確認されます。解除が確認できない場合は、人が確認するまで緊急アラートが出続けます。
- **監査。** すべてのイベントはハッシュチェーンのログに記録され、その先頭は証拠のマニフェストに固定
  されているため、編集や削除は検出されます。

## 指摘事項を記録する

備えのギャップを `engagement/findings/`（`risk-scoring` のスキーマ）に記録します。人への経路がない
アラート、承認者が 1 人だけ、承認者が電話やチャネルを共有している、直近の演習でテスト通知がなかった、
などです。フレームワーク参照：NIST CSF 2.0 の DE.AE / RS.CO、CIS Control 17。届いたことを確認した
通知は確認済みであり、機能すると想定しているだけのものは `candidate` です。

## ガードレール

- 実際の実行（`execution.live`）やデコイへの自動対応を、自分でオンにしないでください。どちらも、名前の
  ある人の判断が必要で、その人の名前と日付とともに記録されます。
- 承認者の名前をでっち上げたり、1 人に両方の承認者の枠を持たせたりしないでください。
- 秘密情報（SIEM の HMAC シークレット、ntfy のトークン、Webhook の URL、デバイス鍵）は、`*Env` キーで
  指定された環境変数か、git の管理対象外のエンゲージメントフォルダに保存します。ユーザーにチャットへ
  貼り付けるよう求めたり、ツールが表示したデバイス鍵を繰り返したりしないでください。
- ユーザーが明示的に LAN へのバインドを必要とし、`service.allowNonLoopbackBind` を true にしている
  場合を除き、ループバックにバインドします。
- `deception-and-canary-tokens`（デコイとは何か）と `containment-and-dfir`（承認されたパッケージが
  何をするか）と組み合わせて使います。

## Axoltek で実行する

**GUI での操作。** GUI を開き（Windows では `easy-gui.bat`、Linux/macOS では `./easy-gui.sh`）、
**Wi-Fi・ネットワーク・無線ツール** カード（`dev28.card_title`、help id `rf.v28`）にある
**アラートと承認** パネル（`dev28.alert_title`、help id `rf.alerting`）を開きます。

1. **更新**（`dev28.refresh`）を押します。パネルには、サービスが動作しているか、そのアドレス、接続
   されたデバイス、承認者、ドライランか本番かが表示されます。
2. プラットフォームが代わりにサービスを起動することはありません。パネルに表示される起動コマンドを
   コピーし（**コピー**、`dev28.copy`）、ターミナルで実行します。
3. ハンドヘルドを USB でペアリングした状態で **デバイスをアラートサービスに接続**
   （`dev28.alert_link`）を押すと、デバイス鍵が作成され、ケーブル経由でデバイスに渡されます。
   **テストイベントを送信**（`dev28.alert_test`）で経路を端から端まで確認します。
4. **2 人の承認者を待っている封じ込め依頼**（`dev28.alert_pending`）に、未処理のパッケージが一覧
   表示されます。承認リンクはここには決して表示されず、各承認者のスマートフォンにだけ送られます。
5. **デコイに触れられたときの自動対応**（`dev28.alert_decoy`）は読み取り専用です。

**CLI。** まず `data/alerting/alerting.template.json` を `engagement/alerting.json` にコピーし、すべての
`REPLACE` の値を実際の名前と長いランダムなトピックに置き換えます。その後、`tools` フォルダから実行します。

| タスク | コマンド |
|---|---|
| 設定、オプトイン、ブロック、パッケージを確認する | `python -m axoltek.alerting status --engagement ../engagement` |
| すべての（または 1 つの）チャネルにテスト通知を送る | `python -m axoltek.alerting test-notify --engagement ../engagement --channel ntfy-approver-1` |
| サービスを起動する（既定はループバック） | `python -m axoltek.alerting serve --engagement ../engagement` |
| LAN へのバインド（設定でのオプトインも必要） | `--bind <address> --port 8711` を追加します |
| 期限切れのブロックを今すぐ解除する | `python -m axoltek.alerting sweep --engagement ../engagement` |
| 監査ログを検証する | `python -m axoltek.alerting verify --engagement ../engagement` |
| 確認できなかったブロックの解除を人が確認する | `python -m axoltek.alerting confirm-removal --engagement ../engagement --block-id <id> --by "<full name>" --note "<what you checked>"` |
| GUI を使わずにデバイス鍵を作成する | `python -m axoltek.alerting provision-device --engagement ../engagement --label handheld` |

`provision-device` は鍵を 1 回だけ表示します。鍵をデバイスに直接渡す GUI のボタンを優先してください。
コマンドを使う場合は、ユーザーがペアリングしたシリアル接続経由で鍵をデバイスに渡します。チャットに
貼り付けたり、他の場所に保存したりしてはいけません。

**出力の保存先。** `engagement/alerting.json`（設定とデバイス鍵、git の管理対象外）、
`engagement/alerts/packages/<PKG-ID>.json`、`engagement/alerts/approvals/tokens.json`（リンクの
ハッシュのみ）、`engagement/alerts/state/blocks.json`、`engagement/alerts/audit.jsonl`、そして
`engagement/evidence/evidence-manifest.jsonl` 内の監査の固定点。

**Tier。** `status`、`verify`、`test-notify` は Tier 1 です。サービスの実行は Tier 2 です。実際の資産を
封じ込めるものはすべて、名前のある 2 人の承認者による Tier 3 です。デコイへの自動対応が唯一の自動
操作であり、それも名前のある人がオプトインした後に限ります。

**確認方法。** 誰かが意図的に変更しない限り、`status` には `execution_live: false` と
`decoy_auto_response: false` が理由とともに表示されます。2 人ルールが守られていない場合、`serve` は
コード 2 で終了し、理由を説明します。`verify` は `"ok": true` を返します。`test-notify` は各チャネルに
ついて `ok` を返し、承認者がメッセージの到着を確認します。

---

**言語。** ユーザーが日本語で書いている場合は日本語で回答してください。このファイルは `SKILL.md` の
日本語版です。ここでの表現と、下の表にある GUI の正確なラベルを使ってください。コマンド、フラグ、
ファイル名、スキル名は英語のままにします。

<!-- labels:start -->
<!-- Generated by: python -m axoltek.i18n_tools skill-labels ja (do not edit by hand) -->
| Key | English | 日本語 |
|---|---|---|
| `dev28.alert_title` | Alerts and approvals | アラートと承認 |
| `help.rf.alerting.title` | Alerts and approvals | アラートと承認 |
| `dev28.card_title` | Wi-Fi, network & radio tools | Wi-Fi・ネットワーク・無線ツール |
| `help.rf.v28.title` | Wi-Fi, network and radio tools | Wi-Fi・ネットワーク・無線ツール |
| `dev28.refresh` | Refresh | 更新 |
| `dev28.copy` | Copy | コピー |
| `dev28.alert_link` | Link device to alert service | デバイスをアラートサービスに接続 |
| `dev28.alert_test` | Send test event | テストイベントを送信 |
| `dev28.alert_pending` | Containment requests waiting for two approvers | 2 人の承認者を待っている封じ込め依頼 |
| `dev28.alert_decoy` | Automatic response when a decoy is touched | デコイに触れられたときの自動対応 |
<!-- labels:end -->
