<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 設定とハードウェアのセルフテスト

[ガイドの目次に戻る](index.md)

言語: [English](../en/settings-selftest.md) · [Español](../es/settings-selftest.md) · [Français](../fr/settings-selftest.md) · [Deutsch](../de/settings-selftest.md) · [Italiano](../it/settings-selftest.md) · [Português](../pt/settings-selftest.md) · [日本語](../ja/settings-selftest.md) · [한국어](../ko/settings-selftest.md) · [简体中文](../zh-Hans/settings-selftest.md) · [繁體中文](../zh-Hant/settings-selftest.md)

メニュー9にはデバイスの設定があります。メインメニューで Settings を選んだ状態で OK を押すと、この一覧が直接開きます。

<!-- feature: settings-wifi -->
## Wi-Fi に接続

**メニューの場所:** `9. [St] Settings/OS` > `1. Connect Local WiFi`

<!-- section: what -->
### できること

ネットワークを探して1つ選び、ホイールでパスワードを入力して保存します。

<!-- section: when -->
### 使う場面

ネットワークツール、NTP による時刻合わせ、インターネットラジオ、Ollama を使う前に。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。パスワードはデバイスに保存され、画面写真に写ることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、1. Connect Local WiFi を選んでホイールを押します。
2. 自分のネットワークに移動してホイールを押します。
3. パスワードを入力します。各文字に回してホイールを押します。OK を押す（または [SAVE] を選ぶ）と保存します。

![Wi-Fi に接続: 選択されたメニュー項目](../images/settings-wifi-menu.png)

<!-- section: result -->
### 結果の見方

デバイスがネットワークに接続し、ステータスバーに接続中と表示されます。Wi-Fi の情報は GUI から送ることもできます。

<!-- section: next -->
### 次にすること

時計を合わせるため、タイムゾーン（7. Time Zone）を設定してください。

<!-- feature: settings-ai -->
## AI 接続（Ollama ホスト、API キー、プロバイダー）

**メニューの場所:** `9. [St] Settings/OS` > `2. Set Ollama IP/Host`

<!-- section: what -->
### できること

2. Set Ollama IP/Host と 3. Set LLM API Key はホイールで入力します。10. Add LLM / Voice では、クラウドのプロバイダーは GUI から追加することを案内します。

<!-- section: when -->
### 使う場面

AI のヒントや音声プロバイダーを使うとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。キーはデバイスに残り、画面写真には写りません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、2. Set Ollama IP/Host を選んでホイールを押します。
2. アドレスとポート（例：192.168.x.x:11434。お使いのサーバーのアドレスに置き換えます）を入力し、OK で保存します。
3. キーは 3. Set LLM API Key で同じように入力するか、GUI に貼り付けます。

![AI 接続（Ollama ホスト、API キー、プロバイダー）: 選択されたメニュー項目](../images/settings-ai-menu.png)

<!-- section: result -->
### 結果の見方

保存した値は 7. Voice & Mic > 1. Ask Ollama Voice で使われます。

<!-- section: next -->
### 次にすること

「1. Ask Ollama Voice」で試してください。

<!-- feature: settings-pairing -->
## GUI ペアリングコード

**メニューの場所:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### できること

GUI が Wi-Fi でペアリングするのに必要な6桁のコードを表示し、新しいコードを作ることもできます。

<!-- section: when -->
### 使う場面

Wi-Fi ホットスポット経由でペアリングするとき、または古いコードを知っているパソコンを切り離したいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。新しいコードを作ると、既存の Wi-Fi セッションもすべて終了します。この画面は画像用に撮影されることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、4. GUI Pairing Code を選んでホイールを押します。
2. GUI にコードを入力します。
3. 新しいコードを作るには、New PIN に回してホイールを押します。BACK で抜けます。

![GUI ペアリングコード: 選択されたメニュー項目](../images/settings-pairing-menu.png)

<!-- section: result -->
### 結果の見方

GUI にデバイスがペアリング済みと表示されます。

<!-- section: next -->
### 次にすること

「はじめに」の「GUI とのペアリング」も参照してください。

<!-- feature: settings-bt -->
## Bluetooth オーディオ／マイクのペアリング

**メニューの場所:** `9. [St] Settings/OS` > `5. Pair BT Audio/Mic`

<!-- section: what -->
### できること

Voice & Mic > 4 と同じ Bluetooth オーディオ画面です。このチップは従来の Bluetooth オーディオに対応していません。スキャンを始めると、デバイスは Bluetooth モードで再起動します（約10秒）。

<!-- section: when -->
### 使う場面

この制限を確認するときだけ。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、5. Pair BT Audio/Mic を選んでホイールを押します。
2. メッセージを読み、最後の行を選んで抜けます。

![Bluetooth オーディオ／マイクのペアリング: 選択されたメニュー項目](../images/settings-bt-menu.png)

<!-- section: result -->
### 結果の見方

「BT AUDIO UNAVAILABLE」。

<!-- section: next -->
### 次にすること

内蔵のスピーカーとマイクを使ってください。Bluetooth モードは、BLE メニューで BACK を押す、5分間操作しない、または Wi-Fi か音声の項目を選ぶと抜けられます。

<!-- feature: settings-clock -->
## 時計、タイマー、タイムゾーン

**メニューの場所:** `9. [St] Settings/OS` > `6. Set Clock & Timer`

<!-- section: what -->
### できること

6. Set Clock & Timer で曜日と時刻、カウントダウンタイマー（オフ、5、15、30、60分）を設定します。7. Time Zone でタイムゾーンを選ぶと、Wi-Fi で時刻を合わせます。

<!-- section: when -->
### 使う場面

最初に使うとき、または時計がずれているとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、7. Time Zone を選んでホイールを押し、自分のタイムゾーンに回してホイールを押します。
2. 手動で時刻を合わせるには 6. Set Clock & Timer を開きます。項目に回して押すと編集、回して値を変え、もう一度押します。
3. Save & Exit を選ぶ（または OK を押す）と保存します。

![時計、タイマー、タイムゾーン: 選択されたメニュー項目](../images/settings-clock-menu.png)

<!-- section: result -->
### 結果の見方

Wi-Fi があれば「TIME ZONE SET」と「Synced」が表示されます。なければタイムゾーンだけ保存され、後で同期します。

ネットワーク時刻がない場合は、デバイスを USB ケーブルでつないだまま GUI の「Home Assist の基盤（ストレージ、時計、送信地域）」パネルを開き、「このPCでデバイスの時計を合わせる」を押します。デバイスがパソコンの時計を取り込みます（「このPCからデバイスの時計を設定しました。」）。

<!-- section: next -->
### 次にすること

ほかにすることはありません。ログやチェックポイントに正しい時刻が付きます。

<!-- feature: settings-radio -->
## インターネットラジオと本体の音量

**メニューの場所:** `9. [St] Settings/OS` > `8. Internet Radio`

<!-- section: what -->
### できること

8. Internet Radio は内蔵スピーカーで局を再生します（Wi-Fi が必要）。9. Device Volume はビープ音・音声・ラジオの音量を設定します。

<!-- section: when -->
### 使う場面

BGM を流したいとき、またはビープ音を大きく・小さくしたいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、9. Device Volume を選んでホイールを押し、回して音量を決めてからホイールを押して保存します。
2. ラジオは 8. Internet Radio を開き、局に回してホイールを押します。止めるには Stop を選びます。OK で音量が上がります。

![インターネットラジオと本体の音量: 選択されたメニュー項目](../images/settings-radio-menu.png)

<!-- section: result -->
### 結果の見方

「VOLUME SAVED」と音量（0〜21）が表示されます。「RADIO START FAILED」は Wi-Fi がないか、局につながらないという意味です。

<!-- section: next -->
### 次にすること

ほかにすることはありません。

<!-- feature: settings-display -->
## 画面の回転と明るさ

**メニューの場所:** `9. [St] Settings/OS` > `11. Rotate Screen 180`

<!-- section: what -->
### できること

11. Rotate Screen 180 で画面を上下逆にします。12. Brightness/Stealth は 100%、65%、35%、Stealth（LED リング消灯）を順に切り替えます。

<!-- section: when -->
### 使う場面

左手で使いたいとき、または目立たないようにしたいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、11. Rotate Screen 180 または 12. Brightness/Stealth を選んでホイールを押します。
2. もう一度押すと、さらに切り替わります。

![画面の回転と明るさ: 選択されたメニュー項目](../images/settings-display-menu.png)

<!-- section: result -->
### 結果の見方

カードに新しいモードが表示され、保存されて再起動後も残ります。

<!-- section: next -->
### 次にすること

ほかにすることはありません。

<!-- feature: settings-clear -->
## キャプチャの消去

**メニューの場所:** `9. [St] Settings/OS` > `13. Clear Captures`

<!-- section: what -->
### できること

保存したリモコン、NFC タグ、巡回の記録を、デバイスのホームストレージにあるコピーも含めてすべて消します。Wi-Fi と AI の設定は残ります。

<!-- section: when -->
### 使う場面

テストの後、キャプチャした信号をデバイスに残さないために。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。最初に NO が選ばれた状態で確認を求めます。（保存一覧の [Clear All Remotes] も先に「Delete all N remotes?」と確認しますが、[Clear Saved NFC Tags] の行は確認せず、すぐに消去します。） 送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、13. Clear Captures を選んでホイールを押します。
2. YES に回してホイールを押すと消去、NO のままホイールを押すと取り消しです。

![キャプチャの消去: 選択されたメニュー項目](../images/settings-clear-menu.png)

<!-- section: result -->
### 結果の見方

「CAPTURE VAULT CLEARED!」：保存されていた一覧が空になります。「VAULT NOT FULLY CLEARED」はホームストレージのコピーを削除できなかったという意味です。Factory Reset を行うと消去されます。

<!-- section: next -->
### 次にすること

消去する前に、必要な指摘事項をレポートに書き込んでおいてください。

<!-- feature: settings-protected -->
## 工場出荷時リセットと電源オフ

**メニューの場所:** `9. [St] Settings/OS` > `14. Factory Reset`

<!-- section: what -->
### できること

14. Factory Reset は、すべての設定、鍵、ペアリングコード、キャプチャを消してデバイスを再起動します。15. Power Off Device は電源を切ります。

<!-- section: when -->
### 使う場面

デバイスを他の人に渡す前（リセット）、または電池を節約したいとき（電源オフ）。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** どちらも保護されています。デバイス本体でしか選べず、パソコンや音声からは実行できません。リセットは、最初に NO が選ばれた状態で確認を求めます。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、14. Factory Reset または 15. Power Off Device を選びます。
2. ホイールを押します。リセットの場合は YES に回してホイールを押して確定します。

![工場出荷時リセットと電源オフ: 選択されたメニュー項目](../images/settings-protected-menu.png)

<!-- section: result -->
### 結果の見方

リセット後、デバイスは初期設定と新しいペアリングコードで再起動します。

<!-- section: next -->
### 次にすること

GUI とペアリングし直し、Wi-Fi とタイムゾーンを設定してください。

<!-- feature: settings-selftest -->
## ハードウェアのセルフテスト

**メニューの場所:** `9. [St] Settings/OS` > `16. Hardware Self-Test`

<!-- section: what -->
### できること

9つの部品を点検します。Sub-GHz 無線 CC1101（チップ ID とリアルタイムのノイズテスト）、PN532 NFC リーダー、赤外線受信部、2.4 GHz の nRF24 モジュール、MicroSD カード、マイク、スピーカーのループバック、内部 RAM、BLE 無線です。それぞれに PASS か FAIL と対処が表示されます。赤外線の項目では、赤外線のキャプチャと再送信に使う計時ハードウェアが起動できるかも確認します。

<!-- section: when -->
### 使う場面

現地調査の前、落とした後、またはスキャンが故障を報告したり、いつも何も見つけなかったりするとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。ハードウェアを読み取るだけで、送信はしません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 9. Settings を開き、16. Hardware Self-Test を選んでホイールを押します。
2. 各部品の点検が終わるまで最大約20秒待ちます。早めに終わることもあります。その間も GUI は応答し、Bluetooth モードでもセルフテストを実行できます。
3. まとめのカードを読みます。GUI の「ハードウェアのセルフテスト」パネルでは、すべての行が見られます。

![ハードウェアのセルフテスト: 選択されたメニュー項目](../images/settings-selftest-menu.png)

![ハードウェアのセルフテスト: 動作中の実行画面](../images/settings-selftest-run.png)

![ハードウェアのセルフテスト: 結果のまとめカード](../images/settings-selftest-done.png)

<!-- section: result -->
### 結果の見方

「SELF-TEST: N/M OK」。M は実際に点検した部品の数です（スキップされた BLE の行は数えません）。不合格の部品は対処とともに表示されます。例：「Reseat the CC1101 module」、nRF24 なら「Module not fitted on this board revision」。

テストでは短い 1 kHz のビープ音を鳴らしてマイクで聞き取り、NFC リーダーにファームウェアのバージョンを問い合わせるようになりました。ミュート中のスピーカーは合格ではなく「not tested」と表示されます。

BLE の行：通常モードでは BLE 無線を調べません。電源投入後に最後に Bluetooth モードで起動したときの結果か、「Not checked: BLE runs in BT mode only」（スキップであり、故障ではありません）を表示します。対処：BLE スキャンを実行し（デバイスは Bluetooth モードで再起動します）、そのモードでセルフテストを実行してください。

MicroSD の行：カードが入っていないと、対処つきで FAIL と表示されます。カードを使っていなければこれは想定どおりで、影響するのは USB SD ドライブとログ記録だけです。

<!-- section: next -->
### 次にすること

不合格の部品を直すまでは、その部品に頼るスキャン結果を信用しないでください。nRF24 がなくても影響するのは MouseJack チェックだけです。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
