<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Bluetooth（BLE）と 2.4 GHz

[ガイドの目次に戻る](index.md)

言語: [English](../en/ble-24ghz.md) · [Español](../es/ble-24ghz.md) · [Français](../fr/ble-24ghz.md) · [Deutsch](../de/ble-24ghz.md) · [Italiano](../it/ble-24ghz.md) · [Português](../pt/ble-24ghz.md) · [日本語](../ja/ble-24ghz.md) · [한국어](../ko/ble-24ghz.md) · [简体中文](../zh-Hans/ble-24ghz.md) · [繁體中文](../zh-Hant/ble-24ghz.md)

メニュー4では、近くの Bluetooth Low Energy 機器を一覧にし、トラッカーを探し、ワイヤレスキーボードの受信機を確認します。Bluetooth の項目は、まずデバイスを Bluetooth モードで再起動します（[Bluetooth モード](getting-started.md)を参照）。

<!-- feature: ble-scan -->
## BLE 機器のスキャン

**メニューの場所:** `4. [BL] BLE & 2.4G` > `1. BLE Device Scan`

<!-- section: what -->
### できること

Bluetooth Low Energy 機器を15秒間探し、台数、トラッカー、カードスキマーの疑いがある機器、最も強い機器を報告します。

<!-- section: when -->
### 使う場面

会議室などで、周囲にどんな Bluetooth 機器があるか見るとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** 受信するだけですが、機器の名前やアドレスは個人情報になり得ます。必要な分だけ残してください。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 4. BLE & 2.4G を開き、1. BLE Device Scan を選んでホイールを押します。
2. 画面に「Restarting into Bluetooth mode (~10 s)」と表示され、デバイスが再起動します。その後ヘッダーに BT MODE と表示され、スキャンが自動で15秒間実行されます（回すと +15 秒、BACK で停止）。結果は再起動後も残り、GUI に届きます。
3. カードを読みます。

![BLE 機器のスキャン: 選択されたメニュー項目](../images/ble-scan-menu.png)

![BLE 機器のスキャン: 動作中の実行画面](../images/ble-scan-run.png)

<!-- section: result -->
### 結果の見方

「BLE devices: N」。オレンジで表示されたトラッカーは確認してください。画面写真では、Bluetooth 機器の名前は伏せ字になっています。「No BLE advertisers」は無線は動作していたが近くに何もなかったという意味です。「The BLE radio did not start」は故障です。

<!-- section: next -->
### 次にすること

トラッカーに絞るには 2. Tracker/Skimmer を使ってください。Bluetooth モードを抜けるには、このメニューで BACK を押す、5分間操作しない、または Wi-Fi か音声の項目を選びます。デバイスは通常モードで再起動します。

<!-- feature: ble-tracker -->
## トラッカーとスキマーの検索

**メニューの場所:** `4. [BL] BLE & 2.4G` > `2. Tracker/Skimmer`

<!-- section: what -->
### できること

30秒間の Bluetooth スキャン（Bluetooth モードで実行）で、既知のトラッカー（AirTag のようなタグなど）とスキマーに似た機器に注目します。

<!-- section: when -->
### 使う場面

誰かに追跡されている、またはカード端末が細工されていると疑うとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。受信するだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 4. BLE & 2.4G を開き、2. Tracker/Skimmer を選んでホイールを押します。
2. Bluetooth モードで再起動した後、30秒の間ゆっくり移動します。回すと +30 秒。
3. カードを読みます。

![トラッカーとスキマーの検索: 選択されたメニュー項目](../images/ble-tracker-menu.png)

<!-- section: result -->
### 結果の見方

「Trackers:」に見つかったトラッカーの種類が出ます。どこへ行っても付いてくる強い信号が警告のサインです。

<!-- section: next -->
### 次にすること

かばんや車を調べてください。スキマーの場合は端末の持ち主に知らせてください。Bluetooth モードを抜けるには、このメニューで BACK を押す、5分間操作しない、または Wi-Fi か音声の項目を選びます。デバイスは通常モードで再起動します。

<!-- feature: ble-mousejack -->
## nRF24 による MouseJack チェック

**メニューの場所:** `4. [BL] BLE & 2.4G` > `3. nRF24 MouseJack`

<!-- section: what -->
### できること

多くのワイヤレスキーボードやマウスが使う 2.4 GHz のチャンネルを調べ、キー入力を注入されるおそれのある受信機を探します。

<!-- section: when -->
### 使う場面

自分のワイヤレスキーボードやマウスを確認するとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** 受信するだけです。テストするのは自分のキーボードとマウスだけにしてください。この機能にはオプションの nRF24 モジュールが必要です。Bluetooth モードは必要ありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 4. BLE & 2.4G を開き、3. nRF24 MouseJack を選んでホイールを押します。
2. スイープ中、近くでキーボードやマウスを使います。
3. カードを読みます。

![nRF24 による MouseJack チェック: 選択されたメニュー項目](../images/ble-mousejack-menu.png)

<!-- section: result -->
### 結果の見方

「RISK: HID Dongle Candidate!」は、脆弱かもしれない受信機が見つかったという意味です。「may not be fitted」付きの ERROR は、この基板に nRF24 モジュールがないため判定できないという意味です。

<!-- section: next -->
### 次にすること

受信機のファームウェア（例：Logitech Unifying）を更新するか、Bluetooth モデルに交換してください。

<!-- feature: ble-badble -->
## BadBLE HID チェック

**メニューの場所:** `4. [BL] BLE & 2.4G` > `4. BadBLE HID Test`

<!-- section: what -->
### できること

パソコンがペアリングしてしまう可能性のある、近くの Bluetooth キーボードなどの入力機器を20秒間探します（回すと +10 秒）。

<!-- section: when -->
### 使う場面

自分のパソコンが知らない Bluetooth キーボードとペアリングしないか確かめるとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** このファームウェアではスキャンするだけです。ただしキー入力テストの仲間に分類されるため、GUI は入力による確認を求めます。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 4. BLE & 2.4G を開き、4. BadBLE HID Test を選んでホイールを押します。デバイスは Bluetooth モードで再起動し、この行に戻って「BT MODE READY / Not started automatically. / Press the wheel on it」と表示します。自動では決して始まらないので、もう一度ホイールを押して実行します。
2. カードを読みます。

![BadBLE HID チェック: 選択されたメニュー項目](../images/ble-badble-menu.png)

<!-- section: result -->
### 結果の見方

「WARN: Open BLE HID in range」は、近くで Bluetooth 入力機器が告知しているという意味です。「PASS: No Rogue BLE HID Found」なら良好です。

<!-- section: next -->
### 次にすること

パソコンが、利用者が承認した後でしか Bluetooth 機器とペアリングしないようにしてください。Bluetooth モードを抜けるには、このメニューで BACK を押す、5分間操作しない、または Wi-Fi か音声の項目を選びます。デバイスは通常モードで再起動します。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
