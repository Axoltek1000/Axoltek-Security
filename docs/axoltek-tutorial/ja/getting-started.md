<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# はじめに

[ガイドの目次に戻る](index.md)

言語: [English](../en/getting-started.md) · [Español](../es/getting-started.md) · [Français](../fr/getting-started.md) · [Deutsch](../de/getting-started.md) · [Italiano](../it/getting-started.md) · [Português](../pt/getting-started.md) · [日本語](../ja/getting-started.md) · [한국어](../ko/getting-started.md) · [简体中文](../zh-Hans/getting-started.md) · [繁體中文](../zh-Hant/getting-started.md)

操作は一度覚えれば十分です。デバイスのすべての機能が同じ操作を使います。

<!-- feature: start-controls -->
## ボタン、ホイール、BACK

<!-- section: what -->
### できること

デバイスには、回したり押したりできるホイールと、画面上で OK または BACK と呼ばれる独立したサイドボタンがあります。回すと選択が移動し、ホイールを押すと選択中の項目を開くか開始し、BACK で戻るか停止します。

ファームウェア v2.9.9 以降、サイドボタンはすべての画面で戻る（BACK）キーです。BACK は必ず 1 つ前に戻り、送信・保存・削除をしたり YES と答えたりすることはありません。削除の確認は常に NO が選ばれた状態で始まります。このガイドで「OK で戻る」「OK で停止」と書かれている場合は、このサイドボタンのことです。

<!-- section: when -->
### 使う場面

パソコンを使わずにデバイスを操作するとき、いつでも。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。メニューを移動するだけで何かが勝手に始まることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. メインメニューでホイールを回し、9つのモジュール（1. Wi-Fi から 9. Settings）のどれかを選びます。
2. ホイールを押してモジュールの一覧を開きます。最初の項目が選ばれています。
3. ホイールを回して目的の項目に移動し、ホイールを押して開始します。
4. BACK を押すと一覧を閉じます。最後の項目 [Back to Main] を選んでも戻れます。
5. 近道：メインメニューで OK を押すと、そのモジュールの主な項目が始まります（Sub-GHz は 3. Capture Remote、Settings は一覧を開く）。
6. 機能画面では、ホイールを約1秒長押しすると画面を抜けます。

![ボタン、ホイール、BACK: メインメニュー](../images/start-controls-home.png)

<!-- section: result -->
### 結果の見方

選択中の行が現在の位置を示します。機能が終わると、開始した一覧に戻ります。

<!-- section: next -->
### 次にすること

次の実行画面の説明を読み、Settings > 16. Hardware Self-Test を試してください。

<!-- feature: start-runscreen -->
## 実行画面（カウントダウン、停止、時間の延長）

<!-- section: what -->
### できること

スキャン、キャプチャ、受信はすべて同じ実行画面を開きます。機能名、「Listening 00:12/00:30」のようなカウントダウン、進行バー、ライブ表示、そしてフッターです。フッターには「BACK/Click=Stop Turn=+15s」（追加できる時間で、項目によって異なります）、または時間を延長できない場合は「BACK or Click = Stop」と表示されます。

時間の決まった項目はすべて予定時間を表示します。一巡して終わる調査（Wi-Fi スキャン、LAN ベースライン、Show LAN Devices、ネットワーク診断、セルフテスト）は時間切れ前に終わることがあり、その場合は停止ではなく完了として扱われます。キャプチャ系の項目（IR キャプチャ、Sub-GHz キャプチャ、NFC 読み取り）は、何かをキャプチャした時点で止まります。実行中も GUI は接続されたままで、GUI の停止ボタンも使えます。

<!-- section: when -->
### 使う場面

機能が一瞬で終わらないときはいつでも。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。実行画面そのものが送信したり、何かを確定したりすることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 何かのスキャンを開始します。例：Sub-GHz > 3. Capture Remote。
2. カウントダウンを見ます。ホイールを1段回すと、フッターに表示された時間が追加されます（例：「Turn=+15s」）。フッターに「Turn=」がなければ、時間は延長できません。
3. いつでも BACK かホイールを押すと止まります。デバイスは一瞬で停止します。
4. 終了カードを読み、ホイールか OK を押して続けます。

![実行画面（カウントダウン、停止、時間の延長）: 動作中の実行画面](../images/start-runscreen-run.png)

<!-- section: result -->
### 結果の見方

終了カードは必ず次の4つのどれかです。DONE：何かが見つかった、または一巡する調査が早めに終わって完了した。NOTHING FOUND：無線は（ほぼ）ずっと受信していたが何もなかった。ERROR：部品がない、または動作していない（理由つき）。STOPPED：途中で止めたので結果は一部だけ。

<!-- section: next -->
### 次にすること

ERROR が出たら Settings > 16. Hardware Self-Test を実行してください。NOTHING FOUND なら、近づいてもう一度試すか、もっと長く受信してください。

<!-- feature: start-btmode -->
## Bluetooth モード

<!-- section: what -->
### できること

Bluetooth を使うにはデバイスの再起動が必要です。音声と Wi-Fi は、Bluetooth と同時にはメモリに収まらないためです。デバイスは Bluetooth モードで再起動し（約10秒）、Bluetooth の項目を実行して、抜けるまでそのモードのままになります。

<!-- section: when -->
### 使う場面

次の項目を選ぶと自動的に切り替わります：4. BLE & 2.4G > 1. BLE Device Scan、2. Tracker/Skimmer、4. BadBLE HID Test、7. Voice & Mic > 4. Pair BT Headset、9. Settings > 5. Pair BT Audio/Mic。GUI がセルフテストの BLE 部分を実行するときも同様です。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。モードの切り替えは再起動にすぎません。何も送信されず、選んでいない機能が始まることもありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. Bluetooth の項目を選びます。例：4. BLE & 2.4G > 1. BLE Device Scan。
2. 画面に「Restarting into Bluetooth mode (~10 s)」と表示され、デバイスが再起動します。
3. ヘッダーに BT MODE と表示され、スキャンが自動で始まります。例外は BadBLE で、その行で「BT MODE READY / Not started automatically. / Press the wheel on it」と表示して待つので、自分でホイールを押します。
4. 抜けるには、BLE メニューで BACK を押す（またはそこで [Back to Main] を選ぶ）、5分間操作しない、または Wi-Fi か音声の項目を選びます。デバイスは通常モードで再起動します（約10秒）。

![Bluetooth モード: 再起動カード](../images/start-btmode-restart.png)

![Bluetooth モード: BT MODE ヘッダーが表示された BLE メニュー](../images/start-btmode-header.png)

<!-- section: result -->
### 結果の見方

結果は再起動後も残り、GUI とレポートに届きます。Bluetooth モード中はウェイクワードと音声コマンドがオフになり、Wi-Fi もオフのことがあるので、GUI には USB ケーブルを使ってください。「BT MODE FAILED」は、Bluetooth の起動に2回続けて失敗し、デバイスが通常モードに戻ったという意味です。

<!-- section: next -->
### 次にすること

Bluetooth 無線そのものを確認するには、デバイスが Bluetooth モードのときに Settings > 16. Hardware Self-Test を実行してください。

<!-- feature: start-pairing -->
## GUI とのペアリング

**メニューの場所:** `9. [St] Settings/OS` > `4. GUI Pairing Code`

<!-- section: what -->
### できること

パソコン上の Axoltek プラットフォーム GUI とデバイスをつなぎ、Wireless タブでライブ実行の表示、スキャンの開始、結果の読み取りができるようにします。

<!-- section: when -->
### 使う場面

デバイスを初めてパソコンで使うとき、または工場出荷時リセットの後。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。USB ケーブルなら GUI はコードなしでペアリングします。Wi-Fi ではデバイスに表示される6桁のコードが必要で、間違ったコードはロックされます。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. USB ケーブルでデバイスをパソコンにつなぎます。
2. GUI で Wireless タブを開き、ペアリングモード Auto（または USB Serial）を選んで Verify & Pair を押します。
3. ケーブルなしの場合：パソコンをデバイスの Wi-Fi ホットスポット Axoltek-Field-Pair に接続し、GUI でそのモードを選び、デバイスで 9. Settings > 4. GUI Pairing Code を開いて、6桁のコードを GUI に入力します。
4. デバイスの BACK を押してコード画面を閉じます。

![GUI とのペアリング: 選択されたメニュー項目](../images/start-pairing-menu.png)

<!-- section: result -->
### 結果の見方

GUI にデバイスがペアリング済みと表示され、画面と状態が表示され始めます。ネットワークトラップの有効化や実行の開始など、GUI からの変更には USB ケーブルが必要です。

Bluetooth モードに出入りする再起動の後、USB 接続なら GUI は自動で再ペアリングします。Wi-Fi 接続の場合は、もう一度コードを求められます。

プライバシーモードは、画面写真を撮るために GUI または USB ケーブル経由でオンにするもので、ペアリングコード、アドレス（192.168.x.x）、ネットワーク名（WiFi-01）、ハードウェアアドレス、NFC カードの ID、Bluetooth 名、時計を伏せ字にします。Bluetooth モードの再起動ではオンのままですが、電源を切ると解除されます。

<!-- section: next -->
### 次にすること

GUI の「ライブ実行・セルフテスト・キャプチャ分析」カードで実行の様子を確認し、そこの「デバイスガイド」ボタンでこのガイドを開けます。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
