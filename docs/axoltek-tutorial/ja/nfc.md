<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# NFC カードとタグ（13.56 MHz）

[ガイドの目次に戻る](index.md)

言語: [English](../en/nfc.md) · [Español](../es/nfc.md) · [Français](../fr/nfc.md) · [Deutsch](../de/nfc.md) · [Italiano](../it/nfc.md) · [Português](../pt/nfc.md) · [日本語](../ja/nfc.md) · [한국어](../ko/nfc.md) · [简体中文](../zh-Hans/nfc.md) · [繁體中文](../zh-Hant/nfc.md)

メニュー3では、デバイスの背面にかざした入館カード・交通系カード・タグを読み取り、複製のしやすさを判定します。

<!-- feature: nfc-capture -->
## NFC カードをキャプチャ

**メニューの場所:** `3. [NF] NFC 13.56M` > `1. Capture NFC Badge`

<!-- section: what -->
### できること

13.56 MHz のカードを最大15秒間探し、ID と種類（MIFARE Classic、DESFire EV1/EV2/EV3、NTAG など）を読み取り、安全性の判定とともに保存します（8枠）。カードを読み取った時点で止まり、ホイールを回すと +15 秒延長できます。リーダーが対応するのは 13.56 MHz のカードとタグ（MIFARE、DESFire、NTAG、ISO 14443）だけで、125 kHz の近接カードやキーフォブには対応していません。

<!-- section: when -->
### 使う場面

自分の入館カードや交通系カードの安全性を確かめるとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** 読み取るだけです。自分のカードだけを読んでください。会社の社員証は決してコピーしないでください。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 3. NFC を開き、1. Capture NFC Badge を選んでホイールを押します。
2. カードをデバイスの背面に平らに当てます。見つからない場合は、背面や縁に沿ってゆっくり動かしてください。
3. 表示されたカードを読み、ホイールか OK を押します。

![NFC カードをキャプチャ: 選択されたメニュー項目](../images/nfc-capture-menu.png)

![NFC カードをキャプチャ: 動作中の実行画面](../images/nfc-capture-run.png)

<!-- section: result -->
### 結果の見方

UID と種類が表示されます。GUI の分析一覧では、CLONEABLE または DEFAULT-KEYS は High（複製可能）、既定の鍵がない MIFARE Classic は Medium、DESFire EV2/EV3 は HARDENED（Low）です。「PN532 not detected」はリーダーの故障で、空の結果ではありません。15秒間待ち終えた後の「NOTHING FOUND」は故障ではなく、範囲内に 13.56 MHz のカードがなかったということです。カードには理由が表示されます：「Only 13.56MHz cards; 125kHz fobs can't be read. Try slowly over the back and edges.」建物の入館キーや古い近接カードの多くは 125 kHz で、このハードウェアではまったく読めません。スマホの NFC リーダーでカードの種類を確認してください。画面写真では、カード ID（UID）は伏せ字になっています。

<!-- section: next -->
### 次にすること

続けて 2. MIFARE Key Audit を実行してください。High の場合は DESFire EV2/EV3 カードへの移行を計画してください。

<!-- feature: nfc-keyaudit -->
## MIFARE の鍵の監査

**メニューの場所:** `3. [NF] NFC 13.56M` > `2. MIFARE Key Audit`

<!-- section: what -->
### できること

最後にキャプチャしたカードで、よく知られた工場出荷時の鍵を試します。

<!-- section: when -->
### 使う場面

MIFARE Classic カードをキャプチャした後。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** 自分のカードを読み取るだけです。鍵そのものがパソコンに送られたり、レポートに書かれたりすることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先にカードをキャプチャします（1. Capture NFC Badge）。
2. 3. NFC を開き、2. MIFARE Key Audit を選んでホイールを押します。
3. 結果のカードが表示されるまで、カードを背面に当てたままにします。時間が足りなければホイールを回して +15 秒にします。

![MIFARE の鍵の監査: 選択されたメニュー項目](../images/nfc-keyaudit-menu.png)

<!-- section: result -->
### 結果の見方

赤い「MIFARE KEY VULNERABLE!」は、カードがまだ工場出荷時の鍵を使っていて、読み取りやコピーが可能という意味です。「Default Keys Rejected」なら良好です。STOPPED やリーダーの故障では判定は出ません。

拒否時のカードは「KeyA sector-0 only: 4/4 rejected」と表示されます。セクター0 のキー A だけを工場出荷時の 4 つのキーで試したので、すべてのセクターが安全とは限りません。

<!-- section: next -->
### 次にすること

カードの供給元に鍵の変更を依頼するか、DESFire EV2/EV3 に移行してください。

<!-- feature: nfc-saved -->
## 保存したタグ：エミュレートまたは複製

**メニューの場所:** `3. [NF] NFC 13.56M` > `3. Saved Tags / Play`

<!-- section: what -->
### できること

キャプチャしたカードを一覧にします。1枚選ぶと、デバイスが4秒間そのカードになりすまします。一覧の次の行は、最初に保存したカードを空のカードに書き込みます。

<!-- section: when -->
### 使う場面

自分のリーダーが、コピーしたカード ID を受け付けるか試すとき。

<!-- section: safe -->
### 安全で合法ですか？

> **送信します。** ほかの機器に作用します（カードのエミュレートと書き込み）。自分のリーダーとカードでだけ使ってください。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 3. NFC を開き、3. Saved Tags / Play を選んでホイールを押します。
2. 保存したタグに移動してホイールを押し、4秒以内にデバイスの背面をリーダーにかざします。
3. 複製するには、タグの次の行を選び、空のカードまたは「マジック」カードを背面に当てます。
4. 最後の行を選ぶと抜けます。注意：[Clear Saved NFC Tags] は、保存したすべてのタグを確認なしで一度に削除します。

![保存したタグ：エミュレートまたは複製: 選択されたメニュー項目](../images/nfc-saved-menu.png)

<!-- section: result -->
### 結果の見方

「NFC READER POLLED!」は、リーダーがデバイスと通信したという意味です。ドアやリーダーが受け付けたなら、そのシステムはカード ID だけを信用しています。「NFC TAGS CLEARED」は、Clear の行で一覧が空になったという意味です。

<!-- section: next -->
### 次にすること

High の指摘事項として記録し、より強いカード（DESFire EV2/EV3）とリーダー設定の見直しを計画してください。

<!-- feature: nfc-reset -->
## PN532 バスのリセット

**メニューの場所:** `3. [NF] NFC 13.56M` > `4. Reset PN532 Bus`

<!-- section: what -->
### できること

NFC リーダーと電池残量計への接続をやり直します。

<!-- section: when -->
### 使う場面

NFC の読み取りでリーダーがないと出る、または失敗が続くとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。接続をやり直すだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 3. NFC を開き、4. Reset PN532 Bus を選んでホイールを押します。
2. カードを読んでホイールを押します。

![PN532 バスのリセット: 選択されたメニュー項目](../images/nfc-reset-menu.png)

<!-- section: result -->
### 結果の見方

「PN532 (0x24): ONLINE」ならリーダーが復帰しています。STANDBY はまだ応答していないという意味です。

<!-- section: next -->
### 次にすること

STANDBY のままなら、モジュールを差し直して Settings > 16. Hardware Self-Test を実行してください。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
