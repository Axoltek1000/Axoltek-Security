<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# ガイド付き巡回

[ガイドの目次に戻る](index.md)

言語: [English](../en/field-walk.md) · [Español](../es/field-walk.md) · [Français](../fr/field-walk.md) · [Deutsch](../de/field-walk.md) · [Italiano](../it/field-walk.md) · [Português](../pt/field-walk.md) · [日本語](../ja/field-walk.md) · [한국어](../ko/field-walk.md) · [简体中文](../zh-Hans/field-walk.md) · [繁體中文](../zh-Hant/field-walk.md)

メニュー8では、敷地を歩きながら5つのチェックポイントで電波の強さを記録します。

<!-- feature: walk-checkpoints -->
## チェックポイントの記録と移動

**メニューの場所:** `8. [Wk] Field Walk` > `1. Mark Checkpoint`

<!-- section: what -->
### できること

5段階の巡回です（道路との境界、受付、作業席、門・ガレージ、サーバー室）。チェックポイントを記録すると、その場所の Wi-Fi と Sub-GHz の信号レベルが保存されます。

<!-- section: when -->
### 使う場面

敷地を見回りながら、電波がどこまで漏れているかを見るとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。信号レベルを記録するだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 現在のチェックポイントとして表示されている場所へ行きます（1. Street Boundary から始めます）。
2. 8. Field Walk を開き、1. Mark Checkpoint を選んでホイールを押します。
3. 測定には5秒かかります（回すと +5 秒）。カードを読みます。次のチェックポイントが表示されます。1つ飛ばすには 2. Next Checkpoint を使います。Bluetooth モード中は Mark Checkpoint に Wi-Fi が必要なため、デバイスはまず通常モードで再起動します。

![チェックポイントの記録と移動: 選択されたメニュー項目](../images/walk-checkpoints-menu.png)

<!-- section: result -->
### 結果の見方

「CHECKPOINT LOGGED!」と、Wi-Fi のピークと Sub-GHz のレベルが表示されます。道路との境界で Wi-Fi が強ければ、ネットワークが外から受信できる状態です。

Wi-Fi の値は、その場所で 5 秒間ライブ測定した 1 つのアクセスポイントの最も強い値です。Wi-Fi スキャンで選んだネットワーク、なければ一覧の先頭です。「Target AP not heard here」はこの地点で受信できなかったことを示します。

<!-- section: next -->
### 次にすること

5か所すべてを記録してから、4. Walk Summary を見てください。

<!-- feature: walk-summary -->
## 巡回のまとめとリセット

**メニューの場所:** `8. [Wk] Field Walk` > `4. Walk Summary`

<!-- section: what -->
### できること

完了したチェックポイントの数と主な測定値を表示します。3. Reset Walk Log で5か所すべてを消してやり直せます。

<!-- section: when -->
### 使う場面

巡回の最後、または新しい巡回の前に。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 8. Field Walk を開き、4. Walk Summary を選んでホイールを押します。
2. やり直す場合は、代わりに 3. Reset Walk Log を選びます。

![巡回のまとめとリセット: 選択されたメニュー項目](../images/walk-summary-menu.png)

<!-- section: result -->
### 結果の見方

「Completed: N of 5 Checkpoints」と、道路での Wi-Fi と門での Sub-GHz の測定値が表示されます。GUI は同じ記録をドメイン13のレポートに使います。

<!-- section: next -->
### 次にすること

GUI から無線の指摘事項を書き込んでください。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
