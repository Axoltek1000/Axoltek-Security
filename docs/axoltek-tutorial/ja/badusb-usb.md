<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# BadUSB と USB ツール

[ガイドの目次に戻る](index.md)

言語: [English](../en/badusb-usb.md) · [Español](../es/badusb-usb.md) · [Français](../fr/badusb-usb.md) · [Deutsch](../de/badusb-usb.md) · [Italiano](../it/badusb-usb.md) · [Português](../pt/badusb-usb.md) · [日本語](../ja/badusb-usb.md) · [한국어](../ko/badusb-usb.md) · [简体中文](../zh-Hans/badusb-usb.md) · [繁體中文](../zh-Hant/badusb-usb.md)

メニュー6には、USB セキュリティのチェックリストと、SD カードをパソコンと共有するためのツールがあります。

<!-- feature: usb-hidcards -->
## USB セキュリティのチェックカード

**メニューの場所:** `6. [bU] BadUSB HID` > `1. Safe HID Verify`

<!-- section: what -->
### できること

項目1〜4（Safe HID Verify、Run DuckyScript、Check USB Lockout、Reset HID State）は、USB キーボードを使った攻撃についてのチェックカードを表示します。ロック中のパソコンが知らない USB キーボードをブロックするか確認してください。このファームウェアでは何も入力しません。

<!-- section: when -->
### 使う場面

USB 機器に関するポリシーを見直すとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** カードを表示するだけです。キー入力テストの仲間に分類されるため、GUI は入力による確認を求めます。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 6. BadUSB HID を開き、項目1〜4のどれかを選んでホイールを押します。
2. カードを読んでホイールを押します。

![USB セキュリティのチェックカード: 選択されたメニュー項目](../images/usb-hidcards-menu.png)

<!-- section: result -->
### 結果の見方

カードには確認項目（例：「Win+R Lock-Screen Check」）と、確かめるべきポリシーが表示されます。

カードのタイトルは「GUIDANCE ONLY - not tested」です。コンピューターには何も送っていないので、合格ではなくチェックリストです。

<!-- section: next -->
### 次にすること

パソコンの USB 機器制御ポリシーを確認してください。

<!-- feature: usb-sddrive -->
## USB SD ドライブ（USB テストセッション）

**メニューの場所:** `6. [bU] BadUSB HID` > `5. USB SD Drive`

<!-- section: what -->
### できること

USB テストセッションを1回開始します。パソコンからデバイスの SD カードが USB ドライブ（読み取り専用または読み書き）として見えます。MicroSD カードが必要で、カードがないとセッションを開始できません（Settings > 16. Hardware Self-Test の MicroSD の行を確認してください）。セッション中は GUI の USB 接続が切れ、終了後にデバイスが再起動します。

<!-- section: when -->
### 使う場面

GUI を使わずに SD カードからキャプチャやログをコピーしたいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** USB 接続を切り替えるため、ホイールを物理的に2秒間押し続ける必要があり、パソコンから開始されることはありません。読み書きモードでは、パソコンがファイルを変更・削除できます。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 6. BadUSB HID を開き、5. USB SD Drive を選んでホイールを押します。
2. SD drive read-only（推奨）に移動してホイールを押します。
3. ホイールを2秒間押し続けて確定します（OK で取り消し）。
4. ファイルをコピーしたら、デバイスでセッションを終了します。15分たつと自動的に終わり、デバイスが再起動します。

![USB SD ドライブ（USB テストセッション）: 選択されたメニュー項目](../images/usb-sddrive-menu.png)

<!-- section: result -->
### 結果の見方

パソコンに新しいドライブが表示されます。再起動後、デバイスは通常の USB ポートに戻ります。

<!-- section: next -->
### 次にすること

再起動後に GUI を接続し直してください。

<!-- feature: usb-info -->
## USB モードとビルド

**メニューの場所:** `6. [bU] BadUSB HID` > `6. USB Mode / Build`

<!-- section: what -->
### できること

どのファームウェア（標準版か USB ツール版）が動いているか、どう切り替えるかを説明します。

<!-- section: when -->
### 使う場面

デバイスがパソコンで期待どおりに認識されないとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。情報を表示するだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 6. BadUSB HID を開き、6. USB Mode / Build を選んでホイールを押します。
2. ホイールを回してスクロールし、OK で抜けます。

![USB モードとビルド: 選択されたメニュー項目](../images/usb-info-menu.png)

![USB モードとビルド: 動作中の実行画面](../images/usb-info-run.png)

<!-- section: result -->
### 結果の見方

「USB MODE: DEFAULT BUILD」または「TOOLS BUILD」と、復旧手順が表示されます。

<!-- section: next -->
### 次にすること

v2.9.5 から、バッテリーで動作中にケーブルを抜き差しした後でパソコンがデバイスを認識しなくなっても、標準ビルドは数秒以内に自動でパソコンに再接続することがあります（実機ではまだ確認されていません）。それでも認識しない場合は、もう一度抜き差しするか、ホイールを押したままケーブルを差し込んで復旧モードに入ってください。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
