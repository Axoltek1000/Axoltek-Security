<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# 音声とオーディオ

[ガイドの目次に戻る](index.md)

言語: [English](../en/voice-audio.md) · [Español](../es/voice-audio.md) · [Français](../fr/voice-audio.md) · [Deutsch](../de/voice-audio.md) · [Italiano](../it/voice-audio.md) · [Português](../pt/voice-audio.md) · [日本語](../ja/voice-audio.md) · [한국어](../ko/voice-audio.md) · [简体中文](../zh-Hans/voice-audio.md) · [繁體中文](../zh-Hant/voice-audio.md)

メニュー7では、マイク、スピーカー、オフライン音声コマンド、AI ヘルパーを扱います。

<!-- feature: voice-ollama -->
## Ollama に質問（AI のヒント）

**メニューの場所:** `7. [Au] Voice & Mic` > `1. Ask Ollama Voice`

<!-- section: what -->
### できること

直近のスキャン結果の短い要約をローカルの Ollama AI サーバーに送り、1行のセキュリティのヒントを表示します。Wi-Fi や Ollama がなければ、内蔵のヒントを表示します。

<!-- section: when -->
### 使う場面

スキャンの後に、わかりやすい言葉で手早くヒントがほしいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送るのは件数と周波数だけで、送り先は設定した Ollama のアドレスだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先にサーバーを設定し（9. Settings > 2. Set Ollama IP/Host）、Wi-Fi に接続します。
2. 7. Voice & Mic を開き、1. Ask Ollama Voice を選んでホイールを押します。
3. 最大60秒待ち（この時間は延長できません）、カードを読みます。その間も GUI は応答します。

![Ollama に質問（AI のヒント）: 選択されたメニュー項目](../images/voice-ollama-menu.png)

<!-- section: result -->
### 結果の見方

「OLLAMA AI RESPONSE」に AI のヒントが表示されます。「ON-DEVICE AI ADVISOR」はサーバーにつながらず、内蔵のヒントを表示したという意味です。

<!-- section: next -->
### 次にすること

ヒントは参考として扱い、完全なレポートと照らし合わせてください。

<!-- feature: voice-dbmeter -->
## 騒音計（dB）

**メニューの場所:** `7. [Au] Voice & Mic` > `2. Acoustic dB Meter`

<!-- section: what -->
### できること

30秒間（ホイールを回すと +30 秒）音の大きさを測り、平均・最小・最大と、話し声が聞こえたかを表示します。

<!-- section: when -->
### 使う場面

部屋が内密の会話に十分静かか確かめるとき、またはマイクをテストするとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。録音も送信もしません。音量を測るだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 7. Voice & Mic を開き、2. Acoustic dB Meter を選んでホイールを押します。
2. リアルタイムの音量を見ます。回すと +30 秒、BACK で停止。
3. カードを読みます。

![騒音計（dB）: 選択されたメニュー項目](../images/voice-dbmeter-menu.png)

![騒音計（dB）: 動作中の実行画面](../images/voice-dbmeter-run.png)

<!-- section: result -->
### 結果の見方

「Average: N dB SPL」と「Voice / Conversation: ACTIVE」または「Quiet Room」。「Mic returns silence」はマイクの故障です。

表示は「Leq N dB(A) uncal.」と Lmin・Lmax になりました。測定全体の音のエネルギーを A 特性で平均した値です。マイクは校正されていないので、騒音計とではなく測定同士で比べてください。

<!-- section: next -->
### 次にすること

会話が共用スペースに漏れているなら、サウンドマスキングを入れるか会議の場所を変えてください。

<!-- feature: voice-fox -->
## 電波探索トーン（フォックスハント）

**メニューの場所:** `7. [Au] Voice & Mic` > `3. RF Fox-Hunt Tone`

<!-- section: what -->
### できること

Sub-GHz の信号が強くなるほど音程が上がるトーンを鳴らし、隠れた送信機の方へ歩いて近づけるようにします。

<!-- section: when -->
### 使う場面

スペクトラム表示で見つけた送信機の場所を探すとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。現在のバンドで受信するだけです。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先にバンドを合わせます（2. Sub-GHz > 1. Cycle Band）。
2. 7. Voice & Mic を開き、3. RF Fox-Hunt Tone を選んでホイールを押すとオンになります。
3. 歩き回ります。音が高いほど近づいています。
4. もう一度この項目を選ぶとオフになります。

![電波探索トーン（フォックスハント）: 選択されたメニュー項目](../images/voice-fox-menu.png)

<!-- section: result -->
### 結果の見方

「RF FOX-HUNT TONE: ON」と、バンドと現在の信号レベルが表示されます。

<!-- section: next -->
### 次にすること

見つけたら、2. Sub-GHz > 3. Capture Remote で信号をキャプチャしてください。

<!-- feature: voice-bt -->
## Bluetooth ヘッドセットのペアリング

**メニューの場所:** `7. [Au] Voice & Mic` > `4. Pair BT Headset`

<!-- section: what -->
### できること

Bluetooth オーディオ機器を探します。このデバイスのチップは Bluetooth Low Energy にしか対応していないため、従来のヘッドセットは接続できず、画面にその旨が表示されます。

<!-- section: when -->
### 使う場面

この制限を確認するときだけ。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 7. Voice & Mic を開き、4. Pair BT Headset を選んでホイールを押します。
2. 検索の行を選ぶと、デバイスが Bluetooth モードで再起動します（約10秒）。次にいずれかのヘッドセットの行を選んで、メッセージを読みます。
3. 最後の行を選ぶと抜けます。

![Bluetooth ヘッドセットのペアリング: 選択されたメニュー項目](../images/voice-bt-menu.png)

<!-- section: result -->
### 結果の見方

「BT AUDIO UNAVAILABLE」：内蔵スピーカーを使ってください。Bluetooth モードでも同じメッセージです。

<!-- section: next -->
### 次にすること

Bluetooth モードは、BLE メニューで BACK を押す、5分間操作しない、または Wi-Fi か音声の項目（例：5. Voice Commands）を選ぶと抜けられ、デバイスは通常モードで再起動します。

<!-- feature: voice-commands -->
## 音声コマンド

**メニューの場所:** `7. [Au] Voice & Mic` > `5. Voice Commands`

<!-- section: what -->
### できること

インターネットなしで、デバイス上で短い英語の音声コマンドを認識します。「Hi ESP」と言ってから、「scan network」「battery status」「start canary」「volume up」などのコマンドを言います。コマンドはメニューと同じ画面を開きます。

<!-- section: when -->
### 使う場面

現場で手を使わずに操作したいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。音声はデバイス上で処理されます。何かを変更するコマンド（canary のオン／オフ、音量）は、YES に回してホイールを押すまで待ちます。音声で送信することはありません。Bluetooth モード中は音声コマンドがオフです。5. Voice Commands を選ぶと、デバイスはまず通常モードで再起動します。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 7. Voice & Mic を開き、5. Voice Commands を選んでホイールを押します。
2. 「Hi ESP」と言い、ビープ音の後にコマンドを言います。ホイールを押せば、ウェイクワードなしで話すこともできます。
3. 設定を変えるコマンドでは、15秒以内に YES に回してホイールを押します。
4. OK を押す（またはホイールを長押しする）と抜けます。

![音声コマンド: 選択されたメニュー項目](../images/voice-commands-menu.png)

![音声コマンド: 動作中の実行画面](../images/voice-commands-run.png)

<!-- section: result -->
### 結果の見方

「Heard:」に聞き取ったコマンド、「Result:」に結果が表示されます。「scan network」は Wi-Fi スキャンの実行画面を開きます。「Unavailable」は音声モデルが入っていないという意味です。

<!-- section: next -->
### 次にすること

この画面を開かずに音声を使うには、6. Wake Word On/Off をオンにしてください。

<!-- feature: voice-wake -->
## ウェイクワードのオン／オフ

**メニューの場所:** `7. [Au] Voice & Mic` > `6. Wake Word On/Off`

<!-- section: what -->
### できること

「Hi ESP」のバックグラウンド待ち受けをオン／オフします。オンにするとメインメニューからでも音声コマンドが使え、設定は再起動後も残ります。

<!-- section: when -->
### 使う場面

いつでも音声で操作したいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。電池を少し多く使います。ほかのマイク機能が動いている間は一時停止します。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 7. Voice & Mic を開き、6. Wake Word On/Off を選んでホイールを押します。
2. カードを読みます（WAKE WORD: ON または OFF）。

![ウェイクワードのオン／オフ: 選択されたメニュー項目](../images/voice-wake-menu.png)

<!-- section: result -->
### 結果の見方

ON：いつでも「Hi ESP」と言ってからコマンドを言えます。OFF：マイクが解放されます。Bluetooth モード中はウェイクワードが常にオフで、通常モードで再起動すると戻ります。

<!-- section: next -->
### 次にすること

必要ないときはオフにして電池を節約してください。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
