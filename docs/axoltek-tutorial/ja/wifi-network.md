<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Wi-Fi とネットワークツール

[ガイドの目次に戻る](index.md)

言語: [English](../en/wifi-network.md) · [Español](../es/wifi-network.md) · [Français](../fr/wifi-network.md) · [Deutsch](../de/wifi-network.md) · [Italiano](../it/wifi-network.md) · [Português](../pt/wifi-network.md) · [日本語](../ja/wifi-network.md) · [한국어](../ko/wifi-network.md) · [简体中文](../zh-Hans/wifi-network.md) · [繁體中文](../zh-Hant/wifi-network.md)

メニュー1では周囲の Wi-Fi を調べ、デバイスを自分のネットワークに接続した後は、そのネットワークへの侵入を見張ります。

Bluetooth モード中に Wi-Fi の項目を選ぶと、デバイスはまず通常モードで再起動します（約10秒）。その後、LAN ツール、Net diagnostics、WireGuard は保存済みの Wi-Fi に接続するまで最大20秒待ちます。

<!-- feature: wifi-scan -->
## アクセスポイントのスキャンと点検

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `1. Scan & Inspect APs`

<!-- section: what -->
### できること

周囲の Wi-Fi ネットワークを一覧にし（アクティブとパッシブの3回、最大約12秒）、それぞれを評価します。オープン、古い WEP/WPA、WPA2 のみ、非公開、外まで強く漏れている電波など。

<!-- section: when -->
### 使う場面

自分の Wi-Fi の安全性を確認したいとき、または外部の人が道路から何を見られるか知りたいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。ネットワークの告知を聞くだけで、接続はしません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 1. Wi-Fi を開き、1. Scan & Inspect APs を選んでホイールを押します。
2. スキャンが終わるまで待ちます（最大約12秒。すべての回が終わればすぐに終了します）。
3. ホイールを回してネットワークを順に見ます。危険度の高いものから表示されます。
4. ホイールか OK を押して終了します。

![アクセスポイントのスキャンと点検: 選択されたメニュー項目](../images/wifi-scan-menu.png)

![アクセスポイントのスキャンと点検: ネットワークの一覧（名前は伏せ字）](../images/wifi-scan-run.png)

<!-- section: result -->
### 結果の見方

各カードに、深刻度（CRIT、HIGH、MED、LOW、PASS）、チャンネルと電波の強さ、弱点（WEAK）、対処（FIX、例：「Enable WPA3-SAE/PMF」）が表示されます。画面写真では、ネットワーク名は WiFi-01 と伏せ字になっています。

<!-- section: next -->
### 次にすること

最も弱いネットワークからルーターで直してください。音声コマンド「scan network」でも同じスキャンが始まります。

<!-- feature: wifi-sniff -->
## プローブと EAPOL の受信

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `2. Probe/EAPOL Sniff`

<!-- section: what -->
### できること

120秒間 Wi-Fi の通信を受信し、プローブ要求（既知のネットワークを探すスマホ）、EAPOL ハンドシェイク（接続する機器）、認証解除フレームの数を数えます。

<!-- section: when -->
### 使う場面

周囲の機器がどれだけ電波を出しているか、または誰かが機器を Wi-Fi から切断していないかを見るとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** 受信するだけですが、通りがかりの人のスマホのフレームも数えます。テストに必要な分だけ集めてください。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 1. Wi-Fi を開き、2. Probe/EAPOL Sniff を選んでホイールを押します。
2. カウントダウン（120秒）を見ます。ホイールを回すと +60 秒、BACK で早めに止めます。
3. 2行目に、チャンネル 1〜13 を切り替えているか、1つのチャンネルに固定されているか（例：デバイスが Wi-Fi に接続中）が表示されます。
4. 終了カードを読み、ホイールか OK を押します。

![プローブと EAPOL の受信: 選択されたメニュー項目](../images/wifi-sniff-menu.png)

![プローブと EAPOL の受信: 動作中の実行画面](../images/wifi-sniff-run.png)

<!-- section: result -->
### 結果の見方

プローブ、EAPOL、認証解除、ビーコンの数が表示されます。ビーコンすら0なら、非常に静かな場所か Wi-Fi の受信故障です。赤い認証解除フレームは、どこかのネットワークが攻撃されている可能性を示します。

<!-- section: next -->
### 次にすること

自分のネットワークで認証解除フレームが見つかったら、ルーターで Protected Management Frames（802.11w）を有効にしてください。

<!-- feature: wifi-portal -->
## キャプティブポータルによる意識向上テスト

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `3. Captive Portal AP`

<!-- section: what -->
### できること

ログインページ付きの偽のゲスト用 Wi-Fi ホットスポットを作り、人が知らないネットワークに接続してしまうかを確かめます。閲覧数と同意数を数えるだけで、パスワードを求めたり保存したりはしません。

<!-- section: when -->
### 使う場面

自社の敷地内で、許可を得て計画した従業員向けの意識向上訓練のときだけ。

<!-- section: safe -->
### 安全で合法ですか？

> **送信します。** 実在の人が接続できる Wi-Fi を送信します。同意を得たうえで使い、終わったらすぐに止めてください。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 1. Wi-Fi を開き、3. Captive Portal AP を選んでホイールを押します。設定一覧が開きますが、まだ何も送信しません。
2. 任意：2. Tpl に移動して押すと、ページのデザインが変わります。
3. 1. [START Captive Portal] に移動し、ホイールを押して開始します。注意：3. Preset、4. CloneAP、5. Custom SSID を選んでも、その名前でホットスポットが始まります。
4. 終わったら 1. [STOP Portal AP] を選び、次に 6. [Back to Menu] を選びます。

![キャプティブポータルによる意識向上テスト: 選択されたメニュー項目](../images/wifi-portal-menu.png)

<!-- section: result -->
### 結果の見方

見出しに PORTAL ON と V（閲覧数）、C（同意した人数）が表示されます。数字が大きければ従業員への教育が必要です。

<!-- section: next -->
### 次にすること

ポータルを止め、不要な集計を消し、知らない Wi-Fi の危険について従業員に説明してください。

<!-- feature: wifi-wids -->
## 認証解除の WIDS チェック

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `4. Deauth WIDS Check`

<!-- section: what -->
### できること

スニッフと同様の60秒の受信で、認証解除攻撃に注目します（簡易的な無線侵入検知）。

<!-- section: when -->
### 使う場面

はっきりした理由なく Wi-Fi が何度も切れるとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。受信するだけで、デバイスが認証解除フレームを送ることはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 1. Wi-Fi を開き、4. Deauth WIDS Check を選んでホイールを押します。
2. 60秒動かします（回すと +30 秒、BACK で停止）。
3. 終了カードを読みます。

![認証解除の WIDS チェック: 選択されたメニュー項目](../images/wifi-wids-menu.png)

![認証解除の WIDS チェック: 動作中の実行画面](../images/wifi-wids-run.png)

<!-- section: result -->
### 結果の見方

「Deauth/WIDS Alerts」が0より大きい（赤表示）場合、近くで認証解除フレームが見つかっています。

<!-- section: next -->
### 次にすること

アクセスポイントの近くでもう一度試し、警告が続くならルーターで 802.11w を有効にし、ネットワークの管理者に知らせてください。

<!-- feature: wifi-tripwire -->
## ネットワークトラップ（LAN Tripwire）

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `5. LAN Tripwire`

<!-- section: what -->
### できること

ネットワーク上のデバイス自身のアドレスで、おとりのサービスポート（SSH、SMB、RDP など）を開きます。誰も接続するはずがないので、接続があればそれ自体が警報です。

<!-- section: when -->
### 使う場面

家庭やオフィスのネットワークの、安価な早期警報センサーとして。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。デバイス自身で待ち受けるだけで、外へ接続することはありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. まず自分の Wi-Fi に接続します：9. Settings > 1. Connect Local WiFi。
2. 1. Wi-Fi を開き、5. LAN Tripwire を選んでホイールを押します。
3. ホイールを押すと有効／無効が切り替わります。ホイールを回すと検知記録をスクロールします。
4. OK/BACK を押す（またはホイールを長押し）と画面を抜けます。トラップはバックグラウンドで動き続けます。Bluetooth モード中は、デバイスはまず通常モードで再起動し、保存済みの Wi-Fi への接続を待ちます。

![ネットワークトラップ（LAN Tripwire）: 選択されたメニュー項目](../images/wifi-tripwire-menu.png)

<!-- section: result -->
### 結果の見方

各検知には、時刻、相手のアドレスとポート、送られてきた最初の数バイト（「peek」）が表示されます。1件でもあれば、何かがネットワークを探っています。

<!-- section: next -->
### 次にすること

そのアドレスの機器を探してください。GUI の通知サービスで、この警報をスマホに送ることもできます。

<!-- feature: wifi-baseline -->
## ネットワークの基準を保存

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `6. Set LAN Baseline`

<!-- section: what -->
### できること

ネットワークを穏やかに調べ（1秒あたり約17件の問い合わせ、最大45秒）、今ある機器の一覧を保存します。調査は早めに終わることがあり、その場合も完了として扱われます。新規機器の監視はこれと比較します。

<!-- section: when -->
### 使う場面

ネットワーク上の機器がすべて自分のものだとわかっているときに一度だけ。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。「誰がいるか」を尋ねるだけで、機器にログインしたりスキャンしたりはしません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先に自分の Wi-Fi に接続します（9. Settings > 1）。
2. 1. Wi-Fi を開き、6. Set LAN Baseline を選んでホイールを押します。
3. ホイールを押すと調べて保存します。以前の基準は置き換わります。
4. 進行バーが終わるのを待ち、OK/BACK で抜けます（調査中の OK は中止になります）。

![ネットワークの基準を保存: 選択されたメニュー項目](../images/wifi-baseline-menu.png)

<!-- section: result -->
### 結果の見方

「Saved baseline: N devs」が記録された機器の数です。

<!-- section: next -->
### 次にすること

「7. New-Device Watch」をオンにしてください。

<!-- feature: wifi-watch -->
## 新規機器の監視

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `7. New-Device Watch`

<!-- section: what -->
### できること

数分ごと（既定は10分）にネットワークを調べ、新しい機器、ルーターのアドレスの変化（ARP スプーフィングの兆候）、乗っ取られたように見える DNS 応答、キャプティブポータルの変化を知らせます。

<!-- section: when -->
### 使う場面

どの機器があるべきかわかっている家庭や小さなオフィスで。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。基準と同じ穏やかな調査で、ポートスキャンはしません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先に基準を保存します（6. Set LAN Baseline）。
2. 1. Wi-Fi を開き、7. New-Device Watch を選んでホイールを押します。
3. ホイールを押すと監視のオン／オフが切り替わります。回すと警告をスクロールします。
4. OK/BACK で抜けます。監視は続きます。

![新規機器の監視: 選択されたメニュー項目](../images/wifi-watch-menu.png)

<!-- section: result -->
### 結果の見方

「Base」と「Now」で、予定していた機器の数と見えている機器の数がわかります。赤い DNS:HIJACK? や Net:PORTAL は要注意です。ランダムなアドレスを使うスマホは毎日新しく見えることがあります。

<!-- section: next -->
### 次にすること

見覚えのない機器を 8. Show LAN Devices とルーターで確認してください。

<!-- feature: wifi-devices -->
## ネットワーク上の機器を表示

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `8. Show LAN Devices`

<!-- section: what -->
### できること

ネットワークで見つかった機器を、アドレスとハードウェア ID とともに一覧にします。調査は最大45秒で、早めに終わることもあります（完了扱い）。画面写真では、アドレスとハードウェア ID は伏せ字になっています。

<!-- section: when -->
### 使う場面

いまネットワークに何がつながっているか知りたいとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。読み取り専用の一覧です。ホイールを押すと基準と同じ穏やかな調査をします。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 1. Wi-Fi を開き、8. Show LAN Devices を選んでホイールを押します。
2. 回してスクロールします。ホイールを押すと再調査します。
3. OK/BACK で抜けます。

![ネットワーク上の機器を表示: 選択されたメニュー項目](../images/wifi-devices-menu.png)

<!-- section: result -->
### 結果の見方

赤い * は基準にない機器です。r はランダム（プライベート）アドレスで、スマホによくあります。ルーターは緑で表示されます。

<!-- section: next -->
### 次にすること

* の機器をすべて特定してください。知らない機器があれば Wi-Fi のパスワードを変えてください。

<!-- feature: wifi-diag -->
## ネットワーク診断

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `9. Net Diagnostics`

<!-- section: what -->
### できること

ポケットサイズのネットワークテスターです。Wi-Fi 接続の詳細、IP／ゲートウェイ／DNS、ping、DNS 検索、1つの TCP ポートの確認、遅延と速度を調べます。1回の実行は最大50秒で、その間も GUI は応答し、実行を止めることもできます。

<!-- section: when -->
### 使う場面

「インターネットが遅い」ときや、ある機器がサーバーにつながらないとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。各テストは頼んだときに1つの相手だけを対象にします。ポートスキャナーではありません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先に Wi-Fi に接続します（9. Settings > 1）。
2. 1. Wi-Fi を開き、9. Net Diagnostics を選んでホイールを押します。
3. テストに移動し、ホイールを押して実行します。Target> と Port> で対象を変えられます。
4. OK/BACK を押す（または [Back] を選ぶ）と抜けます。

![ネットワーク診断: 選択されたメニュー項目](../images/wifi-diag-menu.png)

![ネットワーク診断: 動作中の実行画面](../images/wifi-diag-run.png)

<!-- section: result -->
### 結果の見方

PING OK か PING FAILED、DNS OK か DNS FAILED、そして所要時間が表示されます。ゲートウェイへの ping が失敗するなら Wi-Fi、ping は通るのに DNS が失敗するなら DNS が原因です。

<!-- section: next -->
### 次にすること

最初に失敗した層から直してください（Wi-Fi、ルーター、DNS、サーバーの順）。

<!-- feature: wifi-wireguard -->
## WireGuard VPN

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `10. WireGuard VPN`

<!-- section: what -->
### できること

デバイスを自分の WireGuard VPN サーバーにつなぎ、信頼できないネットワークでは通信を VPN 経由にします。

<!-- section: when -->
### 使う場面

公衆 Wi-Fi で、または外出先から自宅のネットワークに入るとき。

<!-- section: safe -->
### 安全で合法ですか？

**送信しません。** はい。鍵は GUI から USB ケーブル経由でしか読み込めず、表示も返送もされません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. GUI から USB 経由で VPN 設定を読み込みます（Wireless タブ > WireGuard VPN）。
2. デバイスで 1. Wi-Fi > 10. WireGuard VPN を開きます。
3. Connect VPN を選んでホイールを押します。Status / Details で状態がわかります。
4. 終わったら Disconnect VPN を選びます。OK/BACK で抜けます。

![WireGuard VPN: 選択されたメニュー項目](../images/wifi-wireguard-menu.png)

<!-- section: result -->
### 結果の見方

タイトルが UP なら接続中、READY は設定済みだがオフ、NO CFG は設定が読み込まれていない状態です。

<!-- section: next -->
### 次にすること

デバイスが Wi-Fi に接続するたびに VPN を使いたい場合だけ、Auto-connect をオンにしてください。

<!-- feature: wifi-travel -->
## トラベルルーター

**メニューの場所:** `1. [Wi] Wi-Fi/Network` > `11. Travel Router`

<!-- section: what -->
### できること

デバイスが接続した Wi-Fi（ホテルなど）を、デバイス自身の保護されたホットスポットとして共有し、パソコンやスマホからはデバイスしか見えないようにします。タイマー（既定60分）で自動的にオフになります。

<!-- section: when -->
### 使う場面

旅行中に、自分の機器を共有ネットワークから切り離したいとき。

<!-- section: safe -->
### 安全で合法ですか？

> **送信します。** Wi-Fi ホットスポットを送信します。自分の機器のためだけに使ってください。パスワードはデバイスの画面にしか表示されません。送信を伴う機能を使う前に、[docs/LEGAL.md](../../LEGAL.md)（第3節）のルールを読んでください。

<!-- section: steps -->
### 操作手順

1. 先に上流の Wi-Fi に接続します（9. Settings > 1）。
2. 1. Wi-Fi を開き、11. Travel Router を選んでホイールを押します。
3. Start Hotspot を選びます。Show SSID + Password でデバイス上に接続情報を表示します。
4. 終わったら Stop Hotspot を選びます。[Back] で抜けるとバックグラウンドで動き続けます。

![トラベルルーター: 選択されたメニュー項目](../images/wifi-travel-menu.png)

<!-- section: result -->
### 結果の見方

状態の行に、接続中の台数とオフになるまでの時間が表示されます。動作中はデバイスのペアリング用ホットスポットが止まるので、GUI には USB ケーブルを使ってください。

<!-- section: next -->
### 次にすること

離れるときはホットスポットを止めてください。新しいグループと共有する前に New Password を使ってください。

---

このガイドは Axoltek の一部で、他のドキュメントと同じく Apache-2.0 ライセンスで公開されています（REUSE.toml を参照）。画面写真はプライバシーモードの実機から撮影したもので、アドレス、ネットワーク名、コードは伏せ字になっています。すべての言語で共通です。
