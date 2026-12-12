<!-- translation: lang=ja source=docs/user/en/credentialed-collection.md source-sha256=a27498b554ab status=machine reviewed-by= -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# コンピューターの中を確認（認証付きチェック）

[ガイドの目次に戻る](index.md)

*スクリーンショットは現在追加中です。それまでの間、このページの画像は表示されない場合があります。*

<!-- section: what-it-is -->
## この機能でできること

通常のスキャンは、コンピューターを外側から見ます。プログラムが訪問者に見せるバージョン番号から、どの更新プログラムが足りないかを推測することしかできません。こうした推測は、レポートで **潜在的** と表示されます。

認証付きチェックでは、Axoltek はあなたが用意したアカウントでコンピューターにサインインし、次の情報を読み取ります：

- インストールされている更新プログラムとプログラム
- ウイルス対策、ディスクの暗号化、ファイアウォール、リモートデスクトップなどのセキュリティ設定

これによりレポートでは、どの修正が足りないかを確実に示せるようになり（**確認済み**）、以前の推測のうちどれが誤りだったかも示せます（**問題なしと確認**）。Axoltek は、サインインしたコンピューター上で何かを変更することは決してありません。実行したすべてのコマンドは証拠ログに記録されます。

<!-- section: before-you-start -->
## 始める前に

次のものが必要です：

- コンピューターの所有者からの **書面による許可**。許可の記録に含まれていないコンピューターには、Axoltek はサインインしません。
- **Tier 2：** **02 · 実行 Tier & ガバナンス** カードで Tier 2 を選んでください。Tier 1 では、カードに「Tier 2 で使用できます。」と表示されます。
- **Windows コンピューターの場合：** Windows リモート管理（WinRM）が有効になっている必要があります。できれば暗号化された HTTPS 接続を使ってください。IT 管理者がグループポリシーで設定できます。また、対象のコンピューターだけでローカル管理者権限を持つ、スキャン専用のアカウントも必要です。ドメイン管理者のアカウントは使わないでください。
- **Linux サーバーや Unix サーバーの場合：** Axoltek を実行するコンピューターに OpenSSH クライアントが必要です。また、各サーバーに、鍵によるサインインを受け付けるスキャン用アカウントが必要です。Linux ではパスワードは使いません。

IT 管理者向けの技術的な詳細は、[インストールガイド](install.md) に記載されています。

**コンピューターの中を確認（認証付きチェック）** カードを開きます。5 つのタブで手順を順に案内します：**1 許可**、**2 サインイン情報**、**3 サーバーの識別情報**、**4 管理者チェック**、**5 確認と実行**。

![5 つのタブがある認証付きチェックのカード](../../../tools/axoltek/tutorial/img/ja/cred-overview.png)

**ドメインに参加していない Windows コンピューター**（家庭や小規模オフィス）も、暗号化された HTTPS 接続と、各コンピューターのローカルアカウントを使って確認できます。方法は手順 2 で説明します。

<!-- section: step1-permission -->
## ステップ 1：サインインしてよいコンピューターを選ぶ

1. **Windows コンピューター**、**Linux / Unix サーバー**、またはその両方にチェックを入れます。所有者が書面で許可したものだけにチェックを入れてください。
2. チェックは変更するとすぐに保存されます。保存済みの許可の記録がチェックしたすべての種類のコンピューターを含むと、カード上部のラベルが緑色になります。チェックと記録が一致しない場合は、黄色の注意が表示されます。

![ステップ 1：Windows コンピューターと Linux サーバーを選ぶ](../../../tools/axoltek/tutorial/img/ja/cred-step1-permission.png)

<!-- section: step1-record -->
## ステップ 1（続き）：書面による許可を記録する

チェックボックスの下に **書面による許可（認可記録）** があります。Axoltek はこれを使って、どのコンピューターにいつまでサインインしてよいかを判断します。

1. **許可のテンプレートを開く（弁護士に確認してもらってください）** を押します。テンプレートに記入して署名をもらい、署名済みの控えを保管してください。
2. 許可を与えた人の氏名、役職、組織名を入力します。
3. **許可を与えた立場** で、**これらのコンピューターの所有者** か **所有者から任された担当者（委任）** を選びます。委任の場合は、契約番号などの参照番号も入力します。
4. **署名済み文書の参照番号** と **署名日** を入力します。
5. **署名済みの文書を選んでフィンガープリントを計算** で署名済みの文書を選びます。ファイルはあなたのコンピューターから出ません。ページはその SHA-256 フィンガープリントを計算するだけで、後で文書が変更された場合にそれを検出できるようにします。
6. 許可の開始日と終了日を設定します。Axoltek はこの期間外にはサインインしません。
7. 対象となる Windows コンピューターと Linux サーバーを、1 行に 1 つのアドレスまたは範囲で入力します。たとえば `192.0.2.10` や `192.0.2.0/24` です。スキャン用アカウントの名前を入力してください。パスワードは決して入力しないでください。Windows コンピューターの場合は **サインイン方法** も選びます：**暗号化された HTTPS（推奨）**、またはコンピューターが Windows ドメインに参加している場合は **Kerberos（Windows ドメイン）** か **Negotiate（Windows ドメイン）** です。
8. IT 業者やクラウド事業者など、ほかの誰かが管理しているコンピューターがある場合は、**他者が運用しているシステムを追加** を押し、その相手の同意も記録します。
9. **記録者（あなたの名前）** にあなたの名前を入力し、**許可の記録を保存** を押します。

不足しているものがある場合は、「先に次の点を修正してください：」に続けて、直すべき項目がページに一覧で表示されます。

![書面による許可のフォーム](../../../tools/axoltek/tutorial/img/ja/cred-step1-record.png)

<!-- section: step2-windows -->
## ステップ 2：Windows コンピューターのサインイン情報

まず **これらのコンピューターは Windows ドメインに参加しています** または **これらのコンピューターはドメインに参加していません（家庭 / 小規模オフィス）** を選びます。選択はすぐに保存されます。以下の手順はドメイン用です。ドメインに参加していないコンピューターについては次のセクションを参照してください。

1. **Windows ドメイン名**（ドットを含む完全な名前。例：corp.example.com）、**サービスアカウント**、**サービスアカウントのパスワード** を入力します。
2. **読み取る内容** を開くと、Axoltek が何を読み取るのかを正確に確認できます：Windows のバージョンと更新プログラム、インストールされているプログラムの一覧、セキュリティ設定です。
3. 任意ですが、おすすめの手順です：1 台のコンピューターのアドレスを入力して **1 台でテスト** を押します。そのコンピューターに対してだけ、読み取り専用のチェックを 1 回実行します。

パスワードはこの実行でのみ使われます。保存されることも、ログに書き込まれることも、AI サービスに送信されることもありません。安全のため、テストの後はパスワード欄が空になります。評価を実行する前に、もう一度入力してください。

![ステップ 2：Windows のサインイン情報](../../../tools/axoltek/tutorial/img/ja/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## ドメインに参加していない Windows コンピューター <!-- gui-generated -->

ドメインではなくワークグループに属している Windows コンピューターでは、**これらのコンピューターはドメインに参加していません（家庭 / 小規模オフィス）** を選びます。確認するには、そのコンピューターで **［設定］>［システム］>［バージョン情報］** を開き、**ドメインまたはワークグループ** を選びます。開いたウィンドウに **ワークグループ:**（多くの場合 `WORKGROUP`）と表示されていればドメインに参加していません。**ドメイン:** と表示されていればドメインに参加しています。このとき Axoltek は次のようにサインインします。

- 各コンピューター上にある専用の標準アカウント（Remote Management Users グループのローカルアカウント）を使います。ご自分のアカウントは使いません。
- 暗号化された HTTPS（ポート `5986`）だけを使います。許可の記録（手順 1）で **サインイン方法** として **暗号化された HTTPS（推奨）** を選んでください。
- すべての証明書を確認します。Axoltek は証明書の確認を無効にせず、信頼されたホストの一覧（`TrustedHosts`）を変更せず、どのコンピューターの設定も変更しません。

Axoltek のウィンドウでもガイドのこの部分を表示できます。手順 2 で **このコンピューターにほかのコンピューターの証明書を信頼させる方法** を開き、**設定とクリーンアップのコマンドを表示** を押してください。そのボタンの下にある **コマンドを作成** を使うと、1 台のコンピューターのアドレスと名前が入力された状態になり、各ブロックを変更せずにコピーできます。

**1. 確認する各コンピューターで**、**管理者として実行** で開いた PowerShell でこれらのコマンドを一度実行します。`192.0.2.14` をそのコンピューターのアドレスに、`192.0.2.50` を Axoltek を実行するコンピューターのアドレスに、`PC-NAME` をそのコンピューターの名前に置き換えてから、ブロック全体を一度に貼り付けて（Ctrl+V）Enter キーを押してください。証明書には、Axoltek に入力するアドレスが記載されている必要があります。コマンドはまず、現在のリモート管理の設定を（ProgramData フォルダーの `axoltek-winrm-before.xml` ファイルに）保存し、クリーンアップで元に戻せるようにします。リモート管理を有効にすると Windows のリモート UAC の設定が変わることがあるため、コマンドはその設定も元に戻します。このコンピューターでリモート管理がすでに使われている場合（たとえば別の管理ツール）は、実行する前に設定した人に確認してください。この設定は既存の HTTPS リスナーを置き換え、暗号化されていないリスナーを削除します。

```powershell
# Write down how remote management is set up now, so the clean-up can put it back
$svc = Get-Service WinRM
$state = [ordered]@{
  StartType = [string]$svc.StartType
  Running   = ($svc.Status -eq "Running")
  Listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { $_.Keys -join ";" })
  HttpRules = @(Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
                Where-Object Enabled -eq "True" | ForEach-Object Name)
}

# Standard scanning account (not an administrator), member of Remote Management Users (S-1-5-32-580)
$pw = Read-Host -AsSecureString "Password for the scanning account"
New-LocalUser -Name "axoltek-scan" -Password $pw -Description "Axoltek read-only scan account"
Add-LocalGroupMember -SID "S-1-5-32-580" -Member "axoltek-scan"
Remove-Variable pw

# Turn on Windows Remote Management, then put remote UAC back exactly as it was
$uac = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
$uacBefore = (Get-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue).LocalAccountTokenFilterPolicy
Enable-PSRemoting -SkipNetworkProfileCheck -Force
if ($null -eq $uacBefore) { Remove-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -ErrorAction SilentlyContinue }
else { Set-ItemProperty -Path $uac -Name LocalAccountTokenFilterPolicy -Value $uacBefore }

# Certificate that names this computer's address and name; it can only identify this server
# (not a certificate authority, server authentication only), its private key cannot be exported
$cert = New-SelfSignedCertificate -CertStoreLocation Cert:\LocalMachine\My -Subject "CN=PC-NAME" `
  -TextExtension @("2.5.29.17={text}IPAddress=192.0.2.14&DNS=PC-NAME",
                   "2.5.29.19={critical}{text}ca=false",
                   "2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbPrint $cert.Thumbprint -Force

# No unencrypted listener (skip this if something else on this computer uses it), and switch off
# the built-in unencrypted remote management firewall rules that were not on before
Get-ChildItem WSMan:\localhost\Listener | Where-Object { $_.Keys -contains "Transport=HTTP" } |
  Remove-Item -Recurse -Force
Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
  Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule

# Port 5986 from the computer that runs Axoltek only
New-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS" -Direction Inbound -Protocol TCP -LocalPort 5986 `
  -RemoteAddress 192.0.2.50 -Action Allow

# Save the earlier state and this certificate's thumbprint for the clean-up
$state.Thumbprint = $cert.Thumbprint
[pscustomobject]$state | Export-Clixml "$env:ProgramData\axoltek-winrm-before.xml"

# Public certificate only (no private key) for the computer that runs Axoltek; write down the thumbprint
Export-Certificate -Cert $cert -FilePath "$env:PUBLIC\PC-NAME-winrm.cer"
$cert.Thumbprint
```

`-SkipNetworkProfileCheck` を使うと、Windows がネットワークをパブリックと見なしている場合でもリモート管理を有効にできます。パブリック ネットワークでは、Windows は組み込みのリモート管理用ファイアウォール規則（暗号化なし、ポート `5985`）を同じローカル ネットワーク上のほかのコンピューターに開きます。コマンドは暗号化されていないリスナーを削除し、これらの組み込み規則をすぐに再び無効にします（もともと有効だった場合を除く）。そのため、開いたままになるのは Axoltek を実行するコンピューター向けのポート `5986` だけです。

証明書は意図的に制限されています。「証明機関ではない」と指定され、サーバーの識別にしか使えず、秘密キーはエクスポートできず、30 日で期限が切れます。あとで新しい証明書を作る場合（たとえば新しいアドレス用）は、先に下のクリーンアップを実行してから、設定をもう一度実行してください。

**2. Axoltek を実行するコンピューターで**、確認するコンピューターのパブリック フォルダーにある `.cer` ファイルを（たとえば USB メモリーで）ご自分の **ダウンロード** フォルダーにコピーします。下のコマンドはそこでファイルを探すため、別の場所に置いた場合はパスを変更してください。ダブルクリックし、**［詳細］** タブで拇印が最後のコマンドで表示されたものと同じであることを確認して、クリーンアップ用に拇印を書き留めます。その後、通常の PowerShell ウィンドウで、ご自分のユーザーアカウントだけにインポートします。Windows が確認を求めます。

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

これにより、ご自分のユーザーアカウントがその 1 つの証明書（`Cert:\CurrentUser\Root`、「信頼されたルート証明機関」ストア）を信頼します。Windows は HTTPS 接続をこのストアで確認します。「信頼されたユーザー」にだけある証明書では足りません。リスク：このストアの証明書は通常、ほかの証明書を保証できます。制限されていない場合、その秘密キーを持つ人は、そのコンピューターだけでなく、どのコンピューターや Web サイトについても、あなたのアカウントが信頼する証明書を作れてしまいます。設定コマンドは、この証明書がほかの証明書を保証できず、秘密キーがそのコンピューターの外に出せないように制限します。ほかの方法で作成した証明書はインポートせず、評価が終わったら削除してください。

**3. Axoltek の手順 2 で：** アカウント名 `axoltek-scan`（複数のコンピューターに同じアカウント名とパスワードがある場合）または `PC-NAME\axoltek-scan`（1 台の場合）を入力し、パスワードを入力して **1 台でテスト** を押します。

**管理者アカウント。** Windows は既定で、ローカルアカウントのリモートでの管理者権限をブロックします（リモート UAC）。そのため、ローカル管理者アカウントは「アクセスが拒否されました」で拒否されます。組み込みの Administrator アカウントも使わないでください。Windows はこのアカウントにはこのブロックを適用しないため、完全な管理者権限でサインインしてしまいます。代わりに標準のスキャン用アカウントを使ってください。ほとんどの情報を読み取れますが、ディスクの暗号化など一部の設定は「評価されていません」と表示されることがあります。リモート UAC を無効にするかどうか（`LocalAccountTokenFilterPolicy`）は所有者の判断です。コンピューターの保護が弱まり、Axoltek がこれを変更することはありません。

**評価が終わったら**、設定を元に戻します。確認したコンピューターでは、コマンドは設定で作成したものだけを削除します。設定時に保存した拇印で HTTPS リスナーと証明書を見つけるため、ほかの証明書やリスナーには触れません。その後、リモート管理を以前の状態に戻します。以前は無効だった場合は再び無効にします。PowerShell リモート処理を無効にし、組み込みのリモート管理用ファイアウォール規則を無効にし、Windows Remote Management サービスを停止して以前のスタートアップの種類に戻します。以前から使われていた場合は有効のままにし、暗号化されていないリスナーがあった場合はそれを戻します。Axoltek を実行するコンピューターでは、`THUMBPRINT` を書き留めた拇印に置き換えてください。

```powershell
# On the checked computer (PowerShell as administrator)
$saved = "$env:ProgramData\axoltek-winrm-before.xml"
$state = Import-Clixml $saved
# Only the HTTPS listener and the certificate that the setup made (found by the saved thumbprint)
Get-WSManInstance -ResourceURI winrm/config/listener -Enumerate |
  Where-Object { $_.CertificateThumbprint -eq $state.Thumbprint } |
  ForEach-Object { Remove-WSManInstance -ResourceURI winrm/config/listener -SelectorSet @{ Address = $_.Address; Transport = $_.Transport } }
Remove-Item "Cert:\LocalMachine\My\$($state.Thumbprint)"
Remove-NetFirewallRule -DisplayName "Axoltek WinRM HTTPS"
Remove-Item "$env:PUBLIC\PC-NAME-winrm.cer"
Remove-LocalUser -Name "axoltek-scan"

# Put remote management back as it was before the setup
if ($state.Listeners -match "Transport=HTTP(;|$)") {
  # It was in use with an unencrypted listener: put that listener back
  New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force
}
if (-not ($state.Running -and $state.Listeners)) {
  # It was off: switch it off again
  Disable-PSRemoting -Force
  Get-NetFirewallRule -Name "WINRM-HTTP-In-TCP*" -ErrorAction SilentlyContinue |
    Where-Object Name -notin $state.HttpRules | Disable-NetFirewallRule
  Stop-Service WinRM
  Set-Service WinRM -StartupType $state.StartType
}
Remove-Item $saved

# On the computer that runs Axoltek (normal PowerShell): replace THUMBPRINT with the thumbprint you wrote down
Remove-Item Cert:\CurrentUser\Root\THUMBPRINT
Remove-Item "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer"
```

<!-- section: step2-linux -->
## ステップ 2：Linux サーバーのサインイン情報

1. **サーバー上のユーザー名** を入力します。
2. **Axoltek のサインイン方法** で、次のいずれかを選びます：
   - **自分の SSH エージェントを使用（推奨）**：鍵は SSH エージェントの中にとどまります。エージェントがどの鍵を使うかを選んでください。
   - **鍵ファイルを使用**：.ssh フォルダーから鍵を選びます。表示されるのは鍵の名前とフィンガープリントだけです。秘密鍵がページに読み取られたり、どこかに送信されたりすることはありません。
   - **スキャン用の鍵を作成する**：次のセクションを参照してください。
3. 鍵を追加したばかりの場合は、**鍵とエージェントの状態を更新** を押します。
4. **1 台でテスト** で 1 台のサーバーをテストします。そのためには、先にサーバーの識別情報を信頼済みにしておく必要があります（ステップ 3）。

![ステップ 2：Linux のサインイン方法の選択肢](../../../tools/axoltek/tutorial/img/ja/cred-step2-linux.png)

<!-- section: step2-create-key -->
## スキャン用の鍵を作成する

鍵を持っていない場合は、**スキャン用の鍵を作成する** を選び、**スキャン用の鍵を作成** を押します。Axoltek は .ssh フォルダーに新しい鍵を作成します。既存の鍵を上書きすることは決してありません。

その後、ページに次のものが表示されます：

- **公開鍵（共有しても安全です）**
- すぐに使える **サーバーの authorized_keys ファイルに追加する行（このコンピューターからの接続に限定）**。この行は、あなたのコンピューターからのサインインだけを鍵に許可し、スキャンに必要のない転送機能や端末機能をブロックします。

**コピー** を押して、この行をサーバー管理者に送ってください。管理者は、各サーバーのスキャン用アカウントのホームフォルダーにある `.ssh/authorized_keys` ファイルに、この行を 1 行として追加します。管理者から完了の連絡が来たら、ここに戻って **1 台でテスト** を押してください。

このスキャン用の鍵にはパスフレーズがないため、あなたのユーザーフォルダーを読める人なら誰でも使えてしまいます。コンピューターはロックしておき、評価が終わったら鍵を削除してください。

![サーバー管理者向けの行が表示された、スキャン用の鍵の作成画面](../../../tools/axoltek/tutorial/img/ja/cred-step2-create-key.png)

<!-- section: step3-identity -->
## ステップ 3：サーバーの識別情報を確認する

このステップでは、Axoltek がなりすましではなく本物のサーバーと通信していることを確認します。

1. **サーバーを確認** を押します。検出で見つかったサーバーを使う場合は、アドレス欄を空のままにしてください。
2. 表には、各サーバーとその **識別用フィンガープリント** と **状態** が表示されます：
   - **新規**：初めて確認されたサーバーです。
   - **信頼済み**：以前にあなたが承認したサーバーです。
   - **変更あり**：識別情報が、あなたが承認したものと異なります（下記を参照）。
3. 可能であれば、管理者にサーバー上で次のコマンドを実行してもらい、フィンガープリントを比べてください：

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. 見覚えのあるサーバーごとに **信頼** にチェックを入れるか、**新しいサーバーをすべて信頼** を押して確定します。
5. **信頼するサーバーを保存** を押します。

信頼しなかったサーバーはスキップされ、レポートにもそのことが記載されます。

![ステップ 3：サーバーの識別情報の表](../../../tools/axoltek/tutorial/img/ja/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## サーバーの識別情報が「変更あり」の場合

状態が **変更あり** のサーバーはブロックされます。Axoltek はそのサーバーにサインインしません。識別情報が変わったということは、サーバーが再構築されたか、あるいは誰かがあなたのサーバーになりすましている可能性があります。

まず管理者に確認してください。サーバーが再構築された、または鍵が作り直されたことを管理者が確認した場合にのみ、**信頼済みの識別情報を置き換える** を押して確定します。この置き換えは証拠ログに記録されます。

![「信頼済みの識別情報を置き換える」ボタンが表示された、識別情報が「変更あり」のサーバー](../../../tools/axoltek/tutorial/img/ja/cred-step3-changed.png)

<!-- section: step4-admin -->
## ステップ 4：管理者チェック（任意）

ファイアウォールのルールや実際に有効な SSH の設定など、一部の設定は管理者権限がないと読み取れません。このステップは **初期設定ではオフ** で、オフのままでも安全です。その場合、それらの設定はレポートで「未評価」と表示されます。

**これらの管理者の読み取り専用コマンド（sudo）を許可する** をオンにすると、Axoltek は sudo に対して、ページに表示されている 5 つの読み取り専用コマンドだけを実行するよう求め、それ以外は何も実行しません。事前に管理者がそれらを許可しておく必要があります：管理者向けの行の横にある **コピー** を押し、その行を管理者に送ってください。この行は、これらのコマンドだけを許可し、それ以外は一切許可しません。

![ステップ 4：任意の管理者チェックとそのコマンド一覧](../../../tools/axoltek/tutorial/img/ja/cred-step4-sudo.png)

<!-- section: step5-review -->
## ステップ 5：確認して実行する

確認画面には、Axoltek がどのコンピューターに、どの方法でサインインするか、そして許可がいつまで有効かが表示されます。また、**このコンピューター上の脆弱性データ** として、セキュリティ修正の公開リストがどれだけ新しいかも表示されます。データがない場合や古い場合は、**最新の脆弱性データをダウンロード** を押してください。[脆弱性データ](vulnerability-content.md) を参照してください。

すべて問題がなければ、**評価を実行** を押して確認します。サインイン情報はこの実行でのみ使われ、保存されることはありません。

![ステップ 5：脆弱性データの状態が表示された確認画面](../../../tools/axoltek/tutorial/img/ja/cred-step5-review.png)

<!-- section: results -->
## 実行後：認証付きチェックの結果

**認証付きチェックの結果** パネルには、各コンピューター、Axoltek がどの方法でサインインしたか、その結果、そしてサインインがうまくいかなかったときの **対処方法** が表示されます。たとえば次のようなメッセージです：

- 「Windows リモート管理（WinRM）でコンピューターに接続できませんでした。」（Windows）、または「SSH ポートでサーバーに接続できませんでした。」（Linux）：コンピューターの電源が入っていること、そしてその接続（Windows なら WinRM、Linux なら SSH）がコンピューターのファイアウォールで許可されていることを確認してください。
- 「コンピューターがスキャン用アカウントの名前またはパスワードを受け付けませんでした。」（Windows）、または「サーバーが鍵を受け付けませんでした。」（Linux）：アカウント名とパスワードを確認するか、管理者に公開鍵の追加を依頼してください。
- 「このサーバーの識別情報はまだ承認されていないため、接続しませんでした。」：ステップ 3 でサーバーを信頼してから、もう一度実行してください。

**最新の脆弱性データで再チェック** は、どのコンピューターにも接続せずに、保存済みの結果を新しい脆弱性データと比べます。すべてのメッセージは [トラブルシューティング](troubleshooting.md) に記載されています。

![「認証付きチェックの結果」パネル](../../../tools/axoltek/tutorial/img/ja/cred-results.png)

ドメインに参加していない Windows コンピューターでは、次のメッセージが表示されることもあります。

- 「…証明書を信頼していない…」：手順 2 の説明に従ってそのコンピューターの証明書を信頼し、もう一度テストしてください。
- 「…使用したアドレスが記載されていない…」：証明書に記載されているアドレスを入力するか、そのアドレスを含む新しい証明書を所有者に依頼してください。
- 「コンピューターがサインインを拒否しました（アクセスが拒否されました）…」：アカウント名とパスワード、およびアカウントが Remote Management Users グループに入っていることを確認してください。ローカル管理者アカウントは使わないでください。

<!-- section: privacy -->
## 保存されるもの、保存されないもの

- エンゲージメントフォルダーに **保存されるもの**：インストールされているソフトウェアと更新プログラムの一覧、読み取った設定、信頼済みのサーバーの識別情報、Axoltek が実行したすべてのコマンドのログ。
- **決して保存されないもの：** パスワードと秘密鍵。これらがディスク、ログ、レポートに書き込まれることはなく、AI サービスに送信されることもありません。

国によっては、ソフトウェアの一覧が個人データに当たる場合があります（たとえば従業員のコンピューターなど）。エンゲージメントフォルダーは機密として扱ってください。

<!-- section: turn-off -->
## 機能をオフにする

ステップ 1 でコンピューターの種類のチェックを外します（変更はすぐに保存されます）。次の実行からは、すべてのコンピューターを外側からだけチェックします。評価が終わったら、管理者にスキャン用アカウントや鍵をサーバーから削除するよう依頼してください。
