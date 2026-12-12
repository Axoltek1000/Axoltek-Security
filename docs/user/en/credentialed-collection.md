<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Looking inside your computers (credentialed checks)

[Back to the guide contents](index.md)

*Screenshots are being added. Until then, the pictures on this page may not show.*

<!-- section: what-it-is -->
## What this does

A normal scan looks at your computers from the outside. It can only guess which updates are
missing, from the version numbers that programs show to visitors. These guesses are marked
**Potential** in the report.

With a credentialed check, Axoltek signs in to a computer with an account you provide and reads:

- which updates and programs are installed;
- security settings such as antivirus, disk encryption, firewall and remote desktop.

The report can then say for certain which fixes are missing (**Confirmed**), and which earlier
guesses were wrong (**Ruled out**). Axoltek never changes anything on the computers it signs in to.
Every command it runs is listed in the evidence log.

<!-- section: before-you-start -->
## Before you start

You need:

- **Written permission** from the owner of the computers. Axoltek refuses to sign in to any
  computer that your permission record does not cover.
- **Tier 2.** Choose Tier 2 in the **02 · Execution Tier & Governance** card. At Tier 1 the card
  shows "Available at Tier 2".
- **For Windows computers:** Windows Remote Management (WinRM) must be switched on, preferably with
  an encrypted HTTPS connection. Your IT admin can do this with a group policy. You also need a
  dedicated scanning account with local administrator rights on just those computers, not a domain
  administrator account.
- **For Linux or Unix servers:** the OpenSSH client on the computer running Axoltek, and a scanning
  account on each server that accepts sign-in with a key. Passwords are not used for Linux.

The [install guide](../../../INSTALL.md) lists the technical details for your IT admin.

Open the **Look inside your computers (credentialed checks)** card. Five tabs lead you through the
steps: **1 Permission**, **2 Sign-in details**, **3 Server identity**, **4 Administrator checks**
and **5 Review & run**.

![The credentialed checks card with its five tabs](../../../tools/axoltek/tutorial/img/en/cred-overview.png)

**Windows computers that are not on a domain** (at home or in a small office) can be checked too, over an encrypted HTTPS connection and with a local account on each computer. Step 2 explains how.

<!-- section: step1-permission -->
## Step 1: Choose which computers may be signed in to

1. Tick **Windows computers**, **Linux / Unix servers**, or both. Only tick what the owner
   has allowed in writing.
2. Your ticks are saved as soon as you change them. The label at the top of the card turns green when the
   saved permission record covers every kind of computer you ticked; a yellow note says when the ticks and
   the record do not match.

![Step 1: choosing Windows computers and Linux servers](../../../tools/axoltek/tutorial/img/en/cred-step1-permission.png)

<!-- section: step1-record -->
## Step 1 (continued): Record the written permission

Below the tick boxes is **Written permission (authorization record)**. Axoltek uses it to decide
which computers it may sign in to, and for how long.

1. Press **Open the permission template (have your lawyer review it)**. Fill in the template, have
   it signed, and keep the signed copy.
2. Type the name, job title and organisation of the person who gave permission.
3. Under **They gave permission as**, choose **The owner of these computers**, or **Someone the
   owner has put in charge (delegated)**. For a delegation, also type its reference, for example a
   contract number.
4. Type the **Signed document reference** and the **Date it was signed**.
5. Choose the signed document with **Choose the signed document to work out its fingerprint**. The
   file stays on your computer: the page only works out its SHA-256 fingerprint, so that any later
   change to the document can be detected.
6. Set when the permission starts and ends. Axoltek does not sign in outside these dates.
7. List the Windows computers and Linux servers that are covered, one address or range per line,
   for example `192.0.2.10` or `192.0.2.0/24`. Type the name of the scanning account, never a
   password. For Windows computers, also choose the **Sign-in method**: **Encrypted HTTPS
   (recommended)**, or **Kerberos (Windows domain)** or **Negotiate (Windows domain)** if the
   computers are part of a Windows domain.
8. If some computers are looked after by someone else, such as an IT provider or a cloud company,
   press **Add a system run by someone else** and record their consent too.
9. Type your name under **Recorded by (your name)** and press **Save the permission record**.

If something is missing, the page lists what to fix first.

![The written permission form](../../../tools/axoltek/tutorial/img/en/cred-step1-record.png)

<!-- section: step2-windows -->
## Step 2: Sign-in details for Windows computers

First choose **These computers are on a Windows domain** or **These computers are not on a domain (home / small office)**. Your choice is saved at once. The steps below are for a domain; for computers that are not on a domain, see the next section.

1. Type the **Windows domain name** (the full name with its dots, for example corp.example.com), the **Service account** and the **Service account password**.
2. Open **What will be read** to see exactly what Axoltek reads: the Windows version and updates,
   the list of installed programs, and security settings.
3. Optional but recommended: type the address of one computer and press **Test on one computer**.
   This runs one read-only check on that computer only.

The password is used only for this run. It is never saved, never written to a log and never sent
to an AI service. For safety the password box is emptied after a test, so type it again before you
run the assessment.

![Step 2: Windows sign-in details](../../../tools/axoltek/tutorial/img/en/cred-step2-windows.png)

<!-- section: step2-workgroup -->
## Windows computers that are not on a domain <!-- gui-generated -->

Choose **These computers are not on a domain (home / small office)** for Windows computers that are in a workgroup instead of a domain. To check, open **Settings > System > About** on the computer and select **Domain or workgroup**. The window that opens shows either **Workgroup:** (often `WORKGROUP`), which means the computer is not on a domain, or **Domain:**. Axoltek then signs in:

- with a separate standard account that exists on each computer (a local account in the Remote Management Users group), never with your own account;
- over encrypted HTTPS only (port `5986`). In the permission record (step 1), choose **Encrypted HTTPS (recommended)** as the **Sign-in method**;
- with every certificate checked. Axoltek never turns certificate checks off, never changes the trusted-hosts list (`TrustedHosts`) and never changes settings on any computer.

The Axoltek window shows this part of the guide too: in step 2, open **How to make this computer trust a computer's certificate** and press **Show the setup and clean-up commands**. Under that button, **Make the commands** fills in one computer's address and name for you, so you can copy each block without changing it.

**1. On each computer to be checked**, run these commands once, in PowerShell opened with **Run as administrator**. Replace `192.0.2.14` with that computer's address, `192.0.2.50` with the address of the computer that runs Axoltek, and `PC-NAME` with that computer's name, then paste the whole block at once (Ctrl+V) and press Enter. The certificate must name the address you will type in Axoltek. The commands first save how remote management is set up now (in the file `axoltek-winrm-before.xml` in the ProgramData folder), so the clean-up can put it back. They also put the Windows remote UAC setting back as it was, because turning on remote management can change it. If remote management is already used on this computer, for example by another management tool, ask whoever set it up before you run them: the setup replaces any HTTPS listener and removes the unencrypted one.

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

`-SkipNetworkProfileCheck` lets remote management be turned on even when Windows treats the network as Public. On a Public network, Windows then opens its built-in remote management firewall rule (unencrypted, port `5985`) to the other computers on the same local network. The commands remove the unencrypted listener and switch those built-in rules off again straight away (unless they were already on), so only port `5986` from the computer that runs Axoltek stays open.

The certificate is limited on purpose: it is marked as "not a certificate authority", it can only be used to identify a server, its private key cannot be exported, and it expires after 30 days. To make a new certificate later, for example for a new address, run the clean-up below first and then the setup again.

**2. On the computer that runs Axoltek**, copy the `.cer` file from the Public folder of the checked computer (for example with a USB stick) into your **Downloads** folder; the command below looks for it there, so change the path if you put it somewhere else. Double-click it and check on the **Details** tab that its thumbprint is the one the last command printed, and write the thumbprint down for the clean-up. Then import it for your own user account only, in a normal PowerShell window. Windows asks you to confirm:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\PC-NAME-winrm.cer" -CertStoreLocation Cert:\CurrentUser\Root
```

This makes your user account trust that one certificate (`Cert:\CurrentUser\Root`, the Trusted Root Certification Authorities store). Windows checks HTTPS connections against this store; a certificate that is only in Trusted People is not enough. The risk: a certificate in this store can normally vouch for other certificates. If it is not limited, whoever holds its private key could make certificates that your account trusts for any computer or website, not only for that one computer. The setup commands limit this certificate so that it cannot vouch for other certificates and its private key cannot be copied off that computer. Do not import a certificate that was made another way, and remove it when the assessment is over.

**3. In Axoltek, step 2:** type the account name `axoltek-scan` (when several computers have the same account name and password) or `PC-NAME\axoltek-scan` (one computer), then the password, and press **Test on one computer**.

**Administrator accounts.** By default Windows blocks the remote administrator rights of local accounts (remote UAC), so a local administrator account is refused with "access is denied". Do not use the built-in Administrator account either: Windows does not apply this block to it, so it would sign in with full administrator rights. Use the standard scanning account instead: it can read most things, and a few settings, for example disk encryption, can then show as "not evaluated". Switching remote UAC off (`LocalAccountTokenFilterPolicy`) is the owner's decision: it weakens the computer's protection, and Axoltek never changes it.

**When the assessment is over**, undo the setup. On the checked computer, the commands remove only what the setup made: they find the HTTPS listener and the certificate by the thumbprint saved during setup, so other certificates and listeners are left alone. Then they put remote management back as it was. If it was off before, they switch it off again: PowerShell remoting is switched off, the built-in remote management firewall rules are switched off, and the Windows Remote Management service is stopped and set back to its earlier start type. If it was in use before, they leave it on and put back the unencrypted listener if there was one. On the computer that runs Axoltek, replace `THUMBPRINT` with the thumbprint you wrote down.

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
## Step 2: Sign-in details for Linux servers

1. Type the **User name on the servers**.
2. Under **How should Axoltek sign in?**, choose one way:
   - **Use my SSH agent (recommended).** Your key stays in the SSH agent. Choose which key the agent
     should use.
   - **Use a key file.** Choose a key from your .ssh folder. Only the key name and fingerprint are
     shown; the private key is never read by the page or sent anywhere.
   - **Create a scanning key for me.** See the next section.
3. Press **Refresh keys and agent status** if you just added a key.
4. Test one server with **Test on one computer**. This needs the server's identity to be trusted
   first (step 3).

![Step 2: Linux sign-in choices](../../../tools/axoltek/tutorial/img/en/cred-step2-linux.png)

<!-- section: step2-create-key -->
## Creating a scanning key

If you do not have a key, choose **Create a scanning key for me** and press **Create the scanning
key**. Axoltek creates a new key in your .ssh folder. It never overwrites an existing key.

The page then shows:

- the **Public key (safe to share)**;
- a ready-made **Line for the server's authorized_keys file**. This line only lets the key sign in
  from your computer, and blocks forwarding and terminal features that a scan does not need.

Press **Copy** and send the line to your server administrator. They add it as one line to the file
`.ssh/authorized_keys` in the home folder of the scanning account on each server. When they
confirm, come back and press **Test on one computer**.

This scanning key has no passphrase, so anyone who can read your user folder could use it. Keep
your computer locked, and delete the key when the assessment ends.

![Creating a scanning key, with the line for the server administrator](../../../tools/axoltek/tutorial/img/en/cred-step2-create-key.png)

<!-- section: step3-identity -->
## Step 3: Confirm your servers' identity

This step makes sure Axoltek is talking to your real server and not an impostor.

1. Press **Check servers**. Leave the address box empty to use the servers found by discovery.
2. The table shows each server, its **Identity fingerprint** and a **Status**:
   - **New**: seen for the first time;
   - **Already trusted**: you approved it before;
   - **CHANGED**: the identity is different from the one you approved (see below).
3. If you can, ask your admin to run this command on the server and compare the fingerprint:

   ```
   ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. Tick **Trust** for each server you recognise, or press **Trust all new servers** and confirm.
5. Press **Save trusted servers**.

Servers you do not trust are skipped, and the report says so.

![Step 3: the server identity table](../../../tools/axoltek/tutorial/img/en/cred-step3-hostkeys.png)

<!-- section: identity-changed -->
## If a server's identity CHANGED

A **CHANGED** server is blocked. Axoltek does not sign in to it. A changed identity can mean the
server was rebuilt, or that someone is pretending to be your server.

Ask your admin first. Only if they confirm that the server was rebuilt or re-keyed, press
**Replace trusted identity** and confirm. The replacement is recorded in the evidence log.

![A server whose identity CHANGED, with the Replace trusted identity button](../../../tools/axoltek/tutorial/img/en/cred-step3-changed.png)

<!-- section: step4-admin -->
## Step 4: Administrator checks (optional)

Some settings, such as firewall rules and the effective SSH settings, can only be read with
administrator rights. This step is **off by default**, and leaving it off is safe: those settings
show as "not evaluated" in the report.

If you turn on **Allow these administrator read-only commands (sudo)**, Axoltek asks sudo to run
only the five read-only commands listed on the page, and nothing else. Your admin must allow them
first: press **Copy** next to the line for your admin, and send it to them. It allows exactly
these commands and nothing more.

![Step 4: the optional administrator checks and their command list](../../../tools/axoltek/tutorial/img/en/cred-step4-sudo.png)

<!-- section: step5-review -->
## Step 5: Review and run

The review shows which computers Axoltek will sign in to, how, and how long the permission is
valid. It also shows **Vulnerability data on this computer**: how recent the public lists of
security fixes are. If they are missing or old, press **Download the latest vulnerability data**.
See [Vulnerability data](vulnerability-content.md).

When everything looks right, press **Run the assessment** and confirm. Sign-in details are used for
this run only and are never saved.

![Step 5: the review, with the vulnerability data status](../../../tools/axoltek/tutorial/img/en/cred-step5-review.png)

<!-- section: results -->
## After the run: Credentialed results

The **Credentialed results** panel lists each computer, how Axoltek signed in, the result, and
**What to do** when the sign-in did not work. For example:

- "...could not be reached...": check that the computer is switched on and that the connection
  (WinRM for Windows, SSH for Linux) is allowed by its firewall.
- "...did not accept the scanning account's name or password" (Windows) or "The server did not
  accept the key" (Linux): check the account name and password, or ask your admin to add the
  public key.
- "This server's identity has not been approved yet...": trust the server in step 3, then run
  again.

**Re-check with latest vulnerability data** compares the saved results with newer vulnerability
data without contacting any computer. [Troubleshooting](troubleshooting.md) lists every message.

![The Credentialed results panel](../../../tools/axoltek/tutorial/img/en/cred-results.png)

For Windows computers that are not on a domain you may also see:

- "...does not trust the certificate...": trust that computer's certificate as described in step 2, then test again.
- "...does not name the address that was used...": type the address that the certificate names, or ask the owner for a new certificate that includes it.
- "The computer refused the sign-in (access is denied)...": check the account name and password and that the account is in the Remote Management Users group; do not use a local administrator account.

<!-- section: privacy -->
## What is kept, and what is not

- **Kept** in the engagement folder: the list of installed software and updates, the settings that
  were read, the trusted server identities, and a log of every command Axoltek ran.
- **Never kept:** passwords and private keys. They are never written to disk, logs or reports and
  are never sent to an AI service.

The software list can be personal data in some countries (for example a staff member's computer).
Treat the engagement folder as confidential.

<!-- section: turn-off -->
## Turning it off

Untick the computer types in step 1 (the change is saved at once). The
next run checks every computer from the outside only. Ask your admin to remove the scanning
account or key from the servers when the assessment is over.
