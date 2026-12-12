<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors -->

# Troubleshooting

[Back to the guide contents](index.md)

Find the problem you see, then follow the steps. If a card shows a message you do not understand,
press its **(i)** button first.

<!-- section: gui-wont-open -->
## The window does not open

1. Check that Python is installed: see the [install guide](../../../INSTALL.md).
2. Start `easy-gui.bat` (Windows) or `./easy-gui.sh` (macOS and Linux) again and read the message
   in the console window that opens with it.
3. If the browser shows a locked page, the sign-in link was already used or is older than
   5 minutes. Press Enter in the console window and open the new link it shows.
4. If Windows says that running scripts is disabled, follow the note about script permissions in
   the install guide.
5. If the console says Axoltek is already running for this folder, use the window that is already
   open instead of starting a second copy.

### Advanced: from the command line <!-- advanced -->

To see which helper programs are missing, run this from the Axoltek folder:

```powershell
tools\check-prereqs.ps1
```

<!-- section: cloud-synced -->
## "Engagement folder is cloud-synced"

Your results folder is inside a folder that a cloud service such as OneDrive copies to the
internet. Results describe your network, so Axoltek stops before the run. Press **Use a local
folder (recommended)**. Only use **Advanced: override with a reason** if your organisation has
approved storing results in that cloud service.

<!-- section: stop-flag -->
## A run will not start: STOP flag present

After an **Emergency Stop**, a STOP flag blocks new runs. Make sure the previous run has really
ended, then press **Clear STOP flag** in the **01 · Scope & Engagement** card.

<!-- section: not-authorized -->
## A run will not start: the scope is not authorized

Fill in the organisation and approver names in **01 · Scope & Engagement**, tick the confirmation
box, and press **Apply Authorization**. If the **Setup Wizard** opens instead, accept the
acceptable-use rules first.

<!-- section: tools-missing -->
## A tool is missing

The run log or the **Audited Environment Pre-Flight** card says a program such as nmap or nuclei is
missing. Open the **Security Tools** card and press **Install** next to it, if that button is shown.
Every tool has an (i) button with manual steps for your operating system.

<!-- section: cred-tier -->
## The credentialed checks say "Available at Tier 2"

Choose **Tier 2** in **02 · Execution Tier & Governance**. Credentialed checks are not available at
Tier 1.

<!-- section: cred-permission -->
## "Please fix these first" when saving the permission record

The page lists each missing item, for example the name of the person who gave permission, the
dates, the signed document reference or at least one covered address. Fill them in and press
**Save the permission record** again. The end date must be after the start date.

<!-- section: windows-signin -->
## A Windows computer could not be checked

The **Credentialed results** panel shows a message for each computer and what to do. Look for
the start of the message:

- "The computer could not be reached over Windows Remote Management (WinRM)...": check that the
  computer is switched on, that Windows Remote Management is turned on (your admin can enable it
  with a group policy) and that its firewall allows it.
- "The computer did not accept the scanning account's name or password": check the service
  account name and password. The account needs local administrator rights on that computer.
- "The sign-in method is not allowed...": choose HTTPS, Kerberos or Negotiate as the Windows
  **Sign-in method** in the permission record (see Step 1 of the credentialed collection guide).
  Axoltek never uses unencrypted connections.
- "Windows refused the connection because this computer would first have to be added to its
  trusted-hosts list...": choose the HTTPS or Kerberos **Sign-in method** in the permission
  record. Axoltek never changes the Windows trusted-hosts list.
- "PowerShell was not found on this scanning computer...": install PowerShell 7 on the computer
  running Axoltek, then try again. Windows normally already includes Windows PowerShell, so on
  Windows this usually means it has been removed or blocked.
- "The computer took too long to answer...": the computer may be busy. Try again later, or use
  **Test on one computer**.

<!-- section: linux-signin -->
## A Linux server could not be checked

The **Credentialed results** panel shows a message for each server. Look for the start of the
message:

- "The server could not be reached on the SSH port": check that the server is switched on and
  that SSH (port 22) is open to your computer.
- "The server did not accept the key...": ask your admin to add the public key from step 2 to the
  scanning account's `authorized_keys` file, and check the user name.
- If you chose the SSH agent, check that the key was added to it:

  ```
  ssh-add -l
  ```

- "The OpenSSH client is missing on this computer": install the OpenSSH client on your computer
  (Windows: Settings, System, Optional features).
- "This server's identity has not been approved yet...": trust the server in step 3 of the
  credentialed checks, then run again.
- "The server took too long to answer": the server may be busy or slow. Try again later.

<!-- section: identity-changed -->
## A server's identity CHANGED

Do not replace the identity unless your admin confirms that the server was rebuilt or re-keyed. A
changed identity can also mean that someone is pretending to be your server. When your admin
confirms, use **Replace trusted identity** in step 3.

<!-- section: sudo -->
## Administrator checks show "not evaluated"

This is expected when the administrator checks in step 4 are off. If they are on and still fail,
ask your admin to add exactly the line shown in step 4, or turn the administrator checks off.

<!-- section: vulndata -->
## Vulnerability data is missing or out of date

Press **Download the latest vulnerability data** in step 5 of the credentialed checks. If the
download fails, check your internet connection, or ask your IT admin to allow the download sources
listed in the [install guide](../../../INSTALL.md). Until the data is downloaded, missing updates
cannot be confirmed, and the report says so.

<!-- section: frameworks-empty -->
## The framework list is empty

Press **Reload list** in **Frameworks in the report**. If it stays empty, restart the Axoltek
window.

<!-- section: pack -->
## The evidence pack cannot be built

- Run an assessment first. The pack is built from an existing report.
- If you ticked **Sign the pack with my operator key**, check the passphrase.
- The pack is written into the engagement's `report` folder. Check that there is enough free disk
  space.

<!-- section: language -->
## Some text is still in English

The translations are machine translations waiting for review by native speakers, and new features
may show English text until their translation is added. The finding details in reports (titles,
descriptions and fix steps) are shown in English on purpose, so that every report and every audience
version uses the same wording. The English text is the reference.

<!-- section: getting-help -->
## Getting more help

- Read the (i) button of the card you are using.
- The [quick start](../../../QUICKSTART.md) explains the same steps for the command line.
- To report a security problem in Axoltek itself, follow the [security policy](../../../SECURITY.md).
