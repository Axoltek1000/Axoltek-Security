; SPDX-License-Identifier: Apache-2.0
; SPDX-FileCopyrightText: 2026 Axoltek (axoltek.net) and contributors
; Inno Setup script for the Axoltek platform Windows installer (roadmap #3).
; Compiled by build-windows.ps1, which passes /DMyAppVersion, /DStageDir and /DOutputDir.
; The staged tree has:  <StageDir>\python\  (embeddable Python + runtime deps)  and  <StageDir>\app\  (the platform repo).

#define MyAppName "Axoltek Security Platform"
#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif
#ifndef StageDir
  #define StageDir "build\stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\..\dist"
#endif

[Setup]
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher=Axoltek
DefaultDirName={autopf}\Axoltek
DefaultGroupName=Axoltek
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=Axoltek-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayName={#MyAppName}
WizardStyle=modern
; Shows the licence notice (NOTICE: Apache-2.0, trademarks, firmware scope and the pointer to DISCLAIMER.md) before install.
InfoBeforeFile={#StageDir}\app\NOTICE
; P3: Authenticode signing of the elevated installer and its uninstaller. build-windows.ps1 passes
; /DSignToolName=axoltek together with /Saxoltek=<sign command> when -SignCommand is given.
#ifdef SignToolName
SignTool={#SignToolName}
SignedUninstaller=yes
#endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Files]
; LICENSE, NOTICE, DISCLAIMER.md, THIRD-PARTY-NOTICES.md, TRADEMARKS.md, CLA.md, SECURITY.md, SUPPORT.md and LICENSES/
; (with LICENSES/third-party/) are staged into the app folder of StageDir by build-windows.ps1 and installed with it.
Source: "{#StageDir}\python\*"; DestDir: "{app}\python"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "{#StageDir}\app\*";    DestDir: "{app}";        Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{group}\Axoltek GUI"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\tools\packaging\axoltek_launcher.py"""; WorkingDir: "{app}"
Name: "{group}\Uninstall Axoltek"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Axoltek GUI"; Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\tools\packaging\axoltek_launcher.py"""; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\python\pythonw.exe"; Parameters: """{app}\tools\packaging\axoltek_launcher.py"""; Description: "Launch the Axoltek GUI now"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Remove Python bytecode caches created at runtime so uninstall leaves nothing behind.
Type: filesandordirs; Name: "{app}\tools\__pycache__"
Type: filesandordirs; Name: "{app}\python\Lib\site-packages\__pycache__"
