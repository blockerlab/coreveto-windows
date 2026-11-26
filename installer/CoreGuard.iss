; CoreGuard for Windows — Starter Inno Setup 6 Installer Script
; Compiles on Windows with Inno Setup 6 (ISCC.exe installer\CoreGuard.iss)
; Produces a 1-click GUI installer with zero .bat/.ps1 prompts for end users.

#define MyAppName "CoreGuard"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "BlockerLab"
#define MyAppURL "https://gitlab.com/blockerguy/coreguard-windows"
#define MyAppExeName "CoreGuard.App.exe"
#define MyServiceName "CoreGuardService"

[Setup]
AppId={{8E7B42A1-4D9C-4E12-9B3C-6F1C9D4A2E71}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible arm64
ArchitecturesInstallIn64BitMode=x64compatible arm64
OutputDir=Output
OutputBaseFilename=CoreGuard-Windows-Setup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes

[Files]
; Populate publish outputs before compiling installer:
;   dotnet publish src\CoreGuard.Service -c Release -r win-x64 --self-contained true -o dist\publish\Service
;   dotnet publish src\CoreGuard.Agent   -c Release -r win-x64 --self-contained true -o dist\publish\Agent
;   dotnet publish src\CoreGuard.App     -c Release -r win-x64 --self-contained true -o dist\publish\App
Source: "..\dist\publish\App\*";     DestDir: "{app}\App";     Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\Agent\*";   DestDir: "{app}\Agent";   Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\Service\*"; DestDir: "{app}\Service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE";                DestDir: "{app}";         Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\App\{#MyAppExeName}"

[Run]
; Install and harden CoreGuard LocalSystem service with automatic crash recovery
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""{app}\Service\CoreGuard.Service.exe"" start= auto DisplayName= ""CoreGuard Protection Service"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""CoreGuard kernel-level WFP firewall, DNS, browser policy, and cooldown enforcement service."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; Flags: runhidden waituntilterminated
Filename: "{app}\App\{#MyAppExeName}"; Description: "Launch CoreGuard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Milestone 5: Uninstall will require cooldown authorization or emergency passcode before stopping service.
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopCoreGuardService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteCoreGuardService"
