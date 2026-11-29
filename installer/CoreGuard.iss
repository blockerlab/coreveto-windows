; CoreGuard for Windows — Production Inno Setup 6 Installer Script
; Compiles on Windows with Inno Setup 6:
;   ISCC.exe /DMyAppVersion=1.0.0 /DMyAppRid=win-x64 installer\CoreGuard.iss
;   ISCC.exe /DMyAppVersion=1.0.0 /DMyAppRid=win-arm64 installer\CoreGuard.iss
;   ISCC.exe /DMyAppVersion=1.0.0 /DMyAppRid=win-x86 installer\CoreGuard.iss

#ifndef MyAppVersion
  #define MyAppVersion "0.1.0"
#endif

#ifndef MyAppRid
  #define MyAppRid "win-x64"
#endif

#ifndef MyAppArch
  #if MyAppRid == "win-arm64"
    #define MyAppArch "arm64"
  #elif MyAppRid == "win-x86"
    #define MyAppArch "x86compatible"
  #else
    #define MyAppArch "x64compatible"
  #endif
#endif

#define MyAppName "CoreGuard"
#define MyAppPublisher "BlockerLab"
#define MyAppURL "https://gitlab.com/blockerlab/coreguard-windows"
#define MyAppExeName "CoreGuard.App.exe"
#define MyServiceName "CoreGuardService"
#define MyWatchdogTaskName "CoreGuardServiceWatchdog"

[Setup]
AppId={{8E7B42A1-4D9C-4E12-9B3C-6F1C9D4A2E71}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
; Minimum OS: Windows 10 1607 / LTSC 2016 / Server 2016 (build 14393, .NET 10 floor)
MinVersion=10.0.14393
ArchitecturesAllowed={#MyAppArch}
#if MyAppRid != "win-x86"
ArchitecturesInstallIn64BitMode={#MyAppArch}
#endif
OutputDir=Output
OutputBaseFilename=CoreGuard-Windows-{#MyAppRid}-Setup-{#MyAppVersion}
SetupIconFile=..\src\CoreGuard.App\Assets\CoreGuard.ico
UninstallDisplayIcon={app}\App\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes

[Files]
Source: "..\dist\publish\App\*";     DestDir: "{app}\App";     Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\Agent\*";   DestDir: "{app}\Agent";   Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\Service\*"; DestDir: "{app}\Service"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE";                DestDir: "{app}";         Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\App\{#MyAppExeName}"; IconFilename: "{app}\App\{#MyAppExeName}"

[Run]
; Install/update CoreGuard LocalSystem service with automatic crash recovery (1s / 1s / 5s)
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""{app}\Service\CoreGuard.Service.exe"" start= auto DisplayName= ""CoreGuard Protection Service"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "config {#MyServiceName} binPath= ""{app}\Service\CoreGuard.Service.exe"" start= auto"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""CoreGuard kernel-level WFP firewall, DNS, browser policy, and cooldown enforcement service."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; Flags: runhidden waituntilterminated

; Register SYSTEM recovery watchdog Scheduled Task ensuring CoreGuardService stays running every 5 minutes
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN ""{#MyWatchdogTaskName}"" /TR ""{sys}\sc.exe start {#MyServiceName}"""; Flags: runhidden waituntilterminated

Filename: "{app}\App\{#MyAppExeName}"; Description: "Launch CoreGuard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Service DACL & Admin Demotion automatically restore once CoreGuard authorizes uninstall via cooldown or passcode.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /F /TN ""{#MyWatchdogTaskName}"""; Flags: runhidden waituntilterminated; RunOnceId: "DeleteWatchdogTask"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM CoreGuard.App.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillCoreGuardApp"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM CoreGuard.Agent.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillCoreGuardAgent"
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 0 actions= """""; Flags: runhidden waituntilterminated; RunOnceId: "ResetCoreGuardFailure"
Filename: "{sys}\sc.exe"; Parameters: "stop {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "StopCoreGuardService"
Filename: "{sys}\sc.exe"; Parameters: "delete {#MyServiceName}"; Flags: runhidden waituntilterminated; RunOnceId: "DeleteCoreGuardService"

[Code]
#if MyAppRid == "win-x86"
function InitializeSetup(): Boolean;
begin
  Result := True;
  // Prevent running 32-bit CoreGuardService under WoW64 on 64-bit Windows (where HKLM/System32 redirection breaks enforcement).
  if IsWin64 then
  begin
    MsgBox('This 32-bit (win-x86) installer is for native 32-bit Windows 10 only. Please install the native 64-bit (win-x64 or win-arm64) CoreGuard setup on 64-bit Windows.', mbCriticalError, MB_OK);
    Result := False;
  end;
end;
#endif

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode, WaitMs: Integer;
begin
  Result := '';
  // Cleanly stop watchdog, UI, Agent, and Service prior to overwriting DLLs on upgrade.
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Change /TN "{#MyWatchdogTaskName}" /DISABLE', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.Agent.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'failure {#MyServiceName} reset= 0 actions= ""', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  WaitMs := 0;
  while WaitMs < 10000 do
  begin
    if not Exec(ExpandConstant('{sys}\cmd.exe'), '/C tasklist /FI "IMAGENAME eq CoreGuard.Service.exe" | find /I "CoreGuard.Service.exe" >NUL', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      break;
    Sleep(400);
    WaitMs := WaitMs + 400;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ResultCode: Integer;
begin
  if CurUninstallStep = usPostUninstall then
  begin
    // Remove ProgramData state only if CoreGuardService was cleanly deleted (i.e. not locked by anti-tamper).
    if not Exec(ExpandConstant('{sys}\sc.exe'), 'query {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      DelTree(ExpandConstant('{commonappdata}\CoreGuard'), True, True, True);
  end;
end;
