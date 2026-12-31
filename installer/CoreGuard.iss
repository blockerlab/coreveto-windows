; CoreGuard for Windows — Production Inno Setup 6 Installer Script
; Compiles on Windows with Inno Setup 6:
;   ISCC.exe /DMyAppVersion=1.4.2 /DMyAppRid=win-x64 installer\CoreGuard.iss
;   ISCC.exe /DMyAppVersion=1.4.2 /DMyAppRid=win-arm64 installer\CoreGuard.iss
;   ISCC.exe /DMyAppVersion=1.4.2 /DMyAppRid=win-x86 installer\CoreGuard.iss

#ifndef MyAppVersion
  #define MyAppVersion "1.9.0"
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

#define MyAppName "CoreVeto"
#define MyAppPublisher "Blocker Lab"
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
DefaultDirName={autopf}\CoreGuard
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
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes
CloseApplications=yes

[Files]
Source: "..\dist\publish\{#MyAppRid}\App\*";     DestDir: "{app}\App";     Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\{#MyAppRid}\Agent\*";   DestDir: "{app}\Agent";   Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\dist\publish\{#MyAppRid}\Service\*"; DestDir: "{app}\Service"; Excludes: "*.pdb"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\LICENSE";                            DestDir: "{app}";         Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\App\{#MyAppExeName}"; IconFilename: "{app}\App\{#MyAppExeName}"

[Run]
; Install/update CoreGuard LocalSystem service with automatic crash recovery (1s / 1s / 5s)
Filename: "{sys}\sc.exe"; Parameters: "create {#MyServiceName} binPath= ""\""{app}\Service\CoreGuard.Service.exe\"""" start= auto DisplayName= ""CoreVeto Protection Service"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "config {#MyServiceName} binPath= ""\""{app}\Service\CoreGuard.Service.exe\"""" start= auto DisplayName= ""CoreVeto Protection Service"""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "description {#MyServiceName} ""CoreVeto kernel-level WFP firewall, DNS, browser policy, and cooldown enforcement service."""; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "failure {#MyServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000"; Flags: runhidden waituntilterminated
Filename: "{sys}\sc.exe"; Parameters: "start {#MyServiceName}"; Flags: runhidden waituntilterminated
Filename: "{app}\Service\CoreGuard.Service.exe"; Parameters: "--ensure-running"; Flags: runhidden waituntilterminated

; Register SYSTEM recovery watchdog Scheduled Task ensuring CoreGuardService stays running every 5 minutes
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN ""{#MyWatchdogTaskName}"" /TR ""\""{app}\Service\CoreGuard.Service.exe\"" --ensure-running"""; Flags: runhidden waituntilterminated

Filename: "{app}\App\{#MyAppExeName}"; Description: "Launch CoreVeto"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Service DACL & Admin Demotion automatically restore once CoreGuard authorizes uninstall via cooldown or passcode.
; Note: service stop (with SERVICE_STOPPED polling) and deletion run cleanly inside CurUninstallStepChanged(usUninstall).
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /F /TN ""{#MyWatchdogTaskName}"""; Flags: runhidden waituntilterminated; RunOnceId: "DeleteWatchdogTask"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM CoreGuard.App.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillCoreGuardApp"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM CoreGuard.Agent.exe"; Flags: runhidden waituntilterminated; RunOnceId: "KillCoreGuardAgent"

[Code]
type
  TServiceStatus = record
    dwServiceType: DWORD;
    dwCurrentState: DWORD;
    dwControlsAccepted: DWORD;
    dwWin32ExitCode: DWORD;
    dwServiceSpecificExitCode: DWORD;
    dwCheckPoint: DWORD;
    dwWaitHint: DWORD;
  end;

const
  SC_MANAGER_CONNECT = $0001;
  SERVICE_QUERY_STATUS = $0004;
  SERVICE_STOPPED = $00000001;
  ERROR_ACCESS_DENIED = 5;

function OpenSCManagerW(lpMachineName: DWORD; lpDatabaseName: DWORD; dwDesiredAccess: DWORD): THandle;
  external 'OpenSCManagerW@advapi32.dll stdcall';
function OpenServiceW(hSCManager: THandle; lpServiceName: String; dwDesiredAccess: DWORD): THandle;
  external 'OpenServiceW@advapi32.dll stdcall';
function QueryServiceStatus(hService: THandle; var lpServiceStatus: TServiceStatus): BOOL;
  external 'QueryServiceStatus@advapi32.dll stdcall';
function CloseServiceHandle(hSCObject: THandle): BOOL;
  external 'CloseServiceHandle@advapi32.dll stdcall';

function IsCoreGuardServicePresent(var IsRunning: Boolean): Boolean;
var
  ScmHandle, SvcHandle: THandle;
  Status: TServiceStatus;
begin
  Result := False;
  IsRunning := False;
  ScmHandle := OpenSCManagerW(0, 0, SC_MANAGER_CONNECT);
  if ScmHandle = 0 then
    exit;
  try
    SvcHandle := OpenServiceW(ScmHandle, '{#MyServiceName}', SERVICE_QUERY_STATUS);
    if SvcHandle = 0 then
    begin
      if DLLGetLastError = ERROR_ACCESS_DENIED then
      begin
        Result := True;
        IsRunning := True;
      end;
      exit;
    end;
    try
      Result := True;
      if QueryServiceStatus(SvcHandle, Status) then
        IsRunning := (Status.dwCurrentState <> SERVICE_STOPPED)
      else
        IsRunning := True;
    finally
      CloseServiceHandle(SvcHandle);
    end;
  finally
    CloseServiceHandle(ScmHandle);
  end;
end;

function IsUninstallAuthorized(): Boolean;
var
  AuthVal: Cardinal;
begin
  Result := RegQueryDWordValue(HKLM, 'SOFTWARE\CoreGuard', 'UninstallAuthorized', AuthVal) and (AuthVal = 1);
end;

function InitializeSetup(): Boolean;
begin
  Result := True;
#if MyAppRid == "win-x86"
  // Prevent running 32-bit CoreGuardService under WoW64 on 64-bit Windows (where HKLM/System32 redirection breaks enforcement).
  if IsWin64 then
  begin
    MsgBox('This 32-bit (win-x86) installer is for native 32-bit Windows 10 only. Please install the native 64-bit (win-x64 or win-arm64) CoreVeto setup on 64-bit Windows.', mbCriticalError, MB_OK);
    Result := False;
    exit;
  end;
#endif
end;

function InitializeUninstall(): Boolean;
var
  ServiceRunning: Boolean;
begin
  Result := True;
  if IsCoreGuardServicePresent(ServiceRunning) then
  begin
    if not IsUninstallAuthorized() then
    begin
      MsgBox('CoreVeto Anti-Tamper Protection is currently locked.' + #13#10 + #13#10 +
        'To uninstall cleanly, open CoreVeto -> Cooldown & Anti-Tampering -> Request Uninstall (or authorize via your Emergency Override Passcode) and wait for authorization before running Uninstall.',
        mbCriticalError, MB_OK);
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode, WaitMs: Integer;
  InstalledVerStr: String;
  InstalledVer, NewVer: Int64;
  ServiceRunningAfterStop: Boolean;
begin
  Result := '';

  // Block version downgrades unless uninstall/downgrade is explicitly authorized.
  if not IsUninstallAuthorized() and
     RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{8E7B42A1-4D9C-4E12-9B3C-6F1C9D4A2E71}_is1', 'DisplayVersion', InstalledVerStr) then
  begin
    if StrToVersion(InstalledVerStr, InstalledVer) and StrToVersion('{#MyAppVersion}', NewVer) then
    begin
      if NewVer < InstalledVer then
      begin
        Result := 'Installing an older CoreVeto version (' + '{#MyAppVersion}' + ' < ' + InstalledVerStr + ') is blocked while anti-tamper protection is active.';
        exit;
      end;
    end;
  end;

  // Cleanly stop watchdog, UI, Agent, and Service prior to overwriting DLLs on upgrade.
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/Change /TN "{#MyWatchdogTaskName}" /DISABLE', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.Agent.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'failure {#MyServiceName} reset= 0 actions= ""', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  WaitMs := 0;
  ServiceRunningAfterStop := False;
  while WaitMs < 10000 do
  begin
    if not IsCoreGuardServicePresent(ServiceRunningAfterStop) or (not ServiceRunningAfterStop) then
    begin
      Sleep(400);
      break;
    end;
    Sleep(400);
    WaitMs := WaitMs + 400;
  end;

  if IsCoreGuardServicePresent(ServiceRunningAfterStop) and ServiceRunningAfterStop then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'), 'failure {#MyServiceName} reset= 86400 actions= restart/1000/restart/1000/restart/5000', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/Change /TN "{#MyWatchdogTaskName}" /ENABLE', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Result := 'CoreGuardService is protected by anti-tamper lock. To upgrade cleanly without disabling protection, open CoreVeto -> Recovery & Backups (or Dashboard) -> Check for Updates -> Install Verified Update. (Or unlock "Protect CoreVeto Service Permissions" under Settings & System Locks before running Setup.)';
    exit;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ServiceRunning: Boolean;
  ResultCode, WaitMs: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    Exec(ExpandConstant('{sys}\schtasks.exe'), '/Delete /F /TN "{#MyWatchdogTaskName}"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.App.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM CoreGuard.Agent.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\sc.exe'), 'failure {#MyServiceName} reset= 0 actions= ""', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

    WaitMs := 0;
    ServiceRunning := False;
    while WaitMs < 30000 do
    begin
      if not IsCoreGuardServicePresent(ServiceRunning) or (not ServiceRunning) then
      begin
        Sleep(500);
        break;
      end;
      Sleep(400);
      WaitMs := WaitMs + 400;
    end;

    Exec(ExpandConstant('{sys}\sc.exe'), 'delete {#MyServiceName}', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  end
  else if CurUninstallStep = usPostUninstall then
  begin
    // Remove ProgramData state only if CoreGuardService was cleanly deleted (i.e. not locked by anti-tamper).
    if not IsCoreGuardServicePresent(ServiceRunning) then
      DelTree(ExpandConstant('{commonappdata}\CoreGuard'), True, True, True);
  end;
end;
