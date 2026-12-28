; CoreVeto Classic — NSIS 3.x Unicode Installer (Windows XP SP3, Vista, 7, 8, 8.1)
; Build:
;   makensis -DVERSION=1.7.0 -DRID=win-x86 -DEXEDIR=../build/win-x86 legacy/installer/CoreVetoClassic.nsi

!ifndef VERSION
  !define VERSION "1.8.0"
!endif
!ifndef RID
  !define RID "win-x86"
!endif
!ifndef EXEDIR
  !define EXEDIR "../build/${RID}"
!endif

Unicode True
RequestExecutionLevel admin
!include "LogicLib.nsh"
Name "CoreVeto Classic ${VERSION}"
OutFile "../../dist/CoreVeto-Classic-${RID}-Setup-${VERSION}.exe"
InstallDir "$PROGRAMFILES\CoreGuard"
SetCompressor /SOLID lzma
Icon "../../src/CoreGuard.App/Assets/CoreGuard.ico"
UninstallIcon "../../src/CoreGuard.App/Assets/CoreGuard.ico"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "CoreVeto Classic for Windows"
VIAddVersionKey "CompanyName" "Blocker Lab"
VIAddVersionKey "FileDescription" "CoreVeto Classic Installer (Windows XP SP3 / Vista / 7 / 8 / 8.1)"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Copyright (c) 2026 Blocker Lab (Apache 2.0)"

Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Function .onInit
  ; Friendly notice if launched on Windows 10/11 (major version >= 10)
  ReadRegDWORD $0 HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion" "CurrentMajorVersionNumber"
  ${If} $0 >= 10
    MessageBox MB_YESNO|MB_ICONINFORMATION "You appear to be on Windows 10 or 11.$\r$\n$\r$\nThe flagship .NET 10 CoreVeto edition is recommended for full features on Windows 10/11.$\r$\n$\r$\nInstall CoreVeto Classic anyway?" IDYES +2
    Abort
  ${EndIf}
FunctionEnd

Function un.onInit
  IfFileExists "$INSTDIR\CoreVetoClassic.exe" 0 allow_uninst
    nsExec::Exec '"$INSTDIR\CoreVetoClassic.exe" --can-uninstall'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_OK|MB_ICONSTOP "CoreVeto Anti-Tamper Protection is currently locked.$\r$\n$\r$\nTo uninstall cleanly, open CoreVeto Classic -> Cooldown & Locks -> Request Uninstall (or enter your Override Passcode) and wait for authorization before running Uninstall."
      Abort
    ${EndIf}
  allow_uninst:
FunctionEnd

Section "Install CoreVeto Classic"
  SetOutPath "$INSTDIR"
  File "${EXEDIR}\CoreVetoClassic.exe"
  File "..\..\LICENSE"
  File "Install-CoreVeto-Classic.cmd"
  WriteUninstaller "$INSTDIR\Uninstall-CoreVetoClassic.exe"

  ; 1. Install offline Mozilla Root CAs into LocalMachine\ROOT & enable Win 7/8 TLS 1.2 keys
  DetailPrint "Installing bundled Mozilla Root CAs & legacy TLS 1.2 settings..."
  nsExec::ExecToLog '"$INSTDIR\CoreVetoClassic.exe" --install-legacy-prereqs'

  ; 2. Register and start CoreGuardService (CoreVeto Protection Service)
  DetailPrint "Installing and starting CoreVeto Protection Service..."
  nsExec::ExecToLog '"$INSTDIR\CoreVetoClassic.exe" --install-service'

  ; 3. Register SYSTEM recovery watchdog Scheduled Task (every 5 minutes)
  DetailPrint "Registering recovery watchdog task..."
  nsExec::ExecToLog 'schtasks.exe /Create /F /RU SYSTEM /SC MINUTE /MO 5 /TN "CoreGuardServiceWatchdog" /TR "\"$INSTDIR\CoreVetoClassic.exe\" --ensure-running"'

  ; 4. Register interactive tray/window keyword guard at user logon
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "CoreVetoClassicAgent" '"$INSTDIR\CoreVetoClassic.exe" --agent'

  ; 4. Start Menu shortcuts & Add/Remove Programs metadata
  CreateDirectory "$SMPROGRAMS\CoreVeto Classic"
  CreateShortCut "$SMPROGRAMS\CoreVeto Classic\CoreVeto Classic.lnk" "$INSTDIR\CoreVetoClassic.exe" "" "$INSTDIR\CoreVetoClassic.exe" 0
  CreateShortCut "$SMPROGRAMS\CoreVeto Classic\Legacy System Readiness.lnk" "$INSTDIR\CoreVetoClassic.exe" "--diagnostics" "$INSTDIR\CoreVetoClassic.exe" 0

  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "DisplayName" "CoreVeto Classic ${VERSION}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "Publisher" "Blocker Lab"
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "UninstallString" '"$INSTDIR\Uninstall-CoreVetoClassic.exe"'
  WriteRegStr HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "DisplayIcon" "$INSTDIR\CoreVetoClassic.exe"
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "NoModify" 1
  WriteRegDWORD HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic" "NoRepair" 1

  Exec '"$INSTDIR\CoreVetoClassic.exe"'
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'schtasks.exe /Delete /F /TN "CoreGuardServiceWatchdog"'
  DeleteRegValue HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "CoreVetoClassicAgent"
  nsExec::ExecToLog '"$INSTDIR\CoreVetoClassic.exe" --uninstall-service'
  Delete "$SMPROGRAMS\CoreVeto Classic\CoreVeto Classic.lnk"
  Delete "$SMPROGRAMS\CoreVeto Classic\Legacy System Readiness.lnk"
  RMDir "$SMPROGRAMS\CoreVeto Classic"
  Delete "$INSTDIR\CoreVetoClassic.exe"
  Delete "$INSTDIR\Install-CoreVeto-Classic.cmd"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\Uninstall-CoreVetoClassic.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CoreVetoClassic"
SectionEnd
