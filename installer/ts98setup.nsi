/* ts98setup.nsi -- the win9x installer (setup.exe), built with makensis
 * 2.51 (ANSI stub) in the cross container. NSIS 3's stubs carry Unicode-era
 * W-API internals that fault at startup on 9x (measured 2026-12-23: GPF in
 * the /NCRC parser on ts98-dev); NSIS 2 is the ANSI line the NSIS project
 * itself names for 9x installers. It also runs on 2K/XP.
 *
 * What it does (human requirements, 2026-12-23):
 *   - copies the app to C:\Program Files\TS98 (user-changeable)
 *   - installs or updates the virtual network adapter driver by running
 *     TS98DRV.EXE (the 16-bit SETUPX helper) -- always; the adapter is
 *     required for the app to function, so there is no checkbox (human
 *     2026-12-23)
 *   - Desktop and Start-menu shortcuts -- checked by default
 *   - offers to restart at the end (SHExitWindowsEx, measured exported by
 *     the guest's SHELL32.DLL 2026-12-23; 2 = reboot)
 *
 * Upgrade-in-place: the installer refuses to run over a live installation
 * -- TS98WIN.EXE holds its own file and the copy fails on the sharing
 * violation. Detection is the app's tray window (class "Ts98Tray",
 * present for the app's whole lifetime, tray-only state included);
 * each check appends a line to C:\WINDOWS\TS98SETUP.LOG. Tray Exit
 * also asks the daemon to stop; a short settle wait covers the daemon
 * releasing TS98.EXE.
 *
 * Build (container): makensis -DSRCDIR=... ts98setup.nsi
 * The media contents come from the deploy98 staging folder (SRCDIR). */

!include LogicLib.nsh
!include nsDialogs.nsh

/* media source folder; override with -DSRCDIR for other layouts */
!ifndef SRCDIR
  !define SRCDIR "..\..\deploy98"
!endif
!ifndef ICONFILE
  !define ICONFILE "..\tray\ts98app32.ico"
!endif

Name "TS98"
OutFile "setup.exe"
Icon "${ICONFILE}"
InstallDir "$PROGRAMFILES\TS98"
InstallDirRegKey HKLM "Software\TS98" "InstallDir"
; 98 SE is the floor (the miniport needs NDIS 5.0 wrapper exports FE lacks)
Caption "TS98 Setup"
BrandingText "TS98 1.0.0"

Var DeskChk
Var StartChk
Var DrvResult
Var AppRunning

Page directory
Page custom OptionsPageCreate OptionsPageLeave
Page instfiles

Function OptionsPageCreate
    nsDialogs::Create 1018
    Pop $R0

    ${NSD_CreateLabel} 0 0 100% 24u "Choose the extra steps for this install."
    Pop $R0

    ${NSD_CreateCheckbox} 0 30u 100% 12u "Create a Desktop shortcut"
    Pop $DeskChk
    ${NSD_Check} $DeskChk

    ${NSD_CreateCheckbox} 0 48u 100% 12u "Create a Start menu shortcut"
    Pop $StartChk
    ${NSD_Check} $StartChk

    nsDialogs::Show
FunctionEnd

Function OptionsPageLeave
    ${NSD_GetState} $DeskChk $R0
    ${If} $R0 == ${BST_CHECKED}
      StrCpy $DeskChk "1"
    ${Else}
      StrCpy $DeskChk "0"
    ${EndIf}
    ${NSD_GetState} $StartChk $R0
    ${If} $R0 == ${BST_CHECKED}
      StrCpy $StartChk "1"
    ${Else}
      StrCpy $StartChk "0"
    ${EndIf}
FunctionEnd

/* Is TS98 alive? The tray window (class "Ts98Tray") exists for the
 * app's whole lifetime, including the tray-only state where the main
 * window is merely hidden -- FindWindowA finds hidden windows. The
 * first shipped version of this check used the app's mutex via ?e and
 * did not fire on ts98-dev 2026-12-23 (reason unconfirmed); the
 * breadcrumb log below is what pins it down if this ever misreads
 * again. Result lands in $AppRunning ("1"/"0"). */
Function CheckAppRunning
    StrCpy $AppRunning "0"
    System::Call 'user32::FindWindowA(p "Ts98Tray", i 0) i.r0'
    ${If} $0 != 0
        StrCpy $AppRunning "1"
    ${EndIf}
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    ${If} $2 <> 0
        FileWrite $2 "app check: hwnd=$0 running=$AppRunning$\r$\n"
        FileClose $2
    ${EndIf}
FunctionEnd

Section "TS98"
    ; Refuse to install over a running copy (see header note).
    ${Do}
        Call CheckAppRunning
        ${If} $AppRunning != "1"
        ${ExitDo}
        ${EndIf}
        MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION "TS98 is still running.$\r$\n$\r$\n$\r$\nExit TS98 (tray icon, then Exit) and click OK to continue, or Cancel to abort the install." IDCANCEL
        Abort
    ${Loop}
    ; The app's Exit asks the daemon to stop; give it a moment to release
    ; TS98.EXE before the copy reaches it.
    Sleep 2500

    SetOutPath "$INSTDIR"
    File "${SRCDIR}\TS98.EXE"
    File "${SRCDIR}\TS98WIN.EXE"
    File "${SRCDIR}\TS98CLI.EXE"
    File "${SRCDIR}\TS98FIX.EXE"
    File "${SRCDIR}\TS98DRV.EXE"
    File "${SRCDIR}\LICENSE.TXT"
    File "${SRCDIR}\3RDPARTY.TXT"

    SetOutPath "$INSTDIR\DRIVER"
    File "${SRCDIR}\DRIVER\TS98_9X.inf"
    File "${SRCDIR}\DRIVER\TS98MIN.SYS"

    CreateDirectory "$INSTDIR\Logs"
    CreateDirectory "$SMPROGRAMS\TS98"

    WriteRegStr HKLM "Software\TS98" "InstallDir" "$INSTDIR"
    WriteUninstaller "$INSTDIR\Uninstall TS98.exe"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98" \
        "DisplayName" "TS98 (remove only)"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98" \
        "UninstallString" '"$INSTDIR\Uninstall TS98.exe"'

    DetailPrint "Installing the TS98 virtual network adapter..."
    /* 16-bit helper, silent; exit 0 = sequence completed. The helper
     * derives the copy engine's source folder from the INF's own path
     * (the INF carries no embedded path by design); passing it as a
     * second argument was measured lossy through NTVDM 2026-12-23. */
    ExecWait '"$INSTDIR\TS98DRV.EXE" "$INSTDIR\DRIVER\TS98_9X.inf"' $DrvResult
    CopyFiles /SILENT "C:\TS98DRV.LOG" "$INSTDIR\Logs\TS98DRV.LOG"
    ${If} $DrvResult != 0
        MessageBox MB_ICONEXCLAMATION \
            "The adapter install returned $DrvResult.$\r$\nSee $INSTDIR\Logs\TS98DRV.LOG for the stage log."
    ${EndIf}

    ${If} $DeskChk == "1"
        CreateShortCut "$DESKTOP\TS98.lnk" "$INSTDIR\TS98WIN.EXE"
    ${EndIf}
    ${If} $StartChk == "1"
        CreateShortCut "$SMPROGRAMS\TS98\TS98.lnk" "$INSTDIR\TS98WIN.EXE"
    ${EndIf}
SectionEnd

/* End of install: offer the restart. A fresh adapter needs one; an
 * update-in-place usually does too (the miniport is loaded at boot). */
Function .onInstSuccess
    MessageBox MB_YESNO|MB_ICONQUESTION \
        "TS98 is installed.$\r$\n$\r$\nRestart now to finish activating the virtual network adapter?" \
        /SD IDYES IDYES dosetupreboot
    Return
dosetupreboot:
    System::Call 'shell32::SHExitWindowsEx(i 2)'
FunctionEnd

Section "Uninstall"
    Delete "$DESKTOP\TS98.lnk"
    Delete "$SMPROGRAMS\TS98\TS98.lnk"
    RMDir "$SMPROGRAMS\TS98"
    Delete "$INSTDIR\TS98.EXE"
    Delete "$INSTDIR\TS98WIN.EXE"
    Delete "$INSTDIR\TS98CLI.EXE"
    Delete "$INSTDIR\TS98FIX.EXE"
    Delete "$INSTDIR\TS98DRV.EXE"
    Delete "$INSTDIR\LICENSE.TXT"
    Delete "$INSTDIR\3RDPARTY.TXT"
    Delete "$INSTDIR\DRIVER\TS98_9X.inf"
    Delete "$INSTDIR\DRIVER\TS98MIN.SYS"
    RMDir "$INSTDIR\DRIVER"
    Delete "$INSTDIR\Uninstall TS98.exe"
    RMDir "$INSTDIR"
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98"
    DeleteRegValue HKLM "Software\TS98" "InstallDir"
SectionEnd