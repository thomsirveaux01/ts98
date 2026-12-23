/* ts98setup.nsi -- the win9x installer (setup.exe), built with makensis
 * (ANSI, NSIS 3, in the cross container). NSIS's Unicode build cannot run
 * on 9x; the Linux package is ANSI-only, which is exactly right.
 *
 * What it does (human requirements, 2026-12-23):
 *   - copies the app to C:\Program Files\TS98 (user-changeable)
 *   - installs or updates the virtual network adapter driver by running
 *     TS98DRV.EXE (the 16-bit SETUPX helper) -- checked by default
 *   - Desktop and Start-menu shortcuts -- checked by default
 *   - offers to restart at the end (SHExitWindowsEx, measured exported by
 *     the guest's SHELL32.DLL 2026-12-23; 2 = reboot)
 *
 * Upgrade-in-place note: stop TS98 first (tray -> Exit). A running
 * TS98WIN.EXE holds its own file and the copy will fail on the sharing
 * violation; the installer does not try to guess window state.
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

Var DrvChk
Var DeskChk
Var StartChk
Var DrvResult

Page directory
Page custom OptionsPageCreate OptionsPageLeave
Page instfiles

Function OptionsPageCreate
    nsDialogs::Create 1018
    Pop $R0

    ${NSD_CreateLabel} 0 0 100% 24u "Choose the extra steps for this install."
    Pop $R0

    ${NSD_CreateCheckbox} 0 30u 100% 12u "Install the TS98 virtual network adapter (recommended)"
    Pop $DrvChk
    ${NSD_Check} $DrvChk

    ${NSD_CreateCheckbox} 0 48u 100% 12u "Create a Desktop shortcut"
    Pop $DeskChk
    ${NSD_Check} $DeskChk

    ${NSD_CreateCheckbox} 0 66u 100% 12u "Create a Start menu shortcut"
    Pop $StartChk
    ${NSD_Check} $StartChk

    nsDialogs::Show
FunctionEnd

Function OptionsPageLeave
    ${NSD_GetState} $DrvChk $R0
    ${If} $R0 == ${BST_CHECKED}
      StrCpy $DrvChk "1"
    ${Else}
      StrCpy $DrvChk "0"
    ${EndIf}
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

Section "TS98"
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

    ${If} $DrvChk == "1"
        DetailPrint "Installing the TS98 virtual network adapter..."
        /* 16-bit helper, silent; exit 0 = sequence completed. The INF and
         * the source folder travel together; srcdir is the copy engine's
         * source disk 1 (the INF carries no embedded path by design). */
        ExecWait '"$INSTDIR\TS98DRV.EXE" "$INSTDIR\DRIVER\TS98_9X.inf" "$INSTDIR\DRIVER"' $DrvResult
        CopyFiles /SILENT "C:\TS98DRV.LOG" "$INSTDIR\Logs\TS98DRV.LOG"
        ${If} $DrvResult != 0
            MessageBox MB_ICONEXCLAMATION \
                "The adapter install returned $DrvResult.$\r$\nSee $INSTDIR\Logs\TS98DRV.LOG for the stage log."
        ${EndIf}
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