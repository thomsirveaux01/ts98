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
 *   - offers to restart at the end. The call itself runs in
 *     TS98QUIT.EXE reboot mode, launched as the installer exits:
 *     NSIS's own window denies WM_QUERYENDSESSION, so an in-process
 *     ExitWindowsEx is silently cancelled by the installer itself
 *     (measured on ts98-dev 2026-12-26; NSIS dev, forums 2005-07).
 *     ExitWindowsEx(EWX_REBOOT) is the period-documented 9x restart,
 *     KB Q168796
 *
 * Upgrade-in-place: the installer refuses to run over a live installation
 * -- TS98WIN.EXE holds its own file and the copy fails on the sharing
 * violation. Detection is a process-list walk for TS98WIN.EXE and
 * TS98.EXE (the two files a live install locks); each check appends a
 * line to C:\WINDOWS\TS98SETUP.LOG. Tray Exit also asks the daemon to
 * stop; a short settle wait covers the daemon releasing TS98.EXE.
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
Var QuitResult
Var RebootRequested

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

/* The running-app check body lives in checkapprunning.nsh and is
 * included twice: NSIS splits install/uninstall call contexts by
 * function-name prefix, so each side needs its own copy. */
!define CHKFN un.CheckAppRunning
!include "checkapprunning.nsh"
!undef CHKFN
!define CHKFN CheckAppRunning
!include "checkapprunning.nsh"
!undef CHKFN

Section "TS98"
    ; Refuse to install over a running copy (see header note).
install_gate_top:
    Call CheckAppRunning
    ; StrCmp a b jump_equal jump_notequal (Docs flowcontrol). A running
    ; app MUST take the prompt; two earlier builds had this backwards
    ; and prompted precisely when nothing was running (the reported
    ; false positive, measured on ts98-dev 2026-12-26).
    StrCmp $AppRunning "1" install_gate_prompt install_gate_done
install_gate_prompt:
    ; NSIS 2's MessageBox does NOT set $0 -- it jumps to the label named
    ; after the button id (Docs flowcontrol: "[return_check jumpto]").
    ; Reading $0 here compared a stale value and looped forever.
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "TS98 is still running.$\r$\n$\r$\n$\r$\nExit TS98 (tray icon, then Exit) and click OK to continue, or Cancel to abort the install.$\r$\n$\r$\nIf no TS98 tray icon is visible, a TS98 process may still be running in the background -- restart the computer and run this installer again." /SD IDCANCEL IDOK install_gate_top IDCANCEL install_gate_abort
install_gate_abort:
    ; Quit, not Abort: Abort lands on the final page, which NSIS 2
    ; titles "Completed" even for an aborted section -- it read as a
    ; successful install (observed 2026-12-26).
    Quit
install_gate_done:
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
    /* The helper is 16-bit and the 98 copy engine behind it only opens
     * spaceless paths (measured ts98-dev 2026-12-26: the labeled-disk
     * prompt showed 'Copy files from: C:\Program Files\TS98\DRIVER' and
     * the copy completed the moment the field was retyped to the 8.3
     * form). Converting the path at runtime is not a way out: on the
     * guest GetShortPathNameA returns 0 with error 80 even for
     * already-spaceless paths (measured ts98-dev 2026-12-26), and short
     * names are not guaranteed to exist at all (MS: Naming Files, Paths,
     * and Namespaces; Old New Thing 2018-10-04 recommends staging under
     * a spaceless path instead). So remove the need: stage the INF and
     * .sys under C:\WINDOWS\TS98STG -- every component valid 8.3 -- and
     * point the helper there. The helper derives the copy engine's
     * source folder from the INF's own path; a second argument was
     * measured lossy through NTVDM, so one argument is the contract. */
    RMDir /r "$WINDIR\TS98STG"
    CreateDirectory "$WINDIR\TS98STG"
    SetOutPath "$WINDIR\TS98STG"
    File "${SRCDIR}\DRIVER\TS98_9X.inf"
    File "${SRCDIR}\DRIVER\TS98MIN.SYS"
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors drvlog_skip
    FileSeek $2 0 END
    FileWrite $2 "drv stage: $WINDIR\TS98STG$\r$\n"
    FileClose $2
  drvlog_skip:
    /* Migrate away from the pre-fix layout, which left the helper's
     * log and stamp at the C:\ root. */
    Delete "C:\TS98DRV.LOG"
    Delete "C:\TS98DRV.VER"
    /* 16-bit helper, silent, one spaceless argument; exit 0 = sequence
     * completed. */
    ExecWait '"$INSTDIR\TS98DRV.EXE" "$WINDIR\TS98STG\TS98_9X.inf"' $DrvResult
    /* The helper logs beside the INF (its 16-bit open() cannot reach a
     * spaced install dir); relocate the log for the user, then drop the
     * staging folder. */
    IfFileExists "$WINDIR\TS98STG\TS98DRV.LOG" 0 drvlog_move_done
    CopyFiles /SILENT "$WINDIR\TS98STG\TS98DRV.LOG" "$INSTDIR\Logs\TS98DRV.LOG"
  drvlog_move_done:
    RMDir /r "$WINDIR\TS98STG"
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

    /* The restart offer lives here, at the end of the install itself.
     * .onInstSuccess is the wrong hook for it: on NSIS 2.51 it only
     * runs once the final page's Close button is hit (measured on
     * ts98-dev 2026-12-26, seen twice by the human -- the offer did
     * not appear at the end of the install). A fresh adapter needs a
     * restart; an update-in-place usually does too (the miniport is
     * loaded at boot). */
    MessageBox MB_YESNO|MB_ICONQUESTION \
        "TS98 is installed.$\r$\n$\r$\nRestart now to finish activating the virtual network adapter?" \
        /SD IDYES IDYES sect_reboot
    Goto sect_done
sect_reboot:
    /* The call happens in .onInstSuccess, from the helper -- see the
     * note there for why not in-process. */
    StrCpy $RebootRequested "1"
  sect_done:
SectionEnd

/* The reboot runs from TS98QUIT.EXE, after this installer has exited:
 * NSIS's own window returns FALSE to WM_QUERYENDSESSION (NSIS dev,
 * nsis-dev forums 2005-07-08), so ExitWindowsEx called in-process is
 * denied by the installer and nothing happens -- measured on ts98-dev
 * 2026-12-26. .onInstSuccess is the hook that runs as the installer
 * closes after a successful install (measured 2026-12-26); the helper
 * sleeps 3 s before calling, so the denying window is already gone.
 * The helper logs the ExitWindowsEx result to TS98SETUP.LOG. */
Function .onInstSuccess
    ${If} $RebootRequested == "1"
        SetOutPath "$WINDIR"
        File "/oname=TS98QUIT.EXE" "ts98quit.exe"
        ClearErrors
        FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
        IfErrors rb_log_skip
        FileSeek $2 0 END
        FileWrite $2 "reboot: helper staged, launching$\r$\n"
        FileClose $2
      rb_log_skip:
        Exec '"$WINDIR\TS98QUIT.EXE" reboot'
    ${EndIf}
FunctionEnd

Section "Uninstall"
    ; Helper-first: the uninstaller ALWAYS runs TS98QUIT.EXE before any
    ; delete -- graceful /shutdown for the daemon (its child-reap runs),
    ; TerminateProcess for the tray, then a bounded wait for the handles
    ; to release. The NSIS process walk is NOT the gate: across ten runs
    ; on ts98-dev 2026-12-26 it reported running=0 while TS98WIN.EXE
    ; survived every delete, and the run that got through left the
    ; registration gone with files behind -- a stranded uninstall with
    ; no way to retry. The helper does the detection in C with the
    ; pattern t98kill proved on this guest; its exit code is the verdict.
    SetOutPath "$WINDIR"
    /* relative to this script; the documented build command cd's into
     * the script dir, and makensis resolves File sources the same way
     * it resolves the SRCDIR default -- measured 2026-12-26. */
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    ExecWait '"$WINDIR\TS98QUIT.EXE"' $QuitResult
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors uq_log
    FileSeek $2 0 END
    FileWrite $2 "quit helper: exit=$QuitResult$\r$\n"
    FileClose $2
  uq_log:
    Delete "$WINDIR\TS98QUIT.EXE"
    StrCmp $QuitResult "0" uninstall_del_start uninstall_prompt
uninstall_prompt:
    ; NSIS 2 MessageBox label-jump form (see the install gate note).
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "The TS98 quit helper could not stop the running TS98 (exit $QuitResult).$\r$\n$\r$\nClick OK to try again, or Cancel to abort the uninstall without removing anything." /SD IDCANCEL IDOK uninstall_retry IDCANCEL uninstall_abort
uninstall_abort:
    ; Quit, not Abort: Abort lands on the final page, which NSIS 2
    ; titles "Completed" even for an aborted section. Touches nothing:
    ; files and registration stay, so the uninstall can be retried.
    Quit
uninstall_retry:
    ; Re-stage the helper: the path above already deleted it.
    SetOutPath "$WINDIR"
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    ExecWait '"$WINDIR\TS98QUIT.EXE"' $QuitResult
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors uq_log2
    FileSeek $2 0 END
    FileWrite $2 "quit helper retry: exit=$QuitResult$\r$\n"
    FileClose $2
  uq_log2:
    Delete "$WINDIR\TS98QUIT.EXE"
    StrCmp $QuitResult "0" uninstall_del_start uninstall_abort
uninstall_del_start:
    ; The helper's wait is bounded; give the shell a moment for file
    ; handles to actually release before the deletes run.
    Sleep 500

    ; Driver removal mirrors the install: the 16-bit helper's remove mode
    ; runs the engine's DIF_REMOVE on the adapter instance, verifies by
    ; re-enumeration, and unlinks the deployed .sys and the version stamp
    ; (its log records the NetTrans binding counts before/after). The
    ; result is logged, never fatal: an adapter the engine refuses to
    ; remove stays removable from Device Manager, and blocking the whole
    ; uninstall would strand the rest.
    ExecWait '"$INSTDIR\TS98DRV.EXE" remove' $DrvResult
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors drvun_log_skip
    FileSeek $2 0 END
    FileWrite $2 "driver remove: exit=$DrvResult$\r$\n"
    FileClose $2
  drvun_log_skip:
    ; Beside TS98SETUP.LOG, not under $INSTDIR: the sweep below deletes
    ; the install dir wholesale, and this log is the remove-mode record.
    CopyFiles /SILENT "$WINDIR\TS98DRV.LOG" "$WINDIR\TS98DRVUN.LOG"
    Delete "$WINDIR\TS98DRV.LOG"
    Delete "$WINDIR\TS98DRV.VER"
    Delete "$WINDIR\SYSTEM\TS98MIN.SYS"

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
    Delete "$INSTDIR\TS98DRV.VER"
    Delete "$INSTDIR\DRIVER\TS98_9X.inf"
    Delete "$INSTDIR\DRIVER\TS98MIN.SYS"
    Delete "$WINDIR\TS98DRV.VER"
    RMDir /r "$WINDIR\TS98STG"
    ; Pre-fix layout leftovers at the C:\ root.
    Delete "C:\TS98DRV.LOG"
    Delete "C:\TS98DRV.VER"
    Delete "$INSTDIR\Uninstall TS98.exe"
    /* Recursive sweep, not a plain RMDir: any file the named deletes
     * above miss -- TS98FIX.LOG, the daemon/account state dirs
     * (TS98DSTATE, TS98ACCT), stale-layout folders -- makes a plain
     * RMDir fail and leaves the whole folder behind as a remnant
     * (seen on ts98-dev 2026-12-26). This also removes the node state;
     * a reinstall then re-authenticates. */
    RMDir /r "$INSTDIR"
    /* Keep the Add/Remove Programs entry unless the sweep fully
     * succeeded: if files are still locked the entry lets the user
     * retry, instead of the stranded state seen on ts98-dev 2026-12-26
     * (registration gone, uninstaller gone, files behind). TS98SETUP.LOG
     * is deliberately NOT deleted -- it must survive the run for
     * debugging. */
    IfFileExists "$INSTDIR" 0 uninstall_reg_clean
    MessageBox MB_OK "Some TS98 files could not be removed -- they are still in use.$\r$\nThe TS98 uninstall entry has been kept so this can be retried."
    Goto uninstall_end
uninstall_reg_clean:
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98"
uninstall_end:
    DeleteRegValue HKLM "Software\TS98" "InstallDir"
SectionEnd