/* ts98setup.nsi -- the win9x installer (setup.exe), built with makensis
 * 2.51 (ANSI stub) in the cross container. NSIS 3's stubs carry Unicode-era
 * W-API internals that fault at startup on 9x (measured 2026-12-23: GPF in
 * the /NCRC parser on the Win98 guest); NSIS 2 is the ANSI line the NSIS project
 * itself names for 9x installers. It also runs on 2K/XP.
 *
 * What it does (human requirements, 2026-12-23):
 *   - copies the app to C:\Program Files\TS98 (user-changeable)
 *   - installs or updates the virtual network adapter driver -- always;
 *     the adapter is required for the app to function, so there is no
 *     checkbox (human 2026-12-23). The helper is per-OS: 9x runs
 *     TS98DRV.EXE (16-bit SETUPX); NT-family (2K/XP) runs TS98DRVN.EXE
 *     (32-bit SetupAPI, KB Q304294 flow) -- SETUPX.DLL does not exist on
 *     NT, so the 16-bit helper cannot run there. The OS branch is the
 *     presence of HKLM\...\Windows NT\CurrentVersion.
 *   - Desktop and Start-menu shortcuts -- checked by default
 *   - uninstall removes the app files and registration; on NT it also
 *     removes the adapter automatically (TS98DRVN remove), on 9x it
 *     does NOT touch the driver (human decision 2026-12-27: DIF_REMOVE
 *     proved a no-op across three builds; the closing message tells the
 *     user to remove the adapter from Device Manager)
 *   - offers to restart at the end. The call itself runs in
 *     TS98QUIT.EXE reboot mode: the installer hands the helper its
 *     OWN process id and exits immediately; the helper waits on that
 *     process handle, then calls ExitWindowsEx(EWX_REBOOT) (KB
 *     Q168796). It cannot be in-process: NSIS's own window denies
 *     WM_QUERYENDSESSION, so an in-process call is silently cancelled
 *     by the installer itself (measured on the Win98 guest 2026-12-26; NSIS
 *     dev, forums 2005-07). g98#134 phase 1: the offer must not wait
 *     for installer exit -- the old shape fired only from
 *     .onInstSuccess, so pressing Yes left the Completed page sitting
 *     there forever (human 2026-12-26)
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
/* Icon sets ONLY the installer's icon; Add/Remove Programs shows the
 * UNINSTALLER exe's icon (NSIS docs: Icon / UninstallIcon are separate
 * commands -- UninstallIcon exists in this 2.51, verified by compile).
 * Without it the ARPP entry wore the generic one (the Win2K guest,
 * 2026-12-27). */
UninstallIcon "${ICONFILE}"
InstallDir "$PROGRAMFILES\TS98"
InstallDirRegKey HKLM "Software\TS98" "InstallDir"
; 98 SE is the floor (the miniport needs NDIS 5.0 wrapper exports FE lacks)
Caption "TS98 Setup"
BrandingText "TS98 1.0.0"

Var DeskChk
Var StartChk
Var DrvResult
Var QuitResult
Var IsNT
Var SweepOk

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

/* There is no NSIS-side running-app check any more: the quit helper's
 * exit code is the verdict on both paths (see the install gate). The
 * old process walk (checkapprunning.nsh, deleted 2026-12-27) misfired
 * on every platform it ran on: false positive with nothing running
 * (the Win98 guest 2026-12-23), false negative against a LIVE daemon+GUI
 * (the Win98 guest 2026-12-26 -- the copy engine then died on the running
 * image's file lock), and an NT false positive on the Win2K guest
 * 2026-12-27 (its breadcrumb named lsass.exe as the match while the
 * helper's C walk, run seconds earlier on the same guest, correctly
 * found no TS98 process; exit 0). The helper does the detection in C
 * with the pattern t98kill proved on the Win98 guest; its exit code is what
 * the uninstaller has always used. */

Section "TS98"
    /* Helper-first (g98#134): the installer ALWAYS runs TS98QUIT.EXE
     * before any copy -- with nothing running the helper exits at once
     * (post_shutdown's connect just fails, the walk finds nothing). */
    SetOutPath "$WINDIR"
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    ExecWait '"$WINDIR\TS98QUIT.EXE"' $QuitResult
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors iqhlog_skip
    FileSeek $2 0 END
    FileWrite $2 "install quit helper: exit=$QuitResult$\r$\n"
    FileClose $2
  iqhlog_skip:
    Delete "$WINDIR\TS98QUIT.EXE"
    ; Refuse to install over a running copy: the helper's exit code is
    ; the verdict (0 = both TS98 processes gone, per its own walk).
    StrCmp $QuitResult "0" install_gate_done install_gate_prompt
install_gate_prompt:
    ; NSIS 2's MessageBox does NOT set $0 -- it jumps to the label named
    ; after the button id (Docs flowcontrol: "[return_check jumpto]").
    ; Reading $0 here compared a stale value and looped forever.
    MessageBox MB_OKCANCEL|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "The TS98 quit helper could not stop the running TS98 (exit $QuitResult).$\r$\n$\r$\nClick OK to try again, or Cancel to abort the install.$\r$\n$\r$\nIf no TS98 tray icon is visible, a TS98 process may still be running in the background -- restart the computer and run this installer again." /SD IDCANCEL IDOK install_gate_retry IDCANCEL install_gate_abort
install_gate_abort:
    ; Quit, not Abort: Abort lands on the final page, which NSIS 2
    ; titles "Completed" even for an aborted section -- it read as a
    ; successful install (observed 2026-12-26).
    Quit
install_gate_retry:
    ; Re-run the helper: the path above already deleted it.
    SetOutPath "$WINDIR"
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    ExecWait '"$WINDIR\TS98QUIT.EXE"' $QuitResult
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors iqhlog2_skip
    FileSeek $2 0 END
    FileWrite $2 "install quit helper retry: exit=$QuitResult$\r$\n"
    FileClose $2
  iqhlog2_skip:
    Delete "$WINDIR\TS98QUIT.EXE"
    StrCmp $QuitResult "0" install_gate_done install_gate_abort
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
    /* NT helper ships beside the 9x one; the OS branch below picks.
     * Built from installer/ts98drvn.c (script-dir relative, like the
     * quit helper). */
    File "/oname=TS98DRVN.EXE" "TS98DRVN.EXE"
    File "${SRCDIR}\LICENSE.TXT"
    File "${SRCDIR}\3RDPARTY.TXT"

    ; The media's platform-split driver layout, mirrored: the 9x pair at
    ; the root, the NT pair under Win2K\ (the Have Disk fallback stays
    ; correct on both OSes; each INF models only its own adapter).
    SetOutPath "$INSTDIR\DRIVER"
    File "${SRCDIR}\DRIVER\TS98_9X.inf"
    File "${SRCDIR}\DRIVER\TS98MIN.SYS"
    CreateDirectory "$INSTDIR\DRIVER\Win2K"
    SetOutPath "$INSTDIR\DRIVER\Win2K"
    File "${SRCDIR}\DRIVER\Win2K\TS98_NT.inf"
    File "${SRCDIR}\DRIVER\Win2K\TS98MIN.SYS"

    CreateDirectory "$INSTDIR\Logs"
    CreateDirectory "$SMPROGRAMS\TS98"

    WriteRegStr HKLM "Software\TS98" "InstallDir" "$INSTDIR"
    WriteUninstaller "$INSTDIR\Uninstall TS98.exe"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98" \
        "DisplayName" "TS98 (remove only)"
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98" \
        "UninstallString" '"$INSTDIR\Uninstall TS98.exe"'
    /* win2k's ARPP does NOT fall back to the uninstaller exe's icon
     * (UninstallIcon above verified embedded byte-exact on the guest,
     * 2026-12-27, and the entry still wore the generic one). The value
     * it does honor is DisplayIcon -- the same mechanism TightVNC's
     * Inno-built entry uses on this very machine. Format per Raymond
     * Chen 2005 (the ARPP author's own account): filename, optionally
     * ",index"; no quotes needed. Point at the app EXE, not the
     * uninstaller. */
    WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98" \
        "DisplayIcon" "$INSTDIR\TS98WIN.EXE,0"

    DetailPrint "Installing the TS98 virtual network adapter..."
    ; OS branch: the NT-family registry key exists on 2K/XP and is absent
    ; on 9x -- the classic discriminator (no plugin needed on NSIS 2).
    ReadRegStr $IsNT HKLM "Software\Microsoft\Windows NT\CurrentVersion" "CurrentVersion"
    /* The helper is 16-bit and the 98 copy engine behind it only opens
     * spaceless paths (measured the Win98 guest 2026-12-26: the labeled-disk
     * prompt showed 'Copy files from: C:\Program Files\TS98\DRIVER' and
     * the copy completed the moment the field was retyped to the 8.3
     * form). Converting the path at runtime is not a way out: on the
     * guest GetShortPathNameA returns 0 with error 80 even for
     * already-spaceless paths (measured the Win98 guest 2026-12-26), and short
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
    StrCmp $IsNT "" drv_stage_9x
    /* --- NT (2K/XP): TS98DRVN.EXE, the 32-bit SetupAPI helper. The 16-bit
     * TS98DRV.EXE cannot run here: SETUPX.DLL does not exist on NT. The
     * helper stages the INF itself (SetupCopyOEMInf) and installs the
     * root devnode + driver (KB Q304294 flow); staging the pair under the
     * spaceless path keeps its log and any copy quiet. */
    File "${SRCDIR}\DRIVER\Win2K\TS98_NT.inf"
    File "${SRCDIR}\DRIVER\Win2K\TS98MIN.SYS"
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors drvlog_skip_nt
    FileSeek $2 0 END
    FileWrite $2 "drv stage (NT): $WINDIR\TS98STG$\r$\n"
    FileClose $2
  drvlog_skip_nt:
    ExecWait '"$INSTDIR\TS98DRVN.EXE" install "$WINDIR\TS98STG\TS98_NT.inf"' $DrvResult
    /* The helper logs to C:\WINDOWS\TS98DRVN.LOG; relocate for the user. */
    IfFileExists "$WINDIR\TS98DRVN.LOG" 0 drv_staged_nt
    CopyFiles /SILENT "$WINDIR\TS98DRVN.LOG" "$INSTDIR\Logs\TS98DRVN.LOG"
    Delete "$WINDIR\TS98DRVN.LOG"
  drv_staged_nt:
    RMDir /r "$WINDIR\TS98STG"
    Goto drv_result
  drv_stage_9x:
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
  drv_result:
    ${If} $DrvResult != 0
        MessageBox MB_ICONEXCLAMATION \
            "The adapter install returned $DrvResult.$\r$\nSee the TS98DRV log in $INSTDIR\Logs."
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
     * the Win98 guest 2026-12-26, seen twice by the human -- the offer did
     * not appear at the end of the install). A fresh adapter needs a
     * restart; an update-in-place usually does too (the miniport is
     * loaded at boot). */
    MessageBox MB_YESNO|MB_ICONQUESTION \
        "TS98 is installed.$\r$\n$\r$\nRestart now to finish activating the virtual network adapter?" \
        /SD IDYES IDYES sect_reboot
    Goto sect_done
sect_reboot:
    /* Stage the helper, hand it our pid, and LEAVE: it waits on our
     * process handle and then reboots (see the header). ExitProcess --
     * not Quit -- so the process is provably gone the moment the
     * helper's wait returns. */
    SetOutPath "$WINDIR"
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    System::Call 'kernel32::GetCurrentProcessId() i.R0'
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors rb_log_skip
    FileSeek $2 0 END
    FileWrite $2 "reboot: helper staged pid=$R0, installer exiting$\r$\n"
    FileClose $2
  rb_log_skip:
    Exec '"$WINDIR\TS98QUIT.EXE" reboot $R0'
    System::Call 'kernel32::ExitProcess(i 0)'
  sect_done:
SectionEnd

Section "Uninstall"
    ; Helper-first: the uninstaller ALWAYS runs TS98QUIT.EXE before any
    ; delete -- graceful /shutdown for the daemon (its child-reap runs),
    ; TerminateProcess for the tray, then a bounded wait for the handles
    ; to release. The NSIS process walk is NOT the gate: across ten runs
    ; on the Win98 guest 2026-12-26 it reported running=0 while TS98WIN.EXE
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
    /* Same OS discriminator as the install side. */
    ReadRegStr $IsNT HKLM "Software\Microsoft\Windows NT\CurrentVersion" "CurrentVersion"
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

    ; Driver removal, NT only. 9x does NOT remove the adapter in 1.0
    ; (human decision 2026-12-27, g98#134): three builds of DIF_REMOVE
    ; -- without params, with params, and sample-shaped -- each returned
    ; success and removed nothing on the Win98 guest, and the .sys deletion that
    ; followed a failed remove stranded a registered adapter with no
    ; driver image. The driver, its stamp, and the deployed .sys stay
    ; untouched on 9x; the closing message tells the user to remove the
    ; adapter from Device Manager.
    StrCmp $IsNT "" un_drv_9x
    ; NT: the 32-bit helper DIF_REMOVEs the root devnode through the
    ; same SetupAPI engine it installed with, verifies by re-enumeration,
    ; and unlinks system32\drivers\ts98min.sys.
    ExecWait '"$INSTDIR\TS98DRVN.EXE" remove' $DrvResult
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
    /* The NT helper logs under its own name; without this line its
     * remove-mode record survived every uninstall (measured on
     * the Win2K guest 2026-12-27). No-op on 9x, where the file never
     * exists. */
    CopyFiles /SILENT "$WINDIR\TS98DRVN.LOG" "$WINDIR\TS98DRVUN.LOG"
    Delete "$WINDIR\TS98DRVN.LOG"
    Delete "$WINDIR\TS98DRV.VER"
    Delete "$WINDIR\SYSTEM\TS98MIN.SYS"
    Goto un_files
  un_drv_9x:
    StrCpy $DrvResult "9x: manual"
  un_files:

    Delete "$DESKTOP\TS98.lnk"
    Delete "$SMPROGRAMS\TS98\TS98.lnk"
    RMDir "$SMPROGRAMS\TS98"
    Delete "$INSTDIR\TS98.EXE"
    Delete "$INSTDIR\TS98WIN.EXE"
    Delete "$INSTDIR\TS98CLI.EXE"
    Delete "$INSTDIR\TS98FIX.EXE"
    Delete "$INSTDIR\TS98DRV.EXE"
    Delete "$INSTDIR\TS98DRVN.EXE"
    Delete "$INSTDIR\LICENSE.TXT"
    Delete "$INSTDIR\3RDPARTY.TXT"
    Delete "$INSTDIR\TS98DRV.VER"
    Delete "$INSTDIR\DRIVER\TS98_9X.inf"
    Delete "$INSTDIR\DRIVER\TS98MIN.SYS"
    Delete "$INSTDIR\DRIVER\Win2K\TS98_NT.inf"
    Delete "$INSTDIR\DRIVER\Win2K\TS98MIN.SYS"
    RMDir "$INSTDIR\DRIVER\Win2K"
    RMDir "$INSTDIR\DRIVER"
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
     * (seen on the Win98 guest 2026-12-26). This also removes the node state;
     * a reinstall then re-authenticates. */
    RMDir /r "$INSTDIR"
    /* Keep the Add/Remove Programs entry unless the sweep fully
     * succeeded: if files are still locked the entry lets the user
     * retry, instead of the stranded state seen on the Win98 guest 2026-12-26
     * (registration gone, uninstaller gone, files behind). TS98SETUP.LOG
     * is deliberately NOT deleted -- it must survive the run for
     * debugging. */
    IfFileExists "$INSTDIR" 0 uninstall_reg_clean
    StrCpy $SweepOk "0"
    MessageBox MB_OK "Some TS98 files could not be removed -- they are still in use.$\r$\nThe TS98 uninstall entry has been kept so this can be retried."
    Goto uninstall_end
uninstall_reg_clean:
    DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\TS98"
uninstall_end:
    DeleteRegValue HKLM "Software\TS98" "InstallDir"
    ; A failed sweep is not "uninstalled": no closing message on that
    ; path (the retry dialog above already spoke).
    StrCmp $SweepOk "0" uninstall_done
    ; NT: the removal the uninstall just performed is only HALF done
    ; until the reboot: the driver image stays loaded until then
    ; (g98#134 phase 2: the human wants the uninstaller to insist on
    ; the restart). Offer it, default Yes, through the same
    ; helper-and-pid mechanism as the install side. $DrvResult 0 = the
    ; driver remove step completed (removed or already absent); anything
    ; else already logged its own story above. 9x skips the driver
    ; entirely (see the remove block) and gets the manual-removal
    ; message instead.
    StrCmp $IsNT "" uninstall_9x_msg
    StrCmp $DrvResult "0" 0 uninstall_done
    MessageBox MB_YESNO|MB_ICONQUESTION \
        "TS98 is uninstalled.$\r$\n$\r$\nRestart now to finish removing the virtual network adapter?" \
        /SD IDYES IDYES uninstall_reboot
    Goto uninstall_done
  uninstall_reboot:
    SetOutPath "$WINDIR"
    File "/oname=TS98QUIT.EXE" "ts98quit.exe"
    System::Call 'kernel32::GetCurrentProcessId() i.R0'
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors urb_log_skip
    FileSeek $2 0 END
    FileWrite $2 "reboot: uninstall helper staged pid=$R0, uninstaller exiting$\r$\n"
    FileClose $2
  urb_log_skip:
    Exec '"$WINDIR\TS98QUIT.EXE" reboot $R0'
    System::Call 'kernel32::ExitProcess(i 0)'
    Goto uninstall_done
  uninstall_9x_msg:
    ; The one manual step 1.0 leaves to the human on 9x.
    MessageBox MB_OK \
        "TS98 is uninstalled, but the virtual network adapter is still installed on your computer.$\r$\n$\r$\nPlease use the Device Manager tab in the System Control Panel to remove it manually."
  uninstall_done:
SectionEnd