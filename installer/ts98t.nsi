/* ts98t.nsi -- DEV-ONLY diagnostic installer (standing harness; rounds
 * are noted in the commits). This round: the staging flow itself --
 * stage helper+INF+SYS under C:\WINDOWS\TS98STG, run the 16-bit helper
 * on the staged INF (one spaceless argument), relocate its log, remove
 * staging. Mirrors the real installer's driver block. Run SILENT (/S):
 * no window, so the EXE does not lock itself on the guest. Breadcrumbs
 * in C:\WINDOWS\TS98TB.LOG; the helper's own log lands in
 * C:\WINDOWS\TS98TB2.LOG. */
OutFile "ts98t.exe"

Section
    ClearErrors
    FileOpen $7 "$WINDIR\TS98TB.LOG" w
    IfErrors t_log0
    FileWrite $7 "staging round start$\r$\n"
    FileClose $7
  t_log0:
    RMDir /r "$WINDIR\TS98STG"
    CreateDirectory "$WINDIR\TS98STG"
    SetOutPath "$WINDIR\TS98STG"
    File "${SRCDIR}\TS98DRV.EXE"
    File "${SRCDIR}\DRIVER\TS98_9X.inf"
    File "${SRCDIR}\DRIVER\TS98MIN.SYS"
    ExecWait '"$WINDIR\TS98STG\TS98DRV.EXE" "$WINDIR\TS98STG\TS98_9X.inf"' $0
    ClearErrors
    FileOpen $7 "$WINDIR\TS98TB.LOG" a
    IfErrors t_log1
    FileSeek $7 0 END
    FileWrite $7 "helper exit=$0$\r$\n"
    FileClose $7
  t_log1:
    IfFileExists "$WINDIR\TS98STG\TS98DRV.LOG" 0 t_nomove
    CopyFiles /SILENT "$WINDIR\TS98STG\TS98DRV.LOG" "$WINDIR\TS98TB2.LOG"
  t_nomove:
    RMDir /r "$WINDIR\TS98STG"
    ClearErrors
    FileOpen $7 "$WINDIR\TS98TB.LOG" a
    IfErrors t_log2
    FileSeek $7 0 END
    FileWrite $7 "done$\r$\n"
    FileClose $7
  t_log2:
SectionEnd