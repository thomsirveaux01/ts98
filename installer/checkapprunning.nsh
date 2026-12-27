/* checkapprunning.nsh -- body of the running-app check, included by
 * ts98setup.nsi twice under both names (NSIS splits install/uninstall
 * call contexts by function-name prefix, so each side needs its own
 * copy; ${CHKFN} selects the name).
 *
 * Is TS98 loaded? Process-list walk (CreateToolhelp32Snapshot +
 * Process32First/Next, ANSI forms -- 98 has no W versions). Both
 * TS98WIN.EXE (app) and TS98.EXE (daemon) lock files in the install
 * dir. PROCESSENTRY32A = 9 DWORDs + szExeFile[260] = 296 bytes; the
 * &l4 struct member writes the total size into dwSize automatically.
 * szExeFile holds a FULL PATH on 9x (rules 10), so the directory is
 * stripped (StrCpy var str "" offset = the tail from offset on) before
 * a case-insensitive lstrcmpiA against the two names.
 *
 * A start line is written before any check logic, so every run leaves
 * a trace even if it dies mid-check.
 *
 * Breadcrumb writes use the documented FileOpen failure idiom
 * (ClearErrors + IfErrors -- measured: a failed open leaves the handle
 * variable EMPTY, not 0, so a handle comparison cannot tell success
 * from failure) and FileSeek 0 END before writing, because NSIS mode
 * "a" positions the pointer at the BEGINNING (docs + measured on
 * ts98-dev 2026-12-26: a mode-a write overwrote the log's head -- the
 * source of the old "nning=1" fragment). A %TEMP% fallback and a
 * StrCmp-on-handle success check were tried and removed: $TEMP does
 * not resolve in this installer's context, and the handle check
 * misfired on the success path (measured round 3).
 *
 * Every System::Call return is sentinel-guarded: each destination
 * register is set to -7 first, and only a written return of exactly the
 * expected value counts. Without this, a call that never wrote its
 * register left the previous value in place -- and the strip walk's
 * last StrCpy leaves $7 = "", which IntCmp reads as integer 0, i.e.
 * "lstrcmpi says equal" -- a guaranteed false positive on the first
 * process (measured on ts98-dev 2026-12-23: the gate reported the app
 * running with nothing running).
 *
 * Result lands in $AppRunning ("1"/"0"); the breadcrumb log line is
 * what pins down any future misread. History: the mutex/?e check did
 * not fire and the FindWindowA check fired with nothing running on
 * ts98-dev 2026-12-23 -- both unexplained, both removed. */
Function ${CHKFN}
    StrCpy $AppRunning "0"
    StrCpy $8 0                 /* entries walked (v6 breadcrumb) */
    StrCpy $9 ""                /* first raw name / matched name */
    /* start breadcrumb, before anything can fail */
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors start_skip
    FileSeek $2 0 END
    FileWrite $2 "proc check v6: start$\r$\n"
    FileClose $2
  start_skip:
    System::Call '*(&l4,i,i,i,i,i,i,i,i,&t260)p.r2'
    StrCpy $3 "-7"
    System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0)i.r3'
    /* v6: each failure mode gets its own breadcrumb -- v5 logged one
     * running=0 for all of them (no return written, -1, empty walk) and
     * false-negative'd against a live daemon on ts98-dev 2026-12-26
     * without being able to say which. */
    IntCmp $3 -7 procchk_nw procchk_ck1 procchk_ck1
  procchk_nw:
    StrCpy $9 "snap: no return written"
    Goto procchk_done
  procchk_ck1:
    IntCmp $3 -1 procchk_fail procchk_first procchk_first
  procchk_fail:
    StrCpy $9 "snap: CreateToolhelp32Snapshot=-1"
    Goto procchk_done
  procchk_first:
    StrCpy $4 "-7"
    System::Call 'kernel32::Process32First(i r3, i r2)i.r4'
    IntCmp $4 -7 procchk_fnw procchk_f0 procchk_f0
    Goto procchk_f0
  procchk_fnw:
    StrCpy $9 "first: no return written"
    Goto procchk_done
  procchk_f0:
    IntCmp $4 1 procchk_loop procchk_fret procchk_fret
  procchk_fret:
    StrCpy $9 "first: returned 0"
    Goto procchk_done
    procchk_loop:
        IntOp $8 $8 + 1
        System::Call '*$2(i,i,i,i,i,i,i,i,i,&t260 .r5)'
        StrCmp $8 1 0 procchk_nonfirst
        StrCpy $9 $5             /* first raw name, v6 breadcrumb */
      procchk_nonfirst:
        /* strip the directory: walk $6 past every backslash */
        StrCpy $6 0
        procchk_scan:
            StrCpy $7 $5 1 $6
            StrCmp $7 "" procchk_scanned
            StrCmp $7 "\" procchk_sep
            IntOp $6 $6 + 1
            Goto procchk_scan
        procchk_sep:
            IntOp $6 $6 + 1
            StrCpy $5 $5 "" $6
            Goto procchk_scan
        procchk_scanned:
        StrCpy $7 "-7"
        System::Call 'kernel32::lstrcmpiA(t $5, t "TS98WIN.EXE") i.r7'
        IntCmp $7 0 procchk_found procchk_cmp2 procchk_cmp2
        procchk_cmp2:
        StrCpy $7 "-7"
        System::Call 'kernel32::lstrcmpiA(t $5, t "TS98.EXE") i.r7'
        IntCmp $7 0 procchk_found procchk_next procchk_next
        procchk_next:
        StrCpy $4 "-7"
        System::Call 'kernel32::Process32Next(i r3, i r2)i.r4'
        IntCmp $4 1 procchk_loop procchk_done procchk_done
    procchk_found:
        StrCpy $AppRunning "1"
        StrCpy $9 $5                 /* the name that matched, for the log */
        Goto procchk_done
    procchk_done:
    System::Call 'kernel32::CloseHandle(i r3)'
    System::Free $2
    /* Result breadcrumb: the v5 marker says which build ran; the
     * matched name settles true-positive vs false-positive without
     * another probe. */
    ClearErrors
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    IfErrors result_skip
    FileSeek $2 0 END
    FileWrite $2 "proc check v6: running=$AppRunning entries=$8 note=[$9]$\r$\n"
  result_skip:
FunctionEnd