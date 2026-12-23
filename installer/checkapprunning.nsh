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
 * stripped before a case-insensitive lstrcmpiA against the two names.
 * Result lands in $AppRunning ("1"/"0"); the breadcrumb log line is
 * what pins down any future misread. History: the mutex/?e check did
 * not fire and the FindWindowA check fired with nothing running on
 * ts98-dev 2026-12-23 -- both unexplained, both removed. */
Function ${CHKFN}
    StrCpy $AppRunning "0"
    System::Call '*(&l4,i,i,i,i,i,i,i,i,&t260)p.r2'
    System::Call 'kernel32::CreateToolhelp32Snapshot(i 2, i 0)i.r3'
    IntCmp $3 -1 procchk_done
    System::Call 'kernel32::Process32First(i r3, i r2)i.r4'
    IntCmp $4 0 procchk_done
    procchk_loop:
        System::Call '*$2(i,i,i,i,i,i,i,i,i,&t260 .r5)'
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
        System::Call 'kernel32::lstrcmpiA(t $5, t "TS98WIN.EXE") i.r7'
        IntCmp $7 0 procchk_found
        System::Call 'kernel32::lstrcmpiA(t $5, t "TS98.EXE") i.r7'
        IntCmp $7 0 procchk_found
        System::Call 'kernel32::Process32Next(i r3, i r2)i.r4'
        IntCmp $4 0 procchk_done
        Goto procchk_loop
    procchk_found:
        StrCpy $AppRunning "1"
    procchk_done:
    System::Call 'kernel32::CloseHandle(i r3)'
    System::Free $2
    FileOpen $2 "$WINDIR\TS98SETUP.LOG" a
    ${If} $2 <> 0
        FileWrite $2 "proc check: running=$AppRunning$\r$\n"
        FileClose $2
    ${EndIf}
FunctionEnd