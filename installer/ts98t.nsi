/* ts98t.nsi -- DEV-ONLY diagnostic installer. Round 4 (kept as the standing FileOpen/check harness): the check
 * (IfErrors + FileSeek END breadcrumbs) called exactly like the real
 * script. .onInit + Quit = no window, no pages. After the run, read
 * C:\WINDOWS\TS98SETUP.LOG (v5 start + result lines, true append) and
 * TS98TB.LOG (the AppRunning value). */
!include LogicLib.nsh
OutFile "ts98t.exe"
Var AppRunning
!define CHKFN un.CheckAppRunning
!include "checkapprunning.nsh"
!undef CHKFN
!define CHKFN CheckAppRunning
!include "checkapprunning.nsh"
!undef CHKFN
Function .onInit
    Call CheckAppRunning
    ClearErrors
    FileOpen $1 "$WINDIR\TS98TB.LOG" w
    IfErrors t4_skip
    FileWrite $1 "onInit call done: AppRunning=[$AppRunning]$\r$\n"
    FileClose $1
  t4_skip:
    Quit
FunctionEnd
Section
SectionEnd