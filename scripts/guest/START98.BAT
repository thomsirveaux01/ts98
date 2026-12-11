rem ==================================================================
rem  START98.BAT - start the ts98 node on THIS machine.
rem
rem  Run it as:  C:\TS98\START98
rem
rem  That is the whole command. No D: mounted, no flags, no hostname.
rem  INSTALL.BAT copies this file into C:\TS98, and `ts98 setup` writes
rem  C:\TS98\TS98.CFG, which is where the hostname and the state folder
rem  come from. `ts98 up` prints, on its first two lines, which value it
rem  used and where it came from -- so a machine about to register itself
rem  under the wrong name says so before it does.
rem
rem  No @ECHO OFF, deliberately: this runs in an MS-DOS window you are
rem  watching, and an echoing script shows which line it is sitting on.
rem
rem  8.3 names only -- COMMAND.COM cannot run or argument-match a long
rem  base name (docs/04). CRLF only -- an LF batch does nothing at all,
rem  with no error, which is the worst possible failure message.
rem ==================================================================

if exist C:\TS98\TS98.EXE goto :have_exe
echo MISSING: C:\TS98\TS98.EXE
echo        Mount the ts98 deploy folder as D: and run D:\INSTALL first.
goto :end

:have_exe
if exist C:\TS98\ROOTS.PEM goto :have_roots
echo NOTE: C:\TS98\ROOTS.PEM is missing. ts98 locates its own TLS trust
echo       anchors at startup, but on this machine they come from that
echo       file, so without it the node will fail to reach the control
echo       plane. Re-run D:\INSTALL. Trying anyway.
:have_roots

echo starting the ts98 node on this machine...
C:\TS98\TS98.EXE up -tun

:end
rem exit ends this batch's command.com. It does NOT close the window:
rem measured on ts98-dev 2026-12-11, a batch ending with `exit` still left
rem its box sitting at a prompt (9x starts a persistent shell for it), and
rem the other thing to try -- launching through `command.com /c` -- ends the
rem shell and then waits for a human with "This MS-DOS program has
rem terminated. Click the Close button...". The exit code decides neither:
rem KB Q145701 only says the window stays open by default on 95/98/Me.
rem
rem What does close it is the PIF "Close on exit" flag, which is why INSTALL
rem also stages C:\TS98\START98.PIF. Run that and the window goes away by
rem itself when the node stops. ts98> tools/makepif generates it; it was
rem measured closing its own window on the guest the same day.
exit
