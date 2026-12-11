rem ===================================================================
rem  RCHK.BAT - is this machine's TLS trust path actually working?
rem
rem  Run from the guest:  D:\RCHK   (in an MS-DOS prompt: d: then rchk)
rem
rem  WHAT IT ANSWERS. ts98 points crypto/x509 at C:\TS98\ROOTS.PEM by
rem  setting SSL_CERT_FILE, but the node can look perfectly healthy with
rem  that file IGNORED, because tailscale falls back to trust anchors
rem  compiled into the binary. So "the node is online" is not proof that
rem  the bundle is doing anything. This runs the self-test twice, as two
rem  separate processes (the root pool is cached per process):
rem
rem    leg A  the client's own trust path. The four Tailscale hosts must
rem           VERIFY and www.google.com must be REJECTED. Only a pool
rem           equal to ROOTS.PEM does both at once.
rem    leg B  the same binary with SSL_CERT_FILE pointed at a self-signed
rem           poison root. Everything leg A accepted must now be
rem           REJECTED. If leg B still passes, the variable is being
rem           ignored and the bundle is decorative.
rem
rem  Results go to FILES, not the screen: a Go program's stdout does not
rem  reach a command.com redirect on 98 (docs/04 section 8). Read them
rem  with `type`, or read them from the host off the disk image:
rem
rem    C:\TS98\RCHK1.TXT   leg A
rem    C:\TS98\RCHK2.TXT   leg B
rem    C:\TS98\RCHK0.TXT   the run's environment (dir listings)
rem
rem  It tests the copy it stages off D: (C:\TS98\TS98RC.EXE), NOT
rem  C:\TS98\TS98.EXE, so it can run while a node is up. Every report
rem  prints the commit that binary was built from, so a result can never
rem  be attributed to the wrong build.
rem
rem  No @ECHO OFF, deliberately: an echoing batch shows which line it is
rem  sitting on. 8.3 names and CRLF only.
rem ===================================================================
c:
if not exist C:\TS98 md C:\TS98
del C:\TS98\RCHK0.TXT
del C:\TS98\RCHK1.TXT
del C:\TS98\RCHK2.TXT
del C:\TS98\POISON.PEM
echo staging the test binary off D: (do not pull the disc while this runs)
copy /y D:\TS98.EXE C:\TS98\TS98RC.EXE
dir C:\TS98\TS98RC.EXE
echo.
echo ===== leg A: the client's own trust path =====
C:\TS98\TS98RC.EXE roots-check -make-poison C:\TS98\POISON.PEM -out C:\TS98\RCHK1.TXT
echo.
echo ===== leg B: same binary, poison bundle =====
set SSL_CERT_FILE=C:\TS98\POISON.PEM
C:\TS98\TS98RC.EXE roots-check -expect-poison -out C:\TS98\RCHK2.TXT
set SSL_CERT_FILE=
echo.
dir C:\ > C:\TS98\RCHK0.TXT
dir C:\TS98 >> C:\TS98\RCHK0.TXT
echo.
echo done. Reports: C:\TS98\RCHK1.TXT (leg A) C:\TS98\RCHK2.TXT (leg B)
echo grep for "verdict:" in both. A working trust path needs PASS twice:
echo leg A proves the bundle is trusted, leg B proves the file is what decides.
rem exit: without this the window stays open. Windows 95/98 keep an
rem MS-DOS window after the program ends (KB Q145701; Win98 Resource Kit
rem "Close on exit"), and a non-zero exit code guarantees it. Exit 0 and
rem say so explicitly, so a finished run never leaves a box to click.
exit
