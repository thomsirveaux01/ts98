rem ===================================================================
rem  INSTALL.BAT - put the ts98 client and driver on this machine.
rem
rem  Run from the guest:  D:\INSTALL
rem
rem  This stages files. It does NOT install the network adapter: that step
rem  is the Add New Hardware wizard, and it is the one part of installing
rem  ts98 that is still done by hand. INSTALL.BAT prints the remaining
rem  steps when it finishes.
rem
rem  No @ECHO OFF, deliberately: this runs in an MS-DOS window you are
rem  watching, and an echoing script shows which line it is sitting on.
rem
rem  8.3 names and CRLF only. COMMAND.COM cannot run or argument-match a
rem  long base name (docs/04).
rem ===================================================================

if not exist C:\TS98 md C:\TS98

copy /y D:\TS98.EXE     C:\TS98\TS98.EXE
copy /y D:\ROOTS.PEM    C:\TS98\ROOTS.PEM
copy /y D:\TS98MIN.SYS  C:\TS98\TS98MIN.SYS
copy /y D:\TS98MIN.INF  C:\TS98\TS98MIN.INF
copy /y D:\START98.BAT  C:\TS98\START98.BAT
copy /y D:\LICENSE.TXT  C:\TS98\LICENSE.TXT
copy /y D:\THIRDPTY.TXT C:\TS98\THIRDPTY.TXT

rem TSH6 onward the client REFUSES a driver whose build tag differs, and GET_MAC
rem does not exist before it, so the two are one artefact and must be deployed
rem together. The adapter install puts the .sys in C:\WINDOWS\SYSTEM; on a
rem machine that already has the adapter there is no re-install step, so refresh
rem it here. A reboot is what makes the new one load.
if not exist C:\WINDOWS\SYSTEM\TS98MIN.SYS goto :nosys
echo refreshing the loaded driver:
copy /y D:\TS98MIN.SYS  C:\WINDOWS\SYSTEM\TS98MIN.SYS
dir C:\TS98\TS98MIN.SYS C:\WINDOWS\SYSTEM\TS98MIN.SYS | find /i "TS98MIN"
echo   ^(both sizes above must match -- if they do not, the copy was refused
echo    because the driver is in use: reboot and run D:\INSTALL again^)
:nosys

rem Verify by existence, not by ERRORLEVEL: COPY reports failure in ways
rem COMMAND.COM does not surface reliably, and a half-staged C:\TS98 is
rem the worst outcome, because every later failure then looks like a
rem driver or network fault.
for %%F in (TS98.EXE ROOTS.PEM TS98MIN.SYS TS98MIN.INF START98.BAT LICENSE.TXT THIRDPTY.TXT) do call :check %%F
if "%BAD%" == "" goto :ok

echo.
echo *** STAGING INCOMPLETE - the files above are missing from C:\TS98.
echo *** Is D: the ts98 deploy folder? Nothing below will work until this
echo *** copies cleanly.
goto :end

:ok
echo.
echo Staged into C:\TS98:
dir /b C:\TS98
echo.
echo Next steps:
echo   1. Install the adapter - Control Panel, Add New Hardware, Have Disk,
echo      point it at C:\TS98\TS98MIN.INF
echo   2. C:\TS98\TS98.EXE setup
echo      It prints an authentication link. Open that link on ANOTHER
echo      machine: this machine's own browser cannot load the site.
echo      No -state flag is needed - both setup and up default to
echo      C:\TS98\STATE, and they must stay the same folder or the second
echo      command registers a second node.
echo   3. Reboot.
echo   4. C:\TS98\START98
echo      That is the whole command from then on, on every boot. The
echo      hostname and state folder come from C:\TS98\TS98.CFG, which step
echo      2 wrote, so no flags are needed and none should be added.
goto :end

:check
if not exist C:\TS98\%1 (
  echo MISSING: %1
  set BAD=1
)
goto :end

:end
rem exit: without this the window stays open. Windows 95/98 keep an
rem MS-DOS window after the program ends (KB Q145701; Win98 Resource Kit
rem "Close on exit"), and a non-zero exit code guarantees it. Exit 0 and
rem say so explicitly, so a finished run never leaves a box to click.
exit
