rem ===================================================================
rem  INSTALLD.BAT - install the ts98 app (tailscaled-mode) from the media.
rem
rem  PREREQUISITE, done by hand first: install the ts98 network driver
rem  (Add New Hardware / Have Disk from this media) and REBOOT. The app
rem  needs the adapter to exist before it can do anything.
rem
rem  Run from the guest, from the media drive:  D:\INSTALL
rem
rem  This stages the app and then runs T98SETUP.EXE, which is the whole
rem  interactive part: it starts the node hidden, prints the auth URL
rem  (open it on ANOTHER device - this machine's browser cannot load the
rem  site), waits for you to authenticate, and configures the adapter.
rem  When it says REBOOT REQUIRED, reboot: after that the tray icon appears
rem  by itself at logon and starts the node. You should see nothing else.
rem
rem  No @ECHO OFF, deliberately: this runs in an MS-DOS window you are
rem  watching, and an echoing script shows which line it is sitting on.
rem
rem  8.3 names and CRLF only.
rem ===================================================================

if not exist C:\TS98 md C:\TS98

copy /y D:\TS98D.EXE     C:\TS98\TS98D.EXE
copy /y D:\TS98TRAY.EXE  C:\TS98\TS98TRAY.EXE
copy /y D:\T98CLI.EXE    C:\TS98\T98CLI.EXE
copy /y D:\T98SETUP.EXE  C:\TS98\T98SETUP.EXE
copy /y D:\LICENSE.TXT   C:\TS98\LICENSE.TXT
copy /y D:\THIRDPTY.TXT  C:\TS98\THIRDPTY.TXT

if not exist C:\TS98\TS98D.EXE     goto :miss_d
if not exist C:\TS98\TS98TRAY.EXE  goto :miss_t
if not exist C:\TS98\T98CLI.EXE    goto :miss_c
if not exist C:\TS98\T98SETUP.EXE  goto :miss_s

echo.
echo ============================================================
echo  Files staged. Starting setup - the auth URL will appear
echo  below. Open it on ANOTHER machine, authenticate, then come
echo  back here. Setup waits; nothing else needs to be pressed.
echo
echo  To give the node a specific name, run:  D:\INSTALL ts98-2
echo  (with no argument the node takes this computer's name)
echo ============================================================
echo.

if "%1"=="" goto :run
C:\TS98\T98SETUP.EXE -name %1
goto :done
:run
C:\TS98\T98SETUP.EXE
:done

echo.
echo If setup said REBOOT REQUIRED, reboot now. After the reboot
echo the tray icon appears by itself and the node starts with it.
goto :end

:miss_d
echo MISSING: C:\TS98\TS98D.EXE - is this the ts98 media?
goto :end
:miss_t
echo MISSING: C:\TS98\TS98TRAY.EXE - is this the ts98 media?
goto :end
:miss_c
echo MISSING: C:\TS98\T98CLI.EXE - is this the ts98 media?
goto :end
:miss_s
echo MISSING: C:\TS98\T98SETUP.EXE - is this the ts98 media?
goto :end

:end