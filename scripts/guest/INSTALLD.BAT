rem ===================================================================
rem  INSTALL.BAT - install the ts98 app (tailscaled-mode) from the media.
rem
rem  This stages the app (including the DRIVER folder the driver install
rem  reads from) and then tells you the two manual steps that follow:
rem  install the driver, reboot, and let TS98WIN walk you through
rem  authentication. No interactive setup runs from here.
rem
rem  Run from the guest, from the media drive:  D:\INSTALL
rem
rem  The install directory contains a SPACE ("C:\Program Files\TS98"),
rem  so every path below is quoted. CRLF only.
rem ===================================================================

if not exist "C:\Program Files\TS98" md "C:\Program Files\TS98"

rem Keep the identity from an older C:\TS98 install: the node key lives in
rem the state directory, and without this the node would orphan and need
rem re-auth. Old C:\TS98 is left in place; it can be deleted by hand.
if exist C:\TS98\TS98DSTATE xcopy /y /e /i /q C:\TS98\TS98DSTATE "C:\Program Files\TS98\TS98DSTATE"
if exist C:\TS98\TS98ACCT xcopy /y /e /i /q C:\TS98\TS98ACCT "C:\Program Files\TS98\TS98ACCT"

copy /y D:\TS98.EXE      "C:\Program Files\TS98\TS98.EXE"
copy /y D:\TS98WIN.EXE   "C:\Program Files\TS98\TS98WIN.EXE"
copy /y D:\TS98CLI.EXE    "C:\Program Files\TS98\TS98CLI.EXE"
copy /y D:\TS98FIX.EXE    "C:\Program Files\TS98\TS98FIX.EXE"
copy /y D:\LICENSE.TXT    "C:\Program Files\TS98\LICENSE.TXT"
copy /y D:\3RDPARTY.TXT   "C:\Program Files\TS98\3RDPARTY.TXT"
xcopy /y /i /s D:\DRIVER\*.* "C:\Program Files\TS98\DRIVER\"

if not exist "C:\Program Files\TS98\TS98.EXE"      goto :miss_d
if not exist "C:\Program Files\TS98\TS98WIN.EXE"   goto :miss_t
if not exist "C:\Program Files\TS98\TS98CLI.EXE"    goto :miss_c
if not exist "C:\Program Files\TS98\TS98FIX.EXE"    goto :miss_s
if not exist "C:\Program Files\TS98\DRIVER\TS98MIN.SYS" goto :miss_drv

echo.
echo ============================================================
echo  Files staged to C:\Program Files\TS98. Two steps left:
echo
echo  1. Install the driver: Add New Hardware (or Device
echo     Manager) -^> Have Disk. On 9x point at
echo     C:\Program Files\TS98\DRIVER (TS98_9X.INF);
echo     on Windows 2000 point at C:\Program Files\TS98\DRIVER\Win2K
echo     (TS98_NT.INF). Then REBOOT.
echo
echo  2. After the reboot, start TS98WIN. It walks you through
echo     authentication (URL or auth key) and picks the node
echo     name. After that only the tray icon remains.
echo ============================================================
echo.
goto :end

:miss_d
echo MISSING: C:\Program Files\TS98\TS98.EXE - is this the ts98 media?
goto :end
:miss_t
echo MISSING: C:\Program Files\TS98\TS98WIN.EXE - is this the ts98 media?
goto :end
:miss_c
echo MISSING: C:\Program Files\TS98\TS98CLI.EXE - is this the ts98 media?
goto :end
:miss_s
echo MISSING: C:\Program Files\TS98\TS98FIX.EXE - is this the ts98 media?
goto :end
:miss_drv
echo MISSING: C:\Program Files\TS98\DRIVER\TS98MIN.SYS - is this the ts98 media?
goto :end

:end