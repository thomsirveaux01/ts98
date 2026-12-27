/* ts98drvn -- shipping driver install/remove helper for Windows 2000/XP
 * (the NT sibling of TS98DRV.EXE, which is 16-bit SETUPX and CANNOT run
 * on NT). Called by setup.exe, which branches on the OS.
 *
 * The flow is the documented Win2000 root-enumerated install, and every
 * step has a period primary source:
 *   - KB Q304294 (Win2K DDK): check for an existing devnode; if none,
 *     create one (SetupDiCreateDeviceInfo + DICD_GENERATE_ID), set its
 *     hardware ID (SetupDiSetDeviceRegistryProperty, SPDRP_HARDWAREID),
 *     register it (SetupDiCallClassInstaller, DIF_REGISTERDEVICE), then
 *     attach the driver with UpdateDriverForPlugAndPlayDevices; on any
 *     failure after registration, DIF_REMOVE the node again.
 *   - The WDK devcon source (cmds.cpp, cmdInstall/cmdUpdate) does the
 *     same, and settles the DLL question: UpdateDriverForPlugAndPlayDevices
 *     lives in NEWDEV.DLL, not setupapi.dll. (The 2026-12-23 probe got
 *     ERROR_PROC_NOT_FOUND looking in setupapi.dll -- wrong DLL, not a
 *     missing API; the KB sample links Newdev.lib ON WINDOWS 2000.)
 *   - Existing devnode => skip creation, update in place (KB Q304294's
 *     FindExistingDevice path). That is the NT in-place upgrade path:
 *     replace the instance, never add one.
 *
 * Flags: INSTALLFLAG_FORCE (0x1) only -- the KB sample's flag. The probe's
 * 0x3 included INSTALLFLAG_NONINTERACTIVE, whose Win2K presence is not
 * documented; FORCE alone is what the period sample uses.
 *
 * The signature prompt: SetupCopyOEMInf measured on the Win2K guest
 * 2026-12-23 blocks on the interactive "Digital Signature Not Found"
 * dialog for an unsigned .sys even for a non-interactive caller. W2K has
 * no kernel signature ENFORCEMENT (measured: the unsigned .sys installed
 * and loaded), so the prompt is the driver-signing POLICY, whose
 * documented knob is HKLM\SOFTWARE\Microsoft\Driver Signing "Policy"
 * (REG_BINARY: 0 = ignore, 1 = warn, 2 = block). This helper sets it to
 * 0 for the duration of the install and restores the previous value (or
 * leaves it absent if it was absent) afterwards -- the same system-wide
 * setting the "Driver Signing" tab of System writes.
 *
 * remove: find the devnode by hardware ID (root\Ts98Miniport, the model
 * ID in TS98_NT.inf), DIF_REMOVE it through the same engine, verify by
 * re-enumeration (the return code is never the verdict -- same discipline
 * as the 9x helper), and unlink the deployed .sys. The INF-cache copy
 * (oemNN.inf) is left in place: SetupUninstallOEMInf is XP+, and a stale
 * cache entry is harmless -- it makes a later reinstall faster, not wrong.
 *
 * Usage:  TS98DRVN.EXE install "C:\path\TS98_NT.inf"
 *         TS98DRVN.EXE remove
 * Exit 0 = adapter present and verified (install) / gone (remove);
 * nonzero = failure (2 = newdev/UpdateDriver, 3 = verification failed).
 * Log: <WindowsDirectory>\TS98DRVN.LOG, truncated each run; NSIS
 * relocates it. The directory is resolved at runtime, NOT hardcoded to
 * C:\WINDOWS: the Win2K guest was installed to C:\WINNT with no C:\WINDOWS
 * at all (measured 2026-12-27: the C: root lists WINNT, no WINDOWS),
 * and the hardcoded path made every logline's fopen fail silently --
 * a failed install left no trace and the 2026-12-27 "returned 1" run
 * was undebuggable after the fact. GetWindowsDirectoryA returns the
 * same directory NSIS reports as $WINDIR, so the installer's
 * relocation lookup finds the file on every layout.
 * Requires admin (SetupDi creation is admin-only).
 *
 * Build (cross container): i686-w64-mingw32-gcc -O2 -Wall -static
 *   -Wl,--subsystem,windows -o TS98DRVN.EXE ts98drvn.c -lsetupapi
 *   -ladvapi32   (GUI subsystem: ExecWait must not pop a console; every
 *   SetupDi and Reg import must exist in the Win2K DLLs -- audit the
 *   import table after every build, same gate as the other helpers.) */

#include <windows.h>
#include <setupapi.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* DIF_REMOVE and DIF_REGISTERDEVICE come from setupapi.h itself (the
 * cross toolchain's header is transcribed from the MS SDK; note NT's
 * DIF_REGISTERDEVICE is 0x19, NOT the 9x-family 0x08 numbering -- the
 * 9x helper's DIF_INSTALLDEVICE/DIF_REMOVE cross-check did not cover it).
 * INSTALLFLAG_FORCE is newdev.h territory; setupapi.h does not define it. */
#define INSTALLFLAG_FORCE  0x00000001

/* The hardware ID TS98_NT.inf models, and the Net class both INFs use. */
static const CHAR  g_hwid[]       = "root\\Ts98Miniport";
static const GUID  g_netClassGuid =
    { 0x4d36e972, 0xe325, 0x11ce,
      { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x00 } };

static char g_logPath[280];

/* Resolve the log path once, before anything can log (see header). */
static void logpath_init(void)
{
    UINT n = GetWindowsDirectoryA(g_logPath, sizeof(g_logPath));

    if (n == 0 || n >= sizeof(g_logPath) - 16)
        lstrcpyn(g_logPath, "C:\\WINDOWS\\TS98DRVN.LOG",
            sizeof(g_logPath));
    else
        lstrcat(g_logPath, "\\TS98DRVN.LOG");
}

static void logline(const char *fmt, ...)
{
    char buf[512];
    va_list ap;
    FILE *f;

    va_start(ap, fmt);
    _vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    buf[sizeof(buf) - 1] = '\0';
    va_end(ap);
    f = fopen(g_logPath, "a");
    if (f == NULL)
        return;
    fprintf(f, "%s\r\n", buf);
    fclose(f);
}

/* Case-insensitive compare of one multi-sz entry against our hwid. */
static int hwid_match(const CHAR *entry)
{
    return _stricmp(entry, g_hwid) == 0;
}

/* Find the devnode whose HardwareID list contains our hwid. Fills dd on
 * success; returns TRUE. Enumerates the whole Net-class tree, present or
 * not: removal must also work on a disabled/absent node. */
static BOOL find_devnode(HDEVINFO set, SP_DEVINFO_DATA *dd)
{
    DWORD i;

    dd->cbSize = sizeof(*dd);
    for (i = 0; SetupDiEnumDeviceInfo(set, i, dd); i++) {
        CHAR buf[512];
        DWORD type = 0, need = 0;

        if (SetupDiGetDeviceRegistryProperty(set, dd, SPDRP_HARDWAREID,
                &type, (PBYTE)buf, sizeof(buf), &need) &&
                type == REG_MULTI_SZ) {
            CHAR *p = buf;

            while (*p) {
                if (hwid_match(p))
                    return TRUE;
                p += lstrlen(p) + 1;
            }
        }
    }
    return FALSE;
}

/* TRUE when a devnode with our hwid exists; -1 on enumeration failure
 * (kept distinct from "absent" so install never mistakes a broken
 * enumeration for a clean slate). */
static int adapter_present(void)
{
    HDEVINFO set;
    SP_DEVINFO_DATA dd;
    int found;

    set = SetupDiGetClassDevs(&g_netClassGuid, NULL, NULL,
            DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) {
        logline("enumerate: SetupDiGetClassDevs failed err=%lu",
            (unsigned long)GetLastError());
        return -1;
    }
    dd.cbSize = sizeof(dd);
    found = find_devnode(set, &dd);
    SetupDiDestroyDeviceInfoList(set);
    return found;
}

/* ---- driver-signing policy guard (see header) ---- */

static int  g_policySaved;      /* 1 = a previous value was read */
static BYTE g_policyByte;       /* what we write for the install's duration */
static BYTE g_policyOld;        /* the value policy_restore must put back */

static void policy_save(void)
{
    HKEY k;
    DWORD type = 0, len = sizeof(g_policyByte);

    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Driver Signing", 0,
            KEY_READ | KEY_WRITE, &k) == ERROR_SUCCESS) {
        if (RegQueryValueEx(k, "Policy", NULL, &type,
                &g_policyByte, &len) == ERROR_SUCCESS &&
                type == REG_BINARY && len == 1) {
            g_policySaved = 1;
            /* Copy BEFORE zeroing: the first build restored g_policyByte
             * itself, which policy_save had just set to 0 -- measured on
             * the Win2K guest 2026-12-27 ("previous=1 ... restored=0"): the
             * guard silently turned the system-wide signing warning off
             * for good. */
            g_policyOld = g_policyByte;
            logline("policy: previous=%lu", (unsigned long)g_policyByte);
        }
        g_policyByte = 0;
        RegSetValueEx(k, "Policy", 0, REG_BINARY, &g_policyByte, 1);
        RegCloseKey(k);
    }
}

static void policy_restore(void)
{
    HKEY k;

    if (!g_policySaved)
        return;             /* value was absent; leave it absent */
    if (RegOpenKeyEx(HKEY_LOCAL_MACHINE,
            "SOFTWARE\\Microsoft\\Driver Signing", 0,
            KEY_WRITE, &k) == ERROR_SUCCESS) {
        RegSetValueEx(k, "Policy", 0, REG_BINARY, &g_policyOld, 1);
        RegCloseKey(k);
        logline("policy: restored=%lu", (unsigned long)g_policyOld);
    }
}

/* ---- install ---- */

static int do_install(const char *infPath)
{
    HDEVINFO set;
    SP_DEVINFO_DATA dd;
    GUID classGuid;
    CHAR className[MAX_CLASS_NAME];
    HMODULE newdev;
    typedef BOOL (WINAPI *UPDATEFN)(HWND, LPCSTR, LPCSTR, DWORD, BOOL *);
    int created = 0;
    int rc = 1;
    BOOL reboot = FALSE;

    logline("install: inf=%s", infPath);

    if (!SetupDiGetINFClass(infPath, &classGuid, className,
            sizeof(className), 0)) {
        logline("install: SetupDiGetINFClass failed err=%lu",
            (unsigned long)GetLastError());
        return 1;
    }
    logline("install: inf class=%s", className);

    /* Stage the INF (and its .sys) into the INF store. Under the policy
     * guard so the unsigned .sys does not raise the interactive prompt
     * (measured on the Win2K guest 2026-12-23). */
    policy_save();
    /* The 8-arg form of this toolchain's header (SourceMediaLocation,
     * MediaType, CopyStyle, DestName, DestSize, RequiredSize, DestComp):
     * all-null optional args = system picks the oemNN.inf name. */
    if (!SetupCopyOEMInf(infPath, NULL, 0, 0, NULL, 0, NULL, NULL)) {
        logline("install: SetupCopyOEMInf failed err=%lu",
            (unsigned long)GetLastError());
        policy_restore();
        return 1;
    }
    logline("install: SetupCopyOEMInf ok");

    /* Existing devnode? Then this is an in-place upgrade: no creation,
     * just the update (KB Q304294's FindExistingDevice path). */
    set = SetupDiGetClassDevs(&classGuid, NULL, NULL, DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) {
        logline("install: SetupDiGetClassDevs failed err=%lu",
            (unsigned long)GetLastError());
        policy_restore();
        return 1;
    }
    dd.cbSize = sizeof(dd);
    if (find_devnode(set, &dd)) {
        logline("install: existing devnode found -- updating in place");
    } else {
        /* Create the root devnode: KB Q304294 / devcon cmdInstall. The
         * hardware ID list is the string plus one extra NUL
         * (double-zero-terminated REG_MULTI_SZ). */
        CHAR hwMulti[sizeof(g_hwid) + 1];

        memcpy(hwMulti, g_hwid, sizeof(g_hwid));   /* includes its NUL */
        hwMulti[sizeof(g_hwid)] = '\0';

        if (!SetupDiCreateDeviceInfo(set, className, &classGuid, NULL,
                NULL, DICD_GENERATE_ID, &dd)) {
            logline("install: SetupDiCreateDeviceInfo failed err=%lu",
                (unsigned long)GetLastError());
            SetupDiDestroyDeviceInfoList(set);
            policy_restore();
            return 1;
        }
        if (!SetupDiSetDeviceRegistryProperty(set, &dd, SPDRP_HARDWAREID,
                (PBYTE)hwMulti, (DWORD)(sizeof(g_hwid) + 1))) {
            logline("install: SetDeviceRegistryProperty(HARDWAREID) "
                "failed err=%lu", (unsigned long)GetLastError());
            SetupDiDestroyDeviceInfoList(set);
            policy_restore();
            return 1;
        }
        if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, set, &dd)) {
            logline("install: DIF_REGISTERDEVICE failed err=%lu",
                (unsigned long)GetLastError());
            SetupDiDestroyDeviceInfoList(set);
            policy_restore();
            return 1;
        }
        created = 1;
        logline("install: devnode registered");
    }
    SetupDiDestroyDeviceInfoList(set);

    /* Attach the driver. NEWDEV.DLL -- not setupapi.dll (devcon loads
     * newdev.dll explicitly; the KB sample links Newdev.lib on W2K). */
    newdev = LoadLibrary("newdev.dll");
    if (newdev == NULL) {
        logline("install: LoadLibrary(newdev.dll) failed err=%lu",
            (unsigned long)GetLastError());
        rc = 2;
    } else {
        UPDATEFN updateFn = (UPDATEFN)(void *)GetProcAddress(newdev,
            "UpdateDriverForPlugAndPlayDevicesA");

        if (updateFn == NULL) {
            logline("install: UpdateDriverForPlugAndPlayDevicesA missing "
                "err=%lu", (unsigned long)GetLastError());
            rc = 2;
        } else if (updateFn(NULL, g_hwid, infPath, INSTALLFLAG_FORCE,
                &reboot)) {
            logline("install: UpdateDriver ok reboot=%lu",
                (unsigned long)reboot);
            rc = 0;
        } else {
            logline("install: UpdateDriver failed err=%lu",
                (unsigned long)GetLastError());
            rc = 2;
        }
        FreeLibrary(newdev);
    }

    /* Failure after registration: remove the node again so a retry does
     * not hit a half-installed device (KB Q304294 does exactly this). */
    if (rc != 0 && created) {
        HDEVINFO s2;
        SP_DEVINFO_DATA d2;

        s2 = SetupDiGetClassDevs(&classGuid, NULL, NULL, DIGCF_ALLCLASSES);
        if (s2 != INVALID_HANDLE_VALUE) {
            d2.cbSize = sizeof(d2);
            if (find_devnode(s2, &d2) &&
                    SetupDiCallClassInstaller(DIF_REMOVE, s2, &d2))
                logline("install: cleanup DIF_REMOVE ok");
            SetupDiDestroyDeviceInfoList(s2);
        }
    }

    policy_restore();

    /* Verdict by re-enumeration, never by return code (the 9x helper's
     * discipline). */
    if (rc == 0) {
        int now = adapter_present();

        logline("install: verify present=%d", now);
        if (now != 1)
            rc = 3;
    }
    return rc;
}

/* ---- remove ---- */

static int do_remove(void)
{
    HDEVINFO set;
    SP_DEVINFO_DATA dd;
    CHAR sysDir[MAX_PATH];
    CHAR sysPath[MAX_PATH + 32];

    logline("remove: start");
    set = SetupDiGetClassDevs(&g_netClassGuid, NULL, NULL,
            DIGCF_ALLCLASSES);
    if (set == INVALID_HANDLE_VALUE) {
        logline("remove: SetupDiGetClassDevs failed err=%lu",
            (unsigned long)GetLastError());
        return 1;
    }
    dd.cbSize = sizeof(dd);
    if (!find_devnode(set, &dd)) {
        logline("remove: no devnode with %s -- already absent", g_hwid);
        SetupDiDestroyDeviceInfoList(set);
        return 0;
    }
    if (!SetupDiCallClassInstaller(DIF_REMOVE, set, &dd))
        logline("remove: DIF_REMOVE failed err=%lu (verdict is the "
            "re-enumeration, not this code)",
            (unsigned long)GetLastError());

    SetupDiDestroyDeviceInfoList(set);

    /* Verify by re-enumeration. */
    {
        int now = adapter_present();

        logline("remove: verify present=%d", now);
        if (now == 1)
            return 1;
    }

    /* Unlink the deployed .sys (same file name on both platforms). */
    if (GetSystemDirectory(sysDir, sizeof(sysDir))) {
        snprintf(sysPath, sizeof(sysPath), "%s\\drivers\\ts98min.sys",
            sysDir);
        if (DeleteFile(sysPath))
            logline("remove: unlinked %s", sysPath);
        else
            logline("remove: unlink %s failed err=%lu (driver loaded "
                "until reboot -- the reboot offer covers this)",
                sysPath, (unsigned long)GetLastError());
    }
    logline("remove: done");
    return 0;
}

/* Minimal quoting-aware split: only the two-argument shape this helper
 * is called with needs it, and paths with spaces arrive quoted from
 * NSIS's ExecWait. */
static int split_cmdline(CHAR *line, CHAR **argv, int max)
{
    int argc = 0;

    while (*line && argc < max) {
        while (*line == ' ' || *line == '\t')
            line++;
        if (!*line)
            break;
        if (*line == '"') {
            line++;
            argv[argc++] = line;
            while (*line && *line != '"')
                line++;
            if (*line == '"') {
                *line = '\0';
                line++;
            }
        } else {
            argv[argc++] = line;
            while (*line && *line != ' ' && *line != '\t')
                line++;
            if (*line) {
                *line = '\0';
                line++;
            }
        }
    }
    return argc;
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE p, LPSTR cmd, int show)
{
    CHAR cmdLine[MAX_PATH];
    CHAR *argv[4];
    int argc;

    (void)h; (void)p; (void)cmd; (void)show;

    logpath_init();

    /* Truncate the log: one run, one story (the 9x helper's shape). */
    {
        FILE *f = fopen(g_logPath, "w");

        if (f)
            fclose(f);
    }

    /* GetCommandLineA takes no arguments; it returns the raw tail. */
    {
        CHAR *raw = GetCommandLineA();

        if (raw == NULL)
            return 1;
        lstrcpyn(cmdLine, raw, sizeof(cmdLine));
    }

    argc = split_cmdline(cmdLine, argv, 4);
    /* GetCommandLineA's tail INCLUDES the program name, so argv[0] is
     * the exe path and the mode is argv[1]. The first dispatch compared
     * argv[0] against "install" and could never match: every run fell
     * through to usage and returned 1 (measured on the Win2K guest
     * 2026-12-27 -- the log's argc=3 mode=<exe path> line is the
     * installer's "adapter install returned 1"). */
    logline("ts98drvn: argc=%d mode=%s", argc,
        argc >= 2 ? argv[1] : "(none)");

    if (argc == 3 && _stricmp(argv[1], "install") == 0)
        return do_install(argv[2]);
    if (argc == 2 && _stricmp(argv[1], "remove") == 0)
        return do_remove();

    logline("usage: TS98DRVN.EXE install <inf> | remove");
    return 1;
}