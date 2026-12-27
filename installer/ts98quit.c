/* ts98quit -- installer helper: quit the running TS98 app + daemon so
 * the uninstaller's file deletes are not blocked by open handles
 * (a delete over a live process fails silently and leaves remnants --
 * human-reported 2026-12-26). setup.exe stages it to
 * C:\WINDOWS\TS98QUIT.EXE, runs it, deletes it; it is NOT part of the
 * installed app.
 *
 * Order matters: the daemon first, gracefully. POST /shutdown to its
 * 41112 tray API is the same request the tray's Exit sends (ts98win.c
 * post_cmd); the daemon's /shutdown handler runs the coordinated
 * child-reap (g98#109: route.exe children must not be orphaned into
 * the session) and then exits. The tray app has no inbound
 * graceful-quit path -- its WM_CLOSE hides the window and
 * WM_QUERYENDSESSION is an OS broadcast this tool cannot target at one
 * process -- so it gets TerminateProcess, the same fallback the tray
 * itself uses for a daemon that ignores /shutdown. Hard-terminating
 * the daemon is the LAST resort: only after its grace window, since an
 * un-coordinated exit can orphan the exit-route pump's children.
 *
 * Exit 0 = both processes gone (files released); 1 = something
 * survived, and the installer falls back to its manual "exit TS98"
 * prompt.
 *
 * Second mode, `reboot [pid]` (g98#134 follow-up): the installer
 * cannot call ExitWindowsEx itself -- NSIS's own window returns FALSE
 * to WM_QUERYENDSESSION (NSIS maintainer, nsis-dev forums 2005-07-08),
 * so an in-process call is denied by the installer and nothing
 * happens (measured on the Win98 guest 2026-12-26). The installer instead
 * launches `TS98QUIT.EXE reboot <its own pid>` at the moment the
 * restart is requested, then exits immediately; this mode never
 * creates a window (nothing to deny the broadcast), waits on the
 * installer's process handle (g98#134 phase 1: the old fixed 3 s
 * sleep only worked if the installer happened to exit that fast --
 * with the offer at the end of the install section the window sat
 * on the Completed page for as long as the user liked, and the
 * reboot never fired), then calls ExitWindowsEx(EWX_REBOOT, 0) -- KB
 * Q168796: no privileges needed on 9x; on NT the SE_SHUTDOWN_NAME
 * privilege is enabled first, the KB's documented pattern. The result
 * and GetLastError go to <WindowsDirectory>\TS98SETUP.LOG as a
 * breadcrumb (the real WINDIR, not a hardcoded C:\WINDOWS -- see
 * log_line).
 *
 * Build: i686-w64-mingw32-gcc -O2 -static -mwindows (GUI subsystem:
 * ExecWait from NSIS must not pop a console). Toolhelp and the WSA
 * calls are the 32-bit ANSI forms the guest exports (the W twins are
 * #120 stubs on 9x; rules.md). */

#include <winsock2.h>   /* BEFORE windows.h, or winsock.h wins (ts98win.c) */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DAEMON_PORT 41112   /* the tray API; rules.md loopback table */

static void post_shutdown(void)
{
    SOCKET s;
    struct sockaddr_in sa;
    static const char req[] =
        "POST /shutdown HTTP/1.0\r\nContent-Length: 0\r\n\r\n";

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET)
        return;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(DAEMON_PORT);
    sa.sin_addr.s_addr = htonl(0x7F000001UL);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0)
        send(s, req, (int)strlen(req), 0);
    closesocket(s);
}

/* Base name of a snapshot entry: szExeFile carries a FULL PATH on 9x
 * (rules.md), so strip to the last separator before comparing. */
static const char *base_name(const PROCESSENTRY32 *pe)
{
    const char *base = pe->szExeFile;
    const char *p;

    for (p = base; *p != '\0'; p++)
        if (*p == '\\' || *p == '/')
            base = p + 1;
    return base;
}

/* Walk the process list once; call fn for every entry whose base name
 * matches (case-insensitive). */
typedef void (*FN_MATCH)(const PROCESSENTRY32 *pe);

static void walk_processes(const char *name, FN_MATCH fn)
{
    PROCESSENTRY32 pe;
    HANDLE h;

    h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (h == INVALID_HANDLE_VALUE)
        return;
    pe.dwSize = sizeof(pe);
    if (Process32First(h, &pe)) {
        do {
            if (_stricmp(base_name(&pe), name) == 0)
                fn(&pe);
        } while (Process32Next(h, &pe));
    }
    CloseHandle(h);
}

static int g_matches;

static void count_cb(const PROCESSENTRY32 *pe)
{
    (void)pe;
    g_matches++;
}

static int count_name(const char *name)
{
    g_matches = 0;
    walk_processes(name, count_cb);
    return g_matches;
}

/* Both TS98WIN.EXE (tray) and TS98.EXE (daemon) lock files in the
 * install dir; "clear" means neither is running. */
static int ts98_count(void)
{
    return count_name("TS98WIN.EXE") + count_name("TS98.EXE");
}

static void terminate_cb(const PROCESSENTRY32 *pe)
{
    HANDLE ph = OpenProcess(PROCESS_TERMINATE, FALSE, pe->th32ProcessID);

    if (ph != NULL) {
        TerminateProcess(ph, 0);
        CloseHandle(ph);
    }
}

static void terminate_name(const char *name)
{
    walk_processes(name, terminate_cb);
}

/* Append one line to the installer's log; same file and shape as the
 * NSIS-side breadcrumbs so the whole story is in one place. The path
 * follows the real Windows directory (GetWindowsDirectoryA, the same
 * value NSIS reports as $WINDIR), NOT a hardcoded C:\WINDOWS: this
 * guest's WINDIR is C:\WINNT with no C:\WINDOWS at all (measured
 * 2026-12-27), so the hardcoded path made every line -- including the
 * reboot verdict -- vanish, and the uninstall's failed reboot left no
 * trace. Same fix as TS98DRVN's log path, same day, same guest. */
static void log_line(const char *fmt, long a, long b)
{
    CHAR path[MAX_PATH];
    FILE *f;

    if (GetWindowsDirectoryA(path, sizeof(path)) == 0)
        return;
    strncat(path, "\\TS98SETUP.LOG", sizeof(path) - strlen(path) - 1);
    f = fopen(path, "a");

    if (f == NULL)
        return;
    fseek(f, 0, SEEK_END);
    fprintf(f, fmt, a, b);
    fclose(f);
}

/* `reboot [pid]` mode: see the header. Returns 0 when ExitWindowsEx
 * was accepted (the machine is going down), 1 when it was denied. */
static int do_reboot(int argc, char **argv)
{
    OSVERSIONINFOA oi;
    BOOL ok;
    DWORD err;

    /* Outlive the installer: its window is the thing that denies the
     * shutdown. Wait on its process handle -- the installer exits the
     * moment it launched us, but the wait is the contract, not the
     * clock. No pid (or an unopenable one = already gone): proceed at
     * once. */
    if (argc >= 3) {
        DWORD pid = (DWORD)atoi(argv[2]);

        if (pid != 0) {
            HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, pid);

            if (hProc != NULL) {
                log_line("reboot helper: waiting for installer pid=%lu\r\n",
                    (long)pid, 0);
                WaitForSingleObject(hProc, INFINITE);
                CloseHandle(hProc);
            } else {
                log_line("reboot helper: pid=%lu unopenable (err=%lu), "
                    "proceeding\r\n", (long)pid,
                    (long)GetLastError());
            }
        }
    } else {
        Sleep(3000);   /* legacy no-pid shape: keep the old grace */
    }

    oi.dwOSVersionInfoSize = sizeof(oi);
    if (GetVersionExA(&oi) && oi.dwPlatformId == VER_PLATFORM_WIN32_NT) {
        /* NT/2K/XP: ExitWindowsEx needs SE_SHUTDOWN_NAME enabled
         * (KB Q168796). The guest's ADVAPI32.DLL exports all three
         * token functions (measured 2026-12-26, host-side VHD export
         * table read), so the static imports resolve on 9x; the calls
         * stay inside the NT branch because 9x has no security model
         * for them to act on. */
        HANDLE tok;
        TOKEN_PRIVILEGES tp;

        if (OpenProcessToken(GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
            if (LookupPrivilegeValueA(NULL, SE_SHUTDOWN_NAME, &tp.Privileges[0].Luid)) {
                tp.PrivilegeCount = 1;
                tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL);
            }
            CloseHandle(tok);
        }
    }

    ok = ExitWindowsEx(EWX_REBOOT, 0);
    err = GetLastError();
    log_line("reboot helper: ExitWindowsEx=%ld err=%ld\r\n", ok ? 1 : 0, (long)err);
    if (!ok) {
        /* Denied or failed: remove ourselves so nothing lingers, and
         * let the installer's log be the record. */
        char self[MAX_PATH];

        if (GetModuleFileNameA(NULL, self, MAX_PATH))
            DeleteFileA(self);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    int i;

    if (argc > 1 && _stricmp(argv[1], "reboot") == 0)
        return do_reboot(argc, argv);

    WSAStartup(MAKEWORD(2, 2), &wsa);
    post_shutdown();                 /* daemon: coordinated exit */
    WSACleanup();

    terminate_name("TS98WIN.EXE");   /* tray: no graceful inbound path */

    /* v6 breadcrumb: the walk's first verdict. The exit code alone
     * could not distinguish "nothing was running" from "the walk
     * missed a live process" (the Win98 guest 2026-12-26). */
    log_line("quit helper: start count=%ld\r\n", (long)ts98_count(), 0);

    /* Grace for the daemon's child-reap and exit (its handler gives a
     * 500 ms grace before os.Exit; the reap can take longer). */
    for (i = 0; i < 40; i++) {
        if (ts98_count() == 0)
            return 0;
        Sleep(200);
    }
    /* Still alive after 8 s: hard-terminate and give handles a moment
     * to release. */
    terminate_name("TS98.EXE");
    terminate_name("TS98WIN.EXE");
    for (i = 0; i < 15; i++) {
        if (ts98_count() == 0)
            return 0;
        Sleep(200);
    }
    log_line("quit helper: failed count=%ld\r\n",
        (long)ts98_count(), 0);
    return 1;
}