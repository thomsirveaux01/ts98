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
 * Build: i686-w64-mingw32-gcc -O2 -static -mwindows (GUI subsystem:
 * ExecWait from NSIS must not pop a console). Toolhelp and the WSA
 * calls are the 32-bit ANSI forms the guest exports (the W twins are
 * #120 stubs on 9x; rules.md). */

#include <winsock2.h>   /* BEFORE windows.h, or winsock.h wins (ts98win.c) */
#include <windows.h>
#include <tlhelp32.h>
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

int main(void)
{
    WSADATA wsa;
    int i;

    WSAStartup(MAKEWORD(2, 2), &wsa);
    post_shutdown();                 /* daemon: coordinated exit */
    WSACleanup();

    terminate_name("TS98WIN.EXE");   /* tray: no graceful inbound path */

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
    return 1;
}