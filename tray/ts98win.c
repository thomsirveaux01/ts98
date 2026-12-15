/* ts98tray.c — tray agent for the ts98 node.
 *
 * Polls the node's status API (127.0.0.1:41112 /status) over a raw ws2_32
 * loopback socket, swaps the tray icon when the connection state changes, and
 * offers Connect/Disconnect (node lifecycle) and Exit (tray + node) from the
 * right-click menu.
 *
 * The node is the tailscaled-mode daemon TS98.EXE (--tun=ts98), whose
 * go98-patch trayapi9x.go serves this same 41112 schema:
 *   GET  /status    the status JSON (self.online drives the icon)
 *   POST /down      node offline, daemon keeps running  (Disconnect)
 *   POST /up        node online again                  (Connect, daemon up)
 *   POST /shutdown  daemon process exits               (Exit)
 * Connect with no daemon running spawns TS98.EXE hidden.
 *
 * Built to the Shell 4.x contract (win9x-win32-apps skill §9):
 *   - hand-written 88-byte tray struct (cbSize pins the layout, §9.1)
 *   - raw mouse messages in the callback; MEASURED on ts98-dev: wParam = icon
 *     uID, lParam = the mouse message; a single right-click can arrive as
 *     WM_RBUTTONDBLCLK, so accept up AND dblclk (§9.8.3)
 *   - hidden 0x0 WS_POPUP as the message sink; NEVER HWND_MESSAGE (§9.3)
 *   - WS_EX_TOOLWINDOW so no taskbar button appears (§9.4)
 *   - callback message is WM_APP+1 (§9.5)
 *   - the three-step TrackPopupMenu dance (§9.7)
 *   - icons live in the exe's resources (BMP-entry ICOs — PNG-compressed
 *     ICO entries are Vista+ and do not load on 98)
 *   - Shell_NotifyIconA's return is checked
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>   /* BEFORE windows.h, or winsock.h wins and the
                         * stdcall decorations fail to link */
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

#define IDT_STATUS    2
#define IDT_DISCONN   3
#define IDT_IP        4
#define IDT_EXIT      1
#define IDT_OPEN      5
#define IDM_ABOUT     201   /* main-window Help menu */

#include "../gui/version.h"   /* the single source of the shipped version/build */
#define IDI_TRAY_LIVE 100
#define IDI_TRAY_OFF  101
#define IDI_APP_32    102   /* the main window's icon (title bar / taskbar) */
#define WM_TRAYCB     (WM_APP + 1)
#define POLL_MS       5000
#define API_ADDR      "127.0.0.1"
#define API_PORT      41112
#define NODE_EXE      "C:\\TS98\\TS98.EXE"
#define NODE_ARGS     "C:\\TS98\\TS98.EXE --statedir=C:\\TS98\\TS98DSTATE --tun=ts98 -verbose=2"
#define ENV_DISABLE_SYSPLAN "TS_DISABLE_FEATURE"
#define ENV_SYSPLAN_VAL      "syspolicy"

/* diagnostics: breadcrumb every event to a file (open-write-close, 9x-safe) */
static void blog(const char *fmt, ...)
{
    FILE *f = fopen("C:\\TS98\\TS98WIN.LOG", "a");
    va_list ap;
    if (!f) return;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

/* Shell 4.x tray struct — 88 bytes (KB Q149276). Everything after szTip is
 * Win2k+, so it is not here. */
typedef struct {
    DWORD cbSize;
    HWND  hWnd;
    UINT  uID;
    UINT  uFlags;
    UINT  uCallbackMessage;
    HICON hIcon;
    CHAR  szTip[64];
} NOTIFYICONDATA_V1;

typedef char tray_struct_is_88_bytes[(sizeof(NOTIFYICONDATA_V1) == 88) ? 1 : -1];

#define TNIF_MESSAGE 1u
#define TNIF_ICON    2u
#define TNIF_TIP     4u

/* WINVER 0x410 hides the tray API from the headers — which is exactly the
 * contract we want; declare the export ourselves instead of un-hiding a
 * Vista-era struct. */
__declspec(dllimport) int WINAPI Shell_NotifyIconA(unsigned long, void *);

static HICON g_icon_live, g_icon_off;
static HICON g_hIconApp = NULL;   /* main window icon, loaded in WinMain */
static int   g_state = -1;   /* -1 unknown, 0 offline, 1 live */
static char  g_tailnet[80] = "";
static char  g_ip[46] = "";   /* the node's tailnet IPv4, from self.ips */
static HANDLE g_hNode = NULL; /* node process handle, if we spawned it */
static HWND   g_hMain = NULL; /* the main window (g98#69): lives in THIS process;
                                 closing HIDES it (§13), Exit destroys it */
static int   g_pending = 0;   /* we spawned the node; it is not online yet */
static int   g_daemon = 0;    /* the status endpoint answered recently: the
                               * daemon process is up (maybe not Running) */
static UINT  g_msgTaskbar = 0; /* RegisterWindowMessageA("TaskbarCreated") */

static int poll_status(void)
{
    SOCKET s;
    struct sockaddr_in sa;
    static char buf[9216];
    int total = 0, n, result = 0;
    char *self, *on;
    DWORD to = 2000;

    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { blog("poll: socket failed"); return -1; }
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&to, sizeof(to));

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);

    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        /* connection refused = daemon not running; that is a normal answer */
        closesocket(s);
        g_daemon = 0;
        return -1;
    }
    g_daemon = 1;   /* anything that answers means the process is up */
    {
        const char *req = "GET /status HTTP/1.0\r\n\r\n";
        if (send(s, req, (int)strlen(req), 0) <= 0) { closesocket(s); return 0; }
    }
    /* accumulate: the headers and the JSON body can arrive in separate
     * TCP segments — a single recv once saw headers only and missed the
     * body (measured on ts98-dev, node up, tray stuck at state=0) */
    while (total < (int)sizeof(buf) - 1) {
        n = recv(s, buf + total, (int)sizeof(buf) - 1 - total, 0);
        if (n <= 0) break;
        total += n;
        buf[total] = 0;
        if (strstr(buf, "\r\n\r\n") && strstr(buf, "\"peers\""))
            break;   /* headers seen and the JSON is complete enough */
    }
    closesocket(s);
    if (total <= 0) return 0;
    buf[total] = 0;

    if (!strstr(buf, " 200 ")) return 0;
    self = strstr(buf, "\"self\"");
    if (!self) return 0;
    on = strstr(self, "\"online\":true");
    if (on && on - self < 300) result = 1;
    /* the node's own tailnet IPv4: first entry of self.ips */
    {
        char *ips = strstr(self, "\"ips\":[\"");
        if (ips) {
            char *v = ips + 8, *end = strchr(v, '"');
            if (end) {
                int len = (int)(end - v);
                if (len > (int)sizeof(g_ip) - 1) len = sizeof(g_ip) - 1;
                memcpy(g_ip, v, len);
                g_ip[len] = 0;
            }
        }
    }
    /* tailnet name = the dnsName suffix after the first dot (self.dnsName
     * is the first dnsName in the document — self precedes peers) */
    {
        char *dn = strstr(self, "\"dnsName\":\"");
        if (dn) {
            char *v = dn + 11, *dot = strchr(v, '.');
            if (dot) {
                char *end = strchr(dot + 1, '"'), *t = dot + 1;
                if (end) {
                    int len = (int)(end - t);
                    if (len > 0 && t[len - 1] == '.') len--;   /* dnsName is FQDN-form, trailing dot */
                    if (len > (int)sizeof(g_tailnet) - 1) len = sizeof(g_tailnet) - 1;
                    memcpy(g_tailnet, t, len);
                    g_tailnet[len] = 0;
                }
            }
        }
    }
    return result;
}

/* fire-and-forget POST to one of the daemon's lifecycle endpoints. The path
 * decides the meaning: /down and /up flip WantRunning (the daemon KEEPS
 * RUNNING — Disconnect is the node going offline, not the process), /shutdown
 * makes the daemon exit (its handler os.Exit(0)s after a 500 ms grace). */
static void post_cmd(const char *path, const char *what)
{
    SOCKET s;
    struct sockaddr_in sa;
    char buf[256];
    char req[128];
    int n;
    DWORD to = 2000;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof(to));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (char *)&to, sizeof(to));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        snprintf(req, sizeof(req), "POST %s HTTP/1.0\r\nContent-Length: 0\r\n\r\n", path);
        send(s, req, (int)strlen(req), 0);
        n = recv(s, buf, sizeof(buf) - 1, 0);
        if (n > 0) { buf[n] = 0; blog("%s ack: %.40s", what, buf); }
    } else {
        blog("%s: daemon not reachable", what);
        g_daemon = 0;
    }
    closesocket(s);
}

#define post_shutdown() post_cmd("/shutdown", "shutdown")
#define post_down()     post_cmd("/down", "down")
#define post_up()       post_cmd("/up", "up")

/* Launch the node with no window. Caller must have checked the node is not
 * already running or coming up (g_pending). */
static void spawn_node(void)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    /* MEASURED on ts98-dev: CREATE_NO_WINDOW alone is IGNORED by the 98
     * console; STARTF_USESHOWWINDOW/SW_HIDE is what actually hides it. */
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    /* the syspolicy env var earlier launch scripts always set (redundant
     * since the g98#46 guard, kept for parity with existing installs) */
    SetEnvironmentVariableA(ENV_DISABLE_SYSPLAN, ENV_SYSPLAN_VAL);
    if (CreateProcessA(NODE_EXE, NODE_ARGS, NULL, NULL, FALSE,
                       CREATE_NO_WINDOW, NULL, "C:\\TS98", &si, &pi)) {
        if (g_hNode) CloseHandle(g_hNode);   /* prior handle, if any */
        g_hNode = pi.hProcess;
        CloseHandle(pi.hThread);
        blog("spawned node pid-handle=%p", (unsigned long)(uintptr_t)g_hNode);
    } else {
        blog("spawn FAILED err=%lu", (unsigned long)GetLastError());
        g_pending = 0;   /* failed spawn must not lock out the Connect item */
    }
}

/* Hover tooltip: node identity, tailnet, connection status. */
static void build_tip(char *out, int size)
{
    if (g_state == 1 && g_tailnet[0])
        snprintf(out, size, "ts98 - %s (connected)", g_tailnet);
    else
        lstrcpynA(out, "ts98 - disconnected", size);
}

static void fill_nid(HWND hwnd, NOTIFYICONDATA_V1 *nid)
{
    memset(nid, 0, sizeof(*nid));
    nid->cbSize = sizeof(*nid);
    nid->hWnd = hwnd;
    nid->uID = 1;
    nid->uFlags = TNIF_MESSAGE | TNIF_ICON | TNIF_TIP;
    nid->uCallbackMessage = WM_TRAYCB;
    nid->hIcon = g_state ? g_icon_live : g_icon_off;
    build_tip(nid->szTip, sizeof(nid->szTip));
}

static void tray_remove(HWND hwnd)
{
    NOTIFYICONDATA_V1 nid;
    fill_nid(hwnd, &nid);
    Shell_NotifyIconA(2 /* NIM_DELETE */, &nid);
}

static void set_state(HWND hwnd, int state)
{
    NOTIFYICONDATA_V1 nid;
    if (state == g_state) return;
    blog("state %d -> %d", g_state, state);
    g_state = state;
    if (state == 1) g_pending = 0;   /* it is up; Connect/Disconnect resume normal duty */
    if (g_hMain && IsWindow(g_hMain) && IsWindowVisible(g_hMain))
        InvalidateRect(g_hMain, NULL, TRUE);   /* keep the status line honest */
    /* MEASURED: NIM_MODIFY drops the tooltip on the 4.x shell, so re-register
     * wholesale; re-registering with the pointer on the icon stops tooltips
     * until the next state change (shell-side, self-recovers). */
    fill_nid(hwnd, &nid);
    Shell_NotifyIconA(2 /* NIM_DELETE */, &nid);
    Shell_NotifyIconA(0 /* NIM_ADD */, &nid);
}

/* The main window (g98#69, rules.md §13): tray and window are one process, the
 * window is disposable — Close HIDES, the tray menu's Exit is what really goes.
 * Phase-zero content: a status line plus the version hello; the real node list
 * comes with the data phase. About is a placeholder until the About page. */
static LRESULT CALLBACK main_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDM_ABOUT) {
            CHAR text[256];
            wsprintfA(text,
                      "TS98\r\n"
                      "Version %s, build %s\r\n"
                      "\r\n"
                      "Tailscale for Windows 95/98/ME.\r\n",
                      TS98_VERSION, TS98_BUILD);
            MessageBoxA(hwnd, text, "About TS98", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HFONT old = (HFONT)SelectObject(hdc, font);
        CHAR line[160];
        int y = 16;
        SetBkMode(hdc, TRANSPARENT);
        if (g_state == 1 && g_tailnet[0])
            wsprintfA(line, "Status: connected -- %s", g_tailnet);
        else
            wsprintfA(line, "Status: %s", (g_state == 0) ? "disconnected" : "unknown");
        TextOutA(hdc, 16, y, line, (int)lstrlenA(line));
        y += 20;
        if (g_ip[0]) {
            wsprintfA(line, "This node: %s", g_ip);
            TextOutA(hdc, 16, y, line, (int)lstrlenA(line));
            y += 20;
        }
        wsprintfA(line, "ts98 %s build %s -- hello, world.",
                  TS98_VERSION, TS98_BUILD);
        TextOutA(hdc, 16, y, line, (int)lstrlenA(line));
        SelectObject(hdc, old);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_CLOSE:
        /* §13: closing HIDES. The process (and the node's control) lives on. */
        ShowWindow(hwnd, SW_HIDE);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void open_main_window(void)
{
    if (!g_hMain || !IsWindow(g_hMain)) {
        HMENU menu = CreateMenu();
        HMENU help = CreatePopupMenu();
        AppendMenuA(help, MF_STRING, IDM_ABOUT, "About TS98...");
        AppendMenuA(menu, MF_POPUP, (UINT_PTR)help, "Help");
        g_hMain = CreateWindowExA(0, "Ts98Main", "TS98", WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 480, 320,
                                  NULL, menu, GetModuleHandleA(NULL), NULL);
        if (!g_hMain) {
            blog("main window create failed err=%lu", (unsigned long)GetLastError());
            return;
        }
    }
    ShowWindow(g_hMain, SW_SHOWNORMAL);
    SetForegroundWindow(g_hMain);
    blog("main window shown");
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    /* Explorer restarting broadcasts TaskbarCreated; assume every icon we
     * added is gone and add them again (§9.6). */
    if (msg == g_msgTaskbar) {
        NOTIFYICONDATA_V1 nid;
        blog("TaskbarCreated -> re-adding icon");
        fill_nid(hwnd, &nid);
        Shell_NotifyIconA(0 /* NIM_ADD */, &nid);
        return 0;
    }

    switch (msg) {
    case WM_TIMER: {
        int st = poll_status();
        set_state(hwnd, st == 1 ? 1 : 0);
        return 0;
    }

    case WM_TRAYCB:
        /* TODO(phase 2): left-click opens the main window. */
        if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_RBUTTONDBLCLK) {
            POINT pt;
            HMENU hMenu;
            GetCursorPos(&pt);
            hMenu = CreatePopupMenu();
            {
                char line[128];
                strcpy(line, "ts98 - ");
                if (g_state && g_tailnet[0]) {
                    lstrcatA(line, g_tailnet);
                    lstrcatA(line, " (connected)");
                } else {
                    lstrcatA(line, "disconnected");
                }
                AppendMenuA(hMenu, MF_STRING | MF_GRAYED, IDT_STATUS, line);
                /* the node's tailnet IP, grayed; stale once disconnected */
                if (g_state == 1 && g_ip[0])
                    AppendMenuA(hMenu, MF_STRING | MF_GRAYED, IDT_IP, g_ip);
                AppendMenuA(hMenu, MF_SEPARATOR, 0, NULL);
            }
            /* the middle item toggles the node: Disconnect stops it, Connect
             * relaunches it hidden (human ruling 2026-12-13). */
            AppendMenuA(hMenu, MF_STRING, IDT_DISCONN,
                        (g_state == 1 || (g_pending && g_hNode))
                            ? "Disconnect" : "Connect");
            AppendMenuA(hMenu, MF_STRING, IDT_OPEN, "Open TS98");
            AppendMenuA(hMenu, MF_STRING, IDT_EXIT, "Exit");
            /* the documented three-step dance (§9.7) */
            blog("rbuttonup -> menu at %ld,%ld",
                 (unsigned long)pt.x, (unsigned long)pt.y);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
            blog("after TrackPopupMenu");
            PostMessageA(hwnd, WM_NULL, 0, 0);
            DestroyMenu(hMenu);
        }
        return 0;

    case WM_COMMAND:
        blog("cmd w=%lx", (unsigned long)wp);
        if (LOWORD(wp) == IDT_DISCONN) {
            if (g_state == 1) {
                post_down();       /* node offline, daemon stays up; the poll
                                    * flips the icon within 5 s */
            } else if (g_pending && g_hNode) {
                /* still coming up: stop it rather than double-spawn */
                TerminateProcess(g_hNode, 0);
                g_pending = 0;
                blog("pending: node terminated");
            } else if (g_daemon) {
                /* daemon up, node Stopped (a Disconnect happened earlier) */
                post_up();
            } else if (!g_pending) {
                g_pending = 1;
                spawn_node();
            }
            return 0;
        }
        if (LOWORD(wp) == IDT_OPEN) {
            open_main_window();   /* g98#69: in-process window (§13) */
            return 0;
        }
        if (LOWORD(wp) == IDT_EXIT) {
            post_shutdown();
            if (g_hNode)                   /* covers a node that ignores /shutdown */
                TerminateProcess(g_hNode, 0);
            if (g_hMain) DestroyWindow(g_hMain);   /* the window goes with Exit */
            tray_remove(hwnd);
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_QUERYENDSESSION:
        /* Stop the daemon through the tray API FIRST — this is the channel we
         * know works. The daemon also carries its own quit98 listener for the
         * OS broadcast, but TS98DQUIT.LOG has never once shown that broadcast
         * arriving, and a daemon that lives through the query is the "you must
         * quit this program before you quit Windows" chain that blocks reboots.
         * post_cmd is capped by 2 s socket timeouts, so this handler cannot
         * hold the shutdown up. */
        post_shutdown();
        tray_remove(hwnd);
        return TRUE;

    case WM_ENDSESSION:
        /* Answering the query is not exiting; leave once the session is
         * genuinely ending (wParam nonzero = really ending). */
        if (wp) PostQuitMessage(0);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE hprev, LPSTR lpcmd, int nshow)
{
    WNDCLASSA wc;
    HWND hwnd;
    NOTIFYICONDATA_V1 nid;
    WSADATA wsa;
    MSG msg;

    /* Single instance: a second launch exits before it can spawn a second
     * node or fight over the icon. */
    {
        HANDLE hOne = CreateMutexA(NULL, FALSE, "Ts98TraySingleton");
        (void)hOne;   /* handle kept for process lifetime; do not "clean up" */
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            blog("second instance: exiting");
            return 0;
        }
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxA(NULL, "WSAStartup failed", "ts98tray", MB_OK | MB_ICONERROR);
        return 1;
    }

    /* §9.5: the numeric value changes run to run — always register it. */
    g_msgTaskbar = RegisterWindowMessageA("TaskbarCreated");

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = "Ts98Tray";
    RegisterClassA(&wc);

    /* the main window's class (g98#69). MEASURED 2026-12-14: without a
     * background brush the client area is never erased and shows stale
     * desktop pixels. */
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = main_wndproc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    /* the app icon (human-supplied 32x32, g98#69 art): title bar + taskbar */
    g_hIconApp = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_APP_32),
                            IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
    wc.hIcon         = g_hIconApp;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = "Ts98Main";
    RegisterClassA(&wc);

    /* hidden 0x0 popup — a real window, never shown, never HWND_MESSAGE */
    hwnd = CreateWindowExA(WS_EX_TOOLWINDOW, "Ts98Tray", "ts98tray",
                           WS_POPUP, 0, 0, 0, 0, NULL, NULL, hinst, NULL);
    if (!hwnd)
        return 1;

    g_icon_live = LoadImageA(GetModuleHandleA(NULL),
                             MAKEINTRESOURCEA(IDI_TRAY_LIVE),
                             IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    g_icon_off = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_TRAY_OFF),
                            IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    if (!g_icon_live || !g_icon_off) {
        blog("icon load failed live=%p off=%p",
             (unsigned long)(uintptr_t)g_icon_live,
             (unsigned long)(uintptr_t)g_icon_off);
        if (!g_icon_live) g_icon_live = LoadIconA(NULL, IDI_APPLICATION);
        if (!g_icon_off)  g_icon_off  = LoadIconA(NULL, IDI_APPLICATION);
    }

    /* Poll before NIM_ADD so the icon never shows the wrong state; nothing
     * listening here is what launches the node. */
    g_state = poll_status();
    blog("start, state=%d live=%p off=%p", g_state,
         (unsigned long)(uintptr_t)g_icon_live,
         (unsigned long)(uintptr_t)g_icon_off);
    if (g_state < 0) {
        g_pending = 1;
        spawn_node();
    }

    fill_nid(hwnd, &nid);
    if (!Shell_NotifyIconA(0 /* NIM_ADD */, &nid)) {
        /* §9.6: a failed add is the boot race with Explorer — the icon comes
         * back on the TaskbarCreated broadcast instead of a modal here. */
        blog("NIM_ADD failed; waiting for TaskbarCreated");
    }

    SetTimer(hwnd, 1, POLL_MS, NULL);

    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    WSACleanup();
    return (int)msg.wParam;
}