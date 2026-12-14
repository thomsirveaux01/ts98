/* ts98tray.c — Phase 1.2: tray agent with live/offline icon flip.
 *
 * Polls the node's LocalAPI (127.0.0.1:41112 /status) over a raw ws2_32
 * loopback socket and swaps the tray icon when the connection state changes.
 * Right-click -> Exit removes the icon and quits.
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
#define IDT_EXIT      1
#define IDI_TRAY_LIVE 100
#define IDI_TRAY_OFF  101
#define WM_TRAYCB     (WM_APP + 1)
#define POLL_MS       5000
#define API_ADDR      "127.0.0.1"
#define API_PORT      41112
/* CREATE_NO_WINDOW comes from the headers (0x08000000) */
#define NODE_EXE      "C:\\TS98\\TS98.EXE"
#define NODE_ARGS     "C:\\TS98\\TS98.EXE up -tun"

/* diagnostics: breadcrumb every event to a file (open-write-close, 9x-safe) */
static void blog(const char *fmt, ...)
{
    FILE *f = fopen("C:\\TS98\\TS98TRAY.LOG", "a");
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
static int   g_state = -1;   /* -1 unknown, 0 offline, 1 live */
static char  g_tailnet[80] = "";
static HANDLE g_hNode = NULL; /* node process handle, if we spawned it */
static int   g_pending = 0;   /* we spawned the node; it is not online yet */
static UINT  g_msgTaskbar = 0; /* RegisterWindowMessageA("TaskbarCreated") */

/* 1 = live tailnet connection; 0 = node answering but not live (starting,
 * or offline); -1 = node not reachable (nothing listening). */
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
        /* connection refused = node not running; that is a normal answer */
        closesocket(s);
        return -1;
    }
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
    /* tailnet name = the dnsName suffix after the first dot (self.dnsName
     * is the first dnsName in the document — self precedes peers) */
    {
        char *dn = strstr(self, "\"dnsName\":\"");
        if (dn) {
            char *v = dn + 11, *dot = strchr(v, '.');
            if (dot) {
                char *end = strchr(dot + 1, '"'), *t = dot + 1;
                if (end) {
                    int n = (int)(end - t);
                    if (n > (int)sizeof(g_tailnet) - 1) n = sizeof(g_tailnet) - 1;
                    memcpy(g_tailnet, t, n);
                    g_tailnet[n] = 0;
                }
            }
        }
    }
    return result;
}

/* fire-and-forget POST /shutdown — the node answers then exits (its handler
 * os.Exit(0)s after a 500 ms grace). */
static void post_shutdown(void)
{
    SOCKET s;
    struct sockaddr_in sa;
    char buf[256];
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
        const char *req = "POST /shutdown HTTP/1.0\r\nContent-Length: 0\r\n\r\n";
        send(s, req, (int)strlen(req), 0);
        n = recv(s, buf, sizeof(buf) - 1, 0);   /* drain the ack */
        if (n > 0) { buf[n] = 0; blog("shutdown ack: %.40s", buf); }
    } else {
        blog("shutdown: node not reachable");
    }
    closesocket(s);
}

/* launch the node with no window at all (Phase 1.3: this is what retires
 * the DOS box). Caller must have checked the node is not already running. */
static void spawn_node(void)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    /* MEASURED on ts98-dev: CREATE_NO_WINDOW alone is IGNORED by the 98
     * console — the node's box appeared anyway. The STARTUPINFO route is
     * the documented mechanism for a console child with no window. */
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(NODE_EXE, NODE_ARGS, NULL, NULL, FALSE,
                       CREATE_NO_WINDOW, NULL, "C:\\TS98", &si, &pi)) {
        g_hNode = pi.hProcess;
        CloseHandle(pi.hThread);
        blog("spawned node pid-handle=%p", (unsigned long)(uintptr_t)g_hNode);
    } else {
        blog("spawn FAILED err=%lu", (unsigned long)GetLastError());
        g_pending = 0;   /* failed spawn must not lock out the Connect item */
    }
}

static void set_state(HWND hwnd, int state)
{
    NOTIFYICONDATA_V1 nid;
    if (state == g_state) return;
    blog("state %d -> %d", g_state, state);
    g_state = state;
    if (state == 1) g_pending = 0;   /* it is up; Connect/Disconnect resume normal duty */
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = hwnd;
    nid.uID = 1;
    nid.uFlags = TNIF_ICON;
    nid.hIcon = state ? g_icon_live : g_icon_off;
    Shell_NotifyIconA(1 /* NIM_MODIFY */, &nid);
}

static void fill_nid(HWND hwnd, NOTIFYICONDATA_V1 *nid)
{
    memset(nid, 0, sizeof(*nid));
    nid->cbSize = sizeof(*nid);              /* 88 */
    nid->hWnd = hwnd;
    nid->uID = 1;
    nid->uFlags = TNIF_MESSAGE | TNIF_ICON | TNIF_TIP;
    nid->uCallbackMessage = WM_TRAYCB;
    nid->hIcon = g_state ? g_icon_live : g_icon_off;
    lstrcpynA(nid->szTip, "ts98", 64);
}

/* Phase 1.4: remove the icon on every exit path (Exit menu, shutdown). */
static void tray_remove(HWND hwnd)
{
    NOTIFYICONDATA_V1 nid;
    fill_nid(hwnd, &nid);
    Shell_NotifyIconA(2 /* NIM_DELETE */, &nid);
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    /* Phase 1.4 (§9.6): Explorer restarting broadcasts TaskbarCreated;
     * assume every icon we added is gone and add it again. */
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
        blog("cb w=%lx l=%lx", (unsigned long)wp, (unsigned long)lp);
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
                AppendMenuA(hMenu, MF_SEPARATOR, 0, NULL);
            }
            /* the middle item is the node's state toggle (human 2026-12-13):
             * connected -> "Disconnect" (node exits, tray stays, icon goes gray);
             * disconnected -> "Connect" (relaunch the node hidden). */
            AppendMenuA(hMenu, MF_STRING, IDT_DISCONN,
                        (g_state == 1 || (g_pending && g_hNode))
                            ? "Disconnect" : "Connect");
            AppendMenuA(hMenu, MF_STRING, IDT_EXIT, "Exit");
            /* the documented three-step dance (§9.7) */
            blog("rbuttonup -> menu at %ld,%ld", (unsigned long)pt.x);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(hMenu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
            blog("after TrackPopupMenu");
            PostMessageA(hwnd, WM_NULL, 0, 0);
            DestroyMenu(hMenu);
        } else if (LOWORD(lp) == WM_LBUTTONUP || LOWORD(lp) == WM_LBUTTONDBLCLK) {
            /* Phase 2: this opens the main window. Ignored for now. */
        }
        return 0;

    case WM_COMMAND:
        blog("cmd w=%lx", (unsigned long)wp);
        if (LOWORD(wp) == IDT_DISCONN) {
            if (g_state == 1) {
                /* node goes down; the poll flips the icon within 5 s */
                post_shutdown();
            } else if (g_pending && g_hNode) {
                /* still coming up: stop it rather than double-spawn */
                TerminateProcess(g_hNode, 0);
                g_pending = 0;
                blog("pending: node terminated");
            } else if (!g_pending) {
                g_pending = 1;
                spawn_node();   /* hidden; the poll flips the icon when online */
            }
            return 0;
        }
        if (LOWORD(wp) == IDT_EXIT) {
            post_shutdown();               /* graceful first */
            if (g_hNode)                   /* then the hard way */
                TerminateProcess(g_hNode, 0);
            tray_remove(hwnd);
            DestroyWindow(hwnd);
            return 0;
        }
        break;

    case WM_QUERYENDSESSION:
        /* OS shutdown/restart: drop the icon before the session ends (a
         * hidden popup receives WM_QUERYENDSESSION on 98 SE — measured). */
        tray_remove(hwnd);
        return TRUE;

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

    /* Phase 1.4: single instance — a second launch exits silently before it
     * can spawn a second node or fight over the icon. */
    {
        HANDLE hOne = CreateMutexA(NULL, FALSE, "Ts98TraySingleton");
        (void)hOne;   /* kept alive for process lifetime by design */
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

    /* first state before the icon goes in, so it never shows the wrong one;
     * if nothing is listening, THIS is what launches the node — hidden */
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