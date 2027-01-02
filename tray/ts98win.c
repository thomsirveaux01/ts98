/* ts98win.c — the TS98 app: tray + main window + first-run wizard + Settings,
 * one process. Speaks the daemon's 41112 tray API over a raw ws2_32 loopback
 * socket (GET /status; POST /down, /up, /shutdown). The Shell 4.x tray
 * contract this file is built to (88-byte struct, tray-mouse message quirks,
 * popup-menu steps, BMP-entry ICOs) is recorded in the win9x-win32-apps
 * skill §9 with its the Win98 guest measurements. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>   /* BEFORE windows.h, or winsock.h wins and the
                         * stdcall decorations fail to link */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>     /* toupper (g98#112 adapter check) */
#include <time.h>      /* time/localtime/strftime (blog log cap, g98#117) */
#include <shlobj.h>    /* SHGetSpecialFolderLocation / SHBrowseForFolder (shell32, g98#84) */

/* the 98 SDK headers this toolchain ships do not declare it; it exists on 98
 * (WM_USER+41) and is the read-only EDIT's own background setter */
#ifndef EM_SETBKGNDCOLOR
#define EM_SETBKGNDCOLOR (WM_USER + 41)
#endif
#include <commctrl.h>  /* tab control (comctl32 v4.72 ships with 98, g98#84) */
#include <commdlg.h>   /* GetOpenFileNameA — the OS file dialog (g98#118) */

#ifndef CSIDL_PERSONAL
#define CSIDL_PERSONAL 0x0005
#endif

#define IDT_STATUS    2
#define IDT_DISCONN   3
#define IDT_IP        4
#define IDT_STATE     6   /* tray-menu "(connected)" line */
#define IDT_EXIT      1
#define IDT_OPEN      5
#define IDT_SETTINGS  7   /* tray menu "Settings" (g98#85) */
#define IDT_UPDDOWNLOAD 8 /* tray menu: download the staged-able update */
#define IDT_UPDINSTALL  9 /* tray menu: restart to install the update */
#define IDM_ABOUT     201   /* main-window Help menu */
#define IDM_VIEWLOG   202   /* main-window View menu -> TS98 Log */
#define IDA_LOGFOLDER 320   /* log window's "Open Log Folder" button */
#define IDM_OPT_SETTINGS  203  /* main-window Options menu -> Settings tab */
#define IDM_OPT_ACCOUNTS  204  /* main-window Options menu -> Accounts tab */
#define IDM_LSEXITUSE  205   /* sidebar right-click: Use exit node */
#define IDM_LSEXITDISC 206   /* sidebar right-click: Disconnect exit node */
#define IDM_OPT_TOGGLE 207   /* Options menu top item: Connect/Disconnect toggle */
#define IDM_CHKUPD    208   /* Help menu -> Check for Updates (forced) */
#define IDM_UPDAVAIL  209   /* Help menu -> Update available line */
/* About/Settings window child IDs (g98#84; Apply g98#85) */
#define IDA_TAB       301   /* the Settings tab strip (g98#84) */
#define IDA_PING      307   /* detail-pane Ping button (g98#87) */
#define IDA_PIN       308   /* detail-pane pin button (g98#104) */
#define IDA_EXITB     309   /* detail-pane exit-node toggle (g98#106) */
#define IDA_ACCT_LIST   310 /* Accounts tab controls (g98#91) */
#define IDA_ACCT_SWITCH 311
#define IDA_ACCT_LOGOUT 312
#define IDA_ACCT_ADD    313 /* Add Account (g98#91b) */
#define IDA_AUTH_CLOSE  314 /* auth-wait dialog (g98#91b) */
#define IDA_SU_KEY      315 /* first-run setup: Authenticate button (g98#102) */
#define IDA_SU_CLOSE    316 /* first-run setup: Close button (g98#102) */
#define IDA_SEARCH      317 /* main-window sidebar search box */
#define IDA_CONNECT     318 /* disconnected view's Connect button */
#define IDA_IPFIXLOG    330 /* repair-failed modal: View Log (g98#122) */
#define IDA_IPFIXRELAUNCH 331 /* repair-failed modal: Relaunch TS98 (g98#122) */
#define IDA_SU_CONT     321 /* first-run setup: page-1 Continue button (g98#111) */
#define IDA_SEND      323   /* detail-pane Send File button (g98#118) */
#define IDA_ALLOW     324   /* Settings: Allow incoming connections */
#define IDA_UPDCHK    325   /* Settings: Check for updates automatically */
#define IDA_UPDAUTO   326   /* Settings: Automatically download and install updates */
#define IDA_SU_FINISH   322 /* first-run setup: page-3 Finish button (g98#113) */
#define IDA_AUTO      302
#define IDA_RECV      303
#define IDA_DIR       304
#define IDA_BROWSE    305
#define IDA_APPLY     306

#include "../gui/version.h"   /* the single source of the shipped version/build */
#define IDI_TRAY_LIVE 100
#define IDI_TRAY_OFF  101
#define IDI_APP_32    102   /* the main window's icon (title bar / taskbar) */
#define IDI_TRAY_EXIT 103   /* live + an exit node selected (g98#80) */
#define IDI_DOT_ON    104   /* 8x8 connection-status dot, live (g98#103) */
#define IDI_DOT_OFF   105   /* 8x8 connection-status dot, offline (g98#103) */
#define IDI_PIN       106   /* 16x16 thumbtack, the pin button (g98#104) */
#define IDI_EXITB     107   /* 16x16 blue arrow, the exit-node toggle (g98#106) */
#define IDI_SEARCHI   108   /* 8x8 magnifier, the search box's left edge */
#define IDI_SELF      109   /* 8x8 desktop monitor, the self node in the sidebar */
#define IDI_TRAY_UPD 110   /* 16x16 monogram with an update badge; the .rc
                            * entry lands with the art -- until then the load
                            * comes back NULL and the badge logic idles */
#define IDB_WELCOME   210   /* the first-run wizard's welcome art (g98#121) */
#define IDB_ADAPTER   211   /* the adapter-page Device Manager screenshot (g98#121) */
#define WM_TRAYCB     (WM_APP + 1)
#define POLL_MS       5000
#define API_ADDR      "127.0.0.1"
#define API_PORT      41112
/* The REAL LocalAPI (the /localapi/v0/... routes, incl. taildrop file-put)
 * lives on safesocket's 9x loopback-fallback port, not on the tray API's
 * 41112 -- measured on the Win98 guest: file-put on 41112 gets a bare
 * mux 404 and closes without reading the body, which surfaced as the worker's
 * body send() failing; on 41200 the route answers normally. */
#define LOCALAPI_PORT 41200
#define INSTALL_DIR   "C:\\Program Files\\TS98"
#define NODE_EXE      INSTALL_DIR "\\TS98.EXE"
#define CLI_EXE       INSTALL_DIR "\\TS98CLI.EXE"
#define REPAIR_EXE    INSTALL_DIR "\\TS98FIX.EXE"  /* g98#123: renamed+trimmed from T98SETUP */
/* State-dir accounts (g98#91b): one tailscaled state dir per account;
 * DEFAULT is TS98DSTATE, extras are TS98ACCT\NN, the ACTIVE file picks the
 * one a launch uses. Switching = stop daemon, rewrite ACTIVE, respawn with
 * the new --statedir. */
#define ACCT_ROOT     INSTALL_DIR "\\TS98ACCT"
#define ACTIVE_F      ACCT_ROOT "\\ACTIVE"
#define DEF_STATEDIR  INSTALL_DIR "\\TS98DSTATE"
/* Updater: TS98UPD.EXE does check/fetch/install; the tray owns the timing,
 * the menu, and the two toggles. The status file is the only signal channel
 * from the updater; the toggles are tray-owned registry values (the daemon
 * knows nothing about updates). */
#define UPD_EXE       INSTALL_DIR "\\TS98UPD.EXE"
#define UPD_ST        INSTALL_DIR "\\TS98UPD.ST"
#define UPD_LOG       INSTALL_DIR "\\Logs\\TS98UPD.LOG"
#define UPD_KEY       "Software\\TS98"
#define UPD_CHK_MS    ((DWORD)(6u * 60u * 60u * 1000u)) /* check-spawn cadence;
                                     TS98UPD itself skips anything fresher
                                     than 24 h, so this is just a spawn rate */

/* blog: breadcrumb to INSTALL_DIR\Logs\TS98WIN.LOG (open-write-close,
 * 9x-safe; dir created in WinMain, g98#99). g98#117 cap: 4 MB then
 * truncate-in-place + marker on the next line -- rename rotation is a #120
 * stub on 9x, and an uncapped log measured 9.4 MB on the Win2K guest.
 * Single writer (GUI thread), no lock. */
#define BLOG_MAX (4096 * 1024)
static void blog(const char *fmt, ...)
{
    FILE *f;
    va_list ap;
    long sz;
    time_t t;
    struct tm *lt;
    char ts[24];

    f = fopen(INSTALL_DIR "\\Logs\\TS98WIN.LOG", "a");
    if (!f) return;
    sz = ftell(f);            /* "a" opens at end of file; ftell is the size */
    if (sz > BLOG_MAX) {
        fclose(f);
        f = fopen(INSTALL_DIR "\\Logs\\TS98WIN.LOG", "w"); /* truncate */
        if (!f) return;
        t = time(NULL);
        lt = localtime(&t);
        strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", lt);
        fprintf(f, "--- log truncated at %ld bytes, %s ---\n", sz, ts);
    }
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
/* same story for the log window's folder opener (g98#99) */
__declspec(dllimport) HINSTANCE WINAPI ShellExecuteA(HWND, LPCSTR, LPCSTR,
                                                     LPCSTR, LPCSTR, int);

static HICON g_icon_live, g_icon_off, g_icon_exit;
static HICON g_icon_upd = NULL;  /* update badge; NULL until the art ships */
static HICON g_dot_live, g_dot_off;   /* 8x8 status dots; NULL -> hand-drawn fallback */
static CHAR  g_menuStatus[128] = ""; /* WM_MEASUREITEM has no menu handle; the status text is kept here for sizing */
static CHAR  g_menuUpd[96] = "";     /* same, for whichever update item is showing */

/* owner-drawn status lines must sit in the same text gutter the system uses
 * for normal menu items, or they hang off the menu's left edge (human
 *): the gutter is the check-mark bitmap column plus a small pad */
#define MENU_TEXT_INDENT() (GetSystemMetrics(SM_CXMENUCHECK) + 6)
static HICON g_hIconApp = NULL;   /* 32x32: About page only; the Explorer file
                                     icon comes from the rc's group-ID-1 icon */
static HICON g_hIconSm  = NULL;   /* every window icon: title bar, taskbar,
                                     Alt+Tab (16x16) */
static int   g_state = -1;   /* -1 unknown, 0 offline, 1 live */
static CHAR  g_backend[24] = ""; /* the daemon's backendState, from the last /status */
/* g98#102 first-run classification state: the daemon creates tailscaled.state
 * BEFORE any auth, so the file's absence only marks the truly-first run; the
 * honest "no profile" signal is backendState NeedsLogin/NoState once the
 * daemon answers. g_suClassified stops the check once answered; g_suDismissed
 * keeps a user who closes the dialog without signing in from being nagged
 * until the next launch. */
static int   g_suClassified = 0;
static int   g_suDismissed  = 0;
static DWORD g_suReShowAt   = 0;   /* g98#124: last re-show attempt tick */
static int   g_suAdHdrH     = 24;  /* g98#127: measured adapter-page header height */
static int   g_suAdClientH  = 0;   /* g98#127: adapter-page client height, from the same measurement */
static int   g_suNoDaemon   = 0;   /* g98#127: consecutive polls with no daemon answering */
static void  show_setup(void);   /* g98#122: toggle_connect may open it */
static int   setup_needed(void); /* g98#122: toggle_connect's auth gate */
static int   g_exit = 0;     /* a peer carries "exitNode":true (g98#80) */
/* sized so the tooltip's worst case fits szTip[64]:
 * "ts98 - " (7) + tailnet (31+NUL) + " (connected, exit node)" (23) + NUL */
static char  g_tailnet[32] = "";
static char  g_ip[46] = "";   /* the node's tailnet IPv4, from self.ips */
static HANDLE g_hNode = NULL; /* node process handle, if we spawned it */
static HWND   g_hMain = NULL; /* the main window (g98#69): lives in THIS process;
                                 closing HIDES it (§13), Exit destroys it */
static int   g_pending = 0;   /* we spawned the node; it is not online yet */
static int   g_daemon = 0;    /* the status endpoint answered recently: the
                               * daemon process is up (maybe not Running) */
static int   g_pollfails = 0; /* consecutive /status polls without a usable
                               * answer; one breadcrumb per streak (below) */
static UINT  g_msgTaskbar = 0; /* RegisterWindowMessageA("TaskbarCreated") */

/* Drain a connected socket into buf (caller must have buf[0]=0) under a real
 * deadline. Win98 sockets do NOT enforce SO_RCVTIMEO (measured),
 * so every reader enforces its budget here with select(). Returns bytes read;
 * *timedout is set when the deadline expired before the socket went quiet —
 * callers decide whether partial data is usable. HTTP/1.0 servers close after
 * the response, so the normal exit is recv <= 0, well inside the budget. */
static int sock_read(SOCKET s, CHAR *buf, int cap, DWORD ms, int *timedout)
{
    int total = 0;
    DWORD deadline = GetTickCount() + ms;
    if (timedout) *timedout = 0;
    for (;;) {
        int left = (int)(deadline - GetTickCount());
        fd_set rs;
        struct timeval tv;
        int sr, n;
        if (total >= cap - 1) break;
        if (left <= 0) { if (timedout) *timedout = 1; break; }
        FD_ZERO(&rs);
        FD_SET(s, &rs);
        tv.tv_sec  = left / 1000;
        tv.tv_usec = (left % 1000) * 1000;
        sr = select(0, &rs, NULL, NULL, &tv);
        if (sr == 0) { if (timedout) *timedout = 1; break; }
        if (sr < 0)  break;   /* select error: hand back what arrived */
        n = recv(s, buf + total, cap - 1 - total, 0);
        if (n <= 0) break;
        total += n;
        buf[total] = 0;
    }
    return total;
}

static int poll_status(void)
{
    SOCKET s;
    struct sockaddr_in sa;
    static char buf[9216];
    int result = 0, timedout = 0, total;
    char *self, *on, *pe;

    buf[0] = 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { blog("poll: socket failed"); g_daemon = 0; return -1; }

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
     * body (measured on the Win98 guest, node up, tray stuck at state=0) */
    total = sock_read(s, buf, (int)sizeof(buf), 2000, &timedout);
    closesocket(s);
    /* one breadcrumb per failed streak: a tray stuck on the wrong state can
     * then be matched against the log without per-poll noise */
    if (total <= 0) { if (++g_pollfails == 1) blog("poll: no response"); return 0; }
    buf[total] = 0;

    if (!strstr(buf, " 200 ")) { if (++g_pollfails == 1) blog("poll: bad status"); return 0; }
    g_pollfails = 0;
    {   /* the backendState string (g98#102 setup classification) */
        char *bs = strstr(buf, "\"backendState\":\"");
        if (bs) {
            char *v = bs + 16, *e = strchr(v, '"');
            int l = e ? (int)(e - v) : 0;
            if (l > (int)sizeof(g_backend) - 1) l = (int)sizeof(g_backend) - 1;
            /* g98#124: log every CHANGE of the verdict the wizard gate reads
             * -- the Win2K guest: wizard never shown, and with the
             * value unlogged there was no way to tell NeedsLogin from
             * Stopped from anything else in the log. */
            if (l != (int)strlen(g_backend) || memcmp(g_backend, v, l) != 0) {
                CHAR nv[24];
                memcpy(nv, v, l);
                nv[l] = 0;
                blog("poll: backendState '%s' -> '%s'", g_backend, nv);
            }
            memcpy(g_backend, v, l);
            g_backend[l] = 0;
        }
    }
    self = strstr(buf, "\"self\"");
    if (!self) return 0;
    pe = strstr(buf, "\"peers\"");
    on = strstr(self, "\"online\":true");
    /* Scan for self.online only up to the "peers" key: self's variable-length
     * fields can push "online" arbitrarily far from "self", and a fixed byte
     * window then read a healthy daemon as disconnected forever. */
    if (on && (!pe || on < pe)) result = 1;
    /* exit-node flag (g98#80): the SELECTED exit node carries "exitNode":true
     * in a peer entry. Stale values do not matter: the icon only consults
     * g_exit while connected. */
    g_exit = (pe != NULL) && (strstr(pe, "\"exitNode\":true") != NULL);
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
    int timedout = 0, n;
    buf[0] = 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        snprintf(req, sizeof(req), "POST %s HTTP/1.0\r\nContent-Length: 0\r\n\r\n", path);
        send(s, req, (int)strlen(req), 0);
        /* the deadline here is load-bearing, not hygiene: post_cmd runs on
         * the UI thread AND inside WM_QUERYENDSESSION, where a daemon that
         * accepts and then stalls used to be able to hold the whole shutdown */
        n = sock_read(s, buf, sizeof(buf), 2000, &timedout);
        if (n > 0) { buf[n] = 0; blog("%s ack: %.40s", what, buf); }
        else if (timedout) blog("%s: no ack within 2s", what);
    } else {
        blog("%s: daemon not reachable", what);
        g_daemon = 0;
    }
    closesocket(s);
}

#define post_shutdown() post_cmd("/shutdown", "shutdown")
#define post_down()     post_cmd("/down", "down")
#define post_up()       post_cmd("/up", "up")

/* g98#84: Settings plumbing
 * One request helper for the daemon's JSON endpoints, the Run-key helpers the
 * autostart checkbox reads/writes, and the My Documents resolver the folder
 * field falls back to. */

/* Minimal HTTP/1.0 exchange with the daemon API. method_path is e.g.
 * "GET /settings" or "PUT /settings"; body may be NULL. On HTTP 200 the
 * response body is copied into out and 1 is returned; 0 otherwise. */
static int api_http_t(const char *method_path, const char *body, char *out, int outsz, DWORD to_ms);

static int api_http(const char *method_path, const char *body, char *out, int outsz)
{
    return api_http_t(method_path, body, out, outsz, 2000);
}

/* the same exchange with an explicit receive timeout — the ping worker needs
 * ~10 s (g98#87) */
static int api_http_t(const char *method_path, const char *body, char *out, int outsz, DWORD to_ms)
{
    SOCKET s;
    struct sockaddr_in sa;
    char buf[2048];   /* local, not static: the ping worker calls this from
                       * its own thread while the UI thread may be mid-call */
    char req[640];
    int total = 0, n, rlen;
    char *p;
    if (outsz < 1) return 0;
    out[0] = 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { blog("api %s: socket failed err=%lu", method_path, (unsigned long)WSAGetLastError()); return 0; }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) { closesocket(s); blog("api %s: connect failed err=%lu", method_path, (unsigned long)WSAGetLastError()); return 0; }
    if (body)
        rlen = snprintf(req, sizeof(req), "%s HTTP/1.0\r\nContent-Length: %d\r\n\r\n%s",
                        method_path, (int)strlen(body), body);
    else
        rlen = snprintf(req, sizeof(req), "%s HTTP/1.0\r\n\r\n", method_path);
    if (send(s, req, rlen, 0) <= 0) { closesocket(s); blog("api %s: send failed err=%lu", method_path, (unsigned long)WSAGetLastError()); return 0; }
    /* Win98 does NOT enforce SO_RCVTIMEO (measured: a daemon that
     * never answered left recv blocked for minutes), so the to_ms budget is
     * enforced in sock_read via select(). */
    {
        int timedout = 0;
        total = sock_read(s, buf, (int)sizeof(buf), to_ms, &timedout);
        if (timedout) { blog("api %s: recv deadline after %lu ms", method_path, (unsigned long)to_ms); closesocket(s); return 0; }
    }
    closesocket(s);
    /* g98#86: name the failure instead of a bare 0 — the field PUTs that
     * silently "did not record" needed the actual status/errno to debug. */
    if (total <= 0) { blog("api %s: no response (err=%lu, %d bytes)", method_path, (unsigned long)WSAGetLastError(), total); return 0; }
    if (!strstr(buf, " 200 ")) {
        char *rb = strstr(buf, "\r\n\r\n");
        blog("api %s: non-200: %.40s | body: %s", method_path, buf, rb ? rb + 4 : "");
        return 0;
    }
    p = strstr(buf, "\r\n\r\n");
    if (!p) return 0;
    p += 4;
    n = (int)strlen(p);
    if (n > outsz - 1) n = outsz - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return 1;
}

/* The autostart setting IS the Run key this app writes:
 * HKLM\Software\Microsoft\Windows\CurrentVersion\Run "TS98". */
#define RUN_KEY_98 "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
#define RUN_VAL_98 "TS98"
#define KEY_ALL_98 ((DWORD)0x000F003F)

static int run_ts98_exists(void)
{
    HKEY h;
    int exists = 0;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, RUN_KEY_98, 0, KEY_ALL_98, &h) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExA(h, RUN_VAL_98, NULL, NULL, NULL, NULL) == ERROR_SUCCESS)
        exists = 1;
    RegCloseKey(h);
    return exists;
}

static void run_ts98_set(void)
{
    HKEY h;
    DWORD disp;
    /* 8.3 SHORT path, unquoted — measured on the Win98 guest: 98's
     * Run-key handler does NOT take a quoted value (logon launch failed with
     * "Error Starting Program ... appears to be corrupt"), and an unquoted
     * spaced path splits at the space. PROGRA~1 = C:\Program Files. */
    const CHAR val[] = "C:\\PROGRA~1\\TS98\\TS98WIN.EXE"; /* with the NUL */
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, RUN_KEY_98, 0, NULL, 0,
                        KEY_ALL_98, NULL, &h, &disp) != ERROR_SUCCESS)
        return;
    RegSetValueExA(h, RUN_VAL_98, 0, REG_SZ, (const BYTE *)val, (DWORD)sizeof(val));
    RegCloseKey(h);
    blog("settings: autostart ON (Run key TS98)");
}

static void run_ts98_del(void)
{
    HKEY h;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, RUN_KEY_98, 0, KEY_ALL_98, &h) != ERROR_SUCCESS)
        return;
    RegDeleteValueA(h, RUN_VAL_98);
    RegCloseKey(h);
    blog("settings: autostart OFF (Run key TS98 removed)");
}

/* The two update toggles, as REG_SZ "1"/"0" under HKLM\Software\TS98.
 * Defaults: check ON, auto-download-and-install OFF. */
static int upd_opt_get(const CHAR *name, int def)
{
    HKEY h;
    DWORD type, cb = 0;
    CHAR v[8];
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, UPD_KEY, 0, KEY_ALL_98, &h) != ERROR_SUCCESS)
        return def;
    cb = sizeof(v);
    if (RegQueryValueExA(h, name, NULL, &type, (BYTE *)v, &cb) != ERROR_SUCCESS ||
        type != REG_SZ) {
        RegCloseKey(h);
        return def;
    }
    RegCloseKey(h);
    return v[0] == '1';
}

static void upd_opt_set(const CHAR *name, int on)
{
    HKEY h;
    DWORD disp;
    CHAR v[2] = { (CHAR)('0' + (on ? 1 : 0)), 0 };
    if (RegCreateKeyExA(HKEY_LOCAL_MACHINE, UPD_KEY, 0, NULL, 0,
                        KEY_ALL_98, NULL, &h, &disp) != ERROR_SUCCESS)
        return;
    RegSetValueExA(h, name, 0, REG_SZ, (const BYTE *)v, 2);
    RegCloseKey(h);
    blog("settings: %s=%d", name, on);
}

static CHAR g_updState[16]  = "";   /* TS98UPD.ST state=, "" = no info */
static CHAR g_updLatest[24] = "";
static CHAR g_updChecked[40] = "";  /* TS98UPD.ST checkedat= */
static CHAR g_updErr[128]   = "";   /* TS98UPD.ST err= */
static CHAR g_updChkBefore[40] = "";/* checkedat as of the manual check */
static int  g_updManual = 0;        /* a user-initiated check is in flight */
static int  g_updBusy  = 0;         /* a TS98UPD child is in flight */
static DWORD g_updBusyAt = 0;
static DWORD g_updLastChk = 0;      /* GetTickCount of the last check spawn */
static HMENU g_hMenuHelp = NULL;    /* the main window's Help popup */

static void upd_kv(const CHAR *buf, const CHAR *key, CHAR *out, int outsz)
{
    CHAR *p = strstr(buf, key);
    int i = 0;
    if (!p) { out[0] = 0; return; }
    p += (int)strlen(key);
    while (p[i] && p[i] != '\r' && p[i] != '\n' && i < outsz - 1) {
        out[i] = p[i];
        i++;
    }
    out[i] = 0;
}

/* Read the whole status file; a missing or torn file parses as "no info"
 * and the next tick simply retries. */
static void upd_read(void)
{
    FILE *f = fopen(UPD_ST, "rb");
    CHAR buf[512];
    int n;
    if (!f) { g_updState[0] = 0; g_updLatest[0] = 0; return; }
    n = (int)fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    upd_kv(buf, "state=", g_updState, sizeof(g_updState));
    upd_kv(buf, "latest=", g_updLatest, sizeof(g_updLatest));
    upd_kv(buf, "checkedat=", g_updChecked, sizeof(g_updChecked));
    upd_kv(buf, "err=", g_updErr, sizeof(g_updErr));
}

/* Keep the Help menu's dynamic items in step with the update state: the
 * "Check for Updates" label doubles as the in-flight indicator, and the
 * update line appears only while one is offerable. */
static void menu_help_sync(void)
{
    CHAR lab[96];
    if (!g_hMenuHelp)
        return;
    while (GetMenuItemCount(g_hMenuHelp) > 2)
        DeleteMenu(g_hMenuHelp, 2, MF_BYPOSITION);
    if (g_updManual)
        ModifyMenuA(g_hMenuHelp, IDM_CHKUPD, MF_BYCOMMAND | MF_STRING | MF_GRAYED,
                    IDM_CHKUPD, "Checking...");
    else
        ModifyMenuA(g_hMenuHelp, IDM_CHKUPD, MF_BYCOMMAND | MF_STRING,
                    IDM_CHKUPD, "Check for Updates");
    if (!strcmp(g_updState, "available") || !strcmp(g_updState, "noasset")) {
        wsprintfA(lab, "Update available -- %s", g_updLatest);
        AppendMenuA(g_hMenuHelp, MF_SEPARATOR, 0, NULL);
        AppendMenuA(g_hMenuHelp, MF_STRING, IDM_UPDAVAIL, lab);
    }
}

/* The user-initiated check gets the one dialog it deserves: a silent
 * "nothing happened" is indistinguishable from a broken menu. */
static void upd_result_box(void)
{
    CHAR msg[256];
    if (!strcmp(g_updState, "fail"))
        wsprintfA(msg, "The update check failed.\n\n%s", g_updErr);
    else if (!strcmp(g_updState, "uptodate"))
        lstrcpynA(msg, "TS98 is up to date.", sizeof(msg));
    else if (!strcmp(g_updState, "downloaded"))
        wsprintfA(msg, "TS98 %s is downloaded.\n\nUse the tray menu to install it.",
                  g_updLatest);
    else
        wsprintfA(msg, "TS98 %s is available.\n\nIt is listed under Help.",
                  g_updLatest);
    MessageBoxA(g_hMain, msg, "TS98", MB_OK | MB_ICONINFORMATION);
}

/* Launch TS98UPD hidden: a console child of a GUI process takes SW_HIDE +
 * its own console (the g98#82 pattern), with no inherited handles. */
static void upd_spawn(const CHAR *args)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    CHAR cmd[256];
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    wsprintfA(cmd, "\"%s\" %s", UPD_EXE, args);
    if (CreateProcessA(UPD_EXE, cmd, NULL, NULL, FALSE, CREATE_NEW_CONSOLE,
                       NULL, INSTALL_DIR, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);   /* fire-and-forget; the status file speaks */
        blog("upd: spawned");
    } else {
        blog("upd: spawn FAILED err=%lu", (unsigned long)GetLastError());
    }
}

/* One tick of the updater loop, off the 5 s status poller: refresh the
 * state, spawn the periodic check, and run the auto-download toggle. */
static void upd_tick(void)
{
    CHAR prev[16], args[256];
    lstrcpynA(prev, g_updState, sizeof(prev));
    upd_read();
    /* The busy guard stops double-spawns; a child that dies without writing
     * still must not lock the updater out forever. */
    if (g_updBusy && (strcmp(prev, g_updState) != 0 ||
                      (DWORD)(GetTickCount() - g_updBusyAt) > 45u * 60u * 1000u))
        g_updBusy = 0;
    /* A manual check is done when checkedat moves (success) or the state
     * goes to fail -- a failed check never refreshes checkedat. */
    if (g_updManual && (strcmp(g_updChecked, g_updChkBefore) != 0 ||
                        !strcmp(g_updState, "fail"))) {
        g_updManual = 0;
        upd_result_box();
    }
    if (strcmp(prev, g_updState) != 0)
        menu_help_sync();
    if (upd_opt_get("UpdateCheck", 1) && !g_updBusy &&
        (g_updLastChk == 0 ||
         (DWORD)(GetTickCount() - g_updLastChk) >= UPD_CHK_MS)) {
        g_updLastChk = GetTickCount();
        g_updBusy = 1;
        g_updBusyAt = g_updLastChk;
        wsprintfA(args, "-mode check -current " TS98_VERSION " -out \"%s\"", UPD_LOG);
        upd_spawn(args);
        return;
    }
    if (upd_opt_get("UpdateAuto", 0) && !g_updBusy &&
        !strcmp(g_updState, "available")) {
        g_updBusy = 1;
        g_updBusyAt = GetTickCount();
        wsprintfA(args, "-mode fetch -out \"%s\"", UPD_LOG);
        upd_spawn(args);
    }
}

/* My Documents on 98 is C:\My Documents for the common single-user install
 * (KB Q195110), but the shell folder API is the reliable way to ask. The
 * result gets "\\Taildrop" appended; 1 on success. */
static int mydocs_taildrop_path(char *out, int outsz)
{
    LPITEMIDLIST pidl = NULL;
    CHAR path[260];
    /* the WINVER 0x410 headers declare this one without an A suffix */
    if (SHGetSpecialFolderLocation(NULL, CSIDL_PERSONAL, &pidl) != 0 || !pidl)
        return 0;
    if (!SHGetPathFromIDListA(pidl, path))
        return 0;
    if ((int)strlen(path) + 9 >= outsz)
        return 0;
    snprintf(out, outsz, "%s\\Taildrop", path);
    return 1;
}

/* My Documents itself, for the Send File dialog's initial folder (g98#118
 * follow-up): without it the dialog opens in the process's working directory,
 * which is the install dir when autostart or a bare Run launch starts the
 * app. 1 on success. */
static int mydocs_path(CHAR *out, int outsz)
{
    LPITEMIDLIST pidl = NULL;
    CHAR path[260];
    if (SHGetSpecialFolderLocation(NULL, CSIDL_PERSONAL, &pidl) != 0 || !pidl)
        return 0;
    if (!SHGetPathFromIDListA(pidl, path))
        return 0;
    if ((int)strlen(path) + 1 > outsz)
        return 0;
    strcpy(out, path);
    return 1;
}

/* Folder picker (shell32). The returned PIDL is shell-allocated and 98 has
 * no CoTaskMemFree in reach; one leak per Browse click is the accepted cost. */
static int browse_folder(HWND owner, const CHAR *initial, char *out, int outsz)
{
    BROWSEINFOA bi;
    LPITEMIDLIST pidl;
    CHAR path[260];
    memset(&bi, 0, sizeof(bi));
    bi.hwndOwner = owner;
    bi.ulFlags = BIF_RETURNONLYFSDIRS;
    if (initial && initial[0]) {
        strncpy(path, initial, sizeof(path) - 1);
        path[sizeof(path) - 1] = 0;
        bi.lParam = (LPARAM)path;
    }
    pidl = SHBrowseForFolderA(&bi);
    if (!pidl) return 0;
    if (!SHGetPathFromIDListA(pidl, path)) return 0;
    snprintf(out, outsz, "%s", path);
    return 1;
}

/* Launch the node with no window on the given state directory. Caller must
 * have checked the node is not already running or coming up (g_pending). */
static void spawn_node_in(const CHAR *statedir)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    CHAR args[192];
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    /* No show-window/console flags on purpose: the daemon has been a
     * GUI-subsystem binary since g98#64, so CreateProcess allocates it no
     * console at all — the old CREATE_NO_WINDOW/SW_HIDE dance hid a console
     * that no longer exists (audit g98#93). */
    memset(&pi, 0, sizeof(pi));
    /* Both the program and --statedir are quoted: the install path contains
     * a space, and the go98 runtime parses quoted command lines (the spawn
     * package does the same for the Go side). */
    wsprintfA(args,
              "\"%s\" --statedir=\"%s\" --tun=ts98 -verbose=2",
              NODE_EXE, statedir);
    if (CreateProcessA(NODE_EXE, args, NULL, NULL, FALSE,
                       0, NULL, INSTALL_DIR, &si, &pi)) {
        if (g_hNode) CloseHandle(g_hNode);   /* prior handle, if any */
        g_hNode = pi.hProcess;
        CloseHandle(pi.hThread);
        blog("spawned node dir=%s pid-handle=%p", statedir,
             (unsigned long)(uintptr_t)g_hNode);
    } else {
        blog("spawn FAILED err=%lu", (unsigned long)GetLastError());
        g_pending = 0;   /* failed spawn must not lock out the Connect item */
    }
}

/* account system mechanics (g98#91b) */

/* The directory a launch should use: ACTIVE's content ("01"...) or the
 * default. Returns a static buffer. */
static CHAR g_activeBuf[96];
static const CHAR *active_dir(void)
{
    HANDLE h;
    DWORD n = 0;
    CHAR tok[32];
    g_activeBuf[0] = 0;
    h = CreateFileA(ACTIVE_F, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        lstrcpynA(g_activeBuf, DEF_STATEDIR, sizeof(g_activeBuf));
        return g_activeBuf;
    }
    ReadFile(h, tok, sizeof(tok) - 1, &n, NULL);
    CloseHandle(h);
    if (n >= sizeof(tok)) n = sizeof(tok) - 1;
    tok[n] = 0;
    while (n > 0 && (tok[n-1] == '\r' || tok[n-1] == '\n' || tok[n-1] == ' '))
        tok[--n] = 0;
    if (!tok[0] || !strcmp(tok, "DEFAULT"))
        lstrcpynA(g_activeBuf, DEF_STATEDIR, sizeof(g_activeBuf));
    else
        wsprintfA(g_activeBuf, ACCT_ROOT "\\%s", tok);
    return g_activeBuf;
}

static void spawn_node(void) { spawn_node_in(active_dir()); }

/* Connect/Disconnect toggle. ORDERING CONSTRAINT ("toggle trap"):
 * Disconnect persists WantRunning=false and a paused daemon still answers
 * /status, so the daemon-up branch must precede the pending-spawn branch or
 * every click terminates the node instead of unpausing it. */
static void toggle_connect(void)
{
    /* g98#122: connecting on a machine that has not authed shows the setup
     * wizard instead of silently POSTing /up at a daemon with no profile --
     * nothing visible happened before. A missing state
     * file or the daemon's own NeedsLogin verdict both mean "not set up";
     * an explicit Connect click overrides a mid-run dismissal. */
    if (setup_needed() || !strcmp(g_backend, "NeedsLogin")) {
        blog("connect: not authed - showing setup instead of toggling");
        g_suClassified = 0;
        g_suDismissed  = 0;
        show_setup();
        return;
    }
    if (g_state == 1) {
        post_down();       /* node offline, daemon stays up; the poll
                            * flips the icon within 5 s */
    } else if (g_daemon) {
        /* ANY responding daemon means the process is up: unpause it
         * (WantRunning=true) instead of killing it */
        post_up();
    } else if (g_pending && g_hNode) {
        /* spawned but nothing listening yet: still coming up - stop
         * it rather than double-spawn */
        TerminateProcess(g_hNode, 0);
        g_pending = 0;
        blog("pending: node terminated");
    } else if (!g_pending) {
        g_pending = 1;
        spawn_node();
    }
}

/* Record which token ("DEFAULT" or "NN") a launch should use. */
static void write_active(const CHAR *token)
{
    CHAR body[24];
    HANDLE h;
    DWORD w = 0;
    int l;
    CreateDirectoryA(ACCT_ROOT, NULL);
    l = (int)strlen(token) + 2;
    if (l > (int)sizeof(body) - 2) l = (int)sizeof(body) - 2;
    memcpy(body, token, (size_t)l - 2);
    body[l - 2] = '\r';
    body[l - 1] = '\n';
    h = CreateFileA(ACTIVE_F, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, body, (DWORD)l, &w, NULL);
        CloseHandle(h);
    } else {
        blog("accounts: ACTIVE write failed err=%lu", (unsigned long)GetLastError());
    }
}

/* Ask the daemon to exit, then wait for port 41112 to stop answering (the
 * process exits ~0.5 s after the ack). Up to ~12 s; returns 1 when the port
 * is free, 0 if the daemon would not go away. Blocking — only ever called
 * from a user-initiated button. */
static int stop_daemon(void)
{
    int i;
    post_shutdown();   /* best effort: it may already be dead */
    for (i = 0; i < 40; i++) {
        SOCKET s;
        struct sockaddr_in sa;
        int ok = 0;
        Sleep(300);
        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) return 1;   /* no sockets left: assume gone */
        sa.sin_family = AF_INET;
        sa.sin_port = htons(API_PORT);
        sa.sin_addr.s_addr = inet_addr(API_ADDR);
        if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) ok = 1;
        closesocket(s);
        if (ok) return 1;
    }
    return 0;
}

/* Stop the daemon, point ACTIVE at token, and respawn on token's directory. */
static void restart_node(const CHAR *token)
{
    CHAR dir[96];
    if (token && strcmp(token, "DEFAULT"))
        wsprintfA(dir, ACCT_ROOT "\\%s", token);
    else
        lstrcpynA(dir, DEF_STATEDIR, sizeof(dir));
    write_active(token && token[0] ? token : "DEFAULT");
    if (!stop_daemon()) {
        blog("accounts: daemon would not stop -- switch aborted");
        return;
    }
    g_pending = 1;
    spawn_node_in(dir);
    blog("accounts: node now on %s", dir);
}

/* The next free numbered token: highest existing directory number + 1. */
static void next_acct_token(CHAR *out, int cap)
{
    WIN32_FIND_DATAA fd;
    HANDLE h;
    CHAR pat[96];
    int max = 0, v, i;
    CreateDirectoryA(ACCT_ROOT, NULL);
    wsprintfA(pat, ACCT_ROOT "\\*");
    h = FindFirstFileA(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            v = 0;
            for (i = 0; fd.cFileName[i] >= '0' && fd.cFileName[i] <= '9'; i++)
                v = v * 10 + (fd.cFileName[i] - '0');
            if (v > max) max = v;
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    wsprintfA(out, "%02d", max + 1);
}

/* Hover tooltip: node identity, tailnet, connection status, exit state. */
static void build_tip(char *out, int size)
{
    if (g_state == 1 && g_tailnet[0]) {
        if (g_exit)   snprintf(out, size, "ts98 - %s (connected, exit node)", g_tailnet);
        else          snprintf(out, size, "ts98 - %s (connected)", g_tailnet);
    } else
        lstrcpynA(out, "ts98 - disconnected", size);
}

/* Icon selection (g98#80): three tray states. g_iconCode records what the
 * shell currently holds, so the 5 s poll re-registers when ONLY the exit
 * state changes (set_state alone would skip that). */
static int g_iconCode = -1;   /* code last registered with the shell */

/* States a waiting update earns the badge for; the badge yields only to
 * the exit-node art, which is a deliberately chosen network state. */
static int upd_offerable(void)
{
    return !strcmp(g_updState, "available") ||
           !strcmp(g_updState, "noasset") ||
           !strcmp(g_updState, "downloading") ||
           !strcmp(g_updState, "downloaded") ||
           !strcmp(g_updState, "setupdownloading");
}

static int icon_code(void)
{
    int base;
    if (g_state != 1) base = 0;
    else base = g_exit ? 2 : 1;
    if (g_icon_upd && base != 2 && upd_offerable())
        return 3;
    return base;
}

static void fill_nid(HWND hwnd, NOTIFYICONDATA_V1 *nid)
{
    memset(nid, 0, sizeof(*nid));
    nid->cbSize = sizeof(*nid);
    nid->hWnd = hwnd;
    nid->uID = 1;
    nid->uFlags = TNIF_MESSAGE | TNIF_ICON | TNIF_TIP;
    nid->uCallbackMessage = WM_TRAYCB;
    nid->hIcon = (g_state == 1 && g_exit && g_icon_exit) ? g_icon_exit
               : (g_icon_upd && upd_offerable()) ? g_icon_upd
               : (g_state == 1 ? g_icon_live : g_icon_off);
    build_tip(nid->szTip, sizeof(nid->szTip));
}

/* Re-register the tray icon when the desired icon changed (connection or
 * exit state). MEASURED: NIM_MODIFY drops the tooltip on the 4.x shell, so
 * re-register wholesale; re-registering with the pointer on the icon stops
 * tooltips until the next state change (shell-side, self-recovers). */
static void maybe_reicon(HWND hwnd)
{
    int code = icon_code();
    NOTIFYICONDATA_V1 nid;
    if (code == g_iconCode) return;
    blog("tray icon %d -> %d", g_iconCode, code);
    g_iconCode = code;
    fill_nid(hwnd, &nid);
    /* Wholesale re-register, NOT NIM_MODIFY: NIM_MODIFY+NIF_TIP succeeds and
     * swaps the icon but kills the tooltip association (measured on the Win98 guest
     *, g98#94; Q149276/Q162613 present the wrong path). DELETE+ADD
     * is the only route that keeps the tooltip alive on 98. */
    Shell_NotifyIconA(2 /* NIM_DELETE */, &nid);
    Shell_NotifyIconA(0 /* NIM_ADD */, &nid);
}

static void tray_remove(HWND hwnd)
{
    NOTIFYICONDATA_V1 nid;
    fill_nid(hwnd, &nid);
    Shell_NotifyIconA(2 /* NIM_DELETE */, &nid);
}

static void down_view_sync(void);   /* defined with the down-view block */

static void set_state(HWND hwnd, int state)
{
    if (state == g_state) return;
    blog("state %d -> %d", g_state, state);
    g_state = state;
    if (state == 1) g_pending = 0;   /* it is up; Connect/Disconnect resume normal duty */
    if (g_hMain && IsWindow(g_hMain) && IsWindowVisible(g_hMain))
        InvalidateRect(g_hMain, NULL, TRUE);   /* keep the status line honest */
    maybe_reicon(hwnd);
    down_view_sync();
}

/* Node list (g98#71): /nodes is a flat tab-separated line protocol (see
 * trayapi9x.go), parsed by string walking -- no JSON in C on purpose.
 * ORDERING: grouped by user, sorted deterministically so
 * a refresh never reorders; selection tracked by name; status-only changes
 * update labels in place so scroll and selection never move. */

typedef struct {
    int  is_self;
    char name[64];
    char ip[46];
    char osname[16];
    char lastSeen[32];
    char user[48];
    char stableID[64];   /* the file-put target id; "-" = daemon has no column (g98#118) */
    int  online;
    int  exit_opt;
    int  exit_sel;
} node_ent;

#define MAX_NODES   64
#define MAX_ROWS    (MAX_NODES + 8)   /* nodes plus user-group headers */
#define NODES_TIMER 1
#define NODES_MS    5000

static node_ent g_nodes[MAX_NODES];
static int      g_nNodes = 0;
static char     g_nodesBuf[16384];
static HWND     g_hList   = NULL;
static HWND     g_hDetail = NULL;
/* Sidebar search: text -> flat filtered matches, empty ->
 * grouped list restored; 8x8 magnifier on the left, faded "Search..." hint
 * painted by the subclass (no EM_SETCUEBANNER on 9x).
 *
 * The indent is EM_SETRECTNP -- processed ONLY by MULTILINE edits (Platform
 * SDK), so the field carries ES_MULTILINE with Enter swallowed in the
 * subclass. Dead ends measured on the Win98 guest: a single-line edit silently
 * ignores the format-rect messages, and an SS_ICON overlay sibling gets
 * painted over by the edit's character blit on the first keystroke. */
#define SEARCH_ICON_W 18   /* left strip the magnifier owns */
static HWND     g_hSearch = NULL;
static CHAR     g_searchQ[64];
static WNDPROC  g_searchOrig = NULL;
static HICON    g_icon_search = NULL;
static HICON    g_icon_self = NULL;   /* the self node's monitor glyph */
#define SEARCH_H 22
/* g98#87: the detail pane is owner-drawn; g_detIdx is the node it shows and
 * g_fontHead the larger bold header font (created beside g_fontBold). */
static int      g_detIdx = -1;
static HFONT    g_fontHead = NULL;

/* Owner-draw (g98#73): a stock listbox cannot paint a bold user header, a
 * status dot, or a two-row node, so rows are drawn by us. g_lineH is one
 * text line of the list font; row height = two lines. */
static HFONT g_fontBold = NULL;
static int   g_lineH    = 0;

/* Disconnected view
 * While the node is offline the main window stops pretending: the two panes
 * hide and a centered "Not Connected" panel takes their place, with a Connect
 * button running the same toggle the tray menu runs. macOS-app shaped (human
 * screenshot), Win9x-dressed: system face, system font, one button. */
static HWND     g_hDown     = NULL;
static HWND     g_hConnBtn  = NULL;
static HMENU    g_hMenuOpts = NULL;   /* the Options popup, for the label */

static LRESULT CALLBACK down_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC      dc;
        RECT     rc;
        SIZE     sz;
        const CHAR *t;
        HGDIOBJ ob;
        dc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
        /* "Not Connected" in the header face, tailnet name under it */
        ob = SelectObject(dc, g_fontHead ? g_fontHead
                                         : GetStockObject(DEFAULT_GUI_FONT));
        t = "Not Connected";
        GetTextExtentPoint32(dc, t, (int)lstrlenA(t), &sz);
        TextOutA(dc, (rc.right - sz.cx) / 2, rc.bottom / 2 - 52, t, (int)lstrlenA(t));
        if (g_tailnet[0]) {
            SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
            GetTextExtentPoint32(dc, g_tailnet, (int)lstrlenA(g_tailnet), &sz);
            TextOutA(dc, (rc.right - sz.cx) / 2, rc.bottom / 2 - 26,
                     g_tailnet, (int)lstrlenA(g_tailnet));
        }
        SelectObject(dc, ob);
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* The down view's layout: panel fills the client area, button centered
 * under the text block. Shared by WM_SIZE and the sync. */
static void down_layout(int w, int h)
{
    if (w <= 0 || h <= 0) return;
    if (g_hDown)    MoveWindow(g_hDown, 0, 0, w, h, TRUE);
    if (g_hConnBtn) MoveWindow(g_hConnBtn, w / 2 - 50, h / 2 + 6, 100, 26, TRUE);
}

/* Create the pane and button on first need (the main window must exist).
 * The button is a SIBLING of the pane, child of the main window, so its
 * WM_COMMAND reaches main_wndproc directly. */
static void down_ensure(void)
{
    WNDCLASSA wc;
    HINSTANCE hm = GetModuleHandleA(NULL);
    if (g_hDown && IsWindow(g_hDown)) return;
    if (!g_hMain || !IsWindow(g_hMain)) return;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = down_wndproc;
    wc.hInstance     = hm;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = GetSysColorBrush(COLOR_BTNFACE);
    wc.lpszClassName = "Ts98Down";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */
    /* WS_CLIPSIBLINGS is load-bearing (measured): without it the
     * pane's background erase runs OVER the Connect button's pixels -- a
     * sibling that paints later covers an earlier sibling -- leaving an
     * invisible-but-clickable button. With it, the pane's paint clips at the
     * button's rect. */
    g_hDown = CreateWindowExA(0, "Ts98Down", NULL,
                              WS_CHILD | WS_CLIPSIBLINGS,
                              0, 0, 0, 0, g_hMain, NULL, hm, NULL);
    g_hConnBtn = CreateWindowExA(0, "BUTTON", "Connect", WS_CHILD,
                                 0, 0, 0, 0, g_hMain, (HMENU)IDA_CONNECT, hm, NULL);
    if (g_hConnBtn)
        SendMessageA(g_hConnBtn, WM_SETFONT,
                     (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
}

/* Show or hide the down view to match g_state, and keep the Options menu's
 * top item reading Connect/Disconnect. Runs on every state change and once
 * when the main window opens (the first state may not CHANGE). */
static void down_view_sync(void)
{
    int show;
    RECT rc;
    if (!g_hMain || !IsWindow(g_hMain)) return;
    down_ensure();
    if (!g_hDown || !g_hConnBtn) return;
    show = (g_state != 1);
    ShowWindow(g_hList,    show ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hDetail,  show ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hSearch,  show ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hConnBtn, show ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hDown,    show ? SW_SHOWNORMAL : SW_HIDE);
    /* the pane is shown LAST above; put the button back on top of it so the
     * click target is the hit-test winner */
    if (show && g_hConnBtn) {
        SetWindowPos(g_hConnBtn, HWND_TOP, 0, 0, 0, 0,
                     SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        InvalidateRect(g_hConnBtn, NULL, TRUE);   /* paint over any pane erase */
    }
    /* g98#127: unauthed machines get "Sign in" -- the click opens the wizard.
     * !g_daemon counts too: a dead daemon leaves g_backend empty and a leftover
     * state file makes setup_needed() lie (measured on the Win2K guest). */
    {
        int unauth = setup_needed() || !strcmp(g_backend, "NeedsLogin") || !g_daemon;
        if (g_hConnBtn)
            SetWindowTextA(g_hConnBtn, unauth ? "Sign in" : "Connect");
        if (g_hMenuOpts)
            ModifyMenuA(g_hMenuOpts, IDM_OPT_TOGGLE, MF_BYCOMMAND | MF_STRING,
                        IDM_OPT_TOGGLE,
                        g_state == 1 ? "Disconnect"
                                     : (unauth ? "Sign in" : "Connect"));
    }
    GetClientRect(g_hMain, &rc);
    down_layout(rc.right, rc.bottom);
}

/* List-row mapping: a row is either a user-group header (g_rowEnt = -1) or a
 * node (index into g_nodes). */
static CHAR g_rowLab[MAX_ROWS][160];
static int  g_rowEnt[MAX_ROWS];
static int  g_nRows = 0;

/* scratch: the next row set is computed fully before it touches the list */
static node_ent g_tmpNodes[MAX_NODES];
static int      g_tmpN = 0;
static CHAR     g_tmpLab[MAX_ROWS][160];
static int      g_tmpEnt[MAX_ROWS];
static int      g_tmpRows = 0;

static int ci_cmp(const CHAR *a, const CHAR *b)
{
    unsigned char ca, cb;
    for (;;) {
        ca = (unsigned char)*a; if (ca >= 'a' && ca <= 'z') ca -= 32;
        cb = (unsigned char)*b; if (cb >= 'a' && cb <= 'z') cb -= 32;
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == 0)  return 0;
        a++; b++;
    }
}

/* case-insensitive substring test for the search box: 1 if needle occurs
 * anywhere in hay (empty needle matches everything) */
static int ci_find(const CHAR *hay, const CHAR *needle)
{
    size_t i, k, nl = strlen(needle);
    if (!nl) return 1;
    for (i = 0; hay[i]; i++) {
        for (k = 0; k < nl; k++) {
            CHAR a = hay[i + k], b = needle[k];
            if (a >= 'a' && a <= 'z') a -= 32;
            if (b >= 'a' && b <= 'z') b -= 32;
            if (a != b) break;
        }
        if (k == nl) return 1;
    }
    return 0;
}

/* Pinning (g98#104)
 * Pinned nodes ride to the top of the sidebar. A pin is the node's NAME
 * (the same identity key selection restore uses), stored one per line in
 * INSTALL_DIR\TS98PIN.DAT so pins survive restarts. */
#define MAX_PINNED 16
#define PIN_PATH   INSTALL_DIR "\\TS98PIN.DAT"
static CHAR g_pinNames[MAX_PINNED][64];
static int  g_nPin = 0;

static int pin_find(const CHAR *name)
{
    int i;
    for (i = 0; i < g_nPin; i++)
        if (strcmp(g_pinNames[i], name) == 0) return i;
    return -1;
}

static void pin_load(void)
{
    CHAR buf[4096];
    HANDLE h;
    DWORD got = 0;
    CHAR *p, *nl;
    g_nPin = 0;
    h = CreateFileA(PIN_PATH, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    if (!ReadFile(h, buf, (DWORD)sizeof(buf) - 1, &got, NULL)) got = 0;
    CloseHandle(h);
    buf[got] = 0;
    p = buf;
    while (*p && g_nPin < MAX_PINNED) {
        nl = strchr(p, '\n');
        /* Terminate the line and strip a trailing CR, then step P past the
         * NUL -- the old code stepped nl back onto the CR and resumed AT the
         * NUL, so only the first line of the file ever loaded and every pin
         * past the first was forgotten at the next start. */
        if (nl) {
            *nl = 0;
            if (nl > p && nl[-1] == '\r') nl[-1] = 0;
        }
        if (*p) lstrcpynA(g_pinNames[g_nPin++], p, 64);
        if (!nl) break;
        p = nl + 1;
    }
    blog("pins loaded: %d", g_nPin);
}

static void pin_save(void)
{
    CHAR buf[MAX_PINNED * 66];
    HANDLE h;
    DWORD wrote = 0;
    CHAR *p = buf;
    int i;
    for (i = 0; i < g_nPin; i++) {
        int n = (int)lstrlenA(g_pinNames[i]);
        CopyMemory(p, g_pinNames[i], (SIZE_T)n); p += n;
        *p++ = '\r'; *p++ = '\n';
    }
    *p = 0;
    h = CreateFileA(PIN_PATH, GENERIC_WRITE, 0, NULL,
                    CREATE_ALWAYS, 0, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, buf, (DWORD)(p - buf), &wrote, NULL);
        CloseHandle(h);
    }
}

static int pin_toggle(const CHAR *name)
{
    int i = pin_find(name);
    if (i >= 0) {
        for (; i < g_nPin - 1; i++)
            lstrcpynA(g_pinNames[i], g_pinNames[i + 1], 64);
        g_nPin--;
        blog("pin removed: %s", name);
    } else if (g_nPin < MAX_PINNED) {
        lstrcpynA(g_pinNames[g_nPin++], name, 64);
        blog("pin added: %s", name);
    } else {
        return 0;   /* full: the pin is declined */
    }
    pin_save();
    return 1;
}

static HWND g_hPinBtn = NULL, g_hPinTT = NULL;
static HICON g_icon_pin = NULL;   /* NULL -> "Pin" text fallback */

/* the pin button's face (g98#104): sunken while the shown node is pinned */
static void pin_draw(LPDRAWITEMSTRUCT di)
{
    RECT rc = di->rcItem;
    int pinned = (g_detIdx >= 0 && g_detIdx < g_nNodes) &&
                 pin_find(g_nodes[g_detIdx].name) >= 0;
    int ix = rc.left + (rc.right - rc.left - 16) / 2;
    int iy = rc.top  + (rc.bottom - rc.top  - 16) / 2;
    FillRect(di->hDC, &rc, (HBRUSH)(COLOR_BTNFACE + 1));
    DrawEdge(di->hDC, &rc, pinned ? EDGE_SUNKEN : EDGE_RAISED, BF_RECT);
    if (g_icon_pin) {
        DrawIconEx(di->hDC, ix, iy, g_icon_pin, 16, 16, 0, NULL, DI_NORMAL);
    } else {
        SetBkMode(di->hDC, TRANSPARENT);
        TextOutA(di->hDC, rc.left + 5, rc.top + 5, "Pin", 3);
    }
}

/* the tooltip text follows the selected node's pin state; the button
 * repaints its sunken/raised face (g98#104) */
static void pin_button_sync(void)
{
    if (g_hPinTT && g_hPinBtn) {
        TOOLINFOA ti;
        int pinned = (g_detIdx >= 0 && g_detIdx < g_nNodes) &&
                     pin_find(g_nodes[g_detIdx].name) >= 0;
        memset(&ti, 0, sizeof(ti));
        ti.cbSize   = sizeof(ti);
        ti.uFlags   = TTF_IDISHWND;
        ti.hwnd     = g_hPinBtn;
        ti.uId      = (UINT_PTR)g_hPinBtn;
        ti.lpszText = pinned ? (CHAR *)"Unpin node" : (CHAR *)"Pin node";
        SendMessageA(g_hPinTT, TTM_UPDATETIPTEXT, 0, (LPARAM)&ti);
    }
    if (g_hPinBtn) InvalidateRect(g_hPinBtn, NULL, TRUE);
}

/* ---- Exit-node toggle button (g98#106): the human-drawn
 * blue arrow, left of the pin button on the status line, owner-drawn and
 * sunken while the shown node IS the selected exit. Visible only for nodes
 * that offer exit service — the button means nothing otherwise. The toggle
 * is the right-click menu's: /exitnode?ip=... or /exitnode. */
static HWND g_hExitBtn = NULL, g_hExitTT = NULL;
static HICON g_icon_exitb = NULL;   /* NULL -> no icon, face only */

/* Optimistic exit-node toggle: displays switch on the
 * click and read exit_sel_eff() until the daemon's exitSel reconciliation
 * (minutes) matches the wish; a 10-minute cap guarantees daemon truth wins
 * even if the POST never lands. */
static CHAR  g_exitWantIp[46];
static int   g_exitWantSel;
static DWORD g_exitWantAt;
static int   g_exitWantHits;   /* consecutive polls agreeing with the wish */

static void exit_want_set(const CHAR *ip, int sel)
{
    lstrcpynA(g_exitWantIp, ip, sizeof(g_exitWantIp));
    g_exitWantSel = sel;
    g_exitWantAt  = GetTickCount();
    g_exitWantHits = 0;
}

static int exit_sel_eff(const node_ent *e)
{
    if (g_exitWantIp[0] && strcmp(e->ip, g_exitWantIp) == 0)
        return g_exitWantSel;
    return e->exit_sel;
}

/* the "clear" paths don't know which node holds the selection, so find it:
 * the daemon keeps exactly one exit_sel node, and that is the one to un-mark */
static void exit_want_clear_now(void)
{
    int i;
    for (i = 0; i < g_nNodes; i++)
        if (g_nodes[i].exit_sel) {
            exit_want_set(g_nodes[i].ip, 0);
            return;
        }
}

/* called on every fresh /nodes parse: clear the overlay once the daemon
 * reflects the wish, or once it has plainly failed to within the cap */
static void exit_want_check(const node_ent *nodes, int n)
{
    int i;
    if (!g_exitWantIp[0]) return;
    if (GetTickCount() - g_exitWantAt > 600000u) { g_exitWantIp[0] = 0; return; }
    for (i = 0; i < n; i++)
        if (strcmp(nodes[i].ip, g_exitWantIp) == 0 &&
            (nodes[i].exit_sel != 0) == (g_exitWantSel != 0)) {
            /* TWO consecutive agreeing polls: the daemon's exitSel column
             * was MEASURED flapping true/false every few seconds on
             * the Win98 guest (exitb click logs), and a single match
             * hands the display back mid-flap. */
            if (++g_exitWantHits < 2) return;
            blog("exitb want cleared: converged (wantSel=%d)", g_exitWantSel);
            g_exitWantIp[0] = 0;
            return;
        }
    g_exitWantHits = 0;   /* this poll disagrees: start counting over */
}

static void exit_draw(LPDRAWITEMSTRUCT di)
{
    RECT rc = di->rcItem;
    int on = (g_detIdx >= 0 && g_detIdx < g_nNodes) &&
             exit_sel_eff(&g_nodes[g_detIdx]);
    int ix = rc.left + (rc.right - rc.left - 16) / 2;
    int iy = rc.top  + (rc.bottom - rc.top  - 16) / 2;
    FillRect(di->hDC, &rc, (HBRUSH)(COLOR_BTNFACE + 1));
    DrawEdge(di->hDC, &rc, on ? EDGE_SUNKEN : EDGE_RAISED, BF_RECT);
    if (g_icon_exitb)
        DrawIconEx(di->hDC, ix, iy, g_icon_exitb, 16, 16, 0, NULL, DI_NORMAL);
}

/* tooltip text follows the selected node's exit state; the button repaints
 * its sunken/raised face (same shape as pin_button_sync) */
static void exit_button_sync(void)
{
    if (g_hExitTT && g_hExitBtn) {
        TOOLINFOA ti;
        int on = (g_detIdx >= 0 && g_detIdx < g_nNodes) &&
                 exit_sel_eff(&g_nodes[g_detIdx]);
        memset(&ti, 0, sizeof(ti));
        ti.cbSize   = sizeof(ti);
        ti.uFlags   = TTF_IDISHWND;
        ti.hwnd     = g_hExitBtn;
        ti.uId      = (UINT_PTR)g_hExitBtn;
        ti.lpszText = on ? (CHAR *)"Disconnect exit node"
                         : (CHAR *)"Use exit node";
        SendMessageA(g_hExitTT, TTM_UPDATETIPTEXT, 0, (LPARAM)&ti);
    }
    if (g_hExitBtn) InvalidateRect(g_hExitBtn, NULL, TRUE);
}

/* order: pinned first (as a block), then user, self-first, name */
static int node_less(const node_ent *a, const node_ent *b)
{
    int pa = pin_find(a->name) >= 0, pb = pin_find(b->name) >= 0;
    int c;
    if (pa != pb) return pa;
    c = strcmp(a->user, b->user);
    if (c != 0) return c < 0;
    if (a->is_self != b->is_self) return a->is_self;
    c = ci_cmp(a->name, b->name);
    if (c != 0) return c < 0;
    /* tie-break on IP: two nodes sharing a name (measured: a tailnet with
     * two 'localhost's) otherwise sort equal and swap places whenever the
     * daemon's response order shifts, churning the list every poll */
    return strcmp(a->ip, b->ip) < 0;
}

static int build_rows(const node_ent *src, int n,
                      CHAR labs[MAX_ROWS][160], int ents[MAX_ROWS])
{
    int i, rows = 0;
    CHAR curUser[48];
    curUser[0] = 0;
    /* the pinned block gets its own heading (g98#104):
     * same bold-header row as the user names (g_rowEnt = -1), emitted only
     * when something is pinned. node_less puts the pinned block first, so
     * the first entry's pin state is the block's presence. While the search
     * box holds text the list goes flat: no headers, only
     * name/user matches. */
    if (!g_searchQ[0] && n > 0 && pin_find(src[0].name) >= 0) {
        lstrcpynA(labs[rows], "Pinned nodes", 160);
        ents[rows] = -1;
        rows++;
    }
    for (i = 0; i < n; i++) {
        const node_ent *e = &src[i];
        if (rows >= MAX_ROWS - 1) break;
        if (g_searchQ[0] && !ci_find(e->name, g_searchQ) &&
                           !ci_find(e->user, g_searchQ))
            continue;
        /* user-group headers track the NON-pinned tail only: the pinned
         * block belongs to the "Pinned nodes" heading, not to its user */
        if (!g_searchQ[0] && pin_find(e->name) < 0 &&
            strcmp(e->user, curUser) != 0) {
            lstrcpynA(curUser, e->user, sizeof(curUser));
            wsprintfA(labs[rows], "-- %s --", curUser);
            ents[rows] = -1;
            rows++;
        }
        if (e->is_self)
            wsprintfA(labs[rows], "  %s (%s) [%s]",
                      e->name, e->ip, e->online ? "up" : "down");
        else
            wsprintfA(labs[rows], "  %s (%s) [%s]%s",
                      e->name, e->ip, e->online ? "up" : "down",
                      e->exit_opt ? "  exit" : "");
        ents[rows] = i;
        rows++;
    }
    return rows;
}

static int fetch_nodes(void)
{
    SOCKET s;
    struct sockaddr_in sa;
    int total, timedout = 0;

    g_nodesBuf[0] = 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(s);
        return -1;
    }
    {
        const char *req = "GET /nodes HTTP/1.0\r\n\r\n";
        if (send(s, req, (int)strlen(req), 0) <= 0) { closesocket(s); return -1; }
    }
    total = sock_read(s, g_nodesBuf, (int)sizeof(g_nodesBuf), 2000, &timedout);
    closesocket(s);
    g_nodesBuf[total] = 0;
    /* a timed-out read may be missing its last lines — keep the old list
     * rather than parse a truncated protocol */
    if (timedout) return -1;
    return total;
}

/* ---- Detail pane (g98#87): the selected node, drawn after the macOS app's
 * device pane, in 98's visual language: name header,
 * status line with the same green/gray dot as the list, and two captioned
 * sections (addresses stacked caption-over-value, details label-left /
 * value-right with etched row separators). All drawing, no child controls. */

static void det_dot(HDC dc, int cx, int cy, int r, int live)
{
    HBRUSH b = CreateSolidBrush(live ? RGB(0, 150, 0) : RGB(140, 140, 140));
    HPEN p = CreatePen(PS_SOLID, 1, live ? RGB(0, 90, 0) : RGB(90, 90, 90));
    HBRUSH ob = SelectObject(dc, b);
    HPEN op = SelectObject(dc, p);
    Ellipse(dc, cx - r, cy - r, cx + r, cy + r);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(b);
    DeleteObject(p);
}

/* Draw the 8x8 connection-status dot (g98#103) with top-left
 * at (x, y): the resource icon when it loaded, the hand-drawn circle
 * otherwise. The AND-masked ICOs are transparent at the corners and follow
 * whatever background they land on. */
static void dot_icon(HDC dc, int x, int y, int live)
{
    HICON h = live ? g_dot_live : g_dot_off;
    if (h) {
        DrawIconEx(dc, x, y, h, 8, 8, 0, NULL, DI_NORMAL);
        return;
    }
    if (live) det_dot(dc, x + 4, y + 4, 4, 1);
    else      det_dot(dc, x + 4, y + 4, 4, 0);
}

/* The period group box:
 * an etched rectangle with the label sitting ON the top border. Painted by
 * hand because the detail pane is fully owner-drawn; the border hole is
 * punched with the face colour under the label. Caller: transparent bk-mode
 * and the text colour already set. */
static void det_group(HDC dc, int x, int y, int w, int h, const CHAR *label)
{
    RECT rc = { x, y, x + w, y + h };
    RECT hole;
    SIZE ts;
    DrawEdge(dc, &rc, EDGE_ETCHED, BF_RECT | BF_ADJUST);
    GetTextExtentPoint32(dc, label, lstrlenA(label), &ts);
    hole.left   = x + 7;
    hole.top    = y - ts.cy / 2 - 1;
    hole.right  = x + 7 + ts.cx + 4;
    hole.bottom = y + ts.cy / 2 + 1;
    FillRect(dc, &hole, (HBRUSH)(COLOR_BTNFACE + 1));
    TextOutA(dc, x + 9, y - ts.cy / 2, label, lstrlenA(label));
}

/* Ping (g98#87): the daemon measures it -- raw ICMP from the guest cannot
 * work because gvisor netstack does not process echo for raw sockets
 * (measured: 0 of 4 even to our own IP). The button asks the
 * daemon's /ping endpoint on its own thread (up to ~10 s); the result comes
 * back as WM_PING_DONE with a heap string in wParam. */
#define WM_PING_DONE (WM_APP + 2)
static CHAR  g_pingResult[80] = "";
static int   g_pingActive = 0;
static int   g_pingIdx = -1;   /* the node the in-flight ping belongs to */
static CHAR  g_pingIP[64];
static HWND  g_hPing = NULL;

static void json_unescape_str(const char **pp, char *out, size_t outsz); /* defined with the settings JSON parsing below */

static void ping_set_text(const CHAR *s)
{
    /* The "no peer" line is upstream daemon text ("no peer found with
     * Tailscale IP 100.x.x.x", ipn/ipnlocal/local.go). Rewrite it in our
     * own words here on the display side rather than patching the fork
     *. The prefix incl. its trailing space is 32
     * chars, so the IP starts at s + 32. */
    {
        static const CHAR prefix[] = "no peer found with Tailscale IP ";
        if (sizeof(prefix) - 1 == 32 &&
            !strncmp(s, prefix, sizeof(prefix) - 1)) {
            wsprintfA(g_pingResult, "No peer found at %s", s + 32);
            if (g_hDetail) InvalidateRect(g_hDetail, NULL, TRUE);
            return;
        }
    }
    lstrcpynA(g_pingResult, s, sizeof(g_pingResult));
    if (g_hDetail) InvalidateRect(g_hDetail, NULL, TRUE);
}

/* The worker thread: one HTTP round trip to the daemon's /ping (which runs
 * LocalBackend.Ping(PingPeerAPI)), formatted into a heap string, posted back
 * to the detail pane as WM_PING_DONE. Never touches the UI directly. */
static DWORD WINAPI ping_worker(LPVOID pv)
{
    CHAR path[128], resp[256], out[80];
    const CHAR *q;
    CHAR *heap;
    (void)pv;
    wsprintfA(path, "GET /ping?ip=%s", g_pingIP);
    if (!api_http_t(path, NULL, resp, sizeof(resp), 10000)) {
        blog("ping worker: api call failed");
        heap = (CHAR *)LocalAlloc(LMEM_FIXED, 32);
        if (heap) lstrcpynA(heap, "ping failed (daemon)", 32);
    } else {
        /* err FIRST: when the peerapi probe fails, LocalBackend.Ping still
         * returns a PingResult (Err set, latency 0, NodeName empty) with a
         * nil error — the daemon then encodes {"latencyMs":0,"node":"",
         * "err":"<reason>"}, so checking latency first displayed a bogus
         * "0 ms" instead of the reason (guest-measured). */
        CHAR errtxt[64] = "";
        q = strstr(resp, "\"err\":\"");
        if (q) {
            q += 6;   /* onto the value's opening quote ("err":" is 7 chars;
                       * the value quote is the 7th, index 6) */
            json_unescape_str(&q, errtxt, sizeof(errtxt));
        }
        if (errtxt[0]) {
            lstrcpynA(out, errtxt, sizeof(out));
        } else {
            q = strstr(resp, "\"latencyMs\":");
            if (q) {
                CHAR node[64] = "";
                const CHAR *np = strstr(resp, "\"node\":\"");
                q += 12;
                if (np) {
                    np += 7;   /* onto the value's opening quote — += 8 skipped it
                                * and json_unescape_str bailed with an empty name */
                    json_unescape_str(&np, node, sizeof(node));
                }
                if (node[0]) wsprintfA(out, "%ld ms to %s", strtol(q, NULL, 10), node);
                else         wsprintfA(out, "%ld ms", strtol(q, NULL, 10));
            } else {
                lstrcpynA(out, "no reply", sizeof(out));
            }
        }
        heap = (CHAR *)LocalAlloc(LMEM_FIXED, 80);
        if (heap) lstrcpynA(heap, out, 80);
    }
    if (heap && g_hDetail)
        PostMessageA(g_hDetail, WM_PING_DONE, (WPARAM)heap, 0);
    else if (heap)
        LocalFree(heap);
    return 0;
}

static void start_ping(void)
{
    node_ent *e;
    if (g_pingActive) return;
    if (g_detIdx < 0 || g_detIdx >= g_nNodes) return;
    e = &g_nodes[g_detIdx];
    if (!e->online) { ping_set_text("node is offline"); return; }
    lstrcpynA(g_pingIP, e->ip, sizeof(g_pingIP));
    g_pingActive = 1;
    g_pingIdx = g_detIdx;
    if (g_hPing) EnableWindow(g_hPing, FALSE);
    ping_set_text("pinging...");
    blog("ping: start %s", g_pingIP);
    {
        /* 9x rule (g98#118 follow-up): 98's CreateThread fails with
         * ERROR_INVALID_PARAMETER (87) on a NULL lpThreadId -- MSDN (Win95/98):
         * "This parameter may not be NULL"; probe-measured on the Win98 guest
         *. And the result must be checked: when this call failed
         * the button stayed disabled on "pinging..." forever. */
        DWORD tid;
        if (!CreateThread(NULL, 32768, ping_worker, NULL, 0, &tid)) {
            blog("ping: CreateThread failed err=%lu",
                 (unsigned long)GetLastError());
            g_pingActive = 0;
            g_pingIdx = -1;
            if (g_hPing) EnableWindow(g_hPing, TRUE);
            ping_set_text("ping failed (thread start)");
        }
    }
}

/* Taildrop send (g98#118): PUT /localapi/v0/file-put/<stableID>/<escaped-name>
 * streams the body and answers only when the transfer finished, so this runs
 * on its own thread and posts bytes-sent progress every 2% (without it a big
 * file looks frozen). The target's stableID is the 10th /nodes column;
 * "-" means an older daemon without the column and the button says so. */
#define WM_SEND_DONE  (WM_APP + 4)
#define WM_SEND_PROG  (WM_APP + 5)
static CHAR  g_sendResult[360] = "";
static CHAR  g_sendName[260] = "";    /* base name, what the receiver saves */
static CHAR  g_sendPath[260] = "";    /* full path on disk */
static CHAR  g_sendStableID[64] = "";
static int   g_sendActive = 0;
static int   g_sendIdx = -1;   /* the node the in-flight send belongs to */
static HWND  g_hSend = NULL;
/* the worker's transfer buffer lives HERE, not on its stack: g_sendActive
 * allows exactly one send in flight, so a single static is safe, and it
 * leaves the worker's 32 KB stack room to spare. */
static CHAR  g_sendBlob[16384];

static void send_set_text(const CHAR *s)
{
    lstrcpynA(g_sendResult, s, sizeof(g_sendResult));
    if (g_hDetail) InvalidateRect(g_hDetail, NULL, TRUE);
}

/* Percent-encode everything outside the URL unreserved set, so names with
 * spaces, '#' etc. survive the path (the daemon unescapes into the receiver's
 * file name). Output needs 3x the input. */
static void url_escape(const CHAR *in, CHAR *out, int outsz)
{
    static const CHAR hex[] = "0123456789ABCDEF";
    int o = 0;
    for (; *in && o + 3 < outsz; in++) {
        unsigned char c = (unsigned char)*in;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '-' ||
            c == '_' || c == '~') {
            out[o++] = (CHAR)c;
        } else {
            out[o++] = '%';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    out[o] = 0;
}

static void send_post_fail(const CHAR *msg)
{
    CHAR *heap = (CHAR *)LocalAlloc(LMEM_FIXED, 128);
    blog("send: %s", msg);
    if (heap) lstrcpynA(heap, msg, 128);
    PostMessageA(g_hDetail, WM_SEND_DONE, (WPARAM)heap, 0);
}

static DWORD WINAPI send_worker(LPVOID pv)
{
    SOCKET s;
    struct sockaddr_in sa;
    HANDLE hf;
    CHAR req[1400], esc[820], buf[512];
    CHAR *blob = g_sendBlob;
    DWORD size, done = 0;
    int n, w, off, pct, lastPct = -1;
    fd_set rd;
    struct timeval tv;

    hf = CreateFileA(g_sendPath, GENERIC_READ, FILE_SHARE_READ, NULL,
                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        send_post_fail("Can't open the file");
        return 0;
    }
    size = GetFileSize(hf, NULL);
    if (size == INVALID_FILE_SIZE || size == 0) {
        CloseHandle(hf);
        send_post_fail("File is empty or unreadable");
        return 0;
    }
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        CloseHandle(hf);
        blog("send: worker socket err=%lu", (unsigned long)WSAGetLastError());
        send_post_fail("send failed (daemon)");
        return 0;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(LOCALAPI_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(s); CloseHandle(hf);
        blog("send: worker connect err=%lu", (unsigned long)WSAGetLastError());
        send_post_fail("send failed (daemon)");
        return 0;
    }
    url_escape(g_sendName, esc, (int)sizeof(esc));
    n = wsprintfA(req,
                  "PUT /localapi/v0/file-put/%s/%s HTTP/1.0\r\n"
                  "Content-Length: %lu\r\n\r\n",
                  g_sendStableID, esc, (unsigned long)size);
    if (send(s, req, n, 0) <= 0) {
        closesocket(s); CloseHandle(hf);
        blog("send: worker request err=%lu", (unsigned long)WSAGetLastError());
        send_post_fail("send failed (daemon)");
        return 0;
    }
    /* the body: read in 16 KB chunks, send() until each chunk is fully out —
     * a blocked send is the daemon applying backpressure, which is what we
     * want on these links. If the daemon answers early (bad target) it closes
     * and the next send() errors out instead of hanging. */
    while (done < size) {
        DWORD want = size - done;
        if (want > sizeof(blob)) want = sizeof(blob);
        if (!ReadFile(hf, blob, want, (LPDWORD)&n, NULL) || n == 0) {
            closesocket(s); CloseHandle(hf);
            send_post_fail("send failed (file read)");
            return 0;
        }
        for (off = 0; off < (int)n; off += w) {
            w = send(s, blob + off, n - off, 0);
            if (w <= 0) {
                closesocket(s); CloseHandle(hf);
                send_post_fail("send failed (daemon)");
                return 0;
            }
        }
        done += n;
        pct = (int)(done * 100 / size);
        if (pct != lastPct && (pct % 2 == 0 || pct >= 99)) {
            lastPct = pct;
            PostMessageA(g_hDetail, WM_SEND_PROG, (WPARAM)pct, 0);
        }
    }
    CloseHandle(hf);
    /* the response comes only after the whole transfer; wait generously */
    FD_ZERO(&rd);
    FD_SET(s, &rd);
    tv.tv_sec = 120;
    tv.tv_usec = 0;
    if (select(0, &rd, NULL, NULL, &tv) != 1) {
        closesocket(s);
        send_post_fail("send failed (no response)");
        return 0;
    }
    n = recv(s, buf, (int)sizeof(buf) - 1, 0);
    closesocket(s);
    if (n <= 0) {
        send_post_fail("send failed (no response)");
        return 0;
    }
    buf[n] = 0;
    if (strstr(buf, " 200 ")) {
        CHAR *heap = (CHAR *)LocalAlloc(LMEM_FIXED, 384);
        if (heap) {
            if (size < 1024 * 1024)
                wsprintfA(heap, "Sent %s (%lu KB)", g_sendName,
                          (unsigned long)((size + 1023) / 1024));
            else
                wsprintfA(heap, "Sent %s (%d.%d MB)", g_sendName,
                          (int)(size / (1024 * 1024)),
                          (int)((size % (1024 * 1024)) * 10 / (1024 * 1024)));
        }
        PostMessageA(g_hDetail, WM_SEND_DONE, (WPARAM)heap, 0);
    } else {
        /* name the reason when the daemon gave one ("node not found", ...) */
        CHAR *rb = strstr(buf, "\r\n\r\n");
        CHAR *heap = (CHAR *)LocalAlloc(LMEM_FIXED, 160);
        if (heap) {
            if (rb && rb[4]) wsprintfA(heap, "Send failed: %.60s", rb + 4);
            else             wsprintfA(heap, "Send failed (%.40s)", buf);
        }
        PostMessageA(g_hDetail, WM_SEND_DONE, (WPARAM)heap, 0);
    }
    return 0;
}

static void start_send(void)
{
    node_ent *e;
    OPENFILENAMEA ofn;
    CHAR file[MAX_PATH] = "";
    CHAR *b;
    if (g_sendActive) return;
    if (g_detIdx < 0 || g_detIdx >= g_nNodes) return;
    e = &g_nodes[g_detIdx];
    if (e->is_self)          { send_set_text("Can't send to this node"); return; }
    if (!e->online)          { send_set_text("node is offline"); return; }
    if (!e->stableID[0] || e->stableID[0] == '-') {
        send_set_text("daemon has no send support");
        return;
    }
    CHAR mydocs[MAX_PATH] = "";
    memset(&ofn, 0, sizeof(ofn));
    /* open in My Documents, not the process working dir (g98#118 follow-up) */
    if (mydocs_path(mydocs, (int)sizeof(mydocs)))
        ofn.lpstrInitialDir = mydocs;
    /* g98#118 follow-up: 98's comdlg32 REJECTS the full 88-byte struct size
     * with CDERR_STRUCTSIZE (1) and no dialog -- measured on the Win98 guest
     * with a probe EXE: size=88 -> instant fail, size=76 -> the
     * dialog opens. The documented compatibility mechanism for this is the
     * 4.00-era struct size; the dialog then simply does not touch the
     * trailing pvReserved/dwReserved/FlagsEx fields. */
    ofn.lStructSize = OPENFILENAME_SIZE_VERSION_400A;
    ofn.hwndOwner   = g_hDetail;
    ofn.lpstrFilter = "All files\0*.*\0\0";
    ofn.lpstrFile   = file;
    ofn.nMaxFile    = sizeof(file);
    ofn.Flags       = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
    ofn.lpstrTitle  = "Send a file to this node";
    {
        if (!GetOpenFileNameA(&ofn)) {
            /* the common dialog reports through CommDlgExtendedError,
             * not GetLastError (MS docs: Open and Save As dialog boxes) */
            blog("send: dialog FAILED rc=0 err=%lu cderr=%lu",
                 (unsigned long)GetLastError(),
                 (unsigned long)CommDlgExtendedError());
            return;   /* Cancel closes the dialog */
        }
    }
    lstrcpynA(g_sendPath, file, sizeof(g_sendPath));
    b = strrchr(g_sendPath, '\\');
    lstrcpynA(g_sendName, b ? b + 1 : g_sendPath, sizeof(g_sendName));
    lstrcpynA(g_sendStableID, e->stableID, sizeof(g_sendStableID));
    blog("send: start '%s' -> %s (%s)", g_sendName, e->name, g_sendStableID);
    g_sendActive = 1;
    g_sendIdx = g_detIdx;
    if (g_hSend) EnableWindow(g_hSend, FALSE);
    wsprintfA(g_sendResult, "Sending %s...", g_sendName);
    InvalidateRect(g_hDetail, NULL, TRUE);
    {
        /* 9x rule (g98#118 follow-up): a NULL lpThreadId makes 98's
         * CreateThread fail with ERROR_INVALID_PARAMETER (87) -- MSDN
         * (Win95/98): "This parameter may not be NULL"; probe-measured on
         * the Win98 guest (NULL 4/4 fail, real DWORD 4/4 ok, same
         * function and stack). Passing NULL is why the worker never ran;
         * ignoring the result is why it looked like a hang. */
        DWORD tid;
        if (!CreateThread(NULL, 32768, send_worker, NULL, 0, &tid)) {
            blog("send: CreateThread failed err=%lu",
                 (unsigned long)GetLastError());
            send_post_fail("send failed (thread start)");
        }
    }
}

static void detail_paint(HWND hwnd)
{
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(hwnd, &ps);
    RECT rc;
    HFONT def;
    COLORREF oc;
    node_ent *e = NULL;
    CHAR dns[128];
    SIZE ts;
    int x0, y;

    GetClientRect(hwnd, &rc);
    FillRect(dc, &rc, (HBRUSH)(COLOR_BTNFACE + 1));
    SetBkMode(dc, TRANSPARENT);
    def = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    oc = SetTextColor(dc, COLOR_WINDOWTEXT);
    if (g_detIdx >= 0 && g_detIdx < g_nNodes) e = &g_nodes[g_detIdx];
    if (!e) { EndPaint(hwnd, &ps); return; }

    x0 = 16;
    y = 12;

/* header: the node name, H2/H3-ish bold */
    SelectObject(dc, g_fontHead ? g_fontHead : def);
    TextOutA(dc, x0, y, e->name, lstrlenA(e->name));
    SelectObject(dc, def);
    y += 24;

    /* --- status line: dot + Connected/Disconnected. The "this node" badge
     * that used to ride this line is GONE -- the sidebar's monitor glyph on the self
     * row is the marker now. The dot is the 8x8 resource icon (g98#103).
     */
    {
        const CHAR *stxt = e->online ? "Connected" : "Disconnected";
        SIZE sts;
        dot_icon(dc, x0 + 1, y + 2, e->online);
        GetTextExtentPoint32(dc, stxt, lstrlenA(stxt), &sts);
        TextOutA(dc, x0 + 18, y, stxt, lstrlenA(stxt));
    }

    /* the pin button (g98#104) rides the status line's right end — the
     * same "the pane paints the layout, the child rides the flow" pattern
     * as Ping */
    if (g_hPinBtn) {
        static int lastX = -1;
        int bx = rc.right - 16 - 26;
        if (lastX != bx) {
            MoveWindow(g_hPinBtn, bx, 29, 26, 26, TRUE);
            lastX = bx;
        }
    }
    /* the exit toggle (g98#106) rides 4px left of the pin; only nodes that
     * offer exit service get the button at all */
    if (g_hExitBtn) {
        static int lastX = -1;
        int bx = rc.right - 16 - 26 - 4 - 26;
        if (lastX != bx) {
            MoveWindow(g_hExitBtn, bx, 29, 26, 26, TRUE);
            lastX = bx;
        }
        ShowWindow(g_hExitBtn, e->exit_opt ? SW_SHOW : SW_HIDE);
    }
    y += 28;

    /* --- Tailscale Addresses: a real 98 group box — the old all-caps caption + etch dividers gave
     * way to the framed section the era's dialogs use. */
    {
        int gw = rc.right - 2 * x0 - 6;
        int gy = y, iy;
        det_group(dc, x0, gy, gw, 86, "Tailscale Addresses");
        if (strchr(e->name, '.')) lstrcpynA(dns, e->name, sizeof(dns));
        else if (g_tailnet[0])    wsprintfA(dns, "%s.%s", e->name, g_tailnet);
        else                      lstrcpynA(dns, e->name, sizeof(dns));
        iy = gy + 10;
        SetTextColor(dc, COLOR_GRAYTEXT);
        SelectObject(dc, g_fontBold);
        TextOutA(dc, x0 + 10, iy, "MagicDNS", 8);
        SelectObject(dc, def);
        SetTextColor(dc, COLOR_WINDOWTEXT);
        iy += 14;
        TextOutA(dc, x0 + 10, iy, dns, lstrlenA(dns));
        iy += 22;
        SetTextColor(dc, COLOR_GRAYTEXT);
        SelectObject(dc, g_fontBold);
        TextOutA(dc, x0 + 10, iy, "IPv4", 4);
        SelectObject(dc, def);
        SetTextColor(dc, COLOR_WINDOWTEXT);
        iy += 14;
        TextOutA(dc, x0 + 10, iy, e->ip, lstrlenA(e->ip));
        y = gy + 86 + 12;
    }

    /* Node details: group box, bold label left, value right */
    {
        static const CHAR *labels[4] = { "OS", "User", "Last seen", "Exit node" };
        const CHAR *vals[4];
        CHAR exitv[48];
        int i, vx, vx_col, gw = rc.right - 2 * x0 - 6, gy = y;
        vals[0] = e->osname[0] ? e->osname : "-";
        vals[1] = e->user[0] ? e->user : "-";
        vals[2] = strcmp(e->lastSeen, "-") ? e->lastSeen : "-";
        if (exit_sel_eff(e))      lstrcpynA(exitv, "In use", sizeof(exitv));
        else if (e->exit_opt)     lstrcpynA(exitv, "Available", sizeof(exitv));
        else                  lstrcpynA(exitv, "Not offered", sizeof(exitv));
        vals[3] = exitv;
        /* one fixed value column, past the widest label ("Last seen"),
         * measured in the BOLD face the labels now draw with */
        {
            int j, vmax = 0;
            HGDIOBJ ob = SelectObject(dc, g_fontBold);
            for (j = 0; j < 4; j++) {
                GetTextExtentPoint32(dc, labels[j], lstrlenA(labels[j]), &ts);
                if (ts.cx > vmax) vmax = ts.cx;
            }
            SelectObject(dc, ob);
            vx_col = x0 + 26 + vmax;
        }
        det_group(dc, x0, gy, gw, 92, "Node details");
        y = gy + 12;
        for (i = 0; i < 4; i++) {
            SetTextColor(dc, COLOR_GRAYTEXT);
            SelectObject(dc, g_fontBold);
            TextOutA(dc, x0 + 10, y, labels[i], lstrlenA(labels[i]));
            SelectObject(dc, def);
            SetTextColor(dc, COLOR_WINDOWTEXT);
            vx = vx_col;
            if (i == 3 && exit_sel_eff(e))
                det_dot(dc, vx + 5, y + 6, 4, 1), vx += 14;
            TextOutA(dc, vx, y, vals[i], lstrlenA(vals[i]));
            y += 18;   /* no etched rules between rows */
        }
        /* the Ping row: 12px under the box — the same padding as between
         * the two boxes */
        y = gy + 92 + 12;
    }

    /* --- Ping (g98#87; repositioned): the button is a child
     * window and the pane paints the layout, so the button rides the flow
     * here (moved only when the position changes) and the result prints to
     * its RIGHT, vertically centred on it. */
    if (g_hPing) {
        static int lastY = -1;
        if (lastY != y) {
            MoveWindow(g_hPing, 16, y, 84, 24, TRUE);
            lastY = y;
        }
    }
    if (g_pingResult[0]) {
        GetTextExtentPoint32(dc, g_pingResult, lstrlenA(g_pingResult), &ts);
        SetTextColor(dc, COLOR_WINDOWTEXT);
        TextOutA(dc, 16 + 84 + 12, y + (24 - ts.cy) / 2,
                 g_pingResult, lstrlenA(g_pingResult));
    }

    /* --- Send File (g98#118): a row under Ping, same pattern — the button
     * rides the flow and the result prints to its RIGHT. */
    if (g_hSend) {
        static int lastSY = -1;
        int sy = y + 32;
        if (lastSY != sy) {
            MoveWindow(g_hSend, 16, sy, 96, 24, TRUE);
            lastSY = sy;
        }
    }
    if (g_sendResult[0]) {
        GetTextExtentPoint32(dc, g_sendResult, lstrlenA(g_sendResult), &ts);
        SetTextColor(dc, COLOR_WINDOWTEXT);
        TextOutA(dc, 16 + 96 + 12, y + 32 + (24 - ts.cy) / 2,
                 g_sendResult, lstrlenA(g_sendResult));
    }

    SetTextColor(dc, oc);
    SelectObject(dc, def);
    EndPaint(hwnd, &ps);
}

static void refresh_nodes(void);   /* defined below; the pin toggles re-sort */

static LRESULT CALLBACK detail_wndproc(HWND hwnd, UINT msg,
                                       WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_PAINT:
        detail_paint(hwnd);
        return 0;
    case WM_SEND_PROG:
        /* g98#118: only the node the send belongs to shows progress */
        if (g_detIdx == g_sendIdx && g_sendActive) {
            wsprintfA(g_sendResult, "Sending %s... %d%%",
                      g_sendName, (int)wp);
            InvalidateRect(g_hDetail, NULL, TRUE);
        }
        return 0;
    case WM_SEND_DONE:
        /* worker finished: wParam is a LocalAlloc'd result string, shown
         * only while the pane still shows the node it sent to */
        blog("send done: det=%d inflight=%d txt='%s'",
             g_detIdx, g_sendIdx, wp ? (CHAR *)wp : "(null)");
        if ((CHAR *)wp && g_detIdx == g_sendIdx)
            send_set_text((CHAR *)wp);
        if (wp) LocalFree((HLOCAL)wp);
        g_sendActive = 0;
        g_sendIdx = -1;
        if (g_hSend) EnableWindow(g_hSend, TRUE);
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDA_SEND) {
            start_send();
            return 0;
        }
        if (LOWORD(wp) == IDA_PING) {
            start_ping();
            return 0;
        }
        if (LOWORD(wp) == IDA_PIN) {
            /* g98#104: toggle the selected node's pin; the re-sort rides
             * the regular refresh (order change -> full rebuild, selection
             * restored by name) */
            if (g_detIdx >= 0 && g_detIdx < g_nNodes) {
                pin_toggle(g_nodes[g_detIdx].name);
                pin_button_sync();
                refresh_nodes();
            }
            return 0;
        }
        if (LOWORD(wp) == IDA_EXITB) {
            /* g98#106: toggle the selected node's exit usage — the same
             * POSTs the right-click menu and tray flyout send. The face,
             * pane text and tooltip flip HERE on the click (g98#106
             * follow-up); the daemon's exitSel column
             * converges later and takes the display back (exit_want_check). */
            if (g_detIdx >= 0 && g_detIdx < g_nNodes &&
                g_nodes[g_detIdx].exit_opt) {
                int on = exit_sel_eff(&g_nodes[g_detIdx]);
                blog("exitb click: on=%d want='%s' wantSel=%d daemonSel=%d",
                     on, g_exitWantIp, g_exitWantSel,
                     g_nodes[g_detIdx].exit_sel);
                if (on) {
                    post_cmd("/exitnode", "exitnode: cleared");
                } else {
                    CHAR path[96];
                    snprintf(path, sizeof(path), "/exitnode?ip=%s",
                             g_nodes[g_detIdx].ip);
                    post_cmd(path, "exitnode");
                }
                exit_want_set(g_nodes[g_detIdx].ip, !on);
                exit_button_sync();
                InvalidateRect(g_hDetail, NULL, TRUE);
            }
            return 0;
        }
        break;
    case WM_DRAWITEM:
        if (((LPDRAWITEMSTRUCT)lp)->CtlID == IDA_PIN) {
            pin_draw((LPDRAWITEMSTRUCT)lp);
            return TRUE;
        }
        if (((LPDRAWITEMSTRUCT)lp)->CtlID == IDA_EXITB) {
            exit_draw((LPDRAWITEMSTRUCT)lp);
            return TRUE;
        }
        break;
    case WM_PING_DONE:
        /* worker finished: wParam is a LocalAlloc'd result string. Show it
         * only if the detail pane still shows the node it was measuring; the
         * node index check lives in update_detail/start_ping instead. */
        blog("ping done: det=%d inflight=%d txt='%s'",
             g_detIdx, g_pingIdx, wp ? (CHAR *)wp : "(null)");
        if ((CHAR *)wp && g_detIdx == g_pingIdx)
            ping_set_text((CHAR *)wp);
        if (wp) LocalFree((HLOCAL)wp);
        g_pingActive = 0;
        g_pingIdx = -1;
        if (g_hPing) EnableWindow(g_hPing, TRUE);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void update_detail(int idx)
{
    if (!g_hDetail) return;
    if (idx != g_detIdx) {
        /* a different node: its ping result (if any) is not this node's.
         * An in-flight ping is retired by g_pingIdx no longer matching in
         * WM_PING_DONE — the worker's late result just gets freed. Same for
         * the send result (g98#118). */
        g_pingResult[0] = 0;
        g_sendResult[0] = 0;
    }
    g_detIdx = (idx >= 0 && idx < g_nNodes) ? idx : -1;
    InvalidateRect(g_hDetail, NULL, TRUE);
    pin_button_sync();   /* the button's pressed state follows the node */
    exit_button_sync();  /* g98#106: same for the exit toggle */
}

static void refresh_nodes(void)
{
    int n, i, nf;
    CHAR *p, *line;
    CHAR selName[64];
    int  have_sel = 0, top, newSel = LB_ERR;
    int  sameMap = 1, anyDiff = 0;

    if (!g_hList) return;
    n = fetch_nodes();
    if (n <= 0) return;   /* daemon busy/restarting: keep the old list */

    /* parse into scratch */
    g_tmpN = 0;
    p = strstr(g_nodesBuf, "\r\n\r\n");
    p = p ? p + 4 : g_nodesBuf;
    line = p;
    while (*line && g_tmpN < MAX_NODES) {
        CHAR *nl = strchr(line, '\n');
        CHAR *f[10];
        node_ent *e;
        CHAR *t;
        if (nl) *nl = 0;
        e = &g_tmpNodes[g_tmpN];
        nf = 0; t = line;
        while (nf < 10) {
            f[nf++] = t;
            t = strchr(t, '\t');
            if (!t) break;
            *t = 0; t++;
        }
        if (nf >= 8) {
            e->is_self = (strcmp(f[0], "self") == 0);
            lstrcpynA(e->name, f[1], sizeof(e->name));
            lstrcpynA(e->ip, f[2], sizeof(e->ip));
            lstrcpynA(e->osname, f[7], sizeof(e->osname));
            lstrcpynA(e->lastSeen, f[4], sizeof(e->lastSeen));
            lstrcpynA(e->user, nf >= 9 ? f[8] : "-", sizeof(e->user));
            lstrcpynA(e->stableID, nf >= 10 ? f[9] : "-", sizeof(e->stableID));
            e->online   = (strcmp(f[3], "true") == 0);
            e->exit_opt = (strcmp(f[5], "true") == 0);
            e->exit_sel = (strcmp(f[6], "true") == 0);
            g_tmpN++;
        }
        if (!nl) break;
        line = nl + 1;
    }
    exit_want_check(g_tmpNodes, g_tmpN);  /* overlay convergence, g98#106 */
    if (g_tmpN == 0) return;

    /* deterministic order: user, self-first, name (insertion sort in place) */
    {
        int a, b;
        node_ent tmp;
        for (a = 1; a < g_tmpN; a++) {
            tmp = g_tmpNodes[a];
            b = a - 1;
            while (b >= 0 && node_less(&tmp, &g_tmpNodes[b])) {
                g_tmpNodes[b + 1] = g_tmpNodes[b];
                b--;
            }
            g_tmpNodes[b + 1] = tmp;
        }
    }

    /* current UI state: scroll position + selected node's NAME */
    top = (int)SendMessageA(g_hList, LB_GETTOPINDEX, 0, 0);
    {
        int sel = (int)SendMessageA(g_hList, LB_GETCURSEL, 0, 0);
        if (sel != LB_ERR && sel < g_nRows && g_rowEnt[sel] >= 0) {
            lstrcpynA(selName, g_nodes[g_rowEnt[sel]].name, sizeof(selName));
            have_sel = 1;
        }
    }

    g_tmpRows = build_rows(g_tmpNodes, g_tmpN, g_tmpLab, g_tmpEnt);

    if (g_tmpRows == g_nRows) {
        for (i = 0; i < g_tmpRows; i++) {
            int oi = g_rowEnt[i], ni = g_tmpEnt[i];
            int mapSame = (oi < 0 && ni < 0) ||
                          (oi >= 0 && ni >= 0 &&
                           strcmp(g_nodes[oi].name, g_tmpNodes[ni].name) == 0);
            if (!mapSame) { sameMap = 0; break; }
            /* the exit flags change NOTHING in the row label, so they must
             * be compared here or the early-out below strands g_nodes on a
             * stale exit_sel: measured — the parse saw the
             * daemon's cleared column while g_nodes kept the old 1, and the
             * toggle button fired the wrong POST (g98#106 follow-up). */
            if (oi >= 0 && (g_nodes[oi].exit_sel != g_tmpNodes[ni].exit_sel ||
                            g_nodes[oi].exit_opt != g_tmpNodes[ni].exit_opt))
                anyDiff = 1;
            if (strcmp(g_rowLab[i], g_tmpLab[i]) != 0) anyDiff = 1;
        }
        if (sameMap && !anyDiff) return;   /* nothing changed */
    } else {
        sameMap = 0;
    }

    if (sameMap && anyDiff) {
        /* In-place label overwrite + repaint, no list messages: the listbox
         * has no LBS_HASSTRINGS, so it paints from the g_rowLab pointers and
         * a label is live the moment the array is written. (The old
         * delete+re-insert reset scroll and selection on 9x -- measured
         *: a status flip below the fold yanked the sidebar up.) */
        for (i = 0; i < g_tmpRows; i++)
            if (strcmp(g_rowLab[i], g_tmpLab[i]) != 0)
                lstrcpynA(g_rowLab[i], g_tmpLab[i], 160);
        memcpy(g_nodes, g_tmpNodes, sizeof(node_ent) * g_tmpN);
        g_nNodes = g_tmpN;
        g_nRows  = g_tmpRows;
        memcpy(g_rowEnt, g_tmpEnt, sizeof(int) * g_tmpRows);
        blog("nodes refresh: in-place");
        InvalidateRect(g_hList, NULL, TRUE);
        {
            int sel = (int)SendMessageA(g_hList, LB_GETCURSEL, 0, 0);
            if (sel != LB_ERR && sel < g_nRows && g_rowEnt[sel] >= 0)
                update_detail(g_rowEnt[sel]);
        }
        exit_button_sync();   /* g98#106: pressed state follows exitSel */
        return;
    }

    /* full rebuild (membership or grouping changed) */
    blog("nodes refresh: full rebuild, rows %d -> %d, scroll %d",
         g_nRows, g_tmpRows, top);
    SendMessageA(g_hList, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_tmpRows; i++) {
        lstrcpynA(g_rowLab[i], g_tmpLab[i], 160);
        SendMessageA(g_hList, LB_ADDSTRING, 0, (LPARAM)g_rowLab[i]);
        g_rowEnt[i] = g_tmpEnt[i];
    }
    g_nRows  = g_tmpRows;
    memcpy(g_nodes, g_tmpNodes, sizeof(node_ent) * g_tmpN);
    g_nNodes = g_tmpN;

    /* restore the selection by NAME; then the scroll. While the search box
     * holds text the first-row fallback and the pane-clear are held back
     *: the pane keeps the last-clicked node until a
     * result is clicked, and a filtered-out selection stays filtered out. */
    if (have_sel) {
        for (i = 0; i < g_nRows; i++)
            if (g_rowEnt[i] >= 0 &&
                strcmp(g_nodes[g_rowEnt[i]].name, selName) == 0) { newSel = i; break; }
    }
    if (newSel == LB_ERR && !g_searchQ[0]) {
        for (i = 0; i < g_nRows; i++)
            if (g_rowEnt[i] >= 0) { newSel = i; break; }
    }
    if (newSel != LB_ERR) {
        SendMessageA(g_hList, LB_SETCURSEL, newSel, 0);
        update_detail(g_rowEnt[newSel]);
    } else if (!g_searchQ[0]) {
        SetWindowTextA(g_hDetail, "");
    }
    if (top > 0) SendMessageA(g_hList, LB_SETTOPINDEX, top, 0);
    exit_button_sync();   /* g98#106: pressed state follows exitSel */
}

/* Rebuild the list from the CURRENT g_nodes under the search query (no
 * network fetch): what EN_CHANGE and Escape drive. Selection follows the
 * query only if the selected node still matches; otherwise the pane keeps
 * showing the last-clicked node and the list anchors on
 * the first match. */
static void search_apply(void)
{
    int i, newSel = LB_ERR;
    CHAR selName[64];
    int have_sel = 0;
    if (!g_hList) return;
    {
        int sel = (int)SendMessageA(g_hList, LB_GETCURSEL, 0, 0);
        if (sel != LB_ERR && sel < g_nRows && g_rowEnt[sel] >= 0) {
            lstrcpynA(selName, g_nodes[g_rowEnt[sel]].name, sizeof(selName));
            have_sel = 1;
        }
    }
    g_tmpRows = build_rows(g_nodes, g_nNodes, g_tmpLab, g_tmpEnt);
    SendMessageA(g_hList, LB_RESETCONTENT, 0, 0);
    for (i = 0; i < g_tmpRows; i++) {
        lstrcpynA(g_rowLab[i], g_tmpLab[i], 160);
        SendMessageA(g_hList, LB_ADDSTRING, 0, (LPARAM)g_rowLab[i]);
        g_rowEnt[i] = g_tmpEnt[i];
    }
    g_nRows = g_tmpRows;
    blog("search '%s': %d rows", g_searchQ, g_nRows);
    if (have_sel) {
        for (i = 0; i < g_nRows; i++)
            if (g_rowEnt[i] >= 0 &&
                strcmp(g_nodes[g_rowEnt[i]].name, selName) == 0)
                { newSel = i; break; }
    }
    if (newSel != LB_ERR) {
        SendMessageA(g_hList, LB_SETCURSEL, newSel, 0);
        update_detail(g_rowEnt[newSel]);
    } else if (g_nRows > 0) {
        SendMessageA(g_hList, LB_SETCURSEL, 0, 0);
    }
    /* the query just changed, so the list returns to its top (human
     *): otherwise the old top index carries across the rebuild
     * and clearing the field leaves the pinned block scrolled out of view */
    SendMessageA(g_hList, LB_SETTOPINDEX, 0, 0);
    InvalidateRect(g_hList, NULL, TRUE);
}

/* The decoration pass: the magnifier on the right edge always, the faded
 * "Search..." hint when the field is empty AND unfocused (clicking it --
 * taking focus -- makes the hint go away, the modern behavior). Runs after
 * the edit has painted itself, so it must re-run on every focus change. */
static void search_deco(HWND hwnd)
{
    RECT rc;
    HDC dc;
    GetClientRect(hwnd, &rc);
    if (g_icon_search) {
        dc = GetDC(hwnd);
        DrawIconEx(dc, 4, (rc.bottom - 8) / 2,
                   g_icon_search, 8, 8, 0, NULL, DI_NORMAL);
        ReleaseDC(hwnd, dc);
    }
    if (GetWindowTextLengthA(hwnd) == 0 && GetFocus() != hwnd) {
        HGDIOBJ of;
        rc.left = SEARCH_ICON_W;
        dc = GetDC(hwnd);
        of = SelectObject(dc, (HFONT)GetStockObject(DEFAULT_GUI_FONT));
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, GetSysColor(COLOR_GRAYTEXT));
        DrawTextA(dc, "Search...", -1, &rc,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        SelectObject(dc, of);
        ReleaseDC(hwnd, dc);
    }
}

/* Escape in the search box clears it; SetWindowText fires EN_CHANGE, which
 * is the one place the filter is actually applied. Focus changes repaint so
 * the hint appears/disappears with the caret. */
static LRESULT CALLBACK search_subproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    LRESULT rr;
    /* Escape clears. Measured on the Win98 guest: with the field single-line the
     * clear arrived as WM_CHAR VK_ESCAPE, but once the field went multiline
     * the Esc keystroke did NOT surface as WM_CHAR there (the clear silently
     * never fired), so KEYDOWN/SYSCHAR are covered too. */
    if ((msg == WM_CHAR || msg == WM_SYSCHAR || msg == WM_KEYDOWN) &&
        wp == VK_ESCAPE) {
        SetWindowTextA(hwnd, "");
        return 0;
    }
    if (msg == WM_SETFOCUS || msg == WM_KILLFOCUS) {
        rr = CallWindowProcA(g_searchOrig, hwnd, msg, wp, lp);
        InvalidateRect(hwnd, NULL, TRUE);
        return rr;
    }
    if (msg == WM_CHAR && wp == VK_RETURN)
        return 0;   /* ES_MULTILINE would start a new paragraph; one line only */
    rr = CallWindowProcA(g_searchOrig, hwnd, msg, wp, lp);
    if (msg == WM_SIZE) {
        /* text/caret stay clear of the left magnifier strip; applied AFTER
         * the orig proc because the edit's own WM_SIZE resets the format
         * rect to the whole client area. top=2 optically centers the text
         * in the 22px field (multiline edits draw from the rect's top). */
        RECT rc;
        GetClientRect(hwnd, &rc);
        if (rc.right > SEARCH_ICON_W) {
            rc.left = SEARCH_ICON_W;
            rc.top = 2;
            SendMessageA(hwnd, EM_SETRECTNP, 0, (LPARAM)&rc);
        }
    }
    if (msg == WM_PAINT)
        search_deco(hwnd);
    return rr;
}

/* Exit node flyout (g98#80): the submenu lists exitOpt peers; selecting one
 * POSTs /exitnode?ip=..., "(none)" POSTs /exitnode. Route reconciliation is
 * the daemon's job (exitroute9x.go). Own buffer on purpose: TrackPopupMenu's
 * modal loop can fire NODES_TIMER and clobber the shared g_nodesBuf. */

typedef struct { char name[64]; char ip[46]; int sel; } exit_ent;
#define IDT_EXITNONE 300    /* submenu ids: 300 = (none), 301+i = peer i */
#define MAX_EXIT     32

static exit_ent g_exitEnts[MAX_EXIT];
static int      g_nExitEnts = 0;

/* Fetch /nodes and keep only the peers offering exit service. Returns the
 * count (>= 0), or -1 if the daemon did not answer. */
static int fetch_exit_nodes(void)
{
    static CHAR buf[8192];
    SOCKET s;
    struct sockaddr_in sa;
    int total, timedout = 0;
    CHAR *p, *line;

    buf[0] = 0;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(API_PORT);
    sa.sin_addr.s_addr = inet_addr(API_ADDR);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(s);
        return -1;
    }
    {
        const char *req = "GET /nodes HTTP/1.0\r\n\r\n";
        if (send(s, req, (int)strlen(req), 0) <= 0) { closesocket(s); return -1; }
    }
    total = sock_read(s, buf, (int)sizeof(buf), 2000, &timedout);
    closesocket(s);
    buf[total] = 0;
    if (timedout) return -1;   /* same reasoning as fetch_nodes */

    g_nExitEnts = 0;
    p = strstr(buf, "\r\n\r\n");
    p = p ? p + 4 : buf;
    line = p;
    while (*line && g_nExitEnts < MAX_EXIT) {
        CHAR *nl = strchr(line, '\n');
        CHAR *f[9];
        int nf = 0;
        CHAR *t = line;
        if (nl) *nl = 0;
        while (nf < 9) {
            f[nf++] = t;
            t = strchr(t, '\t');
            if (!t) break;
            *t = 0; t++;
        }
        /* fields: tag name ip online lastSeen exitOpt exitSel os user;
         * self never appears in the flyout (a node cannot exit through
         * itself), exitOpt must be true */
        if (nf >= 7 && strcmp(f[0], "self") != 0 &&
            strcmp(f[5], "true") == 0) {
            lstrcpynA(g_exitEnts[g_nExitEnts].name, f[1],
                      sizeof(g_exitEnts[0].name));
            lstrcpynA(g_exitEnts[g_nExitEnts].ip, f[2],
                      sizeof(g_exitEnts[0].ip));
            g_exitEnts[g_nExitEnts].sel = (strcmp(f[6], "true") == 0);
            g_nExitEnts++;
        }
        if (!nl) break;
        line = nl + 1;
    }
    /* optimistic overlay (g98#106 follow-up): while a wish is pending the
     * flyout shows the wish, not the daemon's stale exitSel */
    if (g_exitWantIp[0]) {
        int i;
        for (i = 0; i < g_nExitEnts; i++)
            g_exitEnts[i].sel =
                (strcmp(g_exitEnts[i].ip, g_exitWantIp) == 0) ?
                (g_exitWantSel != 0) : 0;
    }
    return g_nExitEnts;
}

/* owner-draw painting (g98#73) */

/* Two rows per node: status light + hostname on top, IPv4
 * underneath; user-group headers bold; dots macOS-app style. */
static void list_draw(LPDRAWITEMSTRUCT di)
{
    RECT r1, r2, hr;
    HBRUSH hb;
    COLORREF bg;
    int row = (int)di->itemID, ent, sel, x = 8, cy;
    CHAR line[80];

    if ((UINT)row >= (UINT)g_nRows) return;
    sel = (int)SendMessageA(g_hList, LB_GETCURSEL, 0, 0);
    /* g98#87: the selection paints hot ONLY while the listbox has focus —
     * 98's own listboxes grey it out when they don't, and painting it hot
     * unconditionally left clicked rows looking selected for seconds after
     * focus moved away (the 5 s poller's repaint was the only thing that
     * ever corrected it). */
    if (row == sel && GetFocus() == g_hList) {
        bg = GetSysColor(COLOR_HIGHLIGHT);
        SetTextColor(di->hDC, GetSysColor(COLOR_HIGHLIGHTTEXT));
    } else if (row == sel) {
        bg = GetSysColor(COLOR_GRAYTEXT);
        SetTextColor(di->hDC, GetSysColor(COLOR_HIGHLIGHTTEXT));
    } else {
        bg = GetSysColor(COLOR_WINDOW);
        SetTextColor(di->hDC, GetSysColor(COLOR_WINDOWTEXT));
    }
    hb = CreateSolidBrush(bg);
    FillRect(di->hDC, &di->rcItem, hb);
    DeleteObject(hb);
    SetBkColor(di->hDC, bg);

    if (g_rowEnt[row] < 0) {   /* user-group header, bold */
        hr = di->rcItem;
        hr.left = x;
        if (g_fontBold)
            SelectObject(di->hDC, g_fontBold);
        DrawTextA(di->hDC, g_rowLab[row], -1, &hr,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        if (g_fontBold)
            SelectObject(di->hDC, (HFONT)SendMessageA(g_hList, WM_GETFONT,
                                                      0, 0));
        return;
    }

    ent = g_rowEnt[row];
    r1 = di->rcItem; r1.top += 1;       r1.bottom = r1.top + g_lineH;
    r2 = r1;        r2.top = r1.bottom; r2.bottom = r2.top + g_lineH;

    /* status light: the 8 px resource icon (g98#103), centered on the
     * first line */
    cy = r1.top + g_lineH / 2;
    dot_icon(di->hDC, x, cy - 4, g_nodes[ent].online ? 1 : 0);

    /* no "* " prefix anymore: the monitor glyph below
     * marks the self node */
    lstrcpynA(line, g_nodes[ent].name, sizeof(line));
    r1.left = x + 12;
    DrawTextA(di->hDC, line, -1, &r1, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    /* the self node wears the human-drawn 8x8 monitor after its name,
     * macOS-app style */
    if (g_nodes[ent].is_self && g_icon_self) {
        SIZE ts;
        GetTextExtentPoint32(di->hDC, line, (int)lstrlenA(line), &ts);
        DrawIconEx(di->hDC, r1.left + ts.cx + 4,
                   r1.top + (g_lineH - 8) / 2,
                   g_icon_self, 8, 8, 0, NULL, DI_NORMAL);
    }

    lstrcpynA(line, g_nodes[ent].ip, sizeof(line));
    r2.left = x + 12;
    DrawTextA(di->hDC, line, -1, &r2, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    /* the exit tag: "exit node", bold, after the IP */
    if (g_nodes[ent].exit_opt && g_fontBold) {
        SIZE ts;
        RECT rt;
        GetTextExtentPoint32(di->hDC, line, (int)lstrlenA(line), &ts);
        rt = r2;
        rt.left = r2.left + ts.cx + 8;
        {
            HGDIOBJ ob = SelectObject(di->hDC, g_fontBold);
            DrawTextA(di->hDC, "exit node", -1, &rt,
                      DT_LEFT | DT_VCENTER | DT_SINGLELINE);
            SelectObject(di->hDC, ob);
        }
    }
}

/* About/Settings window (g98#71, tabbed g98#84): Settings (default tab),
 * Accounts (g98#91), About. Apply stays disabled until a control differs
 * from the last loaded/applied state (g98#85). */

static HWND g_hAbout = NULL;
static HWND g_hAbText = NULL;
static HWND g_hAbIcon = NULL, g_hAbTitle = NULL, g_hAbTag = NULL;
static HWND g_hAbVL[3] = {0}, g_hAbVV[3] = {0};   /* version-block label/value statics */
static HWND g_hStAuto = NULL, g_hStRecv = NULL, g_hStLbl = NULL;
static HWND g_hStAllow = NULL;   /* Allow incoming connections */
static HWND g_hStDir = NULL, g_hStBrowse = NULL, g_hStNote = NULL;
static HWND g_hStUpdChk = NULL, g_hStUpdAuto = NULL;
static HWND g_hStApply = NULL;

/* Tab strip (g98#84): plain SysTabControl32 -- the native control IS the
 * System-Properties look. WM_SETFONT with the GUI font is explicit: the
 * unset default renders labels bold and oversized (measured on the Win98 guest
 *). */
static HWND g_hAbTab = NULL;

static void about_show_page(int which);   /* defined with the page controls */
/* Accounts tab (g98#91): the profile list from the daemon's /accounts line
 * protocol, the detail block for the selected row, and the two actions. */
static HWND g_hAcLbl = NULL, g_hAcList = NULL, g_hAcInfo = NULL;
static HWND g_hAcNote = NULL, g_hAcSwitch = NULL, g_hAcLogout = NULL;
static HWND g_hAcAdd = NULL;
#define MAX_ACCT 16
#define WM_ACCT_REFRESH (WM_APP + 3)  /* deferred accounts refresh (g98#99) */
static CHAR g_acctTok[MAX_ACCT][12];  /* "DEFAULT" or "01".. — the state-dir token */
/* g98#99: the persistent text of each owner-drawn list row, two lines
 * split by '\n'. An LBS_OWNERDRAWFIXED list stores the LB_ADDSTRING
 * pointer, not a copy — the row must outlive the call, so it lives here
 * (the same reason the node list draws from its own arrays). */
static CHAR g_acctRow[MAX_ACCT][224];
static CHAR g_acctCurTok[12] = "";    /* the token the running daemon is on */
static CHAR g_acctDisp[MAX_ACCT][80];
static CHAR g_acctEmail[MAX_ACCT][96];
static CHAR g_acctTail[MAX_ACCT][64];
static int  g_acctCur[MAX_ACCT];   /* 1 = the profile the node is running on */
static int  g_nAccts = 0;
static int  g_acctLoggedIn = 0;
static CHAR g_acctState[24] = "";
/* last loaded/applied values — the dirty check compares against these
 * (g98#85) */
static int  g_stBaseAuto = 0, g_stBaseRecv = 0, g_stBaseAllow = 0;
static int  g_stBaseUpdChk = 0, g_stBaseUpdAuto = 0;
static CHAR g_stBaseDir[260];

static void accounts_info(void);

/* Accounts tab data (g98#91/#91b): the tray enumerates the state dirs with
 * FindFirstFileA because the Go side cannot open directories on 98 (measured
 * #5); the daemon answers ONE account per request (its own or
 * ?id=NN) in the line protocol "state <state> <haveKey> <curToken>" +
 * "acct <token> <display> <email> <tailnet> <name>". */

/* One response -> state globals + one account's fields. 1 if an acct line
 * was found. */
static int acct_parse(const CHAR *resp,
                      CHAR *tok, int toksz, CHAR *disp, int dispsz,
                      CHAR *email, int emailsz, CHAR *tail, int tailsz)
{
    CHAR line[512], *p = (CHAR *)resp, *nl;
    int found = 0;
    while (*p) {
        int len, j;
        nl = strchr(p, '\n');
        len = nl ? (int)(nl - p) : (int)strlen(p);
        if (len > (int)sizeof(line) - 1) len = (int)sizeof(line) - 1;
        memcpy(line, p, (size_t)len);
        line[len] = 0;
        for (j = 0; j < len; j++) if (line[j] == '\r') line[j] = ' ';
        if (!strncmp(line, "state\t", 6)) {
            CHAR *f = line + 6, *tab;
            int k = 0;
            while (f[k] && f[k] != '\t' && k < (int)sizeof(g_acctState) - 1) {
                g_acctState[k] = f[k];
                k++;
            }
            g_acctState[k] = 0;
            tab = strchr(f, '\t');                 /* -> haveKey */
            g_acctLoggedIn = (tab && !strncmp(tab + 1, "true", 4));
            tab = tab ? strchr(tab + 1, '\t') : NULL;
            if (tab) lstrcpynA(g_acctCurTok, tab + 1, sizeof(g_acctCurTok));
        } else if (!strncmp(line, "acct\t", 5)) {
            CHAR *f[6], *q;
            int nf = 0;
            q = line + 5;
            f[nf++] = q;
            while (nf < 6) {           /* name is the last field: may be partial */
                q = strchr(q, '\t');
                if (!q) break;
                *q = 0;
                q = q + 1;             /* advance BEFORE searching again: strchr
                                        * on the zeroed tab read an empty string
                                        * and the loop ended after two fields,
                                        * leaving the rest uninitialized
                                        * (measured) */
                f[nf++] = q;
            }
            lstrcpynA(tok,   f[0], toksz);
            lstrcpynA(disp,  f[1][0] ? f[1] : f[0], dispsz);
            lstrcpynA(email, f[2], emailsz);
            lstrcpynA(tail,  f[3][0] ? f[3] : "-",  tailsz);
            found = 1;
        }
        if (!nl) break;
        p = nl + 1;
    }
    return found;
}

/* One list row + one slot in the parallel arrays. */
static void acct_add_row(const CHAR *token, const CHAR *disp,
                         const CHAR *email, const CHAR *tail, int *curRow)
{
    CHAR *row, *nl;
    int s = g_nAccts;
    if (s >= MAX_ACCT) return;
    row = g_acctRow[s];
    lstrcpynA(g_acctTok[s],   token, sizeof(g_acctTok[s]));
    lstrcpynA(g_acctDisp[s],  disp,  sizeof(g_acctDisp[s]));
    lstrcpynA(g_acctEmail[s], email, sizeof(g_acctEmail[s]));
    lstrcpynA(g_acctTail[s],  tail,  sizeof(g_acctTail[s]));
    g_acctCur[s] = !strcmp(token, g_acctCurTok);
    if (g_acctCur[s]) *curRow = s;
    /* g98#99: two lines — line 1 the identity, line 2 the tailnet /
     * [current] tag — so the list can stay narrow */
    if (email[0] == '-') {   /* never signed in */
        if (!strcmp(token, "DEFAULT"))
            lstrcpynA(row, "Default (not signed in)", sizeof(g_acctRow[s]));
        else
            wsprintfA(row, "Account %s (not signed in)", token);
        nl = strchr(row, '\0');
        if (g_acctCur[s]) wsprintfA(nl, "\n[current]");
    } else if (tail[0] && strcmp(tail, email))
        wsprintfA(row, "%s\n(%s)%s", email, tail,
                  g_acctCur[s] ? "  [current]" : "");
    else   /* a personal tailnet's domain IS the account email — no
            * point printing it twice */
        wsprintfA(row, "%s%s", email,
                  g_acctCur[s] ? "\n[current]" : "");
    SendMessageA(g_hAcList, LB_ADDSTRING, 0, (LPARAM)row);
    g_nAccts++;
}

/* g98#99: paints one two-line account row from g_acctRow. The selection
 * paints in the scheme's highlight colour, always — an earlier hand-rolled
 * grey "inactive" variant read as a wrong colour. */
static void acct_draw(LPDRAWITEMSTRUCT di)
{
    RECT r1, r2;
    HBRUSH hb;
    COLORREF bg;
    int row = (int)di->itemID, sel;
    CHAR *rowtxt, *nl;

    if ((UINT)row >= (UINT)g_nAccts) return;
    sel = (int)SendMessageA(g_hAcList, LB_GETCURSEL, 0, 0);
    if (row == sel) {
        bg = GetSysColor(COLOR_HIGHLIGHT);
        SetTextColor(di->hDC, GetSysColor(COLOR_HIGHLIGHTTEXT));
    } else {
        bg = GetSysColor(COLOR_WINDOW);
        SetTextColor(di->hDC, GetSysColor(COLOR_WINDOWTEXT));
    }
    hb = CreateSolidBrush(bg);
    FillRect(di->hDC, &di->rcItem, hb);
    DeleteObject(hb);
    SetBkColor(di->hDC, bg);

    rowtxt = g_acctRow[row];
    nl = strchr(rowtxt, '\n');
    r1 = di->rcItem;
    r1.left += 4;
    r1.bottom = r1.top + (r1.bottom - r1.top) / 2;
    DrawTextA(di->hDC, rowtxt, nl ? (int)(nl - rowtxt) : -1, &r1,
              DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    if (nl) {
        /* the bottom half, measured off rcItem — copying r1 here would
         * carry its already-halved bottom and leave top == bottom (an
         * empty rect that draws nothing; measured) */
        r2 = di->rcItem;
        r2.left += 4;
        r2.top = r1.bottom;
        DrawTextA(di->hDC, nl + 1, -1, &r2,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    }
}

static void accounts_refresh(void)
{
    CHAR resp[2048], tok[12], disp[80], email[96], tail[64];
    int curRow = -1, i;
    if (!g_hAcList) return;
    SendMessageA(g_hAcList, LB_RESETCONTENT, 0, 0);
    g_nAccts = 0;
    g_acctLoggedIn = 0;
    g_acctState[0] = 0;
    g_acctCurTok[0] = 0;
    /* 1. the default account, plus the current-state line that names which
     * token the running daemon is on */
    if (!api_http("GET /accounts?id=DEFAULT", NULL, resp, sizeof(resp))) {
        SetWindowTextA(g_hAcInfo,
            "TS98 could not reach the node daemon.\r\n"
            "Start the node and open this tab again.");
        return;
    }
    if (!acct_parse(resp, tok, sizeof(tok), disp, sizeof(disp),
                    email, sizeof(email), tail, sizeof(tail))) {
        SetWindowTextA(g_hAcInfo, "The daemon did not list any account.");
        return;
    }
    acct_add_row(tok, disp, email, tail, &curRow);
    /* 2. every other account directory, identity asked per token; the
     * current one is skipped — it IS the daemon's own account and step 1
     * would only duplicate it (measured: "01" listed twice) */
    {
        WIN32_FIND_DATAA fd;
        HANDLE h;
        CHAR pat[96], path[128];
        CreateDirectoryA(ACCT_ROOT, NULL);
        wsprintfA(pat, ACCT_ROOT "\\*");
        h = FindFirstFileA(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (g_nAccts >= MAX_ACCT) break;
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                for (i = 0; fd.cFileName[i]; i++)
                    if (fd.cFileName[i] < '0' || fd.cFileName[i] > '9') break;
                if (fd.cFileName[i] || !fd.cFileName[0] ||
                    (int)strlen(fd.cFileName) > 3)
                    continue;   /* not a 1-3 digit account directory */
                /* NO skip of the current token here: step 1 queries
                 * ?id=DEFAULT only, so the current account gets its row
                 * from this loop like any other (measured:
                 * skipping it made the list lose the current row entirely
                 * whenever the daemon ran on a numbered directory). */
                wsprintfA(path, "GET /accounts?id=%s", fd.cFileName);
                if (!api_http(path, NULL, resp, sizeof(resp))) continue;
                if (acct_parse(resp, tok, sizeof(tok), disp, sizeof(disp),
                               email, sizeof(email), tail, sizeof(tail)))
                    acct_add_row(tok, disp, email, tail, &curRow);
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
    }
    SendMessageA(g_hAcList, LB_SETCURSEL,
                 (WPARAM)(curRow >= 0 ? curRow : 0), 0);
    accounts_info();
}

/* The detail block under the list: who the selected account is, and — for
 * the profile the node actually runs on — whether it is logged in. After a
 * logout the honest instruction on 98 is the setup executable: the node sits
 * in NeedsLogin and TS98SETUP.EXE owns the auth-URL flow. */
static void accounts_info(void)
{
    CHAR txt[512], *t;
    int sel, i;
    if (!g_hAcInfo) return;
    sel = (int)SendMessageA(g_hAcList, LB_GETCURSEL, 0, 0);
    if (sel < 0 || sel >= g_nAccts) { SetWindowTextA(g_hAcInfo, ""); return; }
    t = txt;
    #define ACCT_ADD(s) do { \
        for (i = 0; (s)[i]; i++) *t++ = (s)[i]; \
        *t++ = '\r'; *t++ = '\n'; } while (0)
    ACCT_ADD(g_acctDisp[sel]);
    if (g_acctEmail[sel][0]) ACCT_ADD(g_acctEmail[sel]);
    if (g_acctTail[sel][0] && strcmp(g_acctTail[sel], g_acctEmail[sel])) {
        wsprintfA(t, "Tailnet: %s\r\n", g_acctTail[sel]);
        t += (int)strlen(t);
    }
    if (g_acctCur[sel]) {
        if (g_acctLoggedIn)
            ACCT_ADD("Status: Logged in");
        else if (!strcmp(g_acctState, "NeedsLogin"))
            ACCT_ADD("Status: Logged out - use Sign in to reconnect.");
        else
            ACCT_ADD("Status: Not logged in");
    } else {
        ACCT_ADD("Status: Not in use");
    }
    /* ACCT_ADD ends every line with \r\n but never terminates the buffer —
     * without this the static control prints uninitialized stack past the
     * last line (measured: a garbled row under Status). */
    *t = 0;
    #undef ACCT_ADD
    SetWindowTextA(g_hAcInfo, txt);
}

/* auth-wait dialog (g98#91b)
 * Shown after Add Account restarts the node on a fresh state directory: the
 * daemon comes up unauthenticated and control hands back an AuthURL. IE on
 * 98 cannot open it here (rules.md §13), so the dialog shows the link boxed
 * for a human to open on ANY other device, polls /status every 2 s, and
 * closes itself when the backend reaches Running. */
static HWND g_hAuth = NULL, g_hAuthUrl = NULL, g_hAuthNote = NULL;

static LRESULT CALLBACK auth_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDA_AUTH_CLOSE) {
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_TIMER:
        if (wp == 1) {
            CHAR resp[8192], url[480], *p;   /* 8192: authorized JSON > 1 KB (g98#102) */
            if (!api_http("GET /status", NULL, resp, sizeof(resp))) {
                SetWindowTextA(g_hAuthNote,
                    "Waiting for the node daemon to come up...");
                return 0;
            }
            p = strstr(resp, "\"backendState\":\"");
            if (p && !strncmp(p + 16, "Running", 7)) {
                blog("auth: node authorized and running");
                DestroyWindow(hwnd);   /* WM_DESTROY clears g_hAuth */
                return 0;
            }
            p = strstr(resp, "\"authUrl\":\"");
            if (p) {
                /* +10 lands ON the value's opening quote - json_unescape_str
                 * requires that; +11 skipped it and always parsed empty
                 * (g98#102, measured: "url parsed: (empty)" while the field
                 * held the login URL). */
                p += 10;
                url[0] = 0;
                json_unescape_str((const CHAR **)&p, url, sizeof(url));
                if (url[0]) SetWindowTextA(g_hAuthUrl, url);
            }
        }
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        g_hAuth = NULL;
        g_hAuthUrl = g_hAuthNote = NULL;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void show_auth_wait(void)
{
    WNDCLASSA wc;
    HFONT f;
    if (g_hAuth && IsWindow(g_hAuth)) {
        SetForegroundWindow(g_hAuth);
        return;
    }
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = auth_wndproc;
    wc.hInstance     = GetModuleHandleA(NULL);
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "Ts98Auth";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */
    g_hAuth = CreateWindowExA(WS_EX_DLGMODALFRAME, "Ts98Auth",
                              "TS98 - Authorize this device",
                              WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                              CW_USEDEFAULT, CW_USEDEFAULT, 500, 240,
                              NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!g_hAuth) {
        blog("auth dialog create failed err=%lu", (unsigned long)GetLastError());
        return;
    }
    f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    /* WS_VISIBLE on every child: one created without it stays hidden, and
     * nothing ShowWindows these later (measured: frame only,
     * blank client area) */
    g_hAuthNote = CreateWindowExA(0, "STATIC",
                          "Opening a new account, please authorize it on any device:\r\n",
                          WS_CHILD | WS_VISIBLE, 16, 14, 460, 34, g_hAuth, NULL,
                          GetModuleHandleA(NULL), NULL);
    g_hAuthUrl = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "(waiting for the address from Tailscale...)",
                          WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL,
                          16, 54, 460, 110, g_hAuth, NULL, GetModuleHandleA(NULL), NULL);
    {
        HWND b = CreateWindowExA(0, "BUTTON", "Close",
                          WS_CHILD | WS_VISIBLE, 200, 180, 100, 26, g_hAuth,
                          (HMENU)IDA_AUTH_CLOSE, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hAuthNote, WM_SETFONT, (WPARAM)f, TRUE);
        SendMessageA(g_hAuthUrl, WM_SETFONT, (WPARAM)f, TRUE);
        SendMessageA(b, WM_SETFONT, (WPARAM)f, TRUE);
    }
    SetTimer(g_hAuth, 1, 2000, NULL);
    blog("auth dialog shown");
}

/* First-run setup wizard (g98#102): no profile -> the wizard IS the entry
 * point. Boxed auth URL (open it on ANY other device -- 98's IE cannot
 * load the site, rules.md §13) or an auth key; when the backend reaches
 * Running the dialog closes and the main window opens -- the completion
 * signal. Same routing covers re-auth after wipe or logout.
 *
 * Auth-key submission runs TS98CLI up --auth-key=- hidden (SW_HIDE +
 * CREATE_NEW_CONSOLE) with the key on stdin (g98#144: never argv, which an
 * NT command line exposes) and output into Logs\T98AUTHK.OUT; its first line
 * becomes the status text. No process-handle waits: /status is the honest
 * source. */
#define KEYOUT_F INSTALL_DIR "\\Logs\\T98AUTHK.OUT"
#define NAMEOUT_F INSTALL_DIR "\\Logs\\T98NAME.OUT"   /* g98#115: rename output */
#define ADPOUT_F  INSTALL_DIR "\\Logs\\T98ADPCHK.OUT" /* g98#116: adapter load-check output */

static void open_main_window(void);   /* defined below with the main window */
static void json_escape_dir(char *dst, size_t dstsz, const char *src); /* g98#113: defined with the Settings code */

static HWND   g_hSetup = NULL;
static HWND   g_hSuUrl = NULL, g_hSuKey = NULL, g_hSuStat = NULL;
/* g98#111: the two-page setup flow. P1 = welcome header, subtitle, Continue;
 * P2 = everything auth-related (intro, URL, key label, key field, Authenticate,
 * status, Close). Page 2 children are created hidden and shown explicitly by
 * su_show_page2 (the g98#91b lesson). */
static HWND   g_hSuP1[4], g_hSuP2[9];   /* P1[3] is the welcome image (g98#121) */
static HWND   g_hSuNameEdit = NULL;   /* g98#115: node-name field (auth page) */
static char   g_suNameLast[64] = "";  /* g98#127: last hostname value sent to the daemon */
static int    g_suDaemonUp = 0;       /* g98#140: a /status poll has succeeded — the daemon can take the rename */
/* g98#113: page 3 — the options page shown after auth succeeds: autostart
 * checkbox, Taildrop-accept checkbox, the "change later in Settings" note,
 * Finish. Created hidden; su_show_page3 initializes and shows. */
static HWND   g_hSuP3[7];   /* g98#127: slots 5/6 = Taildrop folder edit + Browse */
static CHAR   g_suUrlSeen[480] = "";  /* last authUrl shown, to not re-set it */
static int    g_suUpSent = 0;         /* POST /up fired once (issues the URL) */
static int    g_suKeyPending = 0;     /* a TS98CLI key run is still in flight */
static int    g_suDone = 0;           /* closed BECAUSE auth succeeded */
static DWORD  g_suKeyAt = 0;
static HWND   g_hSuNote = NULL;       /* g98#112: page-1a status line (adapter check) */
static int    g_suDeadTicks = 0;      /* g98#112: consecutive failed /status polls */
/* g98#114: page 1a — the adapter check as its own screen (human
 *): header, status line (g_hSuNote), screenshot area,
 * Continue. Created hidden; su_show_adapter_page shows and runs the check.
 * The screenshot is TS98ADAPTER.BMP in the install dir — dropping the file
 * there fills the area, no rebuild needed (art arrives from the human). */
static HWND   g_hSuAd[3];
static int    g_suPage = 0;           /* 1 = welcome, 15 = adapter, 2 = auth, 3 = options */

static void su_status(const CHAR *msg)
{
    if (g_hSuStat) SetWindowTextA(g_hSuStat, msg);
}

/* g98#102: the adapter's IP write stays the repair tool's job -- TS98FIX
 * writes the daemon's CURRENT IP to the virtual adapter, logs to
 * TS98FIX.LOG, exits in seconds. Spawned hidden (SW_HIDE +
 * CREATE_NEW_CONSOLE). (g98#123: this was T98SETUP's full setup flow; the
 * wizard owns everything around the tool now.) */
static void su_run_netconf(void)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    /* NULL std handles: the child gets none (measured) */
    memset(&pi, 0, sizeof(pi));
    if (CreateProcessA(REPAIR_EXE, NULL, NULL, NULL, FALSE, CREATE_NEW_CONSOLE,
                       NULL, INSTALL_DIR, &si, &pi)) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);   /* fire-and-forget; TS98FIX.LOG is the record */
        blog("setup: netconf pass spawned hidden");
    } else {
        blog("setup: netconf spawn FAILED err=%lu", (unsigned long)GetLastError());
    }
}

/* The machine is "not set up" when the active profile has no state file:
 * fresh install, wiped identity, or logged out. Cheap and honest. */
static int setup_needed(void)
{
    CHAR p[200];
    wsprintfA(p, "%s\\tailscaled.state", active_dir());
    return GetFileAttributesA(p) == 0xFFFFFFFF;   /* INVALID_SET_FILE_POINTER */
}

static void su_submit_key(HWND hwnd)
{
    CHAR key[256], args[640];
    HANDLE hf;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;

    GetWindowTextA(g_hSuKey, key, (int)sizeof(key));
    if (!key[0]) { su_status("Enter an auth key first."); return; }

    DeleteFileA(KEYOUT_F);
    hf = CreateFileA(KEYOUT_F, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        su_status("Could not open the key-result file.");
        return;
    }
    HANDLE hKeyRead = NULL, hKeyWrite = NULL;
    if (!CreatePipe(&hKeyRead, &hKeyWrite, NULL, 0)) {
        DWORD e = GetLastError();
        CloseHandle(hf);
        blog("setup: key pipe failed err=%lu", (unsigned long)e);
        su_status("Could not prepare the auth-key channel.");
        return;
    }
    SetHandleInformation(hKeyRead, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput  = hKeyRead;
    si.hStdOutput = hf;
    si.hStdError  = hf;
    memset(&pi, 0, sizeof(pi));
    /* g98#144: the key rides stdin, not argv -- an NT command line is
     * readable by other processes and this one carries a secret. The
     * program path is quoted for the space in the install directory. */
    wsprintfA(args, "\"%s\" up --auth-key=-", CLI_EXE);
    if (!CreateProcessA(CLI_EXE, args, NULL, NULL, TRUE, CREATE_NEW_CONSOLE,
                        NULL, INSTALL_DIR, &si, &pi)) {
        DWORD e = GetLastError();
        CloseHandle(hf);
        CloseHandle(hKeyRead);
        CloseHandle(hKeyWrite);
        blog("setup: TS98CLI spawn failed err=%lu", (unsigned long)e);
        su_status("Could not start TS98CLI - is it installed?");
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);   /* never waited on; the timer reads the file */
    CloseHandle(hKeyRead);      /* the child inherited its own duplicate */
    DWORD written = 0;
    WriteFile(hKeyWrite, key, (DWORD)strlen(key), &written, NULL);
    CloseHandle(hKeyWrite);     /* EOF for the child; a failed write is the
                                 * wizard timer's problem, not ours */
    CloseHandle(hf);            /* the child inherited its own duplicate */
    g_suKeyPending = 1;
    g_suKeyAt = GetTickCount();
    su_status("Submitting auth key...");
    blog("setup: auth key submitted");
}

/* g98#112: is the ts98 adapter INSTALLED? Registry facts, no daemon needed
 * (paths measured with a read-only probe on both OSes).
 *   9x  - Class\Net\NNNN instances whose DeviceVxDs contains TS98MIN.SYS;
 *         DeviceVxDs is the discriminator, not the renameable DriverDesc.
 *   NT  - Services\Ts98Miniport (the w2k INF's AddService), cross-checked
 *         against class instances below (g98#127).
 * An unreadable OS version does NOT block setup. */
static int su_adapter_installed(void)
{
    HKEY h = NULL;
    OSVERSIONINFOA oi;
    CHAR name[16], vxd[512], up[512], path[128];
    DWORD type, len, i, j;

    oi.dwOSVersionInfoSize = sizeof(oi);
    if (!GetVersionExA(&oi))
        return 1;

    if (oi.dwMajorVersion < 5) {
        for (i = 0; i < 32; i++) {
            wsprintfA(name, "%04u", i);
            wsprintfA(path, "SYSTEM\\CurrentControlSet\\Services\\Class\\Net\\%s", name);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path,
                    0, KEY_READ, &h) != ERROR_SUCCESS)
                continue;
            len = sizeof(vxd);
            if (RegQueryValueExA(h, "DeviceVxDs", NULL, &type,
                    (LPBYTE)vxd, &len) == ERROR_SUCCESS && type == REG_SZ) {
                vxd[sizeof(vxd) - 1] = 0;
                for (j = 0; vxd[j]; j++)
                    up[j] = (CHAR)toupper((unsigned char)vxd[j]);
                up[j] = 0;
                if (strstr(up, "TS98MIN.SYS")) {
                    RegCloseKey(h);
                    return 1;
                }
            }
            RegCloseKey(h);
        }
        return 0;
    }
    /* g98#127: the service key SURVIVES device uninstall (measured
     * the Win2K guest: Services\Ts98Miniport stayed with state=
     * Running while the device and adapter were gone), so the class
     * instance key -- which uninstall DOES remove -- is the install signal
     * (negative case measured; positive case inference until next reinstall). */
    {
        for (i = 0; i < 64; i++) {
            wsprintfA(name, "%04u", i);
            wsprintfA(path,
                "SYSTEM\\CurrentControlSet\\Control\\Class"
                "\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\%s", name);
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &h) != ERROR_SUCCESS)
                continue;
            len = sizeof(vxd);
            if (RegQueryValueExA(h, "DriverDesc", NULL, &type,
                    (LPBYTE)vxd, &len) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ)) {
                vxd[sizeof(vxd) - 1] = 0;
                for (j = 0; vxd[j]; j++)
                    up[j] = (CHAR)toupper((unsigned char)vxd[j]);
                up[j] = 0;
                if (strstr(up, "TS98")) {
                    RegCloseKey(h);
                    blog("setup: adapter class-key check: found (%s)", vxd);
                    return 1;
                }
            }
            RegCloseKey(h);
        }
        blog("setup: adapter class-key check: not found");
        return 0;
    }
}

static void su_note(const CHAR *msg)
{
    if (g_hSuNote) SetWindowTextA(g_hSuNote, msg);
}

/* g98#116: page-1a verdict lines. The screen is only SHOWN for the two
 * failure cases. */
/* g98#122: human copy. Driver install stays manual (Have Disk
 * from the staged C:\Program Files\TS98\DRIVER folder); automation is
 * deferred to the setup.exe work, not the wizard. */
#define SU_MSG_NOTINSTALLED \
    "Use the Add New Hardware Control Panel or the Device Manager to " \
    "install the driver from the TS98 folder."
#define SU_MSG_NOTRUNNING \
    "TS98 needs a virtual networking adapter installed to connect to " \
    "your tailnet. The driver is installed on your system, but the " \
    "adapter is not responding. Try restarting your computer, or " \
    "reinstalling the driver."

/* g98#116: is the adapter LOADED (not just installed)? The ipconfig /all
 * block is the check (measured, both VMs): NT carries the INF's
 * description string; 9x prints no name but the station MAC, which stays in
 * the 02-54-39 family (provisioning keeps the driver-default prefix).
 * Returns 1 seen / 0 not seen / -1 unknown -- an unverifiable check must not
 * block setup. The not-seen branch (a problem-code devnode binds no
 * transport, so no ipconfig block) is inference; the seen branch is
 * measured. Child spawned hidden like the daemon's console children
 * (g98#82). */
static int su_adapter_running_impl(void)
{
    CHAR out[8192];
    HANDLE hf;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    SECURITY_ATTRIBUTES sa;
    MSG m;
    DWORD n, w, t0;
    const CHAR *needle;
    OSVERSIONINFOA oi;

    /* The output handle MUST be created inheritable (bInheritHandle):
     * on NT, CreateProcess with bInheritHandles=TRUE only passes on
     * handles marked inheritable, and a non-inheritable stdout leaves the
     * child writing to its console buffer - measured on the Win2K guest
     *, T98ADPCHK.OUT stayed 0 bytes twice (with and without
     * CREATE_NEW_CONSOLE) while the same code fills the file on 9x. */
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    DeleteFileA(ADPOUT_F);
    hf = CreateFileA(ADPOUT_F, GENERIC_WRITE, 0, &sa, CREATE_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hf;
    si.hStdError = hf;
    memset(&pi, 0, sizeof(pi));
    if (!CreateProcessA(NULL, "ipconfig.exe /all", NULL, NULL, TRUE,
                        0, NULL, NULL, &si, &pi)) {
        DWORD e = GetLastError();
        CloseHandle(hf);
        blog("setup: adapter-run check: ipconfig spawn failed err=%lu", (unsigned long)e);
        return -1;
    }
    CloseHandle(hf);   /* the child inherited its own duplicate */
    CloseHandle(pi.hThread);
    /* g98#128: pump messages while waiting -- a dead WaitForSingleObject in
     * the Continue handler froze the wizard for ipconfig's whole runtime. */
    t0 = GetTickCount();
    for (;;) {
        w = MsgWaitForMultipleObjectsEx(1, &pi.hProcess, 100,
                        QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        if (w == WAIT_OBJECT_0) break;
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageA(&m);
        }
        if (GetTickCount() - t0 >= 10000) { w = WAIT_TIMEOUT; break; }
    }
    CloseHandle(pi.hProcess);
    if (w != WAIT_OBJECT_0) {
        blog("setup: adapter-run check: ipconfig wait=%lu", w);
        return -1;
    }
    hf = CreateFileA(ADPOUT_F, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return -1;
    if (!ReadFile(hf, out, sizeof(out) - 1, &n, NULL)) n = 0;
    CloseHandle(hf);
    out[n] = 0;

    oi.dwOSVersionInfoSize = sizeof(oi);
    GetVersionExA(&oi);
    needle = (oi.dwMajorVersion < 5) ? "02-54-39" : "ts98 Virtual Network Adapter";
    if (strstr(out, needle)) {
        blog("setup: adapter-run check: seen");
        return 1;
    }
    blog("setup: adapter-run check: NOT seen");
    return 0;
}

/* g98#128: re-entrancy guard -- the pumping wait lets the wizard's timers
 * re-enter the check while the first ipconfig still runs. */
static int g_suAdpChecking;
static int su_adapter_running(void)
{
    int r;
    if (g_suAdpChecking) return -1;
    g_suAdpChecking = 1;
    r = su_adapter_running_impl();
    g_suAdpChecking = 0;
    return r;
}

/* g98#121: page geometry. Every page except the welcome is SU_H tall;
 * the welcome page carries the hero image above the header (SU_H1) and the
 * window re-sizes and re-centers on every page switch. */
#define SU_W  500
#define SU_H  296   /* page 2; 334 -> 296 when the URL box went 4 lines -> 2 */
/* g98#127: the welcome and adapter pages share ONE geometry -- image, header
 * slot, SU_TXT_H text area, button -- so switching between them never
 * resizes the window. g_suHdrSlot is the measured header
 * height (the tallest of the three header strings), set in show_setup. */
#define SU_TXT_H 40
static int g_suHdrSlot = 30;
static int g_suP2ClientH = 270;  /* g98#127: measured auth-page client height */
static int g_suP3ClientH = 260;  /* g98#127: measured options-page client height */
/* page-1 stack (g98#121, layout per): image flush to the
 * client top/left/right (embedded 500 wide -- wider than any client width
 * these frames leave -- so the frame clips a few pixels of sky instead of
 * leaving a gray margin), then ONE gap value (SU_GAP) between image->header,
 * header->subtitle, subtitle->button, and button->window bottom. */
#define SU_IMG_H 375
#define SU_GAP   16
/* page 15 (the adapter-failure page) client height is g_suAdClientH: the
 * header height is measured at creation (g98#127), so it cannot be a
 * constant. Its screenshot is the same 500x375 as the welcome art. */
/* provisional page-1 window height; the real one comes from su_fit_client
 * after the text rows are measured (see below). */
#define SU_H1_EST 535

static void su_size(HWND hwnd, int wh)
{
    MoveWindow(hwnd,
               (GetSystemMetrics(SM_CXSCREEN) - SU_W) / 2,
               (GetSystemMetrics(SM_CYSCREEN) - wh) / 2,
               SU_W, wh, TRUE);
}

/* g98#121: a CreateWindow height is WINDOW height -- the caption and frame
 * eat ~25-30px of it (measured on the Win2K guest: a button placed at
 * a fixed client offset hung over the bottom border). Grow or shrink the
 * window so the CLIENT area is exactly needH tall, keeping it centered. */
static void su_fit_client(HWND hwnd, int needH)
{
    RECT rc;
    int delta;
    GetClientRect(hwnd, &rc);
    delta = needH - (rc.bottom - rc.top);
    if (delta == 0) return;
    GetWindowRect(hwnd, &rc);
    MoveWindow(hwnd, rc.left, rc.top - delta / 2,
               rc.right - rc.left, (rc.bottom - rc.top) + delta, TRUE);
}

/* g98#114/#116: page 1a — shown ONLY on a failure verdict, with the reason.
 * Installing the driver while the page is open needs no relaunch: every
 * Continue click re-runs the full check. */
static void su_show_adapter_page(HWND hwnd, const CHAR *hdr, const CHAR *msg)
{
    CHAR path[260];
    HBITMAP hb;
    int i;
    for (i = 0; i < 4; i++) ShowWindow(g_hSuP1[i], SW_HIDE);
    /* g98#127: the page shares the welcome page's geometry, so the window
     * is already the right size; the fit call only fires if some earlier
     * page left it a different height. g98#127: the header names the
     * actual verdict. */
    SetWindowTextA(g_hSuAd[0], hdr);
    su_fit_client(hwnd, g_suAdClientH);
    /* g98#127: Continue is dead while the verdict is a failure (human
     *) -- a click could only bounce back to this page. The 5 s
     * timer re-runs the check instead, and the button lights up the moment
     * the adapter is healthy, so installing the driver still needs no
     * relaunch. */
    EnableWindow(g_hSuAd[2], FALSE);
    SetTimer(hwnd, 2, 5000, NULL);
    ShowWindow(g_hSuNote, SW_SHOWNORMAL);
    for (i = 0; i < 3; i++) ShowWindow(g_hSuAd[i], SW_SHOWNORMAL);
    su_note(msg);
    /* the embedded screenshot first; a dropped TS98ADAPTER.BMP still wins
     * for anyone who wants to override it (the pre-embedding mechanism) */
    hb = (HBITMAP)LoadImageA(GetModuleHandleA(NULL),
                             MAKEINTRESOURCEA(IDB_ADAPTER), IMAGE_BITMAP, 0, 0,
                             LR_DEFAULTCOLOR);
    if (hb) {
        wsprintfA(path, "%s\\TS98ADAPTER.BMP", INSTALL_DIR);
        {
            HBITMAP fb = (HBITMAP)LoadImageA(NULL, path, IMAGE_BITMAP, 0, 0,
                                             LR_LOADFROMFILE);
            if (fb) hb = fb;   /* the file overrides the resource */
        }
    }
    if (hb) {
        /* STM_SETIMAGE hands ownership to the static — no DeleteObject */
        SendMessageA(g_hSuAd[1], STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)hb);
        blog("setup: adapter screenshot loaded");
    } else {
        blog("setup: no adapter screenshot (resource or TS98ADAPTER.BMP; last err=%lu)",
             (unsigned long)GetLastError());
    }
}

/* g98#115: if the user typed a node name different from the machine name,
 * apply it the way the old T98SETUP's -name did: TS98CLI up --hostname=<name>,
 * hidden, output to Logs\T98NAME.OUT. Fire-and-forget — the rename lands
 * seconds later and /status reflects it. An invalid name is rejected by the
 * CLI's own DNS-rule validation and the node keeps the machine name; the
 * output file is the record. */
static void su_apply_nodename(void)
{
    CHAR want[64], args[384], comp[MAX_COMPUTERNAME_LENGTH + 1];
    HANDLE hf;
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD cl = sizeof(comp), i, j;

    GetWindowTextA(g_hSuNameEdit, want, (int)sizeof(want));
    /* lowercase + strip spaces: the normalization the old T98SETUP -name applied */
    j = 0;
    for (i = 0; want[i]; i++)
        if (want[i] != ' ') want[j++] = (CHAR)tolower((unsigned char)want[i]);
    want[j] = 0;

    comp[0] = 0;
    GetComputerNameA(comp, &cl);
    for (i = 0; comp[i]; i++) comp[i] = (CHAR)tolower((unsigned char)comp[i]);
    if (!want[0] || !strcmp(want, comp)) return;   /* untouched default: nothing to do */
    /* g98#127: change-based, not one-shot -- the page-2 timer calls this
     * while login is still pending, so the name the user typed reaches the
     * daemon BEFORE the browser approval instead of only after it (the old
     * post-Running call is why the console kept the machine name until the
     * user had already authenticated --). */
    /* g98#140: wait for the daemon to answer /status once — measured on win2k,
     * both renames fired while the daemon still refused connections and the
     * dedupe below then blocked every retry, so the name never landed. */
    if (!g_suDaemonUp) return;
    if (!strcmp(want, g_suNameLast)) return;       /* this value already sent */

    DeleteFileA(NAMEOUT_F);
    /* g98#140: bInheritHandle so the CLI's stdout actually reaches this file —
     * on NT a plain CreateFileA handle is not inheritable and T98NAME.OUT
     * stayed 0 bytes, hiding every failure (9x inherits everything anyway). */
    {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = NULL;
        sa.bInheritHandle = TRUE;
        hf = CreateFileA(NAMEOUT_F, GENERIC_WRITE, 0, &sa, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hf == INVALID_HANDLE_VALUE) {
        blog("setup: name apply: cannot open name-out err=%lu", (unsigned long)GetLastError());
        return;
    }
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hf;
    si.hStdError = hf;
    memset(&pi, 0, sizeof(pi));
    wsprintfA(args, "\"%s\" up --hostname=%s", CLI_EXE, want);
    if (!CreateProcessA(CLI_EXE, args, NULL, NULL, TRUE, CREATE_NEW_CONSOLE,
                        NULL, INSTALL_DIR, &si, &pi)) {
        DWORD e = GetLastError();
        CloseHandle(hf);
        blog("setup: name apply: TS98CLI spawn failed err=%lu", (unsigned long)e);
        return;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hf);
    lstrcpynA(g_suNameLast, want, sizeof(g_suNameLast));
    blog("setup: node name %s applying via up --hostname (Logs\\T98NAME.OUT)", want);
}

/* g98#113: after auth the flow lands here instead of closing: the two
 * Settings-page options, presented once, with current state as the initial
 * checkbox values (autostart from the Run key, Taildrop from the daemon —
 * the same reads the Settings tab makes). */
static void su_show_page3(HWND hwnd)
{
    CHAR resp[256], dir[260], *p;
    int i;
    KillTimer(hwnd, 1);
    /* ALL nine page-2 controls hide: the loop used to stop at 7 and the
     * node-name label + field (g98#115, slots 7-8) stayed visible on top of
     * the options page - the garbled page measured on the Win98 guest. */
    for (i = 0; i < 9; i++) ShowWindow(g_hSuP2[i], SW_HIDE);
    SendMessageA(g_hSuP3[1], BM_SETCHECK,
                 run_ts98_exists() ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageA(g_hSuP3[2], BM_SETCHECK, BST_UNCHECKED, 0);
    dir[0] = 0;
    if (api_http("GET /settings", NULL, resp, sizeof(resp))) {
        /* \"recvFiles\": is 12 bytes — the value starts right after the colon */
        p = strstr(resp, "\"recvFiles\":");
        SendMessageA(g_hSuP3[2], BM_SETCHECK,
                     (p && strncmp(p + 12, "true", 4) == 0) ? BST_CHECKED : BST_UNCHECKED, 0);
        /* g98#127: the current Taildrop folder seeds the picker field */
        p = strstr(resp, "\"taildropDir\":\"");
        if (p) {
            p += 15;
            json_unescape_str((const CHAR **)&p, dir, sizeof(dir));
        }
    }
    if (!dir[0]) mydocs_taildrop_path(dir, sizeof(dir));
    SetWindowTextA(g_hSuP3[5], dir);
    for (i = 0; i < 7; i++) ShowWindow(g_hSuP3[i], SW_SHOWNORMAL);
    su_size(hwnd, SU_H);
    su_fit_client(hwnd, g_suP3ClientH);
    blog("setup: options page shown");
}

/* Finish: apply the two options with the same machinery the Settings tab
 * uses (Run key for autostart, PUT /settings for the Taildrop half; the
 * folder is the resolved default, My Documents\\Taildrop). Then the window
 * goes down and WM_DESTROY's g_suDone path does the netconf pass and opens
 * the main window — the completion signal is unchanged. */
static void su_finish(HWND hwnd)
{
    CHAR body[384], esc[520], dir[260], resp[256];
    const CHAR *src;
    int autoOn, recvOn, el = 0;
    autoOn = (SendMessageA(g_hSuP3[1], BM_GETCHECK, 0, 0) == BST_CHECKED);
    recvOn = (SendMessageA(g_hSuP3[2], BM_GETCHECK, 0, 0) == BST_CHECKED);
    if (autoOn && !run_ts98_exists()) run_ts98_set();
    else if (!autoOn && run_ts98_exists()) run_ts98_del();
    dir[0] = 0;
    GetWindowTextA(g_hSuP3[5], dir, (int)sizeof(dir));   /* g98#127: the user's pick */
    if (!dir[0] && !mydocs_taildrop_path(dir, sizeof(dir))) dir[0] = 0;
    src = "{\"recvFiles\":";
    for (; *src; ) body[el++] = *src++;
    if (recvOn) { body[el++] = 't'; body[el++] = 'r'; body[el++] = 'u'; body[el++] = 'e'; }
    else        { body[el++] = 'f'; body[el++] = 'a'; body[el++] = 'l'; body[el++] = 's'; body[el++] = 'e'; }
    src = ",\"taildropDir\":\"";
    for (; *src; ) body[el++] = *src++;
    json_escape_dir(esc, sizeof(esc), dir);
    src = esc;
    for (; *src; ) body[el++] = *src++;
    body[el++] = '"';
    body[el++] = '}';
    body[el] = 0;
    if (api_http("PUT /settings", body, resp, sizeof(resp)))
        blog("setup page3: options recorded");
    else
        blog("setup page3: daemon did not record options");
    DestroyWindow(hwnd);
}

/* g98#111: advance to the auth page. The status poll timer starts HERE, not
 * at window creation: reading the welcome page costs no HTTP, and /up (which
 * issues the auth URL) fires on the first tick after the user is looking. */
static void su_show_page2(HWND hwnd)
{
    int i;
    KillTimer(hwnd, 2);   /* g98#127: the adapter re-check stops with the page */
    for (i = 0; i < 4; i++) ShowWindow(g_hSuP1[i], SW_HIDE);
    su_size(hwnd, SU_H);
    su_fit_client(hwnd, g_suP2ClientH);  /* g98#127: Close stays inside on
                                          * every OS frame metric */
    for (i = 0; i < 9; i++) ShowWindow(g_hSuP2[i], SW_SHOWNORMAL);
    ShowWindow(g_hSuNote, SW_HIDE);
    for (i = 0; i < 3; i++) ShowWindow(g_hSuAd[i], SW_HIDE);
    g_suPage = 2;
    SetWindowTextA(hwnd, "TS98 - Authenticate this node");
    SetTimer(hwnd, 1, 2000, NULL);
}

static LRESULT CALLBACK setup_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDA_SU_CONT) {
            if (g_suPage == 1 || g_suPage == 15) {
                /* g98#116: a healthy machine NEVER sees page 1a — the check
                 * runs here and only a failure verdict shows the screen.
                 * Page 15 re-runs everything on every click, so installing
                 * or fixing the driver while the page is open needs no
                 * relaunch. */
                if (!su_adapter_installed()) {
                    g_suPage = 15;
                    su_show_adapter_page(hwnd, "Missing virtual adapter",
                                         SU_MSG_NOTINSTALLED);
                    return 0;
                }
                if (su_adapter_running() == 0) {
                    g_suPage = 15;
                    su_show_adapter_page(hwnd, "Broken virtual adapter",
                                         SU_MSG_NOTRUNNING);
                    return 0;
                }
                blog("setup: adapter healthy - auth page shown directly");
                su_show_page2(hwnd);
                return 0;
            }
        }
        if (LOWORD(wp) == IDA_SU_KEY)   { su_submit_key(hwnd); return 0; }
        if (LOWORD(wp) == IDA_SU_FINISH){ su_finish(hwnd); return 0; }
        if (LOWORD(wp) == IDA_SU_CLOSE) { DestroyWindow(hwnd); return 0; }
        /* g98#127: the options page's Taildrop folder picker (same shell
         * dialog the Settings tab uses) */
        if (LOWORD(wp) == IDA_BROWSE) {
            CHAR cur[260], pick[260];
            GetWindowTextA(g_hSuP3[5], cur, sizeof(cur));
            if (browse_folder(hwnd, cur, pick, sizeof(pick)))
                SetWindowTextA(g_hSuP3[5], pick);
            return 0;
        }
        break;
    case WM_TIMER:
        /* g98#127: while the adapter page shows a failure, re-run the check
         * every 5 s; a healthy result enables Continue (clicking it then
         * takes the normal path to the auth page). */
        if (wp == 2) {
            if (g_suPage != 15) { KillTimer(hwnd, 2); return 0; }
            if (su_adapter_installed() && su_adapter_running() == 1) {
                EnableWindow(g_hSuAd[2], TRUE);
                KillTimer(hwnd, 2);
                blog("setup: adapter healthy - Continue enabled");
            }
            return 0;
        }
        if (wp == 1) {
            /* 8192, not 1024: an AUTHORIZED node's /status (self block +
             * peers) runs past a kilobyte and truncated at 1023 bytes in
             * testing (g98#102, measured on the Win98 guest) */
            CHAR resp[8192], url[480], *p;
            /* g98#127: push a node-name change while the page is open --
             * change-based inside, so this is a no-op unless the field
             * moved since the last send */
            su_apply_nodename();
            if (!api_http("GET /status", NULL, resp, sizeof(resp))) {
                /* g98#112: the daemon refuses to start without the driver, so
                 * silence stretching past a passed pre-flight check means the
                 * adapter may be installed but not LOADING - say that after
                 * a few dead polls instead of waiting forever. */
                g_suDeadTicks++;
                if (g_suDeadTicks >= 5)
                    su_status("Still waiting for the node daemon. The TS98 virtual "
                              "network adapter may not be functional. Check Device "
                              "Manager, or try restarting your PC.");
                else
                    su_status("Waiting for the node daemon to come up...");
                return 0;
            }
            g_suDeadTicks = 0;
            g_suDaemonUp = 1;   /* g98#140: daemon reachable — renames may fire */
            blog("setup tick: status resp %lu bytes", (unsigned long)strlen(resp));
            /* First tick with the daemon up: request the login so the
             * control plane issues the auth URL - the same call the old T98SETUP's
             * trigger makes. */
            if (!g_suUpSent) {
                g_suUpSent = 1;
                api_http("POST /up", NULL, resp, sizeof(resp));
                blog("setup: login triggered via /up");
            }
            p = strstr(resp, "\"backendState\":\"");
            if (p && !strncmp(p + 16, "Running", 7)) {
                blog("setup: authorized and running");
                g_suDone = 1;
                su_apply_nodename();   /* g98#115: rename if the user changed it */
                su_show_page3(hwnd);   /* g98#113: options page before done */
                return 0;
            }
            p = strstr(resp, "\"authUrl\":\"");
            blog("setup tick: authUrl field %s", p ? "found" : "absent");
            if (p) {
                p += 10;   /* ON the value's opening quote; see auth_wndproc */
                url[0] = 0;
                json_unescape_str((const CHAR **)&p, url, sizeof(url));
                blog("setup tick: url parsed: %s", url[0] ? url : "(empty)");
                if (url[0] && strcmp(url, g_suUrlSeen)) {
                    lstrcpynA(g_suUrlSeen, url, sizeof(g_suUrlSeen));
                    if (!SetWindowTextA(g_hSuUrl, url))
                        blog("setup tick: SetWindowText FAILED err=%lu",
                             (unsigned long)GetLastError());
                    su_status("Open the link above on another device to sign in.");
                }
            }
            /* Auth-key follow-up: the child holds KEYOUT_F exclusively while
             * it runs, so a sharing violation means "still working"; a
             * successful open means it exited and the first MEANINGFUL line
             * is the answer (measured: the raw first line was a
             * Go-runtime banner that overflowed the status box -- runtime
             * diagnostics and version Warning: lines are skipped, survivor
             * capped to two lines). */
            if (g_suKeyPending) {
                CHAR buf[640], line[160], m[220];
                DWORD n = 0, e;
                HANDLE hf;
                hf = CreateFileA(KEYOUT_F, GENERIC_READ,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
                e = GetLastError();
                if (hf != INVALID_HANDLE_VALUE) {
                    ReadFile(hf, buf, (int)sizeof(buf) - 1, &n, NULL);
                    CloseHandle(hf);
                    buf[n] = 0;
                    line[0] = 0;
                    {
                        CHAR *lp = buf;
                        while (*lp && !line[0]) {
                            CHAR *nl = strchr(lp, '\n');
                            CHAR *s = lp;
                            int len;
                            if (nl) *nl = 0;
                            while (*s == '\r' || *s == ' ') s++;
                            len = (int)strlen(s);
                            while (len > 0 && s[len-1] == '\r') s[--len] = 0;
                            if (len > 0 && strncmp(s, "runtime", 7) != 0 &&
                                     !strstr(s, "win98se-fork") &&
                                     strncmp(s, "Warning:", 8) != 0)
                                lstrcpynA(line, s, sizeof(line));
                            if (!nl) break;
                            lp = nl + 1;
                        }
                    }
                    g_suKeyPending = 0;
                    if (line[0]) {
                        if ((int)strlen(line) > 84) {
                            line[84] = 0;
                            strcat(line, "...");
                        }
                        wsprintfA(m, "Key result: %s", line);
                        su_status(m);
                        blog("setup: key result: %s", line);
                    } else {
                        su_status("Key accepted; waiting for the node to come up...");
                        blog("setup: key run had no readable result line");
                    }
                } else if (e != ERROR_SHARING_VIOLATION &&
                           GetTickCount() - g_suKeyAt > 20000) {
                    g_suKeyPending = 0;
                    su_status("TS98CLI never answered - check the key, then retry.");
                    blog("setup: key run produced no file");
                }
            }
        }
        return 0;
    case WM_PAINT: {
        /* g98#124 diagnostics: first paints of the process, capped */
        static int npaint = 0;
        if (npaint < 3) { npaint++; blog("setup: WM_PAINT #%d", npaint); }
        return DefWindowProcA(hwnd, msg, wp, lp);
    }
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        g_hSetup = NULL;
        g_hSuUrl = g_hSuKey = g_hSuStat = NULL;
        g_hSuNote = NULL;
        g_suDeadTicks = 0;
        g_suPage = 0;
        g_suNameLast[0] = 0;   /* g98#127: a fresh wizard run re-sends the name */
        memset(g_hSuAd, 0, sizeof(g_hSuAd));
        memset(g_hSuP1, 0, sizeof(g_hSuP1));
        memset(g_hSuP2, 0, sizeof(g_hSuP2));
        memset(g_hSuP3, 0, sizeof(g_hSuP3));
        g_suUrlSeen[0] = 0;
        g_suUpSent = 0;
        g_suKeyPending = 0;
        /* Auth succeeded: the main window IS the completion signal.
         * A plain Close means "not now" - do not re-show until next launch. */
        if (g_suDone) {
            g_suDone = 0;
            su_run_netconf();
            open_main_window();
        } else {
            g_suDismissed = 1;
            blog("setup dialog dismissed without auth");
        }
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* Welcome header font: created once, NEVER deleted -- deleting the handle
 * immediately after WM_SETFONT breaks on Win98 only (9x GDI frees the font
 * data and the static falls back to the default face; NT refcounts and
 * survives; measured, both VMs). Face name stays EMPTY so each
 * OS mapper picks its own native bold UI face ("MS Sans Serif" does not
 * exist on NT). */
static HFONT g_hSuHead = NULL;

static void show_setup(void)
{
    WNDCLASSA wc;
    HFONT f;
    HWND c;
    int sw, sh, ww = SU_W, wh = SU_H1_EST;
    if (g_hSetup && IsWindow(g_hSetup)) {
        SetForegroundWindow(g_hSetup);
        return;
    }
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = setup_wndproc;
    wc.hInstance     = GetModuleHandleA(NULL);
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "Ts98Setup";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */
    /* Centered on screen - CW_USEDEFAULT parked it in the corner
     *. */
    sw = GetSystemMetrics(SM_CXSCREEN);
    sh = GetSystemMetrics(SM_CYSCREEN);
    g_hSetup = CreateWindowExA(WS_EX_DLGMODALFRAME, "Ts98Setup",
                               "Welcome to TS98",
                               WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                               (sw - ww) / 2, (sh - wh) / 2, ww, wh,
                               NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!g_hSetup) {
        blog("setup dialog create failed err=%lu", (unsigned long)GetLastError());
        return;
    }
    f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    /* page 1: the welcome (g98#111; art added g98#121) */
    /* the welcome art: 500x375 (the source 1024x768, same 4:3), embedded as
     * a 24-bit DIB resource -- self-contained, no install-dir file to ship.
     * Placed at the client origin and wider than the client area on purpose:
     * the frame clips the right edge instead of leaving a gray border. */
    g_hSuP1[3] = CreateWindowExA(0, "STATIC", "",
                        WS_CHILD | WS_VISIBLE | SS_BITMAP, 0, 0, 500, SU_IMG_H,
                        g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    {
        HBITMAP hb = (HBITMAP)LoadImageA(GetModuleHandleA(NULL),
                        MAKEINTRESOURCEA(IDB_WELCOME), IMAGE_BITMAP, 0, 0,
                        LR_DEFAULTCOLOR);
        if (hb) {
            /* STM_SETIMAGE hands ownership to the static -- no DeleteObject */
            SendMessageA(g_hSuP1[3], STM_SETIMAGE, IMAGE_BITMAP, (LPARAM)hb);
            blog("setup: welcome image loaded");
        } else {
            blog("setup: welcome image load failed err=%lu", (unsigned long)GetLastError());
        }
    }
    if (!g_hSuHead)
        g_hSuHead = CreateFontA(-26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                     DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                     DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, "");
    /* g98#121: the rows stack on MEASURED text heights, so SU_GAP is the
     * visible padding between rendered ink -- image -> header -> subtitle ->
     * button -> window bottom all use the same 16px. Fixed box guesses left
     * the one-line subtitle floating and clipped the button (the Win2K guest,
     * measured). */
    {
        RECT r;
        HDC dc = GetDC(NULL);
        HGDIOBJ old;
        int hdrH, hdrA1, hdrA2, subH, yH, yS, yB;
        const CHAR *subtxt =
            "An experimental Tailscale client for Windows 98 Second Edition, ME, and 2000.";
        old = SelectObject(dc, g_hSuHead);
        r.left = 0; r.top = 0; r.right = 468; r.bottom = 0;
        DrawTextA(dc, "Welcome to TS98", -1, &r, DT_CALCRECT | DT_CENTER);
        hdrH = r.bottom - r.top;
        /* g98#127: one header slot sized for the tallest of the three
         * header strings, shared by both pages */
        r.left = 0; r.top = 0; r.right = 478; r.bottom = 0;
        DrawTextA(dc, "Missing virtual adapter", -1, &r,
                  DT_CALCRECT | DT_CENTER | DT_WORDBREAK);
        hdrA1 = r.bottom - r.top;
        DrawTextA(dc, "Broken virtual adapter", -1, &r,
                  DT_CALCRECT | DT_CENTER | DT_WORDBREAK);
        hdrA2 = r.bottom - r.top;
        g_suHdrSlot = hdrH;
        if (hdrA1 > g_suHdrSlot) g_suHdrSlot = hdrA1;
        if (hdrA2 > g_suHdrSlot) g_suHdrSlot = hdrA2;
        old = SelectObject(dc, f);
        r.left = 0; r.top = 0; r.right = 420; r.bottom = 0;
        DrawTextA(dc, subtxt, -1, &r, DT_CALCRECT | DT_CENTER | DT_WORDBREAK);
        subH = r.bottom - r.top;
        SelectObject(dc, old);
        ReleaseDC(NULL, dc);
        blog("setup: welcome text metrics hdr=%d sub=%d slot=%d",
             hdrH, subH, g_suHdrSlot);

        yH = SU_IMG_H + SU_GAP;
        yS = yH + g_suHdrSlot + SU_GAP;
        yB = yS + SU_TXT_H + SU_GAP;
        g_hSuP1[0] = CreateWindowExA(0, "STATIC", "Welcome to TS98",
                            WS_CHILD | WS_VISIBLE | SS_CENTER, 16, yH, 468, hdrH,
                            g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP1[0], WM_SETFONT, (WPARAM)g_hSuHead, TRUE);
        g_hSuP1[1] = CreateWindowExA(0, "STATIC", subtxt,
                            WS_CHILD | WS_VISIBLE | SS_CENTER, 40, yS, 420, SU_TXT_H,
                            g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP1[1], WM_SETFONT, (WPARAM)f, TRUE);
        g_hSuP1[2] = CreateWindowExA(0, "BUTTON", "Continue",
                            WS_CHILD | WS_VISIBLE, 200, yB, 100, 28, g_hSetup,
                            (HMENU)IDA_SU_CONT, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP1[2], WM_SETFONT, (WPARAM)f, TRUE);
        su_fit_client(g_hSetup, yB + 28 + SU_GAP);
    }
    g_suPage = 1;

    /* page 2: authentication (created hidden; su_show_page2 shows) */
    /* g98#127: no hand-placed line breaks -- paragraphs wrap at the full
     * text width, rows chain off MEASURED text heights, and su_show_page2
     * fits the client area to g_suP2ClientH so Close cannot hang off the
     * bottom (measured on the Win2K guest: W2K's frame eats more client
     * than 98's and Close was cut off at SU_H=296). */
    const CHAR *suTopTxt =
        "To add this system to your tailnet, you'll need to authenticate. "
        "Type the URL below into a modern browser (NOT the installed copy "
        "of Internet Explorer) and log in as you normally would.";
    const CHAR *suKeyTxt =
        "You may also use an auth key. In the Tailscale console, navigate "
        "to Settings, then Keys, then generate a new key.";
    int suTopH, suKeyH, suY;
    {
        RECT r;
        HDC dc = GetDC(NULL);
        r.left = 0; r.top = 0; r.right = 468; r.bottom = 0;
        DrawTextA(dc, suTopTxt, -1, &r, DT_CALCRECT | DT_WORDBREAK);
        suTopH = r.bottom - r.top;
        r.left = 0; r.top = 0; r.right = 468; r.bottom = 0;
        DrawTextA(dc, suKeyTxt, -1, &r, DT_CALCRECT | DT_WORDBREAK);
        suKeyH = r.bottom - r.top;
        ReleaseDC(NULL, dc);
    }
    suY = 12;
    g_hSuP2[0] = CreateWindowExA(0, "STATIC", suTopTxt,
                        WS_CHILD, 16, suY, 468, suTopH, g_hSetup, NULL,
                        GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuP2[0], WM_SETFONT, (WPARAM)f, TRUE);
    suY += suTopH + 4;   /* g98#127: tighter under the intro paragraph */
    /* Full-window-width, two lines tall: a login URL sits on one line with
     * room to spare. */
    g_hSuP2[1] = g_hSuUrl = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT",
                        "Waiting for authentication address from Tailscale. "
                        "This may take a minute.",
                        WS_CHILD | ES_MULTILINE | ES_READONLY |
                        ES_AUTOVSCROLL | ES_NOHIDESEL,
                        16, suY, 468, 38, g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuUrl, WM_SETFONT, (WPARAM)f, TRUE);
    suY += 38 + 8;
    /* g98#115: node name, auto-populated with the computer name */
    g_hSuP2[7] = CreateWindowExA(0, "STATIC", "Node name:",
                        WS_CHILD, 16, suY + 2, 76, 20, g_hSetup, NULL,
                        GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuP2[7], WM_SETFONT, (WPARAM)f, TRUE);
    {
        CHAR comp[MAX_COMPUTERNAME_LENGTH + 1];
        DWORD cl = sizeof(comp);
        comp[0] = 0;
        GetComputerNameA(comp, &cl);
        g_hSuP2[8] = g_hSuNameEdit = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT",
                        comp, WS_CHILD | ES_AUTOHSCROLL,
                        96, suY, 388, 24, g_hSetup, NULL,
                        GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuNameEdit, WM_SETFONT, (WPARAM)f, TRUE);
    }
    suY += 24 + 10;
    g_hSuP2[2] = CreateWindowExA(0, "STATIC", suKeyTxt,
                        WS_CHILD, 16, suY, 468, suKeyH, g_hSetup, NULL,
                        GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuP2[2], WM_SETFONT, (WPARAM)f, TRUE);
    suY += suKeyH + 6;
    g_hSuP2[3] = g_hSuKey = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                        WS_CHILD | ES_AUTOHSCROLL,
                        16, suY, 368, 24, g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuKey, WM_SETFONT, (WPARAM)f, TRUE);
    g_hSuP2[4] = c = CreateWindowExA(0, "BUTTON", "Authenticate",
                        WS_CHILD, 392, suY - 1, 92, 26, g_hSetup,
                        (HMENU)IDA_SU_KEY, GetModuleHandleA(NULL), NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)f, TRUE);
    suY += 26 + 8;
    /* the status box is three lines tall (g98#127): the dead-daemon message
     * runs to three wrapped lines at this width, and a clipped status is how
     * the last one read on the Win2K guest */
    g_hSuP2[5] = g_hSuStat = CreateWindowExA(0, "STATIC", "Starting the node...",
                        WS_CHILD, 16, suY, 468, 44, g_hSetup, NULL,
                        GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuStat, WM_SETFONT, (WPARAM)f, TRUE);
    suY += 44 + 6;
    g_hSuP2[6] = c = CreateWindowExA(0, "BUTTON", "Close",
                        WS_CHILD, 200, suY, 100, 26, g_hSetup,
                        (HMENU)IDA_SU_CLOSE, GetModuleHandleA(NULL), NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)f, TRUE);
    g_suP2ClientH = suY + 26 + 10;
    blog("setup: auth page metrics topH=%d keyH=%d clientH=%d",
         suTopH, suKeyH, g_suP2ClientH);

    /* page 3: options after auth (g98#113; created hidden) */
    /* g98#127 layout: "You're all set!" in the welcome page's big
     * font, the two options, and a folder picker for Taildrop (the daemon
     * default is My Documents\Taildrop; Browse overrides it). Chained off
     * the shared header slot; su_show_page3 fits the window to g_suP3ClientH. */
    {
        int y3 = 24;
        g_hSuP3[0] = CreateWindowExA(0, "STATIC", "You're all set!",
                            WS_CHILD | SS_CENTER, 16, y3, 468, g_suHdrSlot,
                            g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP3[0], WM_SETFONT, (WPARAM)g_hSuHead, TRUE);
        y3 += g_suHdrSlot + 20;
        g_hSuP3[1] = CreateWindowExA(0, "BUTTON", "Start TS98 when Windows starts",
                            WS_CHILD | BS_AUTOCHECKBOX, 40, y3, 420, 22, g_hSetup,
                            NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP3[1], WM_SETFONT, (WPARAM)f, TRUE);
        y3 += 22 + 10;
        g_hSuP3[2] = CreateWindowExA(0, "BUTTON", "Accept files over Taildrop",
                            WS_CHILD | BS_AUTOCHECKBOX, 40, y3, 420, 22, g_hSetup,
                            NULL, GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP3[2], WM_SETFONT, (WPARAM)f, TRUE);
        y3 += 22 + 6;
        g_hSuP3[5] = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                            WS_CHILD | ES_AUTOHSCROLL,
                            40, y3, 330, 24, g_hSetup, NULL,
                            GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP3[5], WM_SETFONT, (WPARAM)f, TRUE);
        g_hSuP3[6] = c = CreateWindowExA(0, "BUTTON", "Browse...",
                            WS_CHILD, 378, y3 - 1, 90, 26, g_hSetup,
                            (HMENU)IDA_BROWSE, GetModuleHandleA(NULL), NULL);
        SendMessageA(c, WM_SETFONT, (WPARAM)f, TRUE);
        y3 += 24 + 14;
        g_hSuP3[3] = CreateWindowExA(0, "STATIC",
                            "You can change these selections later in Settings.",
                            WS_CHILD | SS_CENTER, 16, y3, 468, 20, g_hSetup, NULL,
                            GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hSuP3[3], WM_SETFONT, (WPARAM)f, TRUE);
        y3 += 20 + 16;
        g_hSuP3[4] = c = CreateWindowExA(0, "BUTTON", "Finish",
                            WS_CHILD, 200, y3, 100, 28, g_hSetup,
                            (HMENU)IDA_SU_FINISH, GetModuleHandleA(NULL), NULL);
        SendMessageA(c, WM_SETFONT, (WPARAM)f, TRUE);
        g_suP3ClientH = y3 + 28 + 16;
    }

    /* Page 1a adapter check (g98#114): created hidden; the status line is
     * g_hSuNote. SS_BITMAP is what makes a static PAINT an STM_SETIMAGE
     * image -- SS_REALSIZEIMAGE alone only sizes it (measured on the Win2K guest
     *: control showed bare button-face grey while the log claimed
     * the image loaded). */
    g_hSuAd[1] = CreateWindowExA(0, "STATIC", "",
                        WS_CHILD | SS_BITMAP | SS_REALSIZEIMAGE, 0, 0, 500, SU_IMG_H,
                        g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    /* g98#127: the header slot and text area are the welcome page's; the
     * client height computed here equals the welcome page's, so the
     * welcome -> adapter switch never resizes. The header TEXT is set per
     * verdict by su_show_adapter_page. */
    g_suAdHdrH = g_suHdrSlot;
    g_hSuAd[0] = CreateWindowExA(0, "STATIC", "Missing virtual adapter",
                        WS_CHILD | SS_CENTER, 11, SU_IMG_H + SU_GAP, 478, g_suAdHdrH,
                        g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuAd[0], WM_SETFONT, (WPARAM)g_hSuHead, TRUE);
    g_hSuNote = CreateWindowExA(0, "STATIC", "",
                        WS_CHILD | SS_CENTER, 16,
                        SU_IMG_H + 2 * SU_GAP + g_suAdHdrH,
                        468, SU_TXT_H, g_hSetup, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hSuNote, WM_SETFONT, (WPARAM)f, TRUE);
    g_hSuAd[2] = c = CreateWindowExA(0, "BUTTON", "Continue",
                        WS_CHILD, 200,
                        SU_IMG_H + 3 * SU_GAP + g_suAdHdrH + SU_TXT_H, 100, 28,
                        g_hSetup, (HMENU)IDA_SU_CONT, GetModuleHandleA(NULL), NULL);
    SendMessageA(c, WM_SETFONT, (WPARAM)f, TRUE);
    g_suAdClientH = SU_IMG_H + 4 * SU_GAP + g_suAdHdrH + SU_TXT_H + 28;
    blog("setup: adapter page client h=%d slot=%d", g_suAdClientH, g_suHdrSlot);
    /* g98#124 diagnostics: the W2K "created but not on screen" case needs
     * the window's actual geometry and mapped state in the log. */
    {   RECT wr;
        GetWindowRect(g_hSetup, &wr);
        blog("setup dialog shown: rect (%ld,%ld)-(%ld,%ld) visible=%d",
             wr.left, wr.top, wr.right, wr.bottom,
             (int)IsWindowVisible(g_hSetup));
    }
}

/* Show one tab's controls: 0 = Settings, 1 = Accounts, 2 = About. The
 * controls are plain children of the window laid over the tab control's
 * display area — no page
 * windows, which keeps the z-order and repaints trivial on 98. */
static void about_show_page(int which)
{
    int set = (which == 0), acct = (which == 1), i_v;
    ShowWindow(g_hAbText,  (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hAbIcon,  (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hAbTitle, (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
    ShowWindow(g_hAbTag,   (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
    for (i_v = 0; i_v < 3; i_v++) {
        ShowWindow(g_hAbVL[i_v], (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
        ShowWindow(g_hAbVV[i_v], (set || acct) ? SW_HIDE : SW_SHOWNORMAL);
    }
    ShowWindow(g_hStAuto,  set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStRecv,  set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStAllow, set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStLbl,   set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStDir,   set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStBrowse,set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStNote,  set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStUpdChk, set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hStUpdAuto, set ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcLbl,   acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcList,  acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcInfo,  acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcNote,  acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcSwitch,acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcLogout,acct ? SW_SHOWNORMAL : SW_HIDE);
    ShowWindow(g_hAcAdd,   acct ? SW_SHOWNORMAL : SW_HIDE);
    /* g98#99: the refresh talks to the daemon over HTTP and can block for
     * seconds; posting it lets the tab PAINT first — with the previous
     * rows still in place — instead of popping in blank. */
    if (acct) {
        if (g_hAbout) PostMessageA(g_hAbout, WM_ACCT_REFRESH, 0, 0);
        else          accounts_refresh();
    }
}

/* JSON-escape src into dst (backslash and quote only — folder paths carry
 * neither control chars nor unicode on 98). */
static void json_escape_dir(char *dst, size_t dstsz, const char *src)
{
    size_t d = 0;
    for (; *src && d + 2 < dstsz; src++) {
        if (*src == '\\' || *src == '"') dst[d++] = '\\';
        dst[d++] = *src;
    }
    dst[d] = 0;
}

/* Un-escape one JSON string value from resp starting at *pp (positioned on
 * the opening quote) into out; advances *pp past the closing quote. */
static void json_unescape_str(const char **pp, char *out, size_t outsz)
{
    size_t d = 0;
    const char *p = *pp;
    if (*p != '"') { out[0] = 0; return; }
    p++;
    while (*p && d + 1 < outsz) {
        if (*p == '"') { p++; break; }
        if (*p == '\\' && p[1]) p++;
        out[d++] = *p++;
    }
    out[d] = 0;
    *pp = p;
}

/* Case-insensitive compare of the folder field against the baseline: 98
 * paths differ in case depending on who typed them, and a case-only edit is
 * not a change worth lighting Apply for (g98#85). */
static int st_dir_same(void)
{
    CHAR cur[260];
    const CHAR *a, *b;
    GetWindowTextA(g_hStDir, cur, sizeof(cur));
    a = (const CHAR *)cur; b = (const CHAR *)g_stBaseDir;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'a' && ca <= 'z') ca -= 32;
        if (cb >= 'a' && cb <= 'z') cb -= 32;
        if (ca != cb) return 0;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

/* Any control differs from the baseline? (g98#85) */
static int settings_dirty(void)
{
    return ((int)SendMessageA(g_hStAuto, BM_GETCHECK, 0, 0) != g_stBaseAuto)
        || ((int)SendMessageA(g_hStRecv, BM_GETCHECK, 0, 0) != g_stBaseRecv)
        || ((int)SendMessageA(g_hStAllow, BM_GETCHECK, 0, 0) != g_stBaseAllow)
        || ((int)SendMessageA(g_hStUpdChk, BM_GETCHECK, 0, 0) != g_stBaseUpdChk)
        || ((int)SendMessageA(g_hStUpdAuto, BM_GETCHECK, 0, 0) != g_stBaseUpdAuto)
        || !st_dir_same();
}

/* Apply lights up only while something changed. Safe to
 * call before the button exists; programmatic BM_SETCHECK/SetWindowText fire
 * no notifications, so loading the page never trips it. */
static void settings_update_apply(void)
{
    if (g_hStApply)
        EnableWindow(g_hStApply, settings_dirty());
}

/* Snapshot the current control values as the new baseline and dim Apply. */
static void settings_capture(void)
{
    g_stBaseAuto = (int)SendMessageA(g_hStAuto, BM_GETCHECK, 0, 0);
    g_stBaseRecv = (int)SendMessageA(g_hStRecv, BM_GETCHECK, 0, 0);
    g_stBaseAllow = (int)SendMessageA(g_hStAllow, BM_GETCHECK, 0, 0);
    g_stBaseUpdChk = (int)SendMessageA(g_hStUpdChk, BM_GETCHECK, 0, 0);
    g_stBaseUpdAuto = (int)SendMessageA(g_hStUpdAuto, BM_GETCHECK, 0, 0);
    GetWindowTextA(g_hStDir, g_stBaseDir, sizeof(g_stBaseDir));
    if (g_hStApply) EnableWindow(g_hStApply, FALSE);
}

/* Apply (button or OK): write the Run key to match the checkbox, then PUT
 * the Taildrop settings to the daemon. A daemon that is not answering simply
 * does not record the Taildrop half — the blog says so. Either way the new
 * values become the baseline, so Apply dims itself afterwards (g98#85). */
static void settings_apply(void)
{
    CHAR body[640], esc[520], resp[256], dir[260];
    int autoOn, recvOn, allowOn, el = 0;
    const CHAR *src;
    GetWindowTextA(g_hStDir, dir, sizeof(dir));
    autoOn = (SendMessageA(g_hStAuto, BM_GETCHECK, 0, 0) == BST_CHECKED);
    recvOn = (SendMessageA(g_hStRecv, BM_GETCHECK, 0, 0) == BST_CHECKED);
    allowOn = (SendMessageA(g_hStAllow, BM_GETCHECK, 0, 0) == BST_CHECKED);
    if (autoOn && !run_ts98_exists()) run_ts98_set();
    else if (!autoOn && run_ts98_exists()) run_ts98_del();
    upd_opt_set("UpdateCheck", (int)SendMessageA(g_hStUpdChk, BM_GETCHECK, 0, 0) == BST_CHECKED);
    upd_opt_set("UpdateAuto", (int)SendMessageA(g_hStUpdAuto, BM_GETCHECK, 0, 0) == BST_CHECKED);
    body[el++] = '{';
    src = "\"recvFiles\":";
    for (; *src; ) body[el++] = *src++;
    if (recvOn) { body[el++] = 't'; body[el++] = 'r'; body[el++] = 'u'; body[el++] = 'e'; }
    /* "false" is FIVE characters — the g98#84 original wrote only fals,
     * and every receive-OFF PUT died with a 400 (guest-measured:
     * "invalid character ',' in literal false"). */
    else        { body[el++] = 'f'; body[el++] = 'a'; body[el++] = 'l'; body[el++] = 's'; body[el++] = 'e'; }
    src = ",\"allowIncoming\":";
    for (; *src; ) body[el++] = *src++;
    if (allowOn) { body[el++] = 't'; body[el++] = 'r'; body[el++] = 'u'; body[el++] = 'e'; }
    else        { body[el++] = 'f'; body[el++] = 'a'; body[el++] = 'l'; body[el++] = 's'; body[el++] = 'e'; }
    src = ",\"taildropDir\":\"";
    for (; *src; ) body[el++] = *src++;
    json_escape_dir(esc, sizeof(esc), dir);
    src = esc;
    for (; *src; ) body[el++] = *src++;
    body[el++] = '"';
    body[el++] = '}';
    body[el] = 0;
    if (api_http("PUT /settings", body, resp, sizeof(resp)))
        blog("settings: PUT ok: %s", resp);
    else
        blog("settings: daemon did not record Taildrop settings");
    settings_capture();   /* the new control values are now the baseline */
}

static LRESULT CALLBACK about_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case IDOK:
            settings_apply();
            DestroyWindow(hwnd);
            return 0;
        case IDCANCEL:
            DestroyWindow(hwnd);
            return 0;
        case IDA_BROWSE: {
            CHAR cur[260], pick[260];
            GetWindowTextA(g_hStDir, cur, sizeof(cur));
            if (browse_folder(hwnd, cur, pick, sizeof(pick)))
                SetWindowTextA(g_hStDir, pick);
            settings_update_apply();   /* SetWindowText fires no EN_CHANGE */
            return 0;
        }
        case IDA_AUTO:
        case IDA_RECV:
        case IDA_ALLOW:
        case IDA_UPDCHK:
        case IDA_UPDAUTO:
            settings_update_apply();
            return 0;
        case IDA_DIR:
            if (HIWORD(wp) == EN_CHANGE)
                settings_update_apply();
            return 0;
        case IDA_APPLY:
            settings_apply();   /* stays open; settings_capture dimmed it */
            return 0;
        case IDA_ACCT_LIST:    /* g98#91 */
            if (HIWORD(wp) == LBN_SELCHANGE) {
                accounts_info();
                /* same medicine as the sidebar's LBN_SELCHANGE fix: 98 does
                 * not repaint the previously selected row of an owner-drawn
                 * list when the selection moves, so both rows stayed
                 * highlighted */
                InvalidateRect(g_hAcList, NULL, TRUE);
            }
            return 0;
        case IDA_ACCT_SWITCH: {
            /* g98#91b: switching is tray-side — stop the daemon, point
             * ACTIVE at the selected state directory, respawn on it. The UI
             * freezes for the few seconds this takes; that is the 98 way. */
            int sel = (int)SendMessageA(g_hAcList, LB_GETCURSEL, 0, 0);
            if (sel < 0 || sel >= g_nAccts) return 0;
            if (g_acctCur[sel]) {
                blog("accounts: already on %s", g_acctTok[sel]);
                return 0;
            }
            if (MessageBoxA(hwnd,
                    "Switch accounts?\r\n\r\n"
                    "The current node will stop and TS98 will restart\r\n"
                    "on the selected account. This takes a few seconds.",
                    "TS98", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return 0;
            restart_node(g_acctTok[sel]);
            return 0;
        }
        case IDA_ACCT_ADD: {
            /* g98#91b: a new account is a fresh state directory; creating it
             * and switching to it lands the node in NeedsLogin, and the
             * auth-wait dialog shows the URL for another device. */
            CHAR token[12], dir[96];
            next_acct_token(token, sizeof(token));
            if (MessageBoxA(hwnd,
                    "Add a new account?\r\n\r\n"
                    "The current node will restart on a fresh, not-yet-"
                    "signed-in account.\r\nYou can switch back at any time.",
                    "TS98", MB_YESNO | MB_ICONQUESTION) != IDYES)
                return 0;
            CreateDirectoryA(ACCT_ROOT, NULL);
            wsprintfA(dir, ACCT_ROOT "\\%s", token);
            if (!CreateDirectoryA(dir, NULL) &&
                GetLastError() != ERROR_ALREADY_EXISTS) {
                blog("accounts: mkdir %s failed err=%lu", dir,
                     (unsigned long)GetLastError());
                MessageBoxA(hwnd, "Could not create the account folder.",
                            "TS98", MB_OK | MB_ICONEXCLAMATION);
                return 0;
            }
            blog("accounts: adding %s", token);
            restart_node(token);
            show_auth_wait();
            return 0;
        }
        case IDA_ACCT_LOGOUT: {
            CHAR resp[128];
            if (MessageBoxA(hwnd,
                    "Log out of the current account?\r\n\r\n"
                    "The node goes offline and must sign in again\r\n"
                    "before it reconnects.",
                    "TS98", MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) != IDYES)
                return 0;
            if (api_http("POST /logout", NULL, resp, sizeof(resp)))
                blog("accounts: logged out");
            else
                blog("accounts: logout failed");
            accounts_refresh();
            return 0;
        }
        }
        break;
    case WM_NOTIFY: {
        LPNMHDR nm = (LPNMHDR)lp;
        if (nm && nm->hwndFrom == g_hAbTab && nm->code == TCN_SELCHANGE) {
            about_show_page(TabCtrl_GetCurSel(g_hAbTab));
            return 0;
        }
        break;
    }
    /* g98#99: the accounts list is owner-drawn (two-line rows). Measure
     * from the control's own font, not g_lineH — that belongs to the main
     * window's list and is still 0 if the Settings window opened first. */
    case WM_MEASUREITEM:
        if (((LPMEASUREITEMSTRUCT)lp)->CtlType == ODT_LISTBOX &&
            ((LPMEASUREITEMSTRUCT)lp)->CtlID == IDA_ACCT_LIST) {
            HGDIOBJ of = (HGDIOBJ)(INT_PTR)
                             SendMessageA(g_hAcList, WM_GETFONT, 0, 0);
            TEXTMETRICA tm;
            HDC dc = GetDC(NULL);
            if (!of) of = GetStockObject(DEFAULT_GUI_FONT);
            SelectObject(dc, of);
            GetTextMetricsA(dc, &tm);
            ReleaseDC(NULL, dc);
            ((LPMEASUREITEMSTRUCT)lp)->itemHeight = 2 * tm.tmHeight + 3;
        }
        return TRUE;
    case WM_DRAWITEM: {
        LPDRAWITEMSTRUCT di = (LPDRAWITEMSTRUCT)lp;
        if (di->hwndItem == g_hAcList) {
            acct_draw(di);
            return TRUE;
        }
        break;
    }
    case WM_ACCT_REFRESH:
        accounts_refresh();
        return 0;
    case WM_CLOSE:
        DestroyWindow(hwnd);
        return 0;
    case WM_DESTROY:
        g_hAbout = NULL;
        g_hAbTab = g_hAbText = NULL;
        g_hAbIcon = g_hAbTitle = g_hAbTag = NULL;
        { int i; for (i = 0; i < 3; i++) g_hAbVL[i] = g_hAbVV[i] = NULL; }
        g_hStAuto = g_hStRecv = g_hStLbl = NULL;
        g_hStAllow = NULL;
        g_hStDir = g_hStBrowse = g_hStNote = NULL;
        g_hStUpdChk = g_hStUpdAuto = NULL;
        g_hStApply = NULL;
        g_hAcLbl = g_hAcList = g_hAcInfo = NULL;
        g_hAcNote = g_hAcSwitch = g_hAcLogout = NULL;
        g_hAcAdd = NULL;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static void show_about(int tab)
{
    WNDCLASSA wc;
    HWND hwnd, ok, cancel;
    CHAR txt[2048];
    CHAR resp[512], dir[260];
    CHAR *p;
    HFONT f;
    static HFONT abBold = NULL;   /* the About page's bold face, built once */
    TCITEMA ti;

    if (g_hAbout && IsWindow(g_hAbout)) {
        TabCtrl_SetCurSel(g_hAbTab, tab);
        about_show_page(tab);
        ShowWindow(g_hAbout, SW_SHOWNORMAL);
        SetForegroundWindow(g_hAbout);
        return;
    }
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = about_wndproc;
    wc.hInstance     = GetModuleHandleA(NULL);
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "Ts98About";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */

    /* g98#128: no hand-placed line breaks -- the read-only EDIT wraps each
     * paragraph at the control width, same approach as the wizard pages. */
    wsprintfA(txt,
              "TS98 builds on Tailscale (BSD 3-Clause, (c) 2020 Tailscale Inc & "
              "contributors). This project is not affiliated with or endorsed by "
              "Tailscale Inc. \"Tailscale\" is a trademark of Tailscale Inc.\r\n"
              "\r\n"
              "TS98 uses wireguard-go (MIT). \"WireGuard\" is a registered "
              "trademark of Jason A. Donenfeld.\r\n"
              "\r\n"
              "%s\r\n"
              "\r\n"
              "Vibe-coded locally using open-weight Apache 2.0 models on Apple "
              "Silicon Macs.\r\n",
              TS98_AUTHOR);

    hwnd = CreateWindowExA(WS_EX_DLGMODALFRAME, "Ts98About", "TS98 Settings",
                           WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
                           CW_USEDEFAULT, CW_USEDEFAULT, 380, 422,
                           NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!hwnd) { blog("about create failed err=%lu", (unsigned long)GetLastError()); return; }
    f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    if (!abBold) {
        /* own bold face: show_about can run before the main window ever
         * builds g_fontBold (Settings straight from the tray) */
        LOGFONTA lf;
        GetObjectA(f, sizeof(lf), &lf);
        lf.lfWeight = FW_BOLD;
        abBold = CreateFontIndirectA(&lf);
    }

    /* tab strip first (g98#84); page controls are plain children laid
     * over it. First tab = default (g98#85); Accounts sits between
     * Settings and About (g98#91). */
    g_hAbTab = CreateWindowExA(0, "SysTabControl32", NULL,
                               WS_CHILD | WS_VISIBLE | WS_TABSTOP,
                               8, 8, 364, 348, hwnd, (HMENU)IDA_TAB,
                               GetModuleHandleA(NULL), NULL);
    memset(&ti, 0, sizeof(ti));
    ti.mask = TCIF_TEXT;
    ti.pszText = "Settings";
    TabCtrl_InsertItem(g_hAbTab, 0, &ti);
    ti.pszText = "Accounts";
    TabCtrl_InsertItem(g_hAbTab, 1, &ti);
    ti.pszText = "About";
    TabCtrl_InsertItem(g_hAbTab, 2, &ti);
    SendMessageA(g_hAbTab, WM_SETFONT, (WPARAM)f, TRUE);

    /* About page (rebuilt): the 32x32 app icon beside a
     * bold "TS98" title with the tagline under it, then the read-only text
     * block. No scrollbar: the text is fixed and fits.
     * The header children hide with the text on the other tabs. */
    {
        g_hAbIcon = CreateWindowExA(0, "STATIC", NULL,
                               WS_CHILD | SS_ICON,
                               16, 40, 32, 32, hwnd, NULL,
                               GetModuleHandleA(NULL), NULL);
        if (g_hIconApp && g_hAbIcon)
            SendMessageA(g_hAbIcon, STM_SETICON, (WPARAM)g_hIconApp, 0);
        g_hAbTitle = CreateWindowExA(0, "STATIC", "TS98",
                               WS_CHILD,
                               58, 38, 200, 22, hwnd, NULL,
                               GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hAbTitle, WM_SETFONT, (WPARAM)abBold, TRUE);
        g_hAbTag = CreateWindowExA(0, "STATIC",
                               "A Tailscale client for Windows 98 SE/ME/2000.",
                               WS_CHILD,
                               58, 60, 300, 16, hwnd, NULL,
                               GetModuleHandleA(NULL), NULL);
        SendMessageA(g_hAbTag, WM_SETFONT, (WPARAM)f, TRUE);
    }
    /* the version block: bold labels in their own column (human
     *) with the values beside them -- plain text in the EDIT
     * below cannot be bold */
    {
        static const CHAR *vl[3] = { "App version:", "Tailscale version:", "GitHub:" };
        CHAR vv[3][128];
        int i;
        wsprintfA(vv[0], "%s build %s", TS98_VERSION, TS98_BUILD);
        wsprintfA(vv[1], "%s", TS98_UPSTREAM);
        wsprintfA(vv[2], "%s", TS98_SOURCE_URL);
        for (i = 0; i < 3; i++) {
            g_hAbVL[i] = CreateWindowExA(0, "STATIC", vl[i], WS_CHILD,
                           16, 84 + i * 18, 104, 14, hwnd, NULL,
                           GetModuleHandleA(NULL), NULL);
            SendMessageA(g_hAbVL[i], WM_SETFONT, (WPARAM)abBold, TRUE);
            g_hAbVV[i] = CreateWindowExA(0, "STATIC", vv[i], WS_CHILD,
                           124, 84 + i * 18, 244, 14, hwnd, NULL,
                           GetModuleHandleA(NULL), NULL);
            SendMessageA(g_hAbVV[i], WM_SETFONT, (WPARAM)f, TRUE);
        }
    }
    /* the taller-line experiment looked bad and is gone;
     * the block renders in the plain GUI font as before */
    g_hAbText = CreateWindowExA(0, "EDIT", txt,
                           WS_CHILD | WS_VISIBLE |
                           ES_MULTILINE | ES_READONLY | ES_NOHIDESEL,
                           16, 142, 348, 198, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(g_hAbText, WM_SETFONT, (WPARAM)f, TRUE);

    /* Settings page (hidden until the tab is chosen) */
    g_hStAuto = CreateWindowExA(0, "BUTTON", "Start TS98 when Windows starts",
                           WS_CHILD | BS_AUTOCHECKBOX,
                           24, 48, 330, 20, hwnd, (HMENU)IDA_AUTO,
                           GetModuleHandleA(NULL), NULL);
    g_hStRecv = CreateWindowExA(0, "BUTTON", "Accept files over Taildrop",
                           WS_CHILD | BS_AUTOCHECKBOX,
                           24, 76, 330, 20, hwnd, (HMENU)IDA_RECV,
                           GetModuleHandleA(NULL), NULL);
    /*: the Win11 app's "Allow incoming connections", checked
     * by default; unchecked sets the daemon's ShieldsUp pref */
    g_hStAllow = CreateWindowExA(0, "BUTTON", "Allow incoming connections",
                           WS_CHILD | BS_AUTOCHECKBOX,
                           24, 104, 330, 20, hwnd, (HMENU)IDA_ALLOW,
                           GetModuleHandleA(NULL), NULL);
    g_hStLbl = CreateWindowExA(0, "STATIC", "Taildrop folder:",
                           WS_CHILD,
                           24, 134, 200, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    g_hStDir = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", "",
                           WS_CHILD | ES_AUTOHSCROLL,
                           24, 154, 324, 24, hwnd, (HMENU)IDA_DIR,
                           GetModuleHandleA(NULL), NULL);
    /* g98#99: Browse moves UNDER the folder field, its own row (human
     *) — it no longer eats width beside it */
    g_hStBrowse = CreateWindowExA(0, "BUTTON", "Browse...",
                           WS_CHILD,
                           24, 186, 100, 26, hwnd, (HMENU)IDA_BROWSE,
                           GetModuleHandleA(NULL), NULL);
    g_hStNote = CreateWindowExA(0, "STATIC",
                           "Folder changes apply the next time the node starts.",
                           WS_CHILD,
                           24, 220, 330, 16, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    g_hStUpdChk = CreateWindowExA(0, "BUTTON", "Check for updates automatically",
                           WS_CHILD | BS_AUTOCHECKBOX,
                           24, 248, 330, 20, hwnd, (HMENU)IDA_UPDCHK,
                           GetModuleHandleA(NULL), NULL);
    g_hStUpdAuto = CreateWindowExA(0, "BUTTON", "Automatically download and install updates",
                           WS_CHILD | BS_AUTOCHECKBOX,
                           24, 276, 330, 20, hwnd, (HMENU)IDA_UPDAUTO,
                           GetModuleHandleA(NULL), NULL);
    {
        HWND hs[] = { g_hStAuto, g_hStRecv, g_hStAllow, g_hStLbl, g_hStDir, g_hStBrowse, g_hStNote, g_hStUpdChk, g_hStUpdAuto };
        int i;
        for (i = 0; i < 9; i++) SendMessageA(hs[i], WM_SETFONT, (WPARAM)f, TRUE);
    }

    /* Accounts page (g98#91), hidden until the tab is chosen: the profile
     * list, a plain-text detail block, and the two actions. No art, no color:
     * listbox + static text + two buttons is the 98 grammar for this. */
    g_hAcLbl = CreateWindowExA(0, "STATIC", "Accounts on this machine:",
                           WS_CHILD,
                           24, 46, 300, 18, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    /* g98#99: owner-drawn two-line rows (identity over tailnet) narrow the
     * list; row height arrives via WM_MEASUREITEM in about_wndproc */
    g_hAcList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", NULL,
                           WS_CHILD | WS_BORDER | WS_VSCROLL | LBS_NOTIFY |
                           LBS_DISABLENOSCROLL |
                           LBS_OWNERDRAWFIXED | LBS_NOINTEGRALHEIGHT,
                           24, 68, 324, 100, hwnd, (HMENU)IDA_ACCT_LIST,
                           GetModuleHandleA(NULL), NULL);
    g_hAcInfo = CreateWindowExA(0, "EDIT", "",
                           WS_CHILD | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | ES_NOHIDESEL,
                           24, 178, 324, 76, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    g_hAcNote = CreateWindowExA(0, "STATIC",
                           "Switching accounts restarts the node on the selected tailnet.",
                           WS_CHILD,
                           24, 262, 330, 16, hwnd, NULL, GetModuleHandleA(NULL), NULL);
    /*: one row, three equal-width buttons, no ellipses */
    g_hAcSwitch = CreateWindowExA(0, "BUTTON", "Switch",
                           WS_CHILD,
                           24, 286, 102, 26, hwnd, (HMENU)IDA_ACCT_SWITCH,
                           GetModuleHandleA(NULL), NULL);
    g_hAcLogout = CreateWindowExA(0, "BUTTON", "Log out",
                           WS_CHILD,
                           134, 286, 102, 26, hwnd, (HMENU)IDA_ACCT_LOGOUT,
                           GetModuleHandleA(NULL), NULL);
    g_hAcAdd = CreateWindowExA(0, "BUTTON", "Add Account",
                           WS_CHILD,
                           244, 286, 102, 26, hwnd, (HMENU)IDA_ACCT_ADD,
                           GetModuleHandleA(NULL), NULL);
    {
        HWND hs[] = { g_hAcLbl, g_hAcList, g_hAcInfo, g_hAcNote, g_hAcSwitch, g_hAcLogout, g_hAcAdd };
        int i;
        for (i = 0; i < 7; i++) SendMessageA(hs[i], WM_SETFONT, (WPARAM)f, TRUE);
    }

    /* reflect current state: autostart from the Run key, Taildrop from the
     * daemon; the folder field falls back to My Documents\Taildrop. */
    SendMessageA(g_hStAuto, BM_SETCHECK,
                 run_ts98_exists() ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageA(g_hStUpdChk, BM_SETCHECK,
                 upd_opt_get("UpdateCheck", 1) ? BST_CHECKED : BST_UNCHECKED, 0);
    SendMessageA(g_hStUpdAuto, BM_SETCHECK,
                 upd_opt_get("UpdateAuto", 0) ? BST_CHECKED : BST_UNCHECKED, 0);
    dir[0] = 0;
    /* checked until the daemon says otherwise — a daemon old enough not to
     * report allowIncoming keeps the human's default of ON */
    SendMessageA(g_hStAllow, BM_SETCHECK, BST_CHECKED, 0);
    if (api_http("GET /settings", NULL, resp, sizeof(resp))) {
        /* \"recvFiles\": is 12 bytes — the value starts right after the colon */
        p = strstr(resp, "\"recvFiles\":");
        SendMessageA(g_hStRecv, BM_SETCHECK,
                     (p && strncmp(p + 12, "true", 4) == 0) ? BST_CHECKED : BST_UNCHECKED, 0);
        /* \"allowIncoming\": is 16 bytes, same trick */
        p = strstr(resp, "\"allowIncoming\":");
        if (p)
            SendMessageA(g_hStAllow, BM_SETCHECK,
                         strncmp(p + 16, "true", 4) == 0 ? BST_CHECKED : BST_UNCHECKED, 0);
        /* land on the VALUE's opening quote, not the key's */
        p = strstr(resp, "\"taildropDir\":\"");
        if (p) {
            p += 15;
            json_unescape_str((const CHAR **)&p, dir, sizeof(dir));
        }
    }
    if (!dir[0]) mydocs_taildrop_path(dir, sizeof(dir));
    SetWindowTextA(g_hStDir, dir);

    /* Button row: right-aligned — computed from the client rect, not hard-coded, so the row
     * tracks the window edge if it ever resizes. */
    {
        RECT rc;
        int bw = 80, gap = 8, x0;
        GetClientRect(hwnd, &rc);
        x0 = rc.right - 10 - (bw * 3 + gap * 2);
        ok = CreateWindowExA(0, "BUTTON", "OK",
                         WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                         x0, 364, bw, 26, hwnd, (HMENU)IDOK,
                         GetModuleHandleA(NULL), NULL);
        cancel = CreateWindowExA(0, "BUTTON", "Cancel",
                         WS_CHILD | WS_VISIBLE,
                         x0 + bw + gap, 364, bw, 26, hwnd, (HMENU)IDCANCEL,
                         GetModuleHandleA(NULL), NULL);
        /* Apply: applies without closing; dimmed until a setting changes (g98#85) */
        g_hStApply = CreateWindowExA(0, "BUTTON", "Apply",
                         WS_CHILD | WS_VISIBLE,
                         x0 + 2 * (bw + gap), 364, bw, 26, hwnd, (HMENU)IDA_APPLY,
                         GetModuleHandleA(NULL), NULL);
    }
    EnableWindow(g_hStApply, FALSE);
    SendMessageA(ok, WM_SETFONT, (WPARAM)f, TRUE);
    SendMessageA(cancel, WM_SETFONT, (WPARAM)f, TRUE);
    SendMessageA(g_hStApply, WM_SETFONT, (WPARAM)f, TRUE);

    settings_capture();   /* loaded state = baseline; Apply stays dimmed */

    TabCtrl_SetCurSel(g_hAbTab, tab);
    g_hAbout = hwnd;   /* set first: about_show_page posts the refresh to it */
    about_show_page(tab);
}

/* Log window (g98#75, command-prompt look g98#99): a tail viewer for
 * TS98D.LOG -- seeds with the file tail, appends on a timer, and re-seeds
 * whenever the file shrinks (the 4 MB cap's truncate) or its own EDIT text
 * passes LOG_CAP, so neither file nor window grows without bound. */

#define LOG_BAR 30   /* the bottom strip's height */

#define LOG_PATH   INSTALL_DIR "\\Logs\\TS98D.LOG"
/* the file the viewer tails; show_log_at() re-points it (g98#122: the
 * repair-failed modal's View Log shows T98IPFIX.LOG here) */
static const CHAR *g_logPath = LOG_PATH;
#define LOG_TIMER  2
#define LOG_MS     2000
#define LOG_SEED   (32 * 1024)   /* tail shown at open/re-seed */
#define LOG_CHUNK  (32 * 1024)   /* max bytes consumed per poll */
#define LOG_CAP    55000         /* EDIT chars before clear + re-seed */

static HWND g_hLog = NULL;
static HWND g_hLogEdit = NULL;
static HWND g_hLogBtn = NULL;
static HFONT g_logFont = NULL;
static long g_logOff = 0;    /* bytes of the file consumed so far */
static long g_logChars = 0;  /* chars currently in the EDIT */

/* \n -> \r\n (lone \r dropped) and append at the EDIT's caret (the end) */
static void log_append_converted(const CHAR *raw, int n)
{
    CHAR *out;
    int i, o = 0;
    out = (CHAR *)malloc((size_t)n * 2 + 2);
    if (!out) return;
    for (i = 0; i < n; i++) {
        if (raw[i] == '\r') continue;
        if (raw[i] == '\n') out[o++] = '\r';
        out[o++] = raw[i];
    }
    out[o] = 0;
    {
        int len = (int)SendMessageA(g_hLogEdit, WM_GETTEXTLENGTH, 0, 0);
        SendMessageA(g_hLogEdit, EM_SETSEL, (WPARAM)len, (LPARAM)len);
        SendMessageA(g_hLogEdit, EM_REPLACESEL, FALSE, (LPARAM)out);
        SendMessageA(g_hLogEdit, EM_SCROLLCARET, 0, 0);
    }
    g_logChars += o;
    free(out);
}

static void log_seed(void)
{
    FILE *f = fopen(g_logPath, "rb");
    CHAR buf[LOG_SEED + 2];
    long size, start;
    int n;
    SetWindowTextA(g_hLogEdit, "");
    g_logChars = 0;
    g_logOff = 0;
    if (!f) return;   /* no log yet: the next poll picks it up */
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    start = size > LOG_SEED ? size - LOG_SEED : 0;
    fseek(f, start, SEEK_SET);
    n = (int)fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = 0;
    log_append_converted(buf, n);
    g_logOff = size;
}

static void log_poll(void)
{
    FILE *f;
    long size;
    CHAR buf[LOG_CHUNK + 2];
    int n;
    if (!g_hLogEdit) return;
    f = fopen(g_logPath, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    if (size < g_logOff || g_logChars > LOG_CAP) {
        fclose(f);
        log_seed();   /* truncated in place, or our EDIT passed the cap */
        return;
    }
    if (size > g_logOff) {
        fseek(f, g_logOff, SEEK_SET);
        n = (int)fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        if (n > 0) {
            log_append_converted(buf, n);
            g_logOff += n;   /* a short read leaves the rest for the next poll */
        }
    } else {
        fclose(f);
    }
}

static LRESULT CALLBACK log_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_TIMER:
        if (wp == LOG_TIMER) log_poll();
        return 0;
    case WM_COMMAND:
        if (LOWORD(wp) == IDA_LOGFOLDER) {
            ShellExecuteA(hwnd, "open", INSTALL_DIR "\\Logs", NULL, NULL,
                          SW_SHOWNORMAL);
            return 0;
        }
        break;
    case WM_CTLCOLORSTATIC:   /* the read-only EDIT paints through this */
    case WM_CTLCOLOREDIT:
        /* the cmd palette's default attribute 07: light grey on black */
        SetTextColor((HDC)wp, RGB(192, 192, 192));
        SetBkColor((HDC)wp, RGB(0, 0, 0));
        return (LRESULT)GetStockObject(BLACK_BRUSH);
    case WM_SIZE:
        if (g_hLogEdit)
            MoveWindow(g_hLogEdit, 0, 0, LOWORD(lp),
                       HIWORD(lp) - LOG_BAR, TRUE);
        if (g_hLogBtn)
            MoveWindow(g_hLogBtn, 8, HIWORD(lp) - 24, 130, 20, TRUE);
        return 0;
    case WM_DESTROY:
        g_hLog = NULL;
        g_hLogEdit = NULL;
        g_hLogBtn = NULL;
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* path==NULL keeps the daemon log. A different path while the window is
 * already open re-targets the same window and re-seeds it (g98#122). */
static void show_log_at(const CHAR *path)
{
    WNDCLASSA wc;
    HINSTANCE hm = GetModuleHandleA(NULL);

    if (g_hLog && IsWindow(g_hLog)) {
        if (path && strcmp(path, g_logPath)) {
            g_logPath = path;
            log_seed();
        }
        ShowWindow(g_hLog, SW_SHOWNORMAL);
        SetForegroundWindow(g_hLog);
        return;
    }
    if (path) g_logPath = path;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = log_wndproc;
    wc.hInstance     = hm;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    /* the bottom strip's background is the system BUTTON FACE, not the
     * window white */
    wc.hbrBackground = GetSysColorBrush(COLOR_3DFACE);
    wc.lpszClassName = "Ts98Log";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */

    /* the command prompt's typeface: the windowed DOS
     * prompt on 9x draws in the Terminal raster fonts (KB Q196280), and at
     * the resolutions of the era the auto-chosen default is the 8x12 cell
     * (Raymond Chen, OldNewThing 2024-10-22). Ask for Terminal; if the face
     * does not resolve, fall back to Fixed Sys. */
    if (!g_logFont) {
        LOGFONTA lf;
        memset(&lf, 0, sizeof(lf));
        lf.lfHeight = -12;   /* a 12 px cell: the 8x12 raster */
        lf.lfWeight = FW_NORMAL;
        lf.lfOutPrecision = OUT_DEFAULT_PRECIS;
        lf.lfClipPrecision = CLIP_DEFAULT_PRECIS;
        lf.lfQuality = DEFAULT_QUALITY;
        lf.lfPitchAndFamily = DEFAULT_PITCH;
        lstrcpynA(lf.lfFaceName, "Terminal", LF_FACESIZE);
        /* two charset attempts: the console's Terminal rasters enumerate
         * under OEM_CHARSET (g98#99 — the first build's window did not read
         * right; the resolved face is logged either way) */
        lf.lfCharSet = OEM_CHARSET;
        g_logFont = CreateFontIndirectA(&lf);
        if (g_logFont && strcmp(lf.lfFaceName, "Terminal")) {
            DeleteObject(g_logFont);
            lf.lfCharSet = ANSI_CHARSET;
            g_logFont = CreateFontIndirectA(&lf);
        }
        if (!g_logFont || strcmp(lf.lfFaceName, "Terminal")) {
            if (g_logFont) DeleteObject(g_logFont);
            lstrcpynA(lf.lfFaceName, "Fixed Sys", LF_FACESIZE);
            g_logFont = CreateFontIndirectA(&lf);
        }
        if (!g_logFont) g_logFont = (HFONT)GetStockObject(OEM_FIXED_FONT);
        {   /* the face GDI actually resolved (lfFaceName is rewritten) */
            LOGFONTA got;
            memset(&got, 0, sizeof(got));
            GetObjectA(g_logFont, sizeof(got), &got);
            blog("log window font: face='%s' h=%ld w=%ld",
                 got.lfFaceName, (long)got.lfHeight, (long)got.lfWidth);
        }
    }

    g_hLog = CreateWindowExA(0, "Ts98Log", "TS98 Log",
                             WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             CW_USEDEFAULT, CW_USEDEFAULT, 640, 420,
                             NULL, NULL, hm, NULL);
    if (!g_hLog) {
        blog("log window create failed err=%lu", (unsigned long)GetLastError());
        return;
    }
    g_hLogEdit = CreateWindowExA(0, "EDIT", "",
                                 WS_CHILD | WS_VISIBLE | WS_VSCROLL |
                                 ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY |
                                 ES_NOHIDESEL,
                                 0, 0, 0, 0, g_hLog, NULL, hm, NULL);
    SendMessageA(g_hLogEdit, WM_SETFONT, (WPARAM)g_logFont, TRUE);
    /* belt and braces for the black background: WM_CTLCOLORSTATIC handles
     * the paint, this sets the read-only EDIT's own background */
    SendMessageA(g_hLogEdit, EM_SETBKGNDCOLOR, 0, (LPARAM)RGB(0, 0, 0));
    /* the bottom strip (g98#99): "Open Log Folder" on chrome */
    g_hLogBtn = CreateWindowExA(0, "BUTTON", "Open Log Folder",
                                WS_CHILD | WS_VISIBLE,
                                0, 0, 0, 0, g_hLog, (HMENU)IDA_LOGFOLDER,
                                hm, NULL);
    SendMessageA(g_hLogBtn, WM_SETFONT,
                 (WPARAM)GetStockObject(DEFAULT_GUI_FONT), TRUE);
    /* the same #71 lesson as the main window: the parent's WM_SIZE fired
     * during CreateWindowExA, before these children existed, so lay them
     * out here */
    {
        RECT rc;
        GetClientRect(g_hLog, &rc);
        MoveWindow(g_hLogEdit, 0, 0, rc.right, rc.bottom - LOG_BAR, TRUE);
        MoveWindow(g_hLogBtn, 8, rc.bottom - 24, 130, 20, TRUE);
    }
    log_seed();
    SetTimer(g_hLog, LOG_TIMER, LOG_MS, NULL);
}

static void show_log(void) { show_log_at(NULL); }

/* Sidebar right-click: a stock LISTBOX never reports
 * right-clicks (NM_RCLICK/WM_CONTEXTMENU are comctl ListView behaviors), so
 * the list is subclassed and WM_RBUTTONUP handled here: Explorer-style row
 * select plus the exit-node menu for exitOpt peers (same /exitnode POSTs as
 * the flyout). */
static WNDPROC g_listOrig = NULL;
static CHAR    g_lsExitIp[46];   /* the node the popped menu belongs to */

static LRESULT CALLBACK list_subproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RBUTTONUP) {
        int x = LOWORD(lp), y = HIWORD(lp);
        int row = (int)SendMessageA(hwnd, LB_ITEMFROMPOINT, 0, MAKELPARAM(x, y));
        int cnt = (int)SendMessageA(hwnd, LB_GETCOUNT, 0, 0);
        int ih  = (int)SendMessageA(hwnd, LB_GETITEMHEIGHT, 0, 0);
        /* LB_ITEMFROMPOINT answers with the LAST row for a click in the
         * empty space below it — exclude that by geometry */
        if (row != LB_ERR && cnt > 0 && ih > 0 && y < cnt * ih &&
            row < g_nRows && g_rowEnt[row] >= 0) {
            const node_ent *e = &g_nodes[g_rowEnt[row]];
            SendMessageA(hwnd, LB_SETCURSEL, row, 0);
            InvalidateRect(hwnd, NULL, TRUE);
            update_detail(g_rowEnt[row]);
            {
                int lsel = exit_sel_eff(e);
                if (lsel || e->exit_opt) {
                HWND owner = GetParent(hwnd);
                HMENU m = CreatePopupMenu();
                POINT pt;
                if (m) {
                    AppendMenuA(m, MF_STRING,
                                lsel ? IDM_LSEXITDISC : IDM_LSEXITUSE,
                                lsel ? "Disconnect exit node"
                                     : "Use exit node");
                    lstrcpynA(g_lsExitIp, e->ip, sizeof(g_lsExitIp));
                    GetCursorPos(&pt);
                    /* §9.7: foreground owner or the menu never dismisses */
                    SetForegroundWindow(owner);
                    TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_LEFTALIGN,
                                   pt.x, pt.y, 0, owner, NULL);
                    PostMessage(owner, WM_NULL, 0, 0);
                    DestroyMenu(m);
                }
            }
            }
            return 0;
        }
    }
    return CallWindowProcA(g_listOrig, hwnd, msg, wp, lp);
}

/* The main window (g98#69/#71, rules.md §13): tray and window are one process,
 * the window is disposable — Close HIDES, the tray menu's Exit is what really
 * goes. Two columns: node list (left) + detail (right), refetched on a timer
 * while visible. */
static LRESULT CALLBACK main_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        blog("main cmd w=%lx", (unsigned long)wp);
        if (LOWORD(wp) == IDM_ABOUT) {
            show_about(2);
            return 0;
        }
        if (LOWORD(wp) == IDM_OPT_SETTINGS) {
            show_about(0);
            return 0;
        }
        if (LOWORD(wp) == IDM_OPT_ACCOUNTS) {
            show_about(1);
            return 0;
        }
        /* the Options toggle and the down view's Connect button run the
         * same node-lifecycle branch */
        if (LOWORD(wp) == IDM_OPT_TOGGLE || LOWORD(wp) == IDA_CONNECT) {
            toggle_connect();
            return 0;
        }
        if (LOWORD(wp) == IDM_VIEWLOG) {
            show_log();
            return 0;
        }
        if (LOWORD(wp) == IDM_CHKUPD) {
            /* -force punches through the 24 h freshness window: the user
             * asked now, so the cache is not an answer. */
            if (!g_updBusy) {
                CHAR args[256];
                g_updBusy = 1;
                g_updBusyAt = GetTickCount();
                g_updLastChk = GetTickCount();
                lstrcpynA(g_updChkBefore, g_updChecked, sizeof(g_updChkBefore));
                g_updManual = 1;
                wsprintfA(args, "-mode check -current " TS98_VERSION
                          " -force -out \"%s\"", UPD_LOG);
                upd_spawn(args);
                menu_help_sync();
            }
            return 0;
        }
        if (LOWORD(wp) == IDM_UPDAVAIL) {
            /* same one-click dispatch as the tray's update item */
            if (!g_updBusy) {
                CHAR args[256];
                g_updBusy = 1;
                g_updBusyAt = GetTickCount();
                if (!strcmp(g_updState, "noasset"))
                    wsprintfA(args, "-mode setup -out \"%s\"", UPD_LOG);
                else
                    wsprintfA(args, "-mode fetch -out \"%s\"", UPD_LOG);
                upd_spawn(args);
            }
            return 0;
        }
        /* the search box drives the filter through its EN_CHANGE
         * (notification wParam: LOWORD is the control ID, not the HWND) */
        if (LOWORD(wp) == IDA_SEARCH && HIWORD(wp) == EN_CHANGE) {
            GetWindowTextA(g_hSearch, g_searchQ, (int)sizeof(g_searchQ));
            search_apply();
            return 0;
        }
        /* sidebar right-click: the menu's owner is this window,
         * so its picks arrive here */
        if (LOWORD(wp) == IDM_LSEXITUSE) {
            CHAR path[96];
            snprintf(path, sizeof(path), "/exitnode?ip=%s", g_lsExitIp);
            post_cmd(path, "exitnode");
            exit_want_set(g_lsExitIp, 1);
            exit_button_sync();
            InvalidateRect(g_hDetail, NULL, TRUE);
            return 0;
        }
        if (LOWORD(wp) == IDM_LSEXITDISC) {
            post_cmd("/exitnode", "exitnode: cleared");
            exit_want_clear_now();
            exit_button_sync();
            InvalidateRect(g_hDetail, NULL, TRUE);
            return 0;
        }
        /* g98#87 fix: the notification code lives in HIWORD, not LOWORD —
         * LOWORD is the control ID (the listbox has none), so this branch
         * NEVER fired and the pane only followed clicks via the 5 s poller
         * (measured: a peer's pane appeared up to 5 s late). */
        if (HIWORD(wp) == LBN_SELCHANGE) {
            /* header rows (g_rowEnt < 0) don't change the detail pane */
            int row = (int)SendMessageA(g_hList, LB_GETCURSEL, 0, 0);
            if (row != LB_ERR && row < g_nRows && g_rowEnt[row] >= 0)
                update_detail(g_rowEnt[row]);
            /* 98 does NOT repaint the previously selected row when the
             * selection moves in an owner-drawn list: quick clicking left
             * every visited row painted teal until the 5 s poller corrected
             * them (human screenshot). Repaint the whole list on
             * every selection change — same medicine as the focus fix above,
             * and cheap at this row count. */
            InvalidateRect(g_hList, NULL, TRUE);
            return 0;
        }
        break;
    case WM_MEASUREITEM:
        /* owner-draw (g98#73): every row is two text lines tall */
        if (((LPMEASUREITEMSTRUCT)lp)->CtlType == ODT_LISTBOX && g_lineH > 0)
            ((LPMEASUREITEMSTRUCT)lp)->itemHeight = 2 * g_lineH + 3;
        return TRUE;
    case WM_DRAWITEM:
        if (((LPDRAWITEMSTRUCT)lp)->hwndItem == g_hList) {
            list_draw((LPDRAWITEMSTRUCT)lp);
            return TRUE;
        }
        break;
    case WM_TIMER:
        if (wp == NODES_TIMER && IsWindowVisible(hwnd))
            refresh_nodes();
        return 0;
    case WM_SETFOCUS:
    case WM_KILLFOCUS:
        /* g98#87: focus moving in or out re-renders the list so the
         * selection's hot/grey state follows GetFocus() immediately
         * instead of waiting for the next poll */
        DefWindowProcA(hwnd, msg, wp, lp);
        if (g_hList) InvalidateRect(g_hList, NULL, TRUE);
        return 0;
    case WM_SIZE: {
        int w = LOWORD(lp), h = HIWORD(lp);
        int lw;
        if (g_hDown && IsWindowVisible(g_hDown)) { down_layout(w, h); break; }
        if (!g_hList || w <= 0 || h <= 0) break;
        lw = w * 2 / 5;
        /* the search box owns the sidebar's TOP strip; the detail pane stays full height */
        if (g_hSearch) MoveWindow(g_hSearch, 0, 0, lw, SEARCH_H, TRUE);
        MoveWindow(g_hList,   0, SEARCH_H, lw, h - SEARCH_H, TRUE);
        MoveWindow(g_hDetail, lw, 0, w - lw, h, TRUE);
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
    HMODULE hm = GetModuleHandleA(NULL);
    if (!g_hMain || !IsWindow(g_hMain)) {
        HMENU menu = CreateMenu();
        HMENU view = CreatePopupMenu();
        HMENU help = CreatePopupMenu();
        HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        /* Row metrics BEFORE the listbox exists: a LBS_OWNERDRAWFIXED list
         * asks WM_MEASUREITEM exactly once, and on the Win98 guest (build 05)
         * that question arrived during its own CreateWindowExA -- with
         * g_lineH still 0 the row height froze at the control default and
         * the second line was clipped away forever. */
        {
            LOGFONTA lf;
            HDC dc = GetDC(NULL);
            TEXTMETRICA tm;
            HGDIOBJ ob = SelectObject(dc, f);
            GetTextMetricsA(dc, &tm);
            SelectObject(dc, ob);
            ReleaseDC(NULL, dc);
            g_lineH = tm.tmHeight;
            GetObjectA(f, sizeof(lf), &lf);
            lf.lfWeight = FW_BOLD;
            g_fontBold = CreateFontIndirectA(&lf);
            lf.lfHeight = 18;   /* the detail pane's name header — H2/H3-ish
                                 * */
            g_fontHead = CreateFontIndirectA(&lf);
        }
        AppendMenuA(view, MF_STRING, IDM_VIEWLOG, "TS98 Log...");
        AppendMenuA(help, MF_STRING, IDM_ABOUT, "About TS98...");
        AppendMenuA(help, MF_STRING, IDM_CHKUPD, "Check for Updates");
        g_hMenuHelp = help;
        menu_help_sync();
        {
            /* Options: the
             * Settings/Accounts pages live in the TS98 Settings window; the
             * tray menu keeps only Settings, so the main window owns the
             * Accounts entry point. The connection toggle sits below the
             * divider, its label tracking state (Disconnect/Connect/Sign in). */
            HMENU opts = CreatePopupMenu();
            AppendMenuA(opts, MF_STRING, IDM_OPT_SETTINGS, "Settings");
            AppendMenuA(opts, MF_STRING, IDM_OPT_ACCOUNTS, "Accounts");
            AppendMenuA(opts, MF_SEPARATOR, 0, NULL);
            AppendMenuA(opts, MF_STRING, IDM_OPT_TOGGLE, "Disconnect");
            g_hMenuOpts = opts;
            AppendMenuA(menu, MF_POPUP, (UINT_PTR)opts, "Options");
        }
        AppendMenuA(menu, MF_POPUP, (UINT_PTR)view, "View");
        AppendMenuA(menu, MF_POPUP, (UINT_PTR)help, "Help");
        g_hMain = CreateWindowExA(0, "Ts98Main", "TS98", WS_OVERLAPPEDWINDOW,
                                  CW_USEDEFAULT, CW_USEDEFAULT, 560, 380,
                                  NULL, menu, hm, NULL);
        if (!g_hMain) {
            blog("main window create failed err=%lu", (unsigned long)GetLastError());
            return;
        }
        /* native 16x16 in the title bar / taskbar button */
        if (g_hIconSm) {
            SendMessageA(g_hMain, WM_SETICON, ICON_SMALL, (LPARAM)g_hIconSm);
            SendMessageA(g_hMain, WM_SETICON, ICON_BIG, (LPARAM)g_hIconSm);
        }
        /* the search box; WM_SIZE parks it at the
         * sidebar's bottom. ES_MULTILINE is load-bearing: the format-rect
         * messages that inset the text past the magnifier are processed only
         * by multiline edits. */
        g_hSearch = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", NULL,
                                    WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL |
                                    ES_MULTILINE,
                                    0, 0, 0, SEARCH_H, g_hMain,
                                    (HMENU)IDA_SEARCH, hm, NULL);
        if (g_hSearch)
            g_searchOrig = (WNDPROC)SetWindowLongA(g_hSearch, GWL_WNDPROC,
                                                    (LONG)search_subproc);
        /* two columns (g98#71): listbox left, read-only detail right;
         * owner-draw fixed-height rows carry the status light and the
         * bold user headers (g98#73) */
        g_hList = CreateWindowExA(WS_EX_CLIENTEDGE, "LISTBOX", NULL,
                                  WS_CHILD | WS_VISIBLE | LBS_NOTIFY |
                                  LBS_OWNERDRAWFIXED | LBS_NOINTEGRALHEIGHT |
                                  WS_VSCROLL,
                                  0, 0, 0, 0, g_hMain, NULL, hm, NULL);
        g_listOrig = (WNDPROC)SetWindowLongA(g_hList, GWL_WNDPROC,
                                             (LONG)list_subproc);
        /* The detail pane is owner-drawn since g98#87 (no font message);
         * the node list keeps its scrollbar, the pane needs none.
         * No sunken frame: the
         * pane reads as open window rather than a nested box; the group
         * boxes inside carry the section structure, and the list's own
         * edge is the divider between the two columns. */
        g_hDetail = CreateWindowExA(0, "Ts98Detail", NULL,
                                    WS_CHILD | WS_VISIBLE,
                                    0, 0, 0, 0, g_hMain, NULL, hm, NULL);
        /* the Ping button (g98#87): a child of the detail pane at the fixed
         * y where the painted DETAILS block ends */
        g_hPing = CreateWindowExA(0, "BUTTON", "Ping", WS_CHILD | WS_VISIBLE,
                                  16, 292, 84, 24, g_hDetail, (HMENU)IDA_PING,
                                  hm, NULL);
        /* the Send File button (g98#118): same child-rides-the-flow pattern;
         * detail_paint positions it a row under Ping */
        g_hSend = CreateWindowExA(0, "BUTTON", "Send File...", WS_CHILD | WS_VISIBLE,
                                  16, 324, 96, 24, g_hDetail, (HMENU)IDA_SEND,
                                  hm, NULL);
        /* the pin button (g98#104): owner-drawn thumbtack, positioned on
         * the status line by detail_paint like Ping; a comctl32 tooltip
         * carries "Pin node" / "Unpin node" (pin_button_sync) */
        g_hPinBtn = CreateWindowExA(0, "BUTTON", NULL,
                                    WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                    0, 0, 26, 26, g_hDetail, (HMENU)IDA_PIN,
                                    hm, NULL);
        if (g_hPinBtn) {
            /* v4.70 tooltip contract: WS_POPUP + TTS_ALWAYSTIP + EXPLICITLY
             * topmost (without the SetWindowPos the tip painted invisibly
             * under the pane on the Win98 guest); TTF_IDISHWND with the window
             * handle, TTF_SUBCLASS relays the mouse messages. */
            g_hPinTT = CreateWindowExA(0, TOOLTIPS_CLASSA, NULL,
                                       WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                                       CW_USEDEFAULT, CW_USEDEFAULT, 0, 0,
                                       g_hDetail, NULL, hm, NULL);
            if (g_hPinTT) {
                TOOLINFOA ti;
                SetWindowPos(g_hPinTT, HWND_TOPMOST, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                memset(&ti, 0, sizeof(ti));
                ti.cbSize   = sizeof(ti);
                ti.uFlags   = TTF_IDISHWND | TTF_SUBCLASS;
                ti.hwnd     = g_hPinBtn;
                ti.uId      = (UINT_PTR)g_hPinBtn;
                ti.lpszText = (CHAR *)"Pin node";
                blog("pin tooltip add: %lu",
                     (unsigned long)SendMessageA(g_hPinTT, TTM_ADDTOOL, 0,
                                                 (LPARAM)&ti));
            } else {
                blog("pin tooltip create failed err=%lu",
                     (unsigned long)GetLastError());
            }
        }
        /* the exit toggle (g98#106): same owner-draw + TOPMOST-tooltip
         * pattern as the pin button; detail_paint places it left of the pin
         * and shows it only for exit-offering nodes */
        g_hExitBtn = CreateWindowExA(0, "BUTTON", NULL,
                                     WS_CHILD | BS_OWNERDRAW,
                                     0, 0, 26, 26, g_hDetail, (HMENU)IDA_EXITB,
                                     hm, NULL);
        if (g_hExitBtn) {
            g_hExitTT = CreateWindowExA(0, TOOLTIPS_CLASSA, NULL,
                                        WS_POPUP | TTS_NOPREFIX | TTS_ALWAYSTIP,
                                        CW_USEDEFAULT, CW_USEDEFAULT, 0, 0,
                                        g_hDetail, NULL, hm, NULL);
            if (g_hExitTT) {
                TOOLINFOA ti;
                SetWindowPos(g_hExitTT, HWND_TOPMOST, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                memset(&ti, 0, sizeof(ti));
                ti.cbSize   = sizeof(ti);
                ti.uFlags   = TTF_IDISHWND | TTF_SUBCLASS;
                ti.hwnd     = g_hExitBtn;
                ti.uId      = (UINT_PTR)g_hExitBtn;
                ti.lpszText = (CHAR *)"Use exit node";
                SendMessageA(g_hExitTT, TTM_ADDTOOL, 0, (LPARAM)&ti);
            }
        }
        if (g_hList)   SendMessageA(g_hList, WM_SETFONT, (WPARAM)f, TRUE);
        if (g_hPing)   SendMessageA(g_hPing, WM_SETFONT, (WPARAM)f, TRUE);
        if (g_hSend)   SendMessageA(g_hSend, WM_SETFONT, (WPARAM)f, TRUE);
        /* MEASURED: the parent's WM_SIZE fires DURING
         * CreateWindowExA — before the children exist — so the panes would
         * stay at 0,0,0,0 forever. Lay them out once, here. Flush to the
         * chrome. */
        {
            RECT rc;
            int w, h, lw;
            GetClientRect(g_hMain, &rc);
            w = rc.right; h = rc.bottom;
            if (w > 0 && h > 0 && g_hList && g_hDetail) {
                lw = w * 2 / 5;
                MoveWindow(g_hList,   0, 0, lw,   h, TRUE);
                MoveWindow(g_hDetail, lw, 0, w - lw, h, TRUE);
            }
        }
    }
    ShowWindow(g_hMain, SW_SHOWNORMAL);
    SetForegroundWindow(g_hMain);
    if (!g_hList) return;
    SetTimer(g_hMain, NODES_TIMER, NODES_MS, NULL);
    down_view_sync();   /* the opening state may already be "offline" */
    refresh_nodes();
    blog("main window shown");
}

/* the text of an MF_OWNERDRAW item, set after the append (see the menu
 * build site for why AppendMenuA cannot carry it) */
static void set_owner_text(HMENU hMenu, UINT id, const CHAR *text)
{
    MENUITEMINFOA mi;
    memset(&mi, 0, sizeof(mi));
    mi.cbSize     = sizeof(mi);
    mi.fMask      = MIIM_STRING;
    mi.dwTypeData = (CHAR *)text;
    SetMenuItemInfoA(hMenu, id, FALSE, &mi);
}

/* Owner-drawn tray-menu items (g98#74): the status lines paint unfaded and
 * never show selection; "Open TS98" paints bold. */
static void menu_draw(LPDRAWITEMSTRUCT di)
{
    CHAR txt[128];
    RECT r;
    HBRUSH hb;
    int sel = (di->itemState & ODS_SELECTED) != 0;

    if (di->itemID == IDT_STATUS || di->itemID == IDT_IP ||
        di->itemID == IDT_STATE) sel = 0;
    hb = CreateSolidBrush(GetSysColor(sel ? COLOR_HIGHLIGHT : COLOR_MENU));
    FillRect(di->hDC, &di->rcItem, hb);
    DeleteObject(hb);
    GetMenuStringA((HMENU)di->hwndItem, di->itemID, txt, sizeof(txt),
                   MF_BYCOMMAND);
    SetTextColor(di->hDC, GetSysColor(sel ? COLOR_HIGHLIGHTTEXT
                                           : COLOR_MENUTEXT));
    if (di->itemState & ODS_INACTIVE)
        SetTextColor(di->hDC, GetSysColor(COLOR_GRAYTEXT));
    SetBkColor(di->hDC, GetSysColor(sel ? COLOR_HIGHLIGHT : COLOR_MENU));
    /* the tailnet name and its (connected) state ride bold (human
     *); the IP line stays regular */
    {
        HFONT hf = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HGDIOBJ ob;
        if (di->itemID == IDT_STATUS || di->itemID == IDT_STATE ||
            di->itemID == IDT_UPDDOWNLOAD || di->itemID == IDT_UPDINSTALL) {
            static HFONT mb = NULL;   /* built once; the menu can open before
                                       * the main window has g_fontBold */
            if (!mb) {
                LOGFONTA lf;
                GetObjectA(hf, sizeof(lf), &lf);
                lf.lfWeight = FW_BOLD;
                mb = CreateFontIndirectA(&lf);
            }
            hf = mb;
        }
        ob = SelectObject(di->hDC, hf);
        r = di->rcItem;
        r.left += MENU_TEXT_INDENT();
        DrawTextA(di->hDC, txt, -1, &r, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        /* The MSDN owner-draw rule: restore every GDI object selected into
         * the menu item's DC. Leaving the bold status font selected leaks
         * into the menu's system-drawn items below it (human-reported
         *: the whole signed-out tray menu rendered bold until
         * hover repainted each item; signed-in masked it because the IP
         * line's regular font was the last one selected). */
        SelectObject(di->hDC, ob);
    }
}

/* g98#120: stale adapter IP -- detect, repair, ask to reboot.
 * A re-auth gives the node a NEW tailnet IP but the virtual adapter binds
 * its IP from the registry only at boot, so it keeps the OLD one: "connected"
 * while every packet sources an address no peer answers (measured on the Win98 guest
 *: adapter .79, node .102, ping 100% loss). This poller supplies
 * the WHEN; TS98FIX (g98#123) supplies the HOW.
 *
 * Detect: compare the daemon's IP (g_ip) with the adapter's actual IP via
 * GetAdaptersInfo -- the only enumeration that works on 98 (measured: MIB
 * tables return plausible garbage) -- finding the adapter by its 02-54-39-38
 * MAC prefix. TWO consecutive mismatches trigger repair, so one stale read
 * never asks for a reboot. Repair spawns TS98FIX -force hidden with its own
 * log (Logs\T98IPFIX.LOG), async with a 60 s kill deadline; success comes
 * from the child's log lines. A written address means reboot required (98
 * binds at boot only); yes calls ExitWindowsEx.
 *
 * IPHLPAPI.DLL is resolved at RUNTIME, never linked: without the DLL the
 * machine loses this check, not the whole app. The struct below is the
 * documented IP_ADAPTER_INFO layout t29 decoded byte-for-byte on this guest
 * (640-byte record; Next ptr at 0, AddressLength 400, Address 404,
 * IpAddressList 428). Sizes are compile-time pinned per the short-struct
 * rule; <iphlpapi.h> is deliberately NOT included (it drags in the MIB-table
 * declarations known-broken on 98).
 */
#define IPFIXLOG_F INSTALL_DIR "\\Logs\\T98IPFIX.LOG"
#define IPFIX_KILL_MS 60000

typedef struct ts98_addr_string {
    struct ts98_addr_string *Next;
    CHAR IpAddress[16];
    CHAR IpMask[16];
    DWORD Context;
} ts98_addr_string;

typedef struct ts98_adapter_info {
    struct ts98_adapter_info *Next;
    DWORD ComboIndex;
    CHAR  AdapterName[260];   /* t29: EMPTY on 98; Description carries the name */
    CHAR  Description[132];
    UINT  AddressLength;      /* offset 400 */
    BYTE  Address[8];         /* offset 404 */
    DWORD Index;              /* offset 412; only the low 16 bits are real on 98 */
    UINT  Type;               /* offset 416 */
    DWORD DhcpEnabled;
    ts98_addr_string *CurrentIpAddress;
    ts98_addr_string IpAddressList;    /* offset 428; address string at +4 */
    ts98_addr_string GatewayList;
    ts98_addr_string DhcpServer;
    WINBOOL HaveWins;
    ts98_addr_string PrimaryWinsServer;
    ts98_addr_string SecondaryWinsServer;
    DWORD LeaseObtained;
    DWORD LeaseExpires;
} ts98_adapter_info;

/* the t29-measured single-record size; a short struct here would make the
 * OS write past our buffer */
typedef char ts98_adapter_info_pin[(sizeof(ts98_adapter_info) == 640) ? 1 : -1];
typedef char ts98_addr_string_pin[(sizeof(ts98_addr_string) == 40) ? 1 : -1];

static int    g_ipMismatch = 0;   /* consecutive adapter/node IP mismatches */
static int    g_ipFixAsked = 0;   /* repair ran this session; a still-stale
                                     adapter re-triggers on the next launch */
static int    g_ipFixNoDll = 0;   /* IPHLPAPI unavailable: detection off for good */
static int    g_ipFixListed = 0;  /* one-time enumeration dump for observability */
static HANDLE g_hIpFix     = NULL;/* the repair child, while it runs */
static DWORD  g_ipFixAt    = 0;   /* tick at spawn */

typedef ULONG(WINAPI *ts98_gai_fn)(void *, PULONG);

/* GetAdaptersInfo by runtime resolution. Both the plain and the 9x stdcall
 * decorated export names are tried, so this works whichever one IPHLPAPI.DLL
 * carries (Go's LazyDLL resolved the plain name on the guest -- win9x #25 --
 * but a C GetProcAddress gets no decoration help for free). */
static ts98_gai_fn ipfix_gai(void)
{
    static const CHAR *names[] = { "GetAdaptersInfo", "_GetAdaptersInfo@8" };
    HMODULE dll;
    int i;
    ts98_gai_fn fn = NULL;
    dll = GetModuleHandleA("iphlpapi.dll");
    if (dll) {
        for (i = 0; i < 2 && !fn; i++)
            fn = (ts98_gai_fn)(void *)GetProcAddress(dll, names[i]);
    }
    if (!fn) {
        dll = LoadLibraryA("iphlpapi.dll");
        if (dll) {
            for (i = 0; i < 2 && !fn; i++)
                fn = (ts98_gai_fn)(void *)GetProcAddress(dll, names[i]);
        }
    }
    return fn;
}

/* strict dotted-quad inside len bytes (a mis-located field must be rejected,
 * not become an address -- win9x #25's rule) */
static int ipfix_dotted(const CHAR *s, int len)
{
    int dots = 0, digits = 0, val = 0;
    int i;
    if (len < 7 || len > 15) return 0;
    for (i = 0; i < len; i++) {
        CHAR c = s[i];
        if (c == '.') {
            if (digits == 0) return 0;
            if (val > 255) return 0;
            dots++; digits = 0; val = 0;
        } else if (c >= '0' && c <= '9') {
            if (++digits > 3) return 0;
            val = val * 10 + (c - '0');
        } else {
            return 0;
        }
    }
    return dots == 3 && digits > 0 && val <= 255;
}

/* copy a bounded, NUL-terminated field out of the raw buffer */
static int ipfix_field(CHAR *dst, int dstsz, const CHAR *src, int srclen)
{
    int n = 0;
    while (n < srclen && n < dstsz - 1 && src[n]) { dst[n] = src[n]; n++; }
    dst[n] = 0;
    return n;
}

/* The ts98 adapter's bound IPv4, as a string (empty when the adapter is
 * enumerated but holds no readable address). 1 when the adapter was found.
 * The Next chain is walked with win9x #25's measured rules: Next is an
 * ABSOLUTE pointer into our buffer (converted to an offset), sanity-bounded,
 * and must make forward progress. */
static int ipfix_adapter_ip(CHAR *out, int outsz)
{
    ts98_gai_fn gai = ipfix_gai();
    CHAR *buf;
    ULONG sz = 0, cap;
    ULONG rc;
    int off = 0, i;
    CHAR ip[17];

    out[0] = 0;
    if (g_ipFixNoDll) return 0;
    if (!gai) {
        g_ipFixNoDll = 1;
        blog("ipfix: GetAdaptersInfo unavailable - stale-IP check disabled");
        return 0;
    }
    rc = gai(NULL, &sz);   /* the documented size probe */
    if (rc != 0 && rc != ERROR_BUFFER_OVERFLOW) {
        blog("ipfix: size probe rc=%lu", (unsigned long)rc);
        return 0;
    }
    if (sz == 0 || sz > 65536) return 0;
    buf = (CHAR *)malloc(sz);
    if (!buf) return 0;
    cap = sz;
    rc = gai(buf, &cap);
    if (rc != 0) {
        blog("ipfix: GetAdaptersInfo rc=%lu", (unsigned long)rc);
        free(buf);
        return 0;
    }
    for (i = 0; i < 32 && off >= 0 && off + 468 <= (int)cap; i++) {
        ts98_adapter_info *pai = (ts98_adapter_info *)(buf + off);
        DWORD next = 0;
        int noff;
        if (!g_ipFixListed) {   /* one-time dump: which adapters do we see? */
            CHAR m[24]; int mi;
            CHAR aip[17];
            int alen = (int)pai->AddressLength;
            if (alen > 8) alen = 8;
            for (mi = 0; mi < alen; mi++)
                wsprintfA(m + mi * 3, "%02X%s", pai->Address[mi],
                          mi + 1 < alen ? "-" : "");
            ipfix_field(aip, sizeof(aip), pai->IpAddressList.IpAddress,
                        (int)sizeof(pai->IpAddressList.IpAddress));
            blog("ipfix: enum: mac=%s ip=%s", m, aip);
        }
        if (pai->AddressLength == 6 &&
            pai->Address[0] == 0x02 && pai->Address[1] == 0x54 &&
            pai->Address[2] == 0x39 && pai->Address[3] == 0x38) {
            ipfix_field(ip, sizeof(ip), pai->IpAddressList.IpAddress,
                        (int)sizeof(pai->IpAddressList.IpAddress));
            if (ip[0] && !ipfix_dotted(ip, (int)strlen(ip))) ip[0] = 0;
            free(buf);
            if (!g_ipFixListed) {
                g_ipFixListed = 1;
                blog("ipfix: ts98 adapter found, holds %s", ip[0] ? ip : "(no IP)");
            }
            snprintf(out, outsz, "%s", ip);
            return 1;
        }
        memcpy(&next, buf + off, 4);
        if (!next) break;
        noff = (int)((int)next - (int)(INT_PTR)buf);
        if (noff <= off) break;   /* no forward progress: stop */
        off = noff;
    }
    if (!g_ipFixListed && cap >= 4) {
        g_ipFixListed = 1;
        blog("ipfix: enumeration done, no ts98-family adapter seen");
    }
    free(buf);
    return 0;
}

/* read the repair child's log (small, bounded) for success detection */
static void ipfix_read_log(CHAR *dst, int dstsz)
{
    FILE *f = fopen(IPFIXLOG_F, "rb");
    if (!f) { dst[0] = 0; return; }
    dstsz--;
    {
        size_t n = fread(dst, 1, (size_t)dstsz, f);
        dst[n] = 0;
    }
    fclose(f);
}

static void ipfix_start(HWND hwnd)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    CHAR args[512];

    blog("ipfix: adapter/node IP mismatch twice - running TS98FIX");
    DeleteFileA(IPFIXLOG_F);   /* a stale log from a past run must not read as success */
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    /* console child of a GUI process: STARTF_USESHOWWINDOW/SW_HIDE is the
     * measured way to keep its console off screen (g98#82; same construction
     * as su_run_netconf). No std handles: the child's output is its log. */
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    memset(&pi, 0, sizeof(pi));
    wsprintfA(args, "\"%s\" -force -out \"%s\"", REPAIR_EXE, IPFIXLOG_F);
    if (!CreateProcessA(REPAIR_EXE, args, NULL, NULL, FALSE, CREATE_NEW_CONSOLE,
                        NULL, INSTALL_DIR, &si, &pi)) {
        blog("ipfix: TS98FIX spawn failed err=%lu", (unsigned long)GetLastError());
        g_ipFixAsked = 1;
        return;
    }
    CloseHandle(pi.hThread);
    g_hIpFix = pi.hProcess;   /* polled from WM_TIMER; never blocked on */
    g_ipFixAt = GetTickCount();
    g_ipMismatch = 0;
}

/* g98#122: the repair-failed dialog. Owns a modal message loop like the
 * setup window does; returns IDA_IPFIXLOG, IDA_IPFIXRELAUNCH, or 0 when
 * dismissed via the close box. */
static INT_PTR g_ipfixDlgRet;
static HWND    g_hIpfixDlg;

static LRESULT CALLBACK ipfixfail_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDA_IPFIXLOG || LOWORD(wp) == IDA_IPFIXRELAUNCH) {
            g_ipfixDlgRet = LOWORD(wp);
            DestroyWindow(hwnd);
            return 0;
        }
        break;
    case WM_CLOSE:
        g_ipfixDlgRet = 0;
        DestroyWindow(hwnd);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static int ipfix_fail_modal(HWND owner)
{
    WNDCLASSA wc;
    MSG msg;
    RECT rc;
    HWND dlg, txt;
    HFONT f;
    DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME;

    g_ipfixDlgRet = 0;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = ipfixfail_wndproc;
    wc.hInstance     = GetModuleHandleA(NULL);
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);
    wc.lpszClassName = "Ts98IpfixFail";
    RegisterClassA(&wc);   /* duplicate registration is harmless (1410) */
    f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);

    /* client 340x116: text block on top, the two buttons below */
    rc.left = 0; rc.top = 0; rc.right = 340; rc.bottom = 116;
    AdjustWindowRectEx(&rc, style, FALSE, 0);
    dlg = CreateWindowExA(0, "Ts98IpfixFail", "TS98", style,
                          0, 0, rc.right - rc.left, rc.bottom - rc.top,
                          NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!dlg) {
        blog("ipfix modal create failed err=%lu", (unsigned long)GetLastError());
        return 0;
    }
    txt = CreateWindowExA(0, "STATIC",
            "Your tailnet IP address has changed. TS98 was unable to "
            "update the IP address on the virtual networking adapter. "
            "Please try restarting the app.",
            WS_CHILD | WS_VISIBLE | SS_LEFT, 16, 14, 308, 52,
            dlg, NULL, GetModuleHandleA(NULL), NULL);
    SendMessageA(txt, WM_SETFONT, (WPARAM)f, TRUE);
    /* g98#127: the buttons get the app's font like every other control
     * (unfonted BUTTON controls render in the raw system font), and the
     * window gets the app's icon instead of the generic default
     *. */
    {
        HWND b1 = CreateWindowExA(0, "BUTTON", "View Log", WS_CHILD | WS_VISIBLE,
                    54, 78, 110, 24, dlg, (HMENU)IDA_IPFIXLOG,
                    GetModuleHandleA(NULL), NULL);
        HWND b2 = CreateWindowExA(0, "BUTTON", "Relaunch TS98", WS_CHILD | WS_VISIBLE,
                    176, 78, 110, 24, dlg, (HMENU)IDA_IPFIXRELAUNCH,
                    GetModuleHandleA(NULL), NULL);
        SendMessageA(b1, WM_SETFONT, (WPARAM)f, TRUE);
        SendMessageA(b2, WM_SETFONT, (WPARAM)f, TRUE);
        if (g_hIconSm) {
            SendMessageA(dlg, WM_SETICON, ICON_SMALL, (LPARAM)g_hIconSm);
            SendMessageA(dlg, WM_SETICON, ICON_BIG, (LPARAM)g_hIconSm);
        }
    }

    /* center on screen (same choice as the setup window), then run the
     * modal loop with the owner disabled */
    {   int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
        MoveWindow(dlg, (sw - (rc.right - rc.left)) / 2,
                       (sh - (rc.bottom - rc.top)) / 2,
                       rc.right - rc.left, rc.bottom - rc.top, TRUE);
    }
    g_hIpfixDlg = dlg;
    EnableWindow(owner, FALSE);
    ShowWindow(dlg, SW_SHOWNORMAL);
    SetForegroundWindow(dlg);
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
        if (!IsWindow(dlg)) break;
    }
    g_hIpfixDlg = NULL;
    EnableWindow(owner, TRUE);
    return (int)g_ipfixDlgRet;
}

static void ipfix_finish(HWND hwnd)
{
    CHAR log[8192];
    int wrote = 0, noop = 0;
    ipfix_read_log(log, sizeof(log));
    if (strstr(log, "adapter IP written")) wrote = 1;
    else if (strstr(log, "LIVE stack does not hold it")) wrote = 1; /* registry
            already had the right address; only the boot-time bind is missing */
    else if (strstr(log, "NO reboot needed")) noop = 1;

    g_ipFixAsked = 1;

    if (wrote) {
        blog("ipfix: repair wrote the adapter IP; reboot required");
        if (MessageBoxA(hwnd,
                "Your tailnet IP address has changed. To update the "
                "virtual networking adapter, you will need to restart "
                "your computer.\r\n\r\n"
                "Restart now?",
                "TS98", MB_YESNO | MB_ICONINFORMATION) == IDYES) {
            blog("ipfix: user chose to reboot now");
            /* NT (2K/XP): ExitWindowsEx is DENIED without SE_SHUTDOWN_NAME
             * enabled first (KB Q168796; the same pattern TS98QUIT's reboot
             * mode uses). The bare call here failed the button on
             * the Win2K guest. 9x keeps the unadorned call: no
             * security model to act on, and the KB's no-privilege path is
             * measured working there -- the guard keeps 9x byte-identical. */
            {
                OSVERSIONINFOA oi;
                oi.dwOSVersionInfoSize = sizeof(oi);
                if (GetVersionExA(&oi) && oi.dwMajorVersion >= 5) {
                    HANDLE tok;
                    TOKEN_PRIVILEGES tp;

                    if (OpenProcessToken(GetCurrentProcess(),
                            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) {
                        if (LookupPrivilegeValueA(NULL, SE_SHUTDOWN_NAME,
                                &tp.Privileges[0].Luid)) {
                            tp.PrivilegeCount = 1;
                            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                            AdjustTokenPrivileges(tok, FALSE, &tp,
                                0, NULL, NULL);
                        }
                        CloseHandle(tok);
                    }
                }
            }
            if (!ExitWindowsEx(0x00000002 /* EWX_REBOOT */, 0))
                blog("ipfix: ExitWindowsEx failed err=%lu",
                     (unsigned long)GetLastError());
        }
    } else if (noop) {
        blog("ipfix: repair found nothing to write; no reboot needed");
    } else {
        blog("ipfix: repair did not report success; log: %.160s", log);
        /* g98#122: the old lone-OK box is now a dialog with the two
         * actions the human specified (copy). */
        switch (ipfix_fail_modal(hwnd)) {
        case IDA_IPFIXLOG:
            blog("ipfix: user opened the repair log");
            show_log_at(IPFIXLOG_F);
            break;
        case IDA_IPFIXRELAUNCH: {
            CHAR self[MAX_PATH];
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            blog("ipfix: user chose relaunch");
            /* the daemon stays up on purpose: the new instance's first
             * poll finds port 41112 and attaches, so this swaps only the
             * UI process */
            GetModuleFileNameA(NULL, self, MAX_PATH);
            memset(&si, 0, sizeof(si));
            si.cb = sizeof(si);
            if (CreateProcessA(self, NULL, NULL, NULL, FALSE, 0, NULL,
                               INSTALL_DIR, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            } else {
                blog("ipfix: relaunch spawn failed err=%lu",
                     (unsigned long)GetLastError());
            }
            tray_remove(hwnd);
            DestroyWindow(hwnd);   /* WM_DESTROY -> PostQuitMessage */
            break;
        }
        default:
            break;
        }
    }
}

/* One tick of detect-and-repair, from the tray poller. */
static void ipfix_tick(HWND hwnd)
{
    CHAR aip[46];

    if (g_hIpFix) {
        if (WaitForSingleObject(g_hIpFix, 0) == WAIT_TIMEOUT) {
            if (GetTickCount() - g_ipFixAt > IPFIX_KILL_MS) {
                TerminateProcess(g_hIpFix, 1);
                CloseHandle(g_hIpFix);
                g_hIpFix = NULL;
                g_ipFixAsked = 1;
                blog("ipfix: TS98FIX still running after %lu ms - terminated",
                     (unsigned long)IPFIX_KILL_MS);
                MessageBoxA(hwnd,
                        "The TS98 address repair did not finish in time.\r\n"
                        "Restart TS98 to try again.",
                        "TS98", MB_OK | MB_ICONERROR);
            }
            return;
        }
        CloseHandle(g_hIpFix);
        g_hIpFix = NULL;
        ipfix_finish(hwnd);
        return;
    }

    if (g_ipFixAsked) return;
    /* connected, classified, and no setup/auth dialog open: the wizard runs
     * its own netconf pass when it completes (su_run_netconf), so we stay
     * out of its way. */
    if (g_state != 1 || !g_ip[0] || !g_suClassified) return;
    if ((g_hSetup && IsWindow(g_hSetup)) || (g_hAuth && IsWindow(g_hAuth)))
        return;

    if (!ipfix_adapter_ip(aip, sizeof(aip))) return;   /* not enumerated: nothing to compare */
    if (aip[0] && strcmp(aip, g_ip) == 0) {
        if (g_ipMismatch) blog("ipfix: adapter IP converged (%s)", aip);
        g_ipMismatch = 0;
        return;
    }
    if (++g_ipMismatch >= 2) {
        blog("ipfix: adapter holds %s, node holds %s, twice - repairing",
             aip[0] ? aip : "(no IP)", g_ip);
        ipfix_start(hwnd);
    } else {
        blog("ipfix: adapter holds %s, node holds %s (1/2)",
             aip[0] ? aip : "(no IP)", g_ip);
    }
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
        g_iconCode = icon_code();
        return 0;
    }

    switch (msg) {
    case WM_TIMER: {
        int st = poll_status();
        set_state(hwnd, st == 1 ? 1 : 0);
        maybe_reicon(hwnd);   /* g98#80: exit-state changes arrive with the
                               * connection state unchanged */
        /* g98#102: NeedsLogin IS "no profile" -> setup dialog (idempotent).
         * NOT NoState: a RUNNING daemon reports NoState for its first seconds
         * before prefs load (measured: dialog popped over an
         * authorized node at boot). Fresh installs are caught in WinMain. */
        if (!g_suClassified && g_daemon) {
            if (st == 1 || !strcmp(g_backend, "Stopped")) {
                g_suClassified = 1;   /* logged in and settled */
            } else if (!strcmp(g_backend, "NeedsLogin")) {
                g_suClassified = 1;
                if (!g_suDismissed)
                    show_setup();
            }
            /* Starting / NoState / unparsed: undetermined, re-check next tick */
        }
        /* g98#127: a daemon that never answers cannot report NeedsLogin, so
         * the gate above stays shut (measured on the Win2K guest: daemon
         * died at ts98tun.Open every spawn, app sat silent). 12 silent ticks
         * (60 s) classify as "no daemon" and open the setup flow, whose
         * adapter check lands on the right page. */
        else if (!g_suClassified && !g_daemon) {
            if (++g_suNoDaemon >= 12) {
                g_suClassified = 1;
                blog("setup: daemon silent 60 s - showing setup flow");
                if (!g_suDismissed)
                    show_setup();
            }
        }
        /* g98#124: keep coming back until authed -- W2K measured
         * with the wizard created-but-not-on-screen and no destroy logged,
         * leaving a one-shot with no way to auth. While NeedsLogin, re-show
         * when the window is gone, throttled to one attempt per 30 s; an
         * in-run dismissal still holds until the next launch. */
        if (g_suClassified && !g_suDismissed && g_daemon &&
            !strcmp(g_backend, "NeedsLogin") &&
            GetTickCount() - g_suReShowAt >= 30000) {
            int alive = g_hSetup && IsWindow(g_hSetup);
            /* a user minimize is a deliberate "not now", not breakage */
            int minimized = alive &&
                (GetWindowLongA(g_hSetup, GWL_STYLE) & WS_MINIMIZE) != 0;
            int shown = alive && IsWindowVisible(g_hSetup) && !minimized;
            if ((!alive || !shown) && !minimized) {
                g_suReShowAt = GetTickCount();
                if (alive) {
                    RECT wr;
                    GetWindowRect(g_hSetup, &wr);
                    blog("setup: re-show (alive but hidden, rect "
                         "(%ld,%ld)-(%ld,%ld))", wr.left, wr.top,
                         wr.right, wr.bottom);
                    ShowWindow(g_hSetup, SW_SHOWNORMAL);
                    SetForegroundWindow(g_hSetup);
                } else {
                    blog("setup: re-show (window gone, still NeedsLogin)");
                    show_setup();
                }
            }
        }
        ipfix_tick(hwnd);   /* g98#120: stale adapter IP detect/repair */
        upd_tick();
        maybe_reicon(hwnd); /* the update badge rides the 5 s poller */
        return 0;
    }

    case WM_MEASUREITEM: {
        /* owner-drawn menu items must size themselves (g98#74): without
         * this the menu is as wide as its MF_STRING items and the status
         * line clips. Text extents, per the MSDN owner-draw-menu sample
         * (GetTextExtentPoint32 -> itemWidth/itemHeight). */
        LPMEASUREITEMSTRUCT mis = (LPMEASUREITEMSTRUCT)lp;
        const CHAR *t = NULL;
        HFONT f;
        HDC dc;
        SIZE sz;
        HGDIOBJ ob;
        if (mis->CtlType != ODT_MENU) break;
        if (mis->itemID == IDT_STATUS)   t = g_menuStatus;
        else if (mis->itemID == IDT_IP) t = g_ip;
        else if (mis->itemID == IDT_STATE) t = "(connected)";
        else if (mis->itemID == IDT_UPDDOWNLOAD || mis->itemID == IDT_UPDINSTALL)
            t = g_menuUpd;
        if (!t) break;
        f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        {
            /* the bold status lines must measure in THEIR face or the menu
             * clips the widest one (menu_draw bolds IDT_STATUS/IDT_STATE) */
            static HFONT mb = NULL;
            if (mis->itemID == IDT_STATUS || mis->itemID == IDT_STATE ||
                mis->itemID == IDT_UPDDOWNLOAD || mis->itemID == IDT_UPDINSTALL) {
                LOGFONTA lf;
                if (!mb) {
                    GetObjectA(f, sizeof(lf), &lf);
                    lf.lfWeight = FW_BOLD;
                    mb = CreateFontIndirectA(&lf);
                }
                f = mb;
            }
        }
        dc = GetDC(NULL);
        ob = SelectObject(dc, f);
        GetTextExtentPoint32A(dc, t, (int)strlen(t), &sz);
        SelectObject(dc, ob);
        ReleaseDC(NULL, dc);
        mis->itemWidth  = sz.cx + MENU_TEXT_INDENT();
        mis->itemHeight = sz.cy;
        return TRUE;
    }

    case WM_DRAWITEM:
        if (((LPDRAWITEMSTRUCT)lp)->CtlType == ODT_MENU) {
            menu_draw((LPDRAWITEMSTRUCT)lp);
            return TRUE;
        }
        break;

    case WM_TRAYCB:
        /* double-click on the icon opens the main window */
        if (LOWORD(lp) == WM_LBUTTONDBLCLK) {
            open_main_window();
            return 0;
        }
        if (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_RBUTTONDBLCLK) {
            POINT pt;
            HMENU hMenu;
            GetCursorPos(&pt);
            hMenu = CreatePopupMenu();
            {
                /* Tray layout: unfaded non-selectable status lines
                 * (owner-draw; menu_draw skips ODS_SELECTED and WM_COMMAND
                 * is inert) -- tailnet name over "(connected)" over the
                 * tailnet IP, no "ts98 - " prefix -- then divider, bold
                 * Open TS98, Settings, divider, Disconnect, Exit. Win32
                 * menus have no bold flag, hence owner-draw. MEASURED: for
                 * MF_OWNERDRAW, AppendMenuA's lParam is dwItemData, NOT
                 * text -- set the string with SetMenuItemInfoA(MIIM_STRING)
                 * or it draws blank. */
                AppendMenuA(hMenu, MF_OWNERDRAW, IDT_STATUS, NULL);
                if (g_state && g_tailnet[0]) {
                    set_owner_text(hMenu, IDT_STATUS, g_tailnet);
                    lstrcpynA(g_menuStatus, g_tailnet, sizeof(g_menuStatus));
                    AppendMenuA(hMenu, MF_OWNERDRAW, IDT_STATE, NULL);
                    set_owner_text(hMenu, IDT_STATE, "(connected)");
                    /* the node's tailnet IP; stale once disconnected */
                    if (g_ip[0]) {
                        AppendMenuA(hMenu, MF_OWNERDRAW, IDT_IP, NULL);
                        set_owner_text(hMenu, IDT_IP, g_ip);
                    }
                } else {
                    set_owner_text(hMenu, IDT_STATUS, "disconnected");
                    lstrcpynA(g_menuStatus, "disconnected", sizeof(g_menuStatus));
                }
                AppendMenuA(hMenu, MF_SEPARATOR, 0, NULL);
                AppendMenuA(hMenu, MF_STRING, IDT_OPEN, "Open TS98");
                AppendMenuA(hMenu, MF_STRING, IDT_SETTINGS, "Settings");
                /* Update state, straight from TS98UPD.ST (upd_tick keeps it
                 * fresh); one click to download, one to install. A release
                 * with no update package hands off to setup.exe in one
                 * click: download, verify, run the installer. */
                if (!strcmp(g_updState, "available")) {
                    CHAR lab[80];
                    wsprintfA(lab, "Download update %s", g_updLatest);
                    AppendMenuA(hMenu, MF_OWNERDRAW, IDT_UPDDOWNLOAD, NULL);
                    set_owner_text(hMenu, IDT_UPDDOWNLOAD, lab);
                    lstrcpynA(g_menuUpd, lab, sizeof(g_menuUpd));
                } else if (!strcmp(g_updState, "downloading")) {
                    AppendMenuA(hMenu, MF_OWNERDRAW | MF_GRAYED, IDT_UPDDOWNLOAD, NULL);
                    set_owner_text(hMenu, IDT_UPDDOWNLOAD, "Downloading update...");
                    lstrcpynA(g_menuUpd, "Downloading update...", sizeof(g_menuUpd));
                } else if (!strcmp(g_updState, "downloaded")) {
                    AppendMenuA(hMenu, MF_OWNERDRAW, IDT_UPDINSTALL, NULL);
                    set_owner_text(hMenu, IDT_UPDINSTALL, "Restart to install update");
                    lstrcpynA(g_menuUpd, "Restart to install update", sizeof(g_menuUpd));
                } else if (!strcmp(g_updState, "setupdownloading")) {
                    AppendMenuA(hMenu, MF_OWNERDRAW | MF_GRAYED, IDT_UPDDOWNLOAD, NULL);
                    set_owner_text(hMenu, IDT_UPDDOWNLOAD, "Downloading installer...");
                    lstrcpynA(g_menuUpd, "Downloading installer...", sizeof(g_menuUpd));
                } else if (!strcmp(g_updState, "noasset")) {
                    CHAR lab[80];
                    wsprintfA(lab, "Download and install %s", g_updLatest);
                    AppendMenuA(hMenu, MF_OWNERDRAW, IDT_UPDDOWNLOAD, NULL);
                    set_owner_text(hMenu, IDT_UPDDOWNLOAD, lab);
                    lstrcpynA(g_menuUpd, lab, sizeof(g_menuUpd));
                }
                /* Exit node flyout (g98#80): shown whenever the daemon
                 * answers — NOT only while connected. Gating it on the
                 * connection hid the one control that clears a selection
                 * after a bad exit choice took the node down (measured
                 *: chicken-and-egg). fetch fails (-1) when no
                 * daemon is up, which hides it then. */
                if (fetch_exit_nodes() >= 0 &&
                    (g_nExitEnts > 0 || g_exit)) {
                    HMENU hExit = CreatePopupMenu();
                    int i, anySel = 0;
                    CHAR lab[120];
                    for (i = 0; i < g_nExitEnts; i++)
                        if (g_exitEnts[i].sel) anySel = 1;
                    AppendMenuA(hExit, MF_STRING | (anySel ? 0 : MF_CHECKED),
                                IDT_EXITNONE, "(none)");
                    for (i = 0; i < g_nExitEnts; i++) {
                        wsprintfA(lab, "%s (%s)",
                                  g_exitEnts[i].name, g_exitEnts[i].ip);
                        AppendMenuA(hExit,
                                    MF_STRING | (g_exitEnts[i].sel ? MF_CHECKED : 0),
                                    IDT_EXITNONE + 1 + i, lab);
                    }
                    AppendMenuA(hMenu, MF_POPUP, (UINT_PTR)hExit, "Exit node");
                }
                AppendMenuA(hMenu, MF_SEPARATOR, 0, NULL);
                /* the label must match what the click DOES: Disconnect only
                 * when live, or when a spawn is genuinely still coming up
                 * (no listener — that click cancels it); a paused daemon
                 * answers "Connect", because that click unpauses it */
                AppendMenuA(hMenu, MF_STRING, IDT_DISCONN,
                            (setup_needed() || !strcmp(g_backend, "NeedsLogin") ||
                             !g_daemon)
                                ? "Sign in"
                            : ((g_state == 1 || (g_pending && g_hNode && !g_daemon))
                                ? "Disconnect" : "Connect"));
                AppendMenuA(hMenu, MF_STRING, IDT_EXIT, "Exit");
            }
            /* bold via the default item — the same mechanism TightVNC uses
             * for its "Properties...": SetMenuDefaultItem marks the item the
             * double-click would run, and the system paints it bold (a Win95
             * user32 export; no owner-draw needed). */
            SetMenuDefaultItem(hMenu, IDT_OPEN, FALSE);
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
            toggle_connect();   /* shared with the Options menu and the
                                 * down view's Connect button */
            return 0;
        }
        if (LOWORD(wp) == IDT_OPEN) {
            open_main_window();   /* g98#69: in-process window (§13) */
            return 0;
        }
        if (LOWORD(wp) == IDT_SETTINGS) {
            show_about(0);        /* same window as About; Settings tab (g98#85) */
            return 0;
        }
        if (LOWORD(wp) == IDT_UPDDOWNLOAD) {
            if (!g_updBusy) {
                CHAR args[256];
                g_updBusy = 1;
                g_updBusyAt = GetTickCount();
                /* noasset means the release has no update package: one click
                 * downloads and runs setup.exe instead of the zip flow. */
                if (!strcmp(g_updState, "noasset"))
                    wsprintfA(args, "-mode setup -out \"%s\"", UPD_LOG);
                else
                    wsprintfA(args, "-mode fetch -out \"%s\"", UPD_LOG);
                upd_spawn(args);
            }
            return 0;
        }
        if (LOWORD(wp) == IDT_UPDINSTALL) {
            /* TS98UPD waits for our image file to unlock, stops the daemon
             * through /shutdown, copies the staged files, and starts us
             * again -- so this handler only has to leave. */
            CHAR args[256];
            wsprintfA(args, "-mode install -out \"%s\"", UPD_LOG);
            upd_spawn(args);
            tray_remove(hwnd);
            DestroyWindow(hwnd);
            return 0;
        }

        /* Exit node flyout (g98#80): 300 = clear, 301+i = peer i. The ids
         * arrive after TrackPopupMenu returns; g_exitEnts outlives the
         * (destroyed) menu, so the ip is still addressable here. */
        if (LOWORD(wp) >= IDT_EXITNONE &&
            LOWORD(wp) <= IDT_EXITNONE + g_nExitEnts) {
            int idx = (int)LOWORD(wp) - IDT_EXITNONE;
            CHAR path[96];
            if (idx == 0) {
                post_cmd("/exitnode", "exitnode: cleared");
                exit_want_clear_now();
            } else {
                snprintf(path, sizeof(path), "/exitnode?ip=%s",
                         g_exitEnts[idx - 1].ip);
                post_cmd(path, "exitnode");
                exit_want_set(g_exitEnts[idx - 1].ip, 1);
            }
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

    case WM_CLOSE:
        /* Ignore close requests: Alt+F4 with this hidden popup in the
         * foreground (e.g. right after a tray menu closes) must not exit
         * the app. Measured on the Win2K guest: menu open + Alt+F4
         * destroyed this window -> WM_DESTROY -> PostQuitMessage -> silent
         * app exit, no log, daemon left running. Only Exit can end the app. */
        return 0;

    case WM_QUERYENDSESSION:
        /* Stop the daemon through the tray API FIRST: TS98DQUIT.LOG has never
         * shown the OS broadcast arriving at the daemon's own quit98 listener,
         * and a daemon that lives through the query is the "you must quit this
         * program" chain that blocks reboots. post_cmd's 2 s socket timeouts
         * cap how long this handler can hold the shutdown. */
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

/* g98#102: sweep ghost tray icons left by processes that died without
 * removing theirs (measured on the Win2K guest: two grey ghosts after WMI kills).
 * Method: move a virtual mouse across every button -- the shell
 * re-validates each icon under the cursor and deletes dead owners
 * (WM_MOUSEMOVE -> TB_HITTEST -> TB_DELETEBUTTON), so no cross-process
 * memory reading is needed. Window walk: Win2000 has NO SysPager (toolbar
 * hangs off TrayNotifyWnd directly); XP+ nests it under SysPager.
 * NT-only; Win9x returns immediately. */
static void sweep_dead_tray_icons(void)
{
    OSVERSIONINFOA oi;
    RECT r;
    HWND tray, notif, pager, tb;
    int x, y;

    oi.dwOSVersionInfoSize = sizeof(oi);
    if (!GetVersionExA(&oi) || oi.dwMajorVersion < 5)
        return; /* Win9x: not our mess to clean */

    tray  = FindWindowA("Shell_TrayWnd", NULL);
    notif = tray ? FindWindowExA(tray, NULL, "TrayNotifyWnd", NULL) : NULL;
    if (!notif)
        return;
    pager = FindWindowExA(notif, NULL, "SysPager", NULL);
    tb    = FindWindowExA(pager ? pager : notif, NULL, "ToolbarWindow32", NULL);
    if (!tb)
        return;

    GetClientRect(tb, &r);
    for (y = 0; y < r.bottom; y += 5)
        for (x = 0; x < r.right; x += 5)
            SendMessageA(tb, WM_MOUSEMOVE, 0,
                         (LPARAM)MAKELPARAM((SHORT)x, (SHORT)y));
    blog("tray sweep sent");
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

    /* g98#102: W2K foreground lock -- SetForegroundWindow before
     * TrackPopupMenu fails without foreground ownership and the menu closes
     * instantly (measured on the Win2K guest); zeroing the lock timeout
     * makes it always succeed. SPI 0x2001 is NT-only: on Win9x the call
     * returns FALSE and nothing changes. */
    {
        DWORD zero = 0;
        (void)SystemParametersInfoA(0x2001 /* SPI_SETFOREGROUNDLOCKTIMEOUT */,
                                    0, &zero, 2 /* SPIF_SENDCHANGE */);
    }

    sweep_dead_tray_icons();

    /* g98#84: register the common control classes (SysTabControl32) before
     * any window that uses them is created. */
    InitCommonControls();

    /* §9.5: the numeric value changes run to run — always register it. */
    g_msgTaskbar = RegisterWindowMessageA("TaskbarCreated");

    /* g98#99: every log lives in INSTALL_DIR\Logs — create it before the first
     * blog()/daemon can write there (harmless if it already exists) */
    CreateDirectoryA(INSTALL_DIR "\\Logs", NULL);

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = "Ts98Tray";
    RegisterClassA(&wc);

    /* the main window's class (g98#69). MEASURED: without a
     * background brush the client area is never erased and shows stale
     * desktop pixels. */
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = main_wndproc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    /* every window icon is the 16x16 tray art: class
     * hIcon AND both WM_SETICON slots. The 32x32 is About-page-only; the
     * Explorer file icon is the rc's group-ID-1 icon. WINVER 0x410 strips
     * hIconSm from WNDCLASS, but WM_SETICON is 4.0-era and does the job. */
    g_hIconSm = LoadImageA(GetModuleHandleA(NULL),
                           MAKEINTRESOURCEA(IDI_TRAY_LIVE),
                           IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    g_hIconApp = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_APP_32),
                            IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
    wc.hIcon         = g_hIconSm;
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = "Ts98Main";
    RegisterClassA(&wc);

    /* the detail pane (g98#87): pure owner-draw, paints itself in WM_PAINT */
    wc.lpfnWndProc   = detail_wndproc;
    wc.hbrBackground = NULL;   /* detail_paint fills the whole client rect */
    wc.lpszClassName = "Ts98Detail";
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
    g_icon_exit = LoadImageA(GetModuleHandleA(NULL),
                             MAKEINTRESOURCEA(IDI_TRAY_EXIT),
                             IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    /* the update badge; NULL until the .rc carries the art, and the badge
     * logic idles without it */
    g_icon_upd = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_TRAY_UPD),
                            IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    /* the 8x8 status dots (g98#103): used by the sidebar
     * and the detail pane. 8bpp BMP-entry ICOs with a real AND mask, the one
     * icon encoding 98 honors natively. */
    g_dot_live = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_DOT_ON),
                            IMAGE_ICON, 8, 8, LR_DEFAULTCOLOR);
    g_dot_off = LoadImageA(GetModuleHandleA(NULL),
                           MAKEINTRESOURCEA(IDI_DOT_OFF),
                           IMAGE_ICON, 8, 8, LR_DEFAULTCOLOR);
    /* the pin thumbtack (g98#104) and the persisted pin set */
    g_icon_pin = LoadImageA(GetModuleHandleA(NULL),
                            MAKEINTRESOURCEA(IDI_PIN),
                            IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    /* the exit toggle's blue arrow (g98#106) */
    g_icon_exitb = LoadImageA(GetModuleHandleA(NULL),
                              MAKEINTRESOURCEA(IDI_EXITB),
                              IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR);
    /* the search box's magnifier and the self node's monitor */
    g_icon_search = LoadImageA(GetModuleHandleA(NULL),
                               MAKEINTRESOURCEA(IDI_SEARCHI),
                               IMAGE_ICON, 8, 8, LR_DEFAULTCOLOR);
    g_icon_self = LoadImageA(GetModuleHandleA(NULL),
                             MAKEINTRESOURCEA(IDI_SELF),
                             IMAGE_ICON, 8, 8, LR_DEFAULTCOLOR);
    pin_load();
    if (!g_icon_exit) g_icon_exit = g_icon_live;   /* exit state falls back to the live icon */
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
        /* g98#102: a first launch on a machine with no profile is the setup
         * moment - show the auth dialog instead of leaving a tray icon as
         * the only evidence anything is happening. */
        if (setup_needed())
            show_setup();
    }

    fill_nid(hwnd, &nid);
    g_iconCode = icon_code();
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