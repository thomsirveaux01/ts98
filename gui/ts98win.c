// Copyright (c) Andrew Cunningham 2026. MIT (see ../LICENSE).
//
// ts98win.c — the TS98 main window, phase zero: hello-world plus Help > About.
//
// WHY THIS EXISTS. The About page is where the version/build number lives:
// "ts98 <version> build <NN>", and NN increments ONLY on a human "deploy"
// order — never on commit or push (human 2026-12-14). version.h is the single
// source of that number. This dummy is where the About contract gets its first
// home. The real main window (tailnet node list, setup flow, log view) is a
// rules.md §13 concern — that decision may fold this window into the tray
// binary rather than ship it as a separate EXE; treat this file as phase zero,
// not as the GUI's final shape.
//
// Period discipline: raw Win32, ANSI entry points, system GUI font, default
// (unmanifested) comctl — no modern-shell anything.

#include <windows.h>

#include "version.h"

#define IDM_ABOUT 101

static const CHAR g_class[] = "TS98WinClass";

static void show_about(HWND hwnd)
{
    CHAR text[256];
    wsprintfA(text,
              "TS98\r\n"
              "Version %s, build %s\r\n"
              "\r\n"
              "Tailscale for Windows 95/98/ME.\r\n",
              TS98_VERSION, TS98_BUILD);
    MessageBoxA(hwnd, text, "About TS98", MB_OK | MB_ICONINFORMATION);
}

static LRESULT CALLBACK wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_COMMAND:
        if (LOWORD(wp) == IDM_ABOUT) {
            show_about(hwnd);
            return 0;
        }
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        HFONT font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
        HFONT old = (HFONT)SelectObject(hdc, font);
        CHAR line[128];
        SetBkMode(hdc, TRANSPARENT);
        wsprintfA(line, "ts98 %s build %s — hello, world.",
                  TS98_VERSION, TS98_BUILD);
        TextOutA(hdc, 16, 16, line, (int)lstrlenA(line));
        SelectObject(hdc, old);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE prev, LPSTR cmdline, int show)
{
    WNDCLASSA wc;
    HWND hwnd;
    HMENU menu, help;
    MSG m;

    (void)prev;
    (void)cmdline;

    ZeroMemory(&wc, sizeof wc);
    wc.lpfnWndProc   = wndproc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursor(NULL, IDC_ARROW);
    // Without a background brush the client area is never erased and shows
    // stale desktop pixels (measured on ts98-dev, 2026-12-14).
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = g_class;
    if (!RegisterClassA(&wc))
        return 1;

    menu = CreateMenu();
    help = CreatePopupMenu();
    AppendMenuA(help, MF_STRING, IDM_ABOUT, "About TS98...");
    AppendMenuA(menu, MF_POPUP, (UINT_PTR)help, "Help");

    hwnd = CreateWindowExA(0, g_class, "TS98", WS_OVERLAPPEDWINDOW,
                           CW_USEDEFAULT, CW_USEDEFAULT, 480, 320,
                           NULL, menu, hinst, NULL);
    if (!hwnd)
        return 1;
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);

    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
    return (int)m.wParam;
}