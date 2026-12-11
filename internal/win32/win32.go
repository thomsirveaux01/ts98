// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Package win32 is the raw-Win32 layer the ts98 window needs, behind plain Go
// signatures so that no caller has to touch unsafe.
//
// # WHY RAW SYSCALLS AND NOT A BINDING LIBRARY
//
// The usual Go options are a binding library or cgo. Both are out: cgo does not
// work in this toolchain, and a binding drags in a dependency surface that has
// never run on a 233 MHz PII. Everything here is a LazyDLL procedure plus a
// struct whose layout is copied from the Win32 headers.
//
// EVERY ENTRY POINT IS THE A (ANSI) SUFFIX. The W variants are stubs on this
// guest -- CreateProcessW returns #120 ERROR_CALL_NOT_IMPLEMENTED and the
// registry W forms are #120 too (docs/18). Assume W is unavailable unless
// measured otherwise.
//
// SCOPE: one window, painted by hand with GDI. No common controls, no COM.
//
// Deliberately NOT wrapped: DrawEdge. Its style constants are easy to misremember
// from the headers and a wrong value draws the wrong bevel rather than failing
// loudly. gui.drawBevel uses FillRect instead, which is fully under our control.
package win32

import (
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
)

type (
	HWND      uintptr
	HINSTANCE uintptr
	HDC       uintptr
	HGDIOBJ   uintptr
	HBRUSH    uintptr
	HFONT     uintptr
	HICON     uintptr
	HCURSOR   uintptr
)

type POINT struct{ X, Y int32 }

type RECT struct{ Left, Top, Right, Bottom int32 }

// MSG is the win32 message structure. Field ORDER matters: this is a memory
// image, not a bag of named values.
//
// lPrivate is NOT optional padding. MS Learn, MSG (winuser.h) declares:
// HWND, UINT message, WPARAM, LPARAM, DWORD time, POINT pt, DWORD lPrivate
// -- 4+4+4+4+4+8+4 = 32 bytes. Without lPrivate the struct was 28, so
// GetMessageA wrote 4 bytes past the end of it on every message the loop
// pulled off the queue.
//
// The documented minimum client for lPrivate is Windows 2000, and it is
// plausible Win98's user32 stops at 28. Modelling it anyway is safe both
// ways: if the system writes fewer bytes than we provide nothing happens; if
// it writes all 32 and we only gave it 28 we corrupt our own stack. Never
// size a foreign struct to the smallest guess.
type MSG struct {
	HWND    HWND
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      POINT
	// lPrivate belongs to the system. Never read it, never write it.
	lPrivate uint32
}

// WNDCLASSEX describes a window class. cbSize is first and the OS uses it to
// find the tail, exactly as with STARTUPINFO.
type WNDCLASSEX struct {
	Size       uint32
	Style      uint32
	WndProc    uintptr
	Clsextra   int32
	WndExtra   int32
	Instance   HINSTANCE
	Icon       HICON
	Cursor     HCURSOR
	Background HBRUSH
	MenuName   *byte
	ClassName  *byte
	SmallIcon  HICON
}

// PAINTSTRUCT is filled in by BeginPaint and handed back to EndPaint.
//
// rgbReserved is the whole point of this struct being 64 bytes and not 32.
// MS Learn, PAINTSTRUCT (winuser.h): `BYTE rgbReserved[32]`, documented as
// "Reserved; used internally by the system" -- i.e. the system writes it.
// It was missing here, so BeginPaint wrote 64 bytes into a 32-byte Go stack
// slot and smashed the caller's frame on every single WM_PAINT.
type PAINTSTRUCT struct {
	Hdc          HDC
	Erase        int32
	PaintRect    RECT
	Restore      int32
	fIncExternal int32
	rgbReserved  [32]byte
}

// TEXTMETRIC gives real font metrics, so layout follows the system font.
type TEXTMETRIC struct {
	TmHeight, TmAscent, TmDescent                                        int32
	TmInternalLeading, TmExternalLeading, TmAveCharWidth, TmMaxCharWidth int32
	TmWeight, TmOverhang                                                 int32
	TmDigitizedAspectX, TmDigitizedAspectY                               int32
	// The first four are BYTE, not WORD. MS Learn, TEXTMETRICA (wingdi.h):
	// tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar are all BYTE, as
	// are the five flags after them. Declared as uint16 the struct was 4
	// bytes too large AND every flag field read the wrong byte.
	TmFirstChar, TmLastChar, TmDefaultChar, TmBreakChar              byte
	TmItalic, TmUnderlined, TmStruckOut, TmPitchAndFamily, TmCharSet byte
}

// WndProc is a window procedure. All arguments are uintptr because that is the
// ABI; callers cast.
type WndProc func(hwnd HWND, msg uint32, wParam, lParam uintptr) uintptr

// ---- message ids and constants ---------------------------------------------

const (
	// WS_OVERLAPPED is ZERO: an "overlapped" window is just a top-level window
	// that is not WS_POPUP. The composite style people usually want -- border,
	// caption, sysmenu, sizing frame, min and max buttons -- is
	// WS_OVERLAPPEDWINDOW. The value 0x00CF0000 that used to sit under the name
	// WS_OVERLAPPED was WS_OVERLAPPEDWINDOW, and 0 is the real WS_OVERLAPPED.
	// Values from the CreateWindowExW style table on MS Learn.
	WS_OVERLAPPED       = uint32(0x00000000)
	WS_OVERLAPPEDWINDOW = uint32(0x00CF0000)

	SW_SHOWNORMAL    = 1
	SW_SHOW          = 5
	SW_SHOWMINIMIZED = 2

	WM_CREATE  = 0x0001
	WM_DESTROY = 0x0002
	WM_PAINT   = 0x000F
	WM_CLOSE   = 0x0010
	WM_COMMAND = 0x0111

	WM_TIMER = 0x0113

	// The end-session pair. USER sends WM_QUERYENDSESSION to the top-level
	// windows of every process when the session is ending (logoff or shutdown)
	// and WM_ENDSESSION afterwards with wParam TRUE if it really is ending.
	// Returning a nonzero value from WM_QUERYENDSESSION means "we are safe to
	// end"; zero refuses the shutdown. MS Learn, "Registering a Control Handler
	// Function", names this as the alternative for processes that cannot get a
	// console control event: create a window and pump messages.
	WM_QUERYENDSESSION = 0x0011
	WM_ENDSESSION      = 0x0016

	// WS_POPUP: a top-level window with no caption, no border, no taskbar entry.
	// Typed as uint32 because 0x80000000 does not fit in a signed int32.
	WS_POPUP = uint32(0x80000000)

	// The pieces of an ordinary window, for a window that should look like a
	// window without asking for all of WS_OVERLAPPEDWINDOW.
	WS_CAPTION     = uint32(0x00C00000) // WS_BORDER | WS_DLGFRAME
	WS_SYSMENU     = uint32(0x00080000)
	WS_MINIMIZEBOX = uint32(0x00020000)
	WS_VISIBLE     = uint32(0x10000000)

	WM_USER    = 0x0400
	WM_REFRESH = WM_USER + 1

	// CW_USEDEFAULT lets the system choose a position and size. Typed as
	// uint32 because 0x80000000 does not fit in a signed int32.
	CW_USEDEFAULT = uint32(0x80000000)

	// System colour indices for SysColorBrush. Using these rather than
	// hard-coded RGB is what makes the window follow the system theme.
	// VERIFIED 2026-12-07 against winuser.h and MS Learn, NOT from memory.
	// The first version of this block was wrong in six of eight places and
	// painted the sidebar header black. Do not re-derive these by hand.
	COLOR_ACTIVECAPTION = 2
	COLOR_WINDOW        = 5
	COLOR_CAPTIONTEXT   = 9
	COLOR_HIGHLIGHT     = 13
	COLOR_HIGHLIGHTTXT  = 14
	COLOR_3DFACE        = 15 // == COLOR_BTNFACE
	COLOR_3DSHADOW      = 16 // == COLOR_BTNSHADOW
	COLOR_BTNTEXT       = 18
	COLOR_3DHILIGHT     = 20 // == COLOR_BTNHIGHLIGHT
	COLOR_3DLIGHT       = 22

	DT_SINGLELINE = 0x00000020
	DT_VCENTER    = 0x00000004
	DT_NOPREFIX   = 0x00000800
	DT_ENDELLIPS  = 0x00008000
	// DT_CALCRECT is NOT a drawing flag. MS Learn, DrawText: "DrawText returns
	// the height of the formatted text but does not draw the text." Passing it
	// made the whole window render with no text at all (measured 2026-12-07).
	// Named so nobody re-adds it by accident.
	DT_CALCRECT_MEASURE_ONLY = 0x00000400

	WHITE_BRUSH = 0
	BLACK_BRUSH = 3
	NULL_BRUSH  = 5
	GUI_FONT    = 17

	BK_TRANSPARENT = 1
)

// ---- procedure lookup ------------------------------------------------------

// lazyProc resolves an entry point on first USE, not at package init.
//
// This is not a micro-optimisation. Eager resolution panics during package
// init, which runs BEFORE main() -- before the caller can open a log file or
// install a recover(). On a GUI-subsystem binary, where stderr is a dead
// handle, that panic is completely silent: the process vanishes with no log,
// no window and no error. That is exactly how the first VM run of ts98gui
// behaved, and we could not tell which of ~25 entry points was responsible.
//
// Resolving lazily turns "the whole program died at startup" into "this one
// call is unavailable", recorded where the caller can read it.
type lazyProc struct {
	lib  *syscall.LazyDLL
	name string
	p    *syscall.LazyProc
	err  error
}

// resolve performs LoadLibrary+GetProcAddress once and remembers the result.
func (l *lazyProc) resolve() *syscall.LazyProc {
	if l.p == nil {
		p := l.lib.NewProc(l.name)
		if err := p.Find(); err != nil {
			l.err = err
			return nil
		}
		l.p = p
	}
	return l.p
}

// missing lists every entry point that failed to resolve, so a caller that is
// about to give up can say WHICH api was unavailable instead of failing blind.
func (l *lazyProc) missing() []string {
	_ = l.resolve()
	if l.err != nil {
		return []string{l.name + ": " + l.err.Error()}
	}
	return nil
}

func proc(lib *syscall.LazyDLL, name string) *lazyProc {
	l := &lazyProc{lib: lib, name: name}
	allProcs = append(allProcs, l)
	return l
}

// Missing reports every entry point in this package that the guest does not
// have. Empty on a working system.
func Missing() []string {
	var out []string
	for _, l := range allProcs {
		if m := l.missing(); len(m) > 0 {
			out = append(out, m...)
		}
	}
	return out
}

// allProcs is every entry point this package binds, in declaration order.
var allProcs []*lazyProc

var (
	pRegisterClassExA = proc(user32, "RegisterClassExA")
	pCreateWindowExA  = proc(user32, "CreateWindowExA")
	pDefWindowProcA   = proc(user32, "DefWindowProcA")
	pGetMessageA      = proc(user32, "GetMessageA")
	pTranslateMessage = proc(user32, "TranslateMessage")
	pDispatchMessageA = proc(user32, "DispatchMessageA")
	pPostQuitMessage  = proc(user32, "PostQuitMessage")
	pShowWindow       = proc(user32, "ShowWindow")
	pUpdateWindow     = proc(user32, "UpdateWindow")
	pGetClientRect    = proc(user32, "GetClientRect")
	pSetWindowTextA   = proc(user32, "SetWindowTextA")
	pPostMessageA     = proc(user32, "PostMessageA")
	pSetTimer         = proc(user32, "SetTimer")
	pKillTimer        = proc(user32, "KillTimer")
	pInvalidateRect   = proc(user32, "InvalidateRect")
	pGetSysColorBrush = proc(user32, "GetSysColorBrush")
	pGetSysColor      = proc(user32, "GetSysColor")
	pLoadCursorA      = proc(user32, "LoadCursorA")
	pBeginPaint       = proc(user32, "BeginPaint")
	pEndPaint         = proc(user32, "EndPaint")
	pFillRect         = proc(user32, "FillRect")
	pDrawTextA        = proc(user32, "DrawTextA")
	pGetStockObject   = proc(gdi32, "GetStockObject")
	pSelectObject     = proc(gdi32, "SelectObject")
	pSetBkMode        = proc(gdi32, "SetBkMode")
	pSetTextColor     = proc(gdi32, "SetTextColor")
	pGetTextMetricsA  = proc(gdi32, "GetTextMetricsA")
	// kernel32, NOT user32. GetModuleHandleA is absent from Win98's user32
	// (measured #127, 2026-12-07). Binding it to the wrong DLL is silent:
	// hInstance comes back 0 and the window still gets created.
	pGetModuleHandleA = proc(kernel32, "GetModuleHandleA")
)

// The call helpers deliberately use syscall.SyscallN, whose argument count is
// len(args), instead of the deprecated syscall.Syscall/Syscall6, whose count is
// a number we type by hand. They behave identically -- both reach
// syscall.syscalln -- but a hand-typed count can silently disagree with the
// function being called, and here it did: GetMessageA takes four parameters and
// was being called with two, so wMsgFilterMin and wMsgFilterMax were whatever
// happened to be on the stack. PostMessage returned TRUE, creation and paint
// messages still arrived (they are SENT straight to the window procedure), and
// only posted messages -- including our own self-test -- silently never came
// back. That single wrong "2" is the best explanation this project has found for
// the long-standing "the message loop never wakes" symptom.
//
// With SyscallN the count cannot disagree with the call, so the bug class is
// gone rather than this instance of it.
func call1(l *lazyProc, a uintptr) uintptr {
	p := l.resolve()
	if p == nil {
		return 0
	}
	r, _, _ := syscall.SyscallN(p.Addr(), a)
	return r
}

func call2(l *lazyProc, a, b uintptr) uintptr {
	p := l.resolve()
	if p == nil {
		return 0
	}
	r, _, _ := syscall.SyscallN(p.Addr(), a, b)
	return r
}

func call3(l *lazyProc, a, b, c uintptr) uintptr {
	p := l.resolve()
	if p == nil {
		return 0
	}
	r, _, _ := syscall.SyscallN(p.Addr(), a, b, c)
	return r
}

func call4(l *lazyProc, a, b, c, d uintptr) uintptr {
	p := l.resolve()
	if p == nil {
		return 0
	}
	r, _, _ := syscall.SyscallN(p.Addr(), a, b, c, d)
	return r
}

func call5(l *lazyProc, a, b, c, d, e uintptr) uintptr {
	p := l.resolve()
	if p == nil {
		return 0
	}
	r, _, _ := syscall.SyscallN(p.Addr(), a, b, c, d, e)
	return r
}

// ---- strings ---------------------------------------------------------------

// CString makes a NUL-terminated copy AND PINS it for the process lifetime.
//
// Pinning is not optional. We hand `&b[0]` to Win32 as a uintptr; the compiler
// does not know the pointer escapes, so without a Go-visible reference the GC
// is free to reuse the buffer while the OS still holds it. The symptom is not
// a clean error -- it is a wild pointer, and on this guest it presented as an
// invalid page fault with EIP landing in .rdata. That is the same hazard
// already documented for spawn.CreateProcessA, where runtime.KeepAlive is
// load-bearing, and it was missing here.
//
// The leak is deliberate and bounded: this process creates a handful of strings
// and lives for one session.
func CString(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	pin = append(pin, b)
	return b
}

func ptr(b []byte) uintptr {
	if len(b) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&b[0]))
}

// p converts a typed pointer to the raw form the API wants. It is generic over
// the argument only so the conversion happens here, once, rather than in every
// caller; each site passes a concrete pointer type.
func p[T any](v *T) uintptr { return uintptr(unsafe.Pointer(v)) }

// ---- GDI -------------------------------------------------------------------

// SysColorBrush returns a theme BRUSH for a COLOR_ index, for FillRect.
func SysColorBrush(idx int32) HBRUSH { return HBRUSH(call1(pGetSysColorBrush, uintptr(idx))) }

// SysColor returns the theme COLOUR (a COLORREF) for a COLOR_ index, for text.
//
// Brush and colour are separate things and must not be confused: passing a
// brush handle where SetTextColor wants a COLORREF draws in garbage.
func SysColor(idx int32) uintptr { return call1(pGetSysColor, uintptr(idx)) }

// StockObject returns WHITE_BRUSH, GUI_FONT, etc.
func StockObject(idx int32) HGDIOBJ { return HGDIOBJ(call1(pGetStockObject, uintptr(idx))) }

// SelectObject puts a font or brush in a DC and returns the one it replaced.
func SelectObject(hdc HDC, o HGDIOBJ) HGDIOBJ {
	return HGDIOBJ(call2(pSelectObject, uintptr(hdc), uintptr(o)))
}

// FillRect paints a rectangle. Three arguments: DC, rect, brush.
func FillRect(hdc HDC, r *RECT, brush HBRUSH) {
	call3(pFillRect, uintptr(hdc), p(r), uintptr(brush))
}

// SetTextColor sets the foreground colour (a COLORREF).
func SetTextColor(hdc HDC, rgb uintptr) { call2(pSetTextColor, uintptr(hdc), rgb) }

// SetBkMode sets transparent (1) or opaque (2) background.
func SetBkMode(hdc HDC, mode int32) { call2(pSetBkMode, uintptr(hdc), uintptr(mode)) }

// GetTextMetrics measures the font currently selected in the DC.
func GetTextMetrics(hdc HDC, tm *TEXTMETRIC) bool {
	return call2(pGetTextMetricsA, uintptr(hdc), p(tm)) != 0
}

// DrawText draws text clipped to r. Returns the number of bytes drawn.
func DrawText(hdc HDC, s string, r *RECT, flags uint32) int32 {
	b := CString(s)
	return int32(call5(pDrawTextA, uintptr(hdc), ptr(b), uintptr(int32(len(s))),
		p(r), uintptr(flags)))
}

// ---- window ----------------------------------------------------------------

// GetClientRect returns the client area in client coordinates.
func GetClientRect(hwnd HWND) RECT {
	var r RECT
	call2(pGetClientRect, uintptr(hwnd), p(&r))
	return r
}

// BeginPaint prepares a paint DC. Pass the same PAINTSTRUCT to EndPaint.
func BeginPaint(hwnd HWND, ps *PAINTSTRUCT) HDC {
	return HDC(call2(pBeginPaint, uintptr(hwnd), p(ps)))
}

// EndPaint finishes the paint and validates the region.
func EndPaint(hwnd HWND, ps *PAINTSTRUCT) {
	call2(pEndPaint, uintptr(hwnd), p(ps))
}

// SetWindowText changes the title bar text.
func SetWindowText(hwnd HWND, s string) {
	b := CString(s)
	call2(pSetWindowTextA, uintptr(hwnd), ptr(b))
}

// InvalidateRect marks the client area dirty.
func InvalidateRect(hwnd HWND, erase bool) {
	e := uintptr(0)
	if erase {
		e = 1
	}
	call3(pInvalidateRect, uintptr(hwnd), 0, e)
}

// SetTimer starts a timer that posts WM_TIMER.
func SetTimer(hwnd HWND, id uintptr, ms uint32) uintptr {
	return call4(pSetTimer, uintptr(hwnd), id, uintptr(ms), 0)
}

// KillTimer stops a timer.
func KillTimer(hwnd HWND, id uintptr) { call2(pKillTimer, uintptr(hwnd), id) }

// ShowWindow shows, hides, minimises.
func ShowWindow(hwnd HWND, cmd int32) { call2(pShowWindow, uintptr(hwnd), uintptr(cmd)) }

// UpdateWindow forces an immediate WM_PAINT.
func UpdateWindow(hwnd HWND) { call1(pUpdateWindow, uintptr(hwnd)) }

// DefWindowProc handles everything we do not.
func DefWindowProc(hwnd HWND, msg uint32, wParam, lParam uintptr) uintptr {
	return call4(pDefWindowProcA, uintptr(hwnd), uintptr(msg), wParam, lParam)
}

// PostQuitMessage ends the message loop.
func PostQuitMessage(code int32) { call1(pPostQuitMessage, uintptr(code)) }

// ModuleHandle returns the instance handle. "" means this executable.
func ModuleHandle() HINSTANCE {
	return HINSTANCE(call1(pGetModuleHandleA, 0))
}

// Class holds the pieces of a window class we care about.
type Class struct {
	Name       string
	WndProc    WndProc
	Background HBRUSH
	Cursor     HCURSOR
}

// pin stops the GC from collecting something the OS holds a raw pointer to.
//
// This is not decoration. RegisterClassExA stores the lpszClassName POINTER;
// nothing in Go references that buffer afterwards, so without pinning it the GC
// is free to reuse the memory and the window class silently corrupts. The same
// hazard is why spawn.KeepAlive's buffers are kept alive across syscalls.
var pin = make([]interface{}, 0, 16)

func pinIt(v interface{}) { pin = append(pin, v) }

// RegisterClass registers a window class. It panics on failure, which at
// startup is the right behaviour: there is no window to fall back to.
func RegisterClass(c Class) {
	name := CString(c.Name)
	pinIt(name)

	cursor := c.Cursor
	if cursor == 0 {
		// IDC_ARROW as a resource id, the documented way to get the default.
		cursor = HCURSOR(call2(pLoadCursorA, 0, idcArrow))
	}

	wc := WNDCLASSEX{
		Size:       uint32(unsafe.Sizeof(WNDCLASSEX{})),
		Instance:   ModuleHandle(),
		WndProc:    syscall.NewCallback(wndProcThunk),
		Cursor:     cursor,
		Background: c.Background,
		ClassName:  &name[0],
	}
	if call1(pRegisterClassExA, p(&wc)) == 0 {
		panic("win32: RegisterClassExA failed for " + c.Name)
	}
}

// ---- layout pins -----------------------------------------------------------
//
// A Win32 struct declared the wrong size is not a cosmetic bug. The OS fills
// in the WHOLE structure whether or not we modelled all of it, so a short
// struct is a buffer overrun straight into the Go stack frame. That is what
// killed the window: PAINTSTRUCT was 32 bytes and BeginPaint writes 64, so
// every paint clobbered 32 bytes belonging to the code around it. The guest
// reported it as an invalid page fault at an address in .text, which reads
// like "we jumped into data" but is really "we dereferenced a pointer that
// the overrun had already destroyed".
//
// These are COMPILE-TIME checks, not runtime tests, which is the only kind
// that is any use here: the guest is the one place we cannot run a unit
// test. An array type with a negative length is a compile error, so a
// mis-sized struct cannot be built, let alone shipped.
//
// Each pair catches one direction: the first fails if the struct is SMALLER
// than the header says (the dangerous one), the second if it is LARGER (a
// layout mistake, harmless at runtime but wrong).
//
// Sizes are from the MS Learn structure pages, not from memory. If one ever
// needs changing, change the number and the citation together.
const (
	sizePOINT       = 8  // two LONGs
	sizeRECT        = 16 // four LONGs
	sizeMSG         = 32 // ... + DWORD lPrivate
	sizePAINTSTRUCT = 64 // ... + BYTE rgbReserved[32]
	sizeTEXTMETRIC  = 56 // 11 LONGs + 9 BYTEs, padded to a 4-byte boundary
	sizeWNDCLASSEX  = 48 // twelve 4-byte members
)

type (
	_ [int(unsafe.Sizeof(POINT{})) - sizePOINT]byte
	_ [sizePOINT - int(unsafe.Sizeof(POINT{}))]byte
	_ [int(unsafe.Sizeof(RECT{})) - sizeRECT]byte
	_ [sizeRECT - int(unsafe.Sizeof(RECT{}))]byte
	_ [int(unsafe.Sizeof(MSG{})) - sizeMSG]byte
	_ [sizeMSG - int(unsafe.Sizeof(MSG{}))]byte
	_ [int(unsafe.Sizeof(PAINTSTRUCT{})) - sizePAINTSTRUCT]byte
	_ [sizePAINTSTRUCT - int(unsafe.Sizeof(PAINTSTRUCT{}))]byte
	_ [int(unsafe.Sizeof(TEXTMETRIC{})) - sizeTEXTMETRIC]byte
	_ [sizeTEXTMETRIC - int(unsafe.Sizeof(TEXTMETRIC{}))]byte
	_ [int(unsafe.Sizeof(WNDCLASSEX{})) - sizeWNDCLASSEX]byte
	_ [sizeWNDCLASSEX - int(unsafe.Sizeof(WNDCLASSEX{}))]byte
)

// idcArrow is the standard arrow cursor resource id.
const idcArrow = uintptr(32512)

// currentClass is the single window procedure the app registered. win32 only
// ever needs one.
var currentClass WndProc

func wndProcThunk(hwnd, msg, wParam, lParam uintptr) uintptr {
	if currentClass == nil {
		return DefWindowProc(HWND(hwnd), uint32(msg), wParam, lParam)
	}
	return currentClass(HWND(hwnd), uint32(msg), wParam, lParam)
}

// SetClass records the procedure the thunk dispatches to.
func SetClass(fn WndProc) { currentClass = fn }

// CreateWindow makes the top-level window. CreateWindowExA takes twelve
// arguments, so this cannot go through the small call helpers.
func CreateWindow(class, title string, style uint32, x, y, w, h uint32) HWND {
	cls := CString(class)
	ttl := CString(title)
	pinIt(cls)
	pinIt(ttl)
	pex := pCreateWindowExA.resolve()
	if pex == nil {
		return 0
	}
	// Twelve parameters; SyscallN counts them from the list.
	r, _, _ := syscall.SyscallN(pex.Addr(),
		0, // dwExStyle
		ptr(cls),
		ptr(ttl),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, // hWndParent
		0, // hMenu
		uintptr(ModuleHandle()),
		0, // lpParam
	)
	return HWND(r)
}

// GetMessage waits for a message. Returns 0 to quit, -1 on error.
//
// GetMessageA has FOUR parameters -- lpMsg, hWnd, wMsgFilterMin, wMsgFilterMax
// -- and all four have to be passed. This function used to pass two, which is
// not a compile error and not a crash: the callee read two stack slots we never
// filled and used them as the message filter range, so the loop silently
// retrieved almost nothing. Sent messages (WM_CREATE, WM_NCCALCSIZE, WM_PAINT
// from UpdateWindow) still reached the window procedure because they never go
// through this call, which is why the symptom was "creation works, the loop
// never wakes" rather than "nothing works".
//
// hWnd NULL and both filters 0 means "every message for any window of this
// thread" -- the only sane thing for a pump.
func GetMessage(msg *MSG) int32 {
	gm := pGetMessageA.resolve()
	if gm == nil {
		return -1
	}
	r, _, _ := syscall.SyscallN(gm.Addr(), p(msg), 0, 0, 0)
	return int32(r)
}

// TranslateMessage turns key downs into character messages.
func TranslateMessage(msg *MSG) { call1(pTranslateMessage, p(msg)) }

// DispatchMessage hands a message to the window procedure.
func DispatchMessage(msg *MSG) { call1(pDispatchMessageA, p(msg)) }

// PostMessage queues a message to the window. This is how a worker goroutine
// asks the message-loop thread to do something -- it is the ONLY safe way for
// another goroutine to touch the UI.
func PostMessage(hwnd HWND, msg uint32, wParam, lParam uintptr) uintptr {
	return call4(pPostMessageA, uintptr(hwnd), uintptr(msg), wParam, lParam)
}
