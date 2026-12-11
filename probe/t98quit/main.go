//go:build windows

// t98quit measures how Windows 98 SE asks one of our programs to leave, and
// which of our windows the message actually reaches.
//
// WHY THIS EXISTS. Microsoft KB 130717 ("BUG: Some Console Control Events Not
// Received Under Windows 95", applies-to list includes Windows 98) says a
// console program's SetConsoleCtrlHandler is never called for CLOSE, LOGOFF or
// SHUTDOWN on 9x. That is why our console binaries have been able to block a
// restart: Windows had no channel to ask them to stop. MS Learn's documented
// workaround is to create a hidden window and listen for WM_QUERYENDSESSION.
//
// THE FIRST RUN OF THIS PROBE said only "nothing arrived", which has two
// completely different causes and therefore two completely different fixes:
//
//	USER never sent the query to that window, or
//	we never dispatched it.
//
// So this build measures three things in one boot:
//
//	CONTROL  post each window a message WE define (WM_USER+0x98, w=0x5A5A). If
//	         it comes back, that window's pump and procedure work.
//	ARM A    quit98's own hidden 0x0 WS_POPUP window -- the exact construction
//	         the production client and the future GUI will use.
//	ARM B    a normal visible captioned window on its own thread, handled by the
//	         SAME window procedure (win32 has one thunk, so every class we
//	         register lands in quit98's proc), so the only difference between A
//	         and B is style and visibility.
//
// Both arms trace every message into C:\QQUIT.TXT, which is rewritten whole
// after each one -- so the answer survives being End Tasked or killed in the
// middle of a shutdown. Read it from the host with vhdread.py while the guest
// is running; it also survives a shutdown, since the VHD is readable while off.
//
// Run d:\qquit.bat (it copies the image to C: first: a 1.7 MB binary cannot be
// demand-paged off the emulated CD). Then shut the machine down from the Start
// menu and read the file. The verdict is the "queried:" line:
//
//	queried: A WM_QUERYENDSESSION ...   the hidden window works -- use quit98
//	queried: B only ...                 hidden is the problem; a real window works
//	queried: none, control seen         pump works, USER never asked
//	queried: none, control missing      our pump is not dispatching -- our bug
package main

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"ts98/internal/quit98"
	"ts98/internal/win32"
)

const (
	logPath = `C:\QQUIT2.TXT`
	// ringMax bounds the report: a window can be sent a lot of messages, and a
	// 1.44 MB floppy is not the problem -- an unreadable log is.
	ringMax   = 24
	quitClass = "ts98quit_qquit" // the class quit98.Start registers for Name "qquit"
	visClass  = "ts98qvis"       // same procedure, different style
	selfTest  = win32.WM_USER + 0x98
)

// msgNames covers the messages this probe expects to see. Values are from the
// MS Learn "Window Messages" list. Anything unlisted prints as bare hex: a name
// we guessed wrong is worse than no name.
var msgNames = map[uint32]string{
	0x0000: "WM_NULL",
	0x0001: "WM_CREATE",
	0x0002: "WM_DESTROY",
	0x0003: "WM_MOVE",
	0x0005: "WM_SIZE",
	0x0006: "WM_ACTIVATE",
	0x0007: "WM_SETFOCUS",
	0x0008: "WM_KILLFOCUS",
	0x000A: "WM_ENABLE",
	0x000C: "WM_SETTEXT",
	0x000D: "WM_GETTEXT",
	0x000F: "WM_PAINT",
	0x0010: "WM_CLOSE",
	0x0011: "WM_QUERYENDSESSION",
	0x0012: "WM_QUIT",
	0x0013: "WM_QUERYOPEN",
	0x0014: "WM_ERASEBKGND",
	0x0015: "WM_SYSCOLORCHANGE",
	0x0016: "WM_ENDSESSION",
	0x0018: "WM_SHOWWINDOW",
	0x001A: "WM_SETTINGCHANGE",
	0x001B: "WM_DEVMODECHANGE",
	0x001C: "WM_ACTIVATEAPP",
	0x001E: "WM_TIMECHANGE",
	0x001F: "WM_CANCELMODE",
	0x0020: "WM_SETCURSOR",
	0x0021: "WM_MOUSEACTIVATE",
	0x0024: "WM_GETMINMAXINFO",
	0x0046: "WM_WINDOWPOSCHANGING",
	0x0047: "WM_WINDOWPOSCHANGED",
	0x0048: "WM_POWER",
	0x0049: "WM_COPYDATA",
	0x0054: "WM_USERCHANGED",
	0x007E: "WM_DISPLAYCHANGE",
	0x0081: "WM_NCCREATE",
	0x0082: "WM_NCDESTROY",
	0x0083: "WM_NCCALCSIZE",
	0x0084: "WM_NCHITTEST",
	0x0085: "WM_NCPAINT",
	0x0086: "WM_NCACTIVATE",
	0x0100: "WM_KEYDOWN",
	0x0101: "WM_KEYUP",
	0x0102: "WM_CHAR",
	0x0111: "WM_COMMAND",
	0x0112: "WM_SYSCOMMAND",
	0x0113: "WM_TIMER",
	0x0200: "WM_MOUSEMOVE",
	0x0201: "WM_LBUTTONDOWN",
	0x0202: "WM_LBUTTONUP",
}

func msgName(m uint32) string {
	if n, ok := msgNames[m]; ok {
		return n
	}
	if m >= win32.WM_USER {
		return "WM_USER+" + strconv.Itoa(int(m-win32.WM_USER))
	}
	return "msg?"
}

// log is the whole report, rebuilt and rewritten on every event. One mutex, one
// writer, one file: the guest must never see a half-written report and the host
// must be able to read it at any instant.
type log struct {
	mu      sync.Mutex
	start   time.Time
	notes   []string
	ring    []string
	counts  map[string]int
	total   int
	queried []string
	arms    map[string]string
	byHwnd  map[uint]string
	beats   int
	ended   string
	flush   chan struct{}
}

func newLog() *log {
	return &log{counts: map[string]int{}, arms: map[string]string{},
		byHwnd: map[uint]string{}, flush: make(chan struct{}, 1)}
}

// want asks for a rewrite without blocking the caller. The window procedure must
// not wait on disk, but it also must not lose the fact that a message arrived.
func (l *log) want() {
	select {
	case l.flush <- struct{}{}:
	default:
	}
}

func (l *log) note(s string) {
	l.mu.Lock()
	if len(l.notes) < 40 {
		l.notes = append(l.notes, time.Now().Format("15:04:05")+" "+s)
	}
	l.mu.Unlock()
	l.want()
}

func (l *log) setArm(name, v string) {
	l.mu.Lock()
	l.arms[name] = v
	l.mu.Unlock()
	l.want()
}

// claim ties an hwnd to an arm name. It has to be by handle rather than by
// callback because BOTH arms share one window procedure -- win32 registers a
// single thunk -- so the first version of this probe labelled arm B's messages
// "A" and made the two arms look identical.
func (l *log) claim(h win32.HWND, name string) {
	l.mu.Lock()
	l.byHwnd[uint(h)] = name
	l.mu.Unlock()
}

func (l *log) label(h win32.HWND) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n, ok := l.byHwnd[uint(h)]; ok {
		return n
	}
	return "?"
}

// msg records one traced message. label is "A" or "B" so the two arms stay
// distinguishable even though they share a procedure.
func (l *log) msg(label string, m win32.MSG) {
	name := msgName(m.Message)
	l.mu.Lock()
	l.total++
	l.counts[label+" "+name]++
	line := fmt.Sprintf("%s %s hwnd=%#x msg=%#04x %-21s w=%#x l=%#x",
		time.Now().Format("15:04:05"), label, uint(m.HWND), m.Message, name, uint(m.WParam), uint(m.LParam))
	l.ring = append(l.ring, line)
	if len(l.ring) > ringMax {
		l.ring = l.ring[len(l.ring)-ringMax:]
	}
	if m.Message == win32.WM_QUERYENDSESSION || m.Message == win32.WM_ENDSESSION || m.Message == win32.WM_CLOSE {
		l.queried = append(l.queried, label+" "+name)
	}
	l.mu.Unlock()
	l.want()
}

func (l *log) render() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := &strings.Builder{}
	fmt.Fprintf(b, "QQUIT REPORT v3  written %s  pid=%d  up=%v\r\n",
		time.Now().Format("2006-01-02 15:04:05"), os.Getpid(), time.Since(l.start).Round(time.Second))
	fmt.Fprintf(b, "messages total=%d\r\n", l.total)
	keys := make([]string, 0, len(l.counts))
	for k := range l.counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "  count %s = %d\r\n", k, l.counts[k])
	}
	q := "none"
	if len(l.queried) > 0 {
		q = strings.Join(l.queried, ", ")
	}
	fmt.Fprintf(b, "queried: %s\r\n", q)
	for _, k := range []string{"A", "B"} {
		if v, ok := l.arms[k]; ok {
			fmt.Fprintf(b, "arm %s: %s\r\n", k, v)
		}
	}
	if l.ended != "" {
		fmt.Fprintf(b, "EXITED reason=%s\r\n", l.ended)
	} else {
		fmt.Fprintf(b, "HEARTBEAT %d %s\r\n", l.beats, time.Now().Format("15:04:05"))
	}
	b.WriteString("notes:\r\n")
	for _, n := range l.notes {
		fmt.Fprintf(b, "  %s\r\n", n)
	}
	b.WriteString("trace (most recent last):\r\n")
	for _, r := range l.ring {
		fmt.Fprintf(b, "  %s\r\n", r)
	}
	return b.String()
}

func (l *log) write() {
	data := []byte(l.render())
	// WriteFile, not AppendFile: FAT on 9x records the size at close and O_APPEND
	// is rejected outright (go-fork #28), so a whole-file rewrite is both the
	// crash-safe and the legal way to keep a running report.
	if err := os.WriteFile(logPath, data, 0666); err != nil {
		fmt.Fprintln(os.Stderr, "qquit: write:", err)
	}
}

func main() {
	watchdog := 25 * time.Minute
	if len(os.Args) > 1 {
		if n, err := strconv.Atoi(os.Args[1]); err == nil && n > 0 {
			watchdog = time.Duration(n) * time.Minute
		}
	}
	L := newLog()
	L.start = time.Now()
	L.note(fmt.Sprintf("armed watchdog=%v quit98 will register class %s", watchdog, quitClass))
	L.write()

	// Flusher: the window procedure asks for a rewrite and carries on. Draining
	// one slot at a time coalesces a burst of messages into one write.
	go func() {
		for range L.flush {
			L.write()
		}
	}()

	a := quit98.Start(quit98.Options{
		Name:     "qquit",
		Watchdog: watchdog,
		Note:     L.note,
		Trace:    func(m win32.MSG) { L.msg(L.label(m.HWND), m) },
		// Hold the exit open so the SECOND arm still gets its turn in the same
		// broadcast. Without this, arm A answering first would erase the evidence
		// about arm B. Grace only applies when OnQuit is set.
		OnQuit: func() {
			L.note("OnQuit: holding the exit 4s so arm B can also be queried")
			L.write()
			time.Sleep(4 * time.Second)
		},
	})

	// Wait for arm A to exist before describing it. quit98 creates its window on
	// its own locked thread, so "started" and "has a window" are different moments.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if h := a.HWND(); h != 0 {
			L.claim(h, "A")
			L.setArm("A", a.Status()+" style=WS_POPUP 0x0 size (hidden, production construction)")
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	L.write()

	// Arm B: a visible window, its own thread, its own pump, the same procedure.
	go func() {
		runtime.LockOSThread()
		defer func() {
			if r := recover(); r != nil {
				L.note("arm B died: " + fmt.Sprint(r))
				L.write()
			}
		}()
		win32.RegisterClass(win32.Class{Name: visClass, Background: win32.SysColorBrush(1)}) // COLOR_WINDOW
		h := win32.CreateWindow(visClass, "ts98 quit probe (arm B)",
			win32.WS_CAPTION|win32.WS_SYSMENU|win32.WS_MINIMIZEBOX, 40, 40, 420, 190)
		if h == 0 {
			L.note("arm B: CreateWindow returned 0")
			L.write()
			return
		}
		win32.ShowWindow(h, win32.SW_SHOW)
		win32.UpdateWindow(h)
		L.claim(h, "B")
		posted := win32.PostMessage(h, selfTest, 0x5A5A, 0)
		L.setArm("B", fmt.Sprintf("window=%#x style=WS_CAPTION|WS_SYSMENU shown, self-post=%d", uint(h), posted))
		L.write()
		var m win32.MSG
		for win32.GetMessage(&m) > 0 {
			win32.TranslateMessage(&m)
			win32.DispatchMessage(&m) // -> win32's single thunk -> quit98's proc -> trace "B"
		}
		L.note("arm B: message loop ended")
		L.write()
	}()

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-tick.C:
			L.mu.Lock()
			L.beats = n
			L.mu.Unlock()
			L.write()
		case <-a.Done():
			L.mu.Lock()
			L.ended = a.Reason()
			L.mu.Unlock()
			L.write()
			fmt.Println("t98quit:", a.Reason())
			return
		}
	}
}
