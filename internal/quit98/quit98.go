//go:build windows

// Package quit98 gives a ts98 program a way to be told to leave.
//
// WHY THIS EXISTS. A console program on Windows 9x cannot be asked to close.
// Microsoft KB 130717, "BUG: Some Console Control Events Not Received Under
// Windows 95" -- an article whose applies-to list names Windows 95, Windows 98
// and Windows Millennium -- says a console application that installs a handler
// with SetConsoleCtrlHandler is called ONLY for CTRL_C_EVENT and
// CTRL_BREAK_EVENT: "the signal handler function is never called for the
// CTRL_SHUTDOWN_EVENT, CTRL_LOGOFF_EVENT, or CTRL_CLOSE_EVENT signals."
//
// That single fact explains every "you must quit this program before you quit
// Windows" this project has caused. Windows had no channel to ask our process
// to stop, and the two things an operator reaches for -- Alt+F4 and the
// Ctrl+Alt+Del End Task button -- both go through the channel that does not
// exist on this OS. A stuck console window therefore blocks a clean shutdown,
// and the only way out is a hard power-off, which risks the FAT.
//
// The documented alternative, from MS Learn's "Registering a Control Handler
// Function": a process that needs these notifications "create[s] a hidden
// window ... and listen[s] for the WM_QUERYENDSESSION and WM_ENDSESSION window
// messages". USER sends WM_QUERYENDSESSION to the top-level windows of every
// process when the session is ending, and a hidden 0x0 window is a top-level
// window. So that is what this package is.
//
// What each channel buys:
//
//	WM_QUERYENDSESSION / WM_ENDSESSION   logoff and shutdown -- the one that matters
//	WM_CLOSE                             somebody closed the window
//	os/signal                            Ctrl+C and Ctrl+Break, the two console
//	                                     events 9x DOES deliver
//	Watchdog                             the guarantee that nothing we build can
//	                                     outlive its welcome even while stuck
//
// Every ts98 binary should call Start. If Windows cannot ask us to leave, we
// are the reason the machine cannot restart.
package quit98

import (
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"time"
	"ts98/internal/win32"
)

// Options configures Start. Zero values are all sane.
type Options struct {
	// Name tags the window class so two programs on one machine can be told
	// apart in a log. Empty is fine.
	Name string
	// Note receives human-readable lines. Nil means throw them away.
	Note func(string)
	// Trace sees EVERY message the window procedure receives, before we look at
	// it. It exists because "USER never sent WM_QUERYENDSESSION to this window"
	// and "our procedure never ran" look identical from the outside, and on
	// Windows 98 SE they are different problems with different fixes. A caller
	// that has to survive being killed mid-shutdown should flush its log from
	// here. Nil means no tracing.
	Trace func(m win32.MSG)
	// Watchdog exits unconditionally after this long. 0 disables it. Use it on
	// anything that could block: a probe, a wait, a dial that never returns.
	Watchdog time.Duration
	// OnQuit runs before we exit, on its own goroutine, given Grace.
	OnQuit func()
	// Grace is how long OnQuit gets. Default 3 s -- short on purpose: Windows
	// waits only so long before it stops waiting.
	Grace time.Duration
}

type request struct {
	reason string
	code   int
}

// Agent is a running listener. The zero value is useless; use Start.
type Agent struct {
	o      Options
	note   func(string)
	trace  func(win32.MSG)
	fired  chan request
	once   sync.Once
	done   chan struct{}
	mu     sync.Mutex
	reason string
	hwnd   win32.HWND
	failed string
}

// Start installs every way this OS can ask a process to leave, and returns.
// It never fails hard: if the window cannot be created the reason is logged and
// the other channels keep working.
func Start(o Options) *Agent {
	a := &Agent{o: o, fired: make(chan request, 4), done: make(chan struct{})}
	if o.Note == nil {
		a.note = func(string) {}
	} else {
		a.note = o.Note
	}
	a.trace = o.Trace
	if o.Grace <= 0 {
		o.Grace = 3 * time.Second
	}
	a.o = o
	go a.reaper()
	go a.consoleSignals()
	go a.windowLoop()
	if o.Watchdog > 0 {
		go a.watchdog(o.Watchdog)
	}
	return a
}

// Done is closed once Windows (or the watchdog) has asked us to leave.
// Reason says which. A caller that wants to wind itself down politely should
// select on Done; it does not have to, because the reaper exits the process
// after Grace whether or not anybody is listening -- that is the whole point,
// and it is what keeps a stuck program from blocking a restart.
func (a *Agent) Done() <-chan struct{} { return a.done }

// HWND is the listener's window handle, or 0 before the window exists (or if it
// could not be created). Callers that own more than one window need this to tell
// their windows apart in one trace: win32 registers a single window procedure, so
// every window in the process lands in the same callback and the handle is the
// only thing that distinguishes them.
func (a *Agent) HWND() win32.HWND {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.hwnd
}

// Reason is the empty string until Done is closed.
func (a *Agent) Reason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reason
}

// Status describes what the listener actually managed to set up. Put it in a
// log: "window=0x000a0b0c" and "no window: ..." are very different machines.
func (a *Agent) Status() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hwnd != 0 {
		return fmt.Sprintf("quit98 window=%#x class=ts98quit_%s", uint(a.hwnd), a.o.Name)
	}
	if a.failed != "" {
		return "quit98 NO WINDOW: " + a.failed
	}
	return "quit98 window not created yet"
}

func (a *Agent) fire(reason string, code int) {
	select {
	case a.fired <- request{reason, code}:
	default:
	}
}

// reaper owns the exit, so no window procedure or signal handler has to call
// os.Exit from inside the OS's own stack.
func (a *Agent) reaper() {
	r := <-a.fired
	a.once.Do(func() {
		a.mu.Lock()
		a.reason = r.reason
		a.mu.Unlock()
		close(a.done)
		a.note("quit98: leaving -- " + r.reason)
		if a.o.OnQuit != nil {
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() {
					if rec := recover(); rec != nil {
						a.note(fmt.Sprintf("quit98: cleanup panicked: %v", rec))
					}
				}()
				a.o.OnQuit()
			}()
			select {
			case <-done:
			case <-time.After(a.o.Grace):
				a.note(fmt.Sprintf("quit98: cleanup did not finish in %v -- going anyway", a.o.Grace))
			}
		}
		os.Exit(r.code)
	})
}

func (a *Agent) watchdog(d time.Duration) {
	time.Sleep(d)
	// Exit code 0. NOT because a non-zero code would keep the window open -- it
	// would not: measured on ts98-dev 2026-12-11, a 9x DOS box closes according
	// to the PIF "Close on exit" flag, not the exit code, and even a clean
	// `command.com /c` run left "This MS-DOS program has terminated. Click the
	// Close button..." behind. 0 is the honest code for "I stopped on purpose";
	// the full measurement is in probe/t44/main.go at the os.Exit there.
	a.fire(fmt.Sprintf("watchdog expired after %v (something is stuck; exiting rather than blocking a restart)", d), 0)
}

// consoleSignals catches the two events 9x does deliver (KB 130717) plus
// anything newer Windows sends. signal.Notify with no filter takes everything
// the runtime forwards.
func (a *Agent) consoleSignals() {
	defer func() {
		if r := recover(); r != nil {
			a.note("quit98: console signal hook unavailable: " + fmt.Sprint(r))
		}
	}()
	ch := make(chan os.Signal, 4)
	signal.Notify(ch)
	for s := range ch {
		a.fire(fmt.Sprintf("console control signal %v", s), 0)
	}
}

// windowLoop creates the hidden window and pumps its messages. A window
// belongs to the thread that created it, so this thread is locked.
func (a *Agent) windowLoop() {
	defer func() {
		if r := recover(); r != nil {
			a.mu.Lock()
			a.failed = fmt.Sprint(r)
			a.mu.Unlock()
			a.note("quit98: " + a.failed)
		}
	}()
	runtime.LockOSThread()
	name := "ts98quit"
	if a.o.Name != "" {
		name = "ts98quit_" + a.o.Name
	}
	win32.SetClass(a.proc)
	win32.RegisterClass(win32.Class{Name: name})
	hwnd := win32.CreateWindow(name, "ts98", win32.WS_POPUP, 0, 0, 0, 0)
	a.mu.Lock()
	a.hwnd = hwnd
	a.mu.Unlock()
	if hwnd == 0 {
		a.failed = "CreateWindowExA returned no window"
		a.note("quit98: " + a.failed)
		return
	}
	a.note(fmt.Sprintf("quit98: listening for end-session on window %#x", uint(hwnd)))
	// Control message: something WE posted, with a payload nobody else would
	// use. If it shows up in the trace, this thread's pump dispatches and the
	// procedure runs, so a later silence means the OS really did not send the
	// end-session query here. WM_USER+0x98 so it cannot collide with WM_REFRESH.
	posted := win32.PostMessage(hwnd, win32.WM_USER+0x98, 0x5A5A, 0)
	a.note(fmt.Sprintf("quit98: self-test PostMessage(w=0x5A5A) -> %d", posted))
	var m win32.MSG
	for {
		// GetMessage returns 0 on WM_QUIT and -1 on error; both end the loop.
		// A -1 here would mean the message queue is gone, which means the
		// session is already over -- leave rather than spin.
		if r := win32.GetMessage(&m); r <= 0 {
			a.fire(fmt.Sprintf("message loop ended (GetMessage=%d)", r), 0)
			return
		}
		win32.TranslateMessage(&m)
		win32.DispatchMessage(&m)
	}
}

// proc is the whole point: answer the end-session query truthfully (we are
// always safe to end) and go.
func (a *Agent) proc(hwnd win32.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	if a.trace != nil {
		m := win32.MSG{HWND: hwnd, Message: msg, WParam: wParam, LParam: lParam}
		// This runs on the window thread, inside the OS's own call. A panic here
		// is a lost message queue, so the tracer cannot be allowed to raise.
		func() {
			defer func() {
				if r := recover(); r != nil {
					a.note(fmt.Sprintf("quit98: trace panicked: %v", r))
				}
			}()
			a.trace(m)
		}()
	}
	switch msg {
	case win32.WM_QUERYENDSESSION:
		a.fire("WM_QUERYENDSESSION (logoff or shutdown)", 0)
		return 1 // TRUE -- do not hold up anybody else's shutdown
	case win32.WM_ENDSESSION:
		if wParam != 0 {
			a.fire("WM_ENDSESSION", 0)
		}
		return 0
	case win32.WM_CLOSE:
		a.fire("WM_CLOSE (window closed)", 0)
		return 0
	case win32.WM_DESTROY:
		win32.PostQuitMessage(0)
		return 0
	}
	return win32.DefWindowProc(hwnd, msg, wParam, lParam)
}
