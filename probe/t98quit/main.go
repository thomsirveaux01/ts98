// t98quit measures whether Windows 98 SE can ask one of our programs to leave.
//
// It is a deliberately boring program: it creates the quit98 listener, beats
// like a heart into C:\QQUIT.TXT every few seconds, and does nothing else until
// something tells it to stop. Then the last line of that file says what told it.
//
// The question it exists to answer, measured rather than assumed:
//
//	Does a hidden window get WM_QUERYENDSESSION on 98 SE when the user picks
//	Start -> Shut Down?
//
// KB 130717 says the console control events (CLOSE / LOGOFF / SHUTDOWN) are
// never delivered on 9x, which is why our console programs have been able to
// block a restart. MS Learn's documented workaround is a hidden window plus a
// message pump. Whether 98's USER really sends the query to a hidden, borderless
// 0x0 top-level window is a fact about this OS that nobody has measured here --
// so measure it.
//
// Run it, then shut the machine down from the Start menu, then read the file
// from the host (it survives the shutdown; the disk is readable while off):
//
//	EXITED reason=WM_QUERYENDSESSION  -> our binaries can be told to leave
//	EXITED reason=console control...  -> only Ctrl+C/Break work after all
//	last line still a heartbeat       -> nothing reached us; shutdown will
//	                                    have been blocked again
//
// The watchdog is the backstop: if nothing else works, this still cannot sit on
// a machine forever.
package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
	"ts98/internal/quit98"
)

const logPath = `C:\QQUIT.TXT`

func main() {
	watchdog := 25 * time.Minute
	if len(os.Args) > 1 {
		if n, err := strconv.Atoi(os.Args[1]); err == nil && n > 0 {
			watchdog = time.Duration(n) * time.Minute
		}
	}
	start := time.Now()
	write("armed pid=%d watchdog=%v", os.Getpid(), watchdog)

	var notes []string
	a := quit98.Start(quit98.Options{
		Name:     "qquit",
		Watchdog: watchdog,
		Note: func(s string) {
			notes = append(notes, time.Now().Format("15:04:05")+" "+s)
			write("armed pid=%d watchdog=%v | %v", os.Getpid(), watchdog, join(notes))
		},
	})
	write("armed pid=%d watchdog=%v | %s", os.Getpid(), watchdog, a.Status())

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for n := 1; ; n++ {
		select {
		case <-tick.C:
			write("HEARTBEAT %d up=%v %s | %s", n, time.Since(start).Round(time.Second),
				time.Now().Format("15:04:05"), a.Status())
		case <-a.Done():
			write("EXITED reason=%s heartbeats=%d up=%v", a.Reason(), n, time.Since(start).Round(time.Second))
			fmt.Println("t98quit:", a.Reason())
			return
		}
	}
}

func join(v []string) string {
	out := ""
	for i, s := range v {
		if i > 0 {
			out += " ;; "
		}
		out += s
	}
	return out
}

// write rewrites the whole report each time, open/write/close, so the host can
// read a consistent file at any moment and see the timestamp of the last beat.
func write(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	os.WriteFile(logPath, []byte(time.Now().Format("2006-01-02 15:04:05")+" "+line+"\r\n"), 0666)
	fmt.Println(line)
}
