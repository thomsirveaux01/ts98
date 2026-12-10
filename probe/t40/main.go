// probe/t40 — can a Go program on Windows 98 SPAWN ANOTHER PROCESS?
//
// Why this matters more than it looks: the GUI is designed as a frontend for
// the CLI -- it runs `ts98 status` and reads the output. That is os/exec, and
// on Windows os/exec is CreateProcessW.
//
// CreateProcessW is NOT in docs/18, our MEASURED stub table. It was listed as
// a #120 assumption in the batch 3.1c to-do and never tested. Given that this
// project has repeatedly been wrong in both directions about 9x capabilities
// ("the export exists" != "the API works", and "it's a stub" != "it's broken"),
// the only thing worth doing is measuring it.
//
// The definitive test is not the return code -- it is whether the CHILD ran.
// So each attempt has the child write a file, and we check for that file.
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const logPath = "C:\\T40LOG.TXT"

var logf *os.File

func say(s string) {
	fmt.Println(s)
	if logf != nil {
		logf.Write(append([]byte(s), '\r', '\n'))
	}
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// try spawns name with args, where args should make the child write to
// marker. Success means the child actually ran, not merely that CreateProcess
// returned.
func try(label, name string, args []string, marker string) {
	os.Remove(marker)
	say("--- " + label)
	say("    exec " + name + " " + fmt.Sprint(args))

	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	say("    output: " + fmt.Sprintf("%q", string(out)))

	ran := exists(marker)
	switch {
	case err == nil && ran:
		say("    RESULT: SPAWN WORKS (child ran and wrote the marker)")
	case err == nil && !ran:
		say("    RESULT: NO ERROR BUT CHILD DID NOT RUN")
	default:
		say("    RESULT: FAILED  err=" + err.Error())
		var se *os.SyscallError
		if errors.As(err, &se) {
			var errno syscall.Errno
			if errors.As(se.Err, &errno) {
				say("    errno=" + fmt.Sprint(int(errno)) +
					"  (120 == ERROR_CALL_NOT_IMPLEMENTED)")
			}
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			say("    child exited with status " + fmt.Sprint(ee.ExitCode()))
		}
	}
}

func main() {
	// Child mode: test 3 re-runs this very executable. Without this guard the
	// child would run the whole probe again and recurse until the guest died.
	if len(os.Args) > 1 && os.Args[1] == "/nochild" {
		os.WriteFile("c:\\t40c3.txt", []byte("child"), 0644)
		return
	}

	if f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644); err == nil {
		logf = f
	}
	say("T40 start - can we spawn a process?")

	// 1. Bare name, relies on the loader finding it.
	try("bare command.com", "command.com",
		[]string{"/c", "echo T40-CHILD-RAN > c:\\t40c1.txt"}, "c:\\t40c1.txt")

	// 2. Fully-qualified path, removes any search-path question.
	try("absolute path", `C:\WINDOWS\COMMAND.COM`,
		[]string{"/c", "echo T40-CHILD-RAN > c:\\t40c2.txt"}, "c:\\t40c2.txt")

	// 3. Run something that already exists as a Go binary: our own probe.
	//    If 1 and 2 failed this will too, but it is the shape the GUI needs.
	try("self (this .exe)", os.Args[0],
		[]string{"/nochild"}, "c:\\t40c3.txt")

	say("T40 done")
}