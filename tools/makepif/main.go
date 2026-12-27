// Command makepif writes a Windows 9x program information file (.PIF) whose
// purpose in life is one thing: make the MS-DOS window CLOSE itself when the
// batch it launches is finished.
//
// WHY THIS EXISTS. On Windows 95/98/Me an MS-DOS window stays open when the
// program in it finishes -- KB Q145701 states it as the default and offers no
// other lever than launching through COMMAND.COM /C. Measured on the Win98 guest
// 2026-12-11, neither of the two things we tried first works:
//
//	a batch ending with `exit`	-> window still there, sitting at a prompt
//					   titled "Finished - kill" (the shell 9x
//					   starts for it is persistent, so `exit`
//					   from the batch is swallowed)
//	`command.com /c d:\kill.bat` -> shell ends, and the window then prints
//					   "This MS-DOS program has terminated. Click
//					   the Close button in the corner of the
//					   window..." and waits for a HUMAN
//
// The exit code decides nothing. The lever is the PIF flag, and both the flag
// and this file's layout were read off a Microsoft-shipped file rather than
// guessed: C:\WINDOWS\DOSPRMPT.PIF from the guest, whose base section carries
// flags byte 0x63 = 0x10 = "close window on exit" (MS-DOS Prompt closes when
// command.com exits -- which is exactly why nobody noticed the flag was set).
// The Windows 98 Resource Kit says the same thing in prose: create a PIF for
// the batch and select Close on exit "so the batch program window will close
// after it runs".
//
// VERIFIED ON THE GUEST the same day: a PIF built this way launched d:\kill.bat
// and closed its own window when the batch ended. That includes a BASE-SECTION-
// ONLY file (369 bytes, no PIFEX/386/VMM sections at all), so we can generate
// these from scratch and ship no Microsoft file in the repo.
//
// Usage:
//
//	go run ./tools/makepif -out START98.PIF -program 'D:\START98.BAT' -title 'ts98 node'
package main

import (
	"flag"
	"fmt"
	"os"
)

// Base-section field offsets and widths. 369 = 0x171 bytes total.
const (
	fileLen    = 0x171
	offSum     = 0x01 // checksum, see checksum()
	offTitle   = 0x02 // 30 bytes, space padded
	offMaxMem  = 0x20 // word, KB of conventional memory the program may take
	offMinMem  = 0x22 // word, KB it must have
	offProgram = 0x24 // 63 bytes, NUL then spaces
	flagClose  = 0x63 // byte of flags; bit 0x10 = close the window on exit
	closeOnExt = 0x10
	offDrive   = 0x64 // byte, 0 = current
	offDir     = 0x65 // 64 bytes, NUL then spaces
	offArgs    = 0xA5 // 64 bytes, NUL then spaces
	offVidMode = 0xE5 // byte, 0 = text
	offPages   = 0xE6 // byte, text pages to reserve
	offIntFrom = 0xE7 // byte, first interrupt the program modifies
	offIntTo   = 0xE8 // byte, last interrupt the program modifies
	offRows    = 0xE9 // byte, window rows
	offCols    = 0xEA // byte, window columns
	offX       = 0xEB // word
	offY       = 0xED // word
)

// Defaults are the values DOSPRMPT.PIF carries, except the memory pair: 512 KB
// max / 128 KB min is what Microsoft ships for command.com, and a batch needs
// no more of either.
var defaults = []struct {
	off  int
	val  int
	name string
}{
	{offMaxMem, 0x0200, "maxmem"},
	{offMinMem, 0x0080, "minmem"},
	{offPages, 0x01, "textpages"},
	{offIntTo, 0xFF, "lastinterrupt"},
	{offRows, 25, "rows"},
	{offCols, 80, "cols"},
	{offY, 0x07, "y"},
}

// pad writes a PIF string field: the value, a NUL, then SPACES to the end.
// Space padding is not a style choice -- DOSPRMPT.PIF pads with 0x20 and a
// zero-padded field is what a hand-built file gets wrong.
func pad(b []byte, off, width int, s string) error {
	if len(s) >= width {
		return fmt.Errorf("field at 0x%X holds %d chars, %d max: %q", off, len(s), width-1, s)
	}
	f := b[off : off+width]
	for i := range f {
		f[i] = ' '
	}
	copy(f, s)
	f[len(s)] = 0
	return nil
}

// checksum is the low byte of the sum of every base-section byte EXCEPT the
// checksum byte itself. Verified against the shipped file: DOSPRMPT.PIF stores
// 0xC3 and that rule over its own bytes yields 0xC3.
func checksum(b []byte) byte {
	var s int
	for i := 0; i < fileLen; i++ {
		if i != offSum {
			s += int(b[i])
		}
	}
	return byte(s)
}

func build(program, title, args, dir string, closeOnExit bool) ([]byte, error) {
	b := make([]byte, fileLen)
	for _, d := range defaults {
		b[d.off] = byte(d.val)
		b[d.off+1] = byte(d.val >> 8)
	}
	if err := pad(b, offTitle, 30, title); err != nil {
		return nil, err
	}
	if err := pad(b, offProgram, 63, program); err != nil {
		return nil, err
	}
	if err := pad(b, offDir, 64, dir); err != nil {
		return nil, err
	}
	if err := pad(b, offArgs, 64, args); err != nil {
		return nil, err
	}
	if closeOnExit {
		b[flagClose] |= closeOnExt
	} else {
		b[flagClose] &^= closeOnExt
	}
	b[offSum] = checksum(b)
	return b, nil
}

func main() {
	out := flag.String("out", "", "PIF file to write (required)")
	program := flag.String("program", "", "program to launch, e.g. D:\\START98.BAT (required)")
	title := flag.String("title", "ts98", "window title")
	args := flag.String("args", "", "command line for it")
	dir := flag.String("dir", "", "startup directory, empty = current")
	closeOnExit := flag.Bool("close-on-exit", true, "close the MS-DOS window when the program ends")
	flag.Parse()

	if *out == "" || *program == "" {
		fmt.Fprintln(os.Stderr, "usage: makepif -out FILE.PIF -program PATH [-title T] [-args A] [-dir D] [-close-on-exit=false]")
		os.Exit(2)
	}
	b, err := build(*program, *title, *args, *dir, *closeOnExit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "makepif:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "makepif:", err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s: %d bytes, program=%q flags=0x%02X close-on-exit=%v checksum=0x%02X\n",
		*out, len(b), *program, b[flagClose], *closeOnExit, b[offSum])
}
