// probe/t36 — batch 4.1: does the guest's IP stack actually USE the Neo
// adapter, and does proxy-ARP make it?
//
// Every earlier probe talked to the driver directly from userspace. None of
// them ever had the operating system put a frame on the wire, which is why
// rx=0 was uninteresting rather than fatal (docs/19 §11). This one is different:
// it only listens. The traffic has to come from the OS, and the only thing that
// reliably makes Win98 transmit through a freshly-addressed adapter is a
// `ping` at an address the adapter claims to be on-link for.
//
// So the run is two steps, driven from the host:
//
//	1. launch T36.EXE            (this program; listens ~25 s, logs as it goes)
//	2. in a DOS window:  ping -n 4 100.119.199.51
//	                     ping -n 2 100.64.0.1
//
// What a pass looks like: an ARP REQUEST for the pinged address arrives, the
// shim answers it, and then a real IPv4 frame shows up afterwards. That would
// be the first time the OS has used this adapter for anything.
//
// Deliberately no tsnet, no net package, no goroutines: the smaller the import
// surface, the fewer Win9x landmines. PollOnce never blocks, so the deadline
// loop below cannot hang and no watchdog is needed.
//
// Output discipline (docs/04 §14): raw CreateFileA/WriteFile to C:\T36LOG.TXT,
// appended line by line, so a late crash still leaves everything seen so far.
package main

import (
	"fmt"
	"os"
	"time"

	"tailscale.com/net/neotun"
)

const logPath = "C:\\T36LOG.TXT"

// logf is opened through the os package, NOT raw CreateFileA. A raw syscall
// failed on 98 with INVALID_HANDLE_VALUE and errno 0 (measured 2026-12-07:
// "CREATEFILE FAILED handle= 4294967295 gla= <nil>"), while os-level file I/O
// in this same fork is proven working by t28's file state store. Do not go back
// to hand-rolled CreateFileA for logging.
var logf *os.File

func openLog() {
	f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0)
	if err != nil {
		fmt.Println("CREATEFILE FAILED:", err)
		return
	}
	logf = f
	fmt.Println("log open ok")
}

// logLine appends one CRLF-terminated line, unbuffered, so a late crash still
// leaves everything written so far.
func logLine(s string) {
	if logf == nil {
		return
	}
	buf := make([]byte, 0, len(s)+2)
	buf = append(buf, s...)
	buf = append(buf, '\r', '\n')
	logf.Write(buf)
}

// say goes to BOTH the console and the log file. The first cut of this probe
// wrote only to the file, which meant a silent CreateFileA failure and a crash
// before main() looked identical — no output at all. Console output is the only
// differential that distinguishes them (NEOPROBE4 proved console works on 98).
func say(s string) {
	fmt.Println(s)
	logLine(s)
}

// pkgInit runs after every imported package's init() has succeeded, so seeing
// this line rules out the whole dependency tree as a crash site.
func init() { fmt.Println("T36 pkg-init reached") }

func init() { openLog() }

func mac(b [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func ip(b [4]byte) string {
	return fmt.Sprintf("%d.%d.%d.%d", b[0], b[1], b[2], b[3])
}

func summary(seen int) string {
	return fmt.Sprintf("SUMMARY frames=%d arpSeen=%d arpReplied=%d up=%d put=%d",
		seen, neotun.NeoArpSeen, neotun.NeoArpRepl, neotun.NeoFramesUp, neotun.NeoFramesPut)
}

func main() {
	fmt.Println("T36 main reached")

	say("T36 start")
	logLine("mac=" + mac(neotun.NeoMAC) +
		" onlink=" + ip(neotun.OnLink.Net) + "/" + fmt.Sprintf("%d", neotun.OnLink.Mask[0]) +
		fmt.Sprintf(".%d.%d.%d", neotun.OnLink.Mask[1], neotun.OnLink.Mask[2], neotun.OnLink.Mask[3]))

	neotun.NeoOnARP = func(op uint16, senderIP, targetIP [4]byte, senderMAC [6]byte) {
		kind := "reply"
		if op == 1 {
			kind = "REQUEST"
		}
		logLine("ARP " + kind + " from " + ip(senderIP) + " (" + mac(senderMAC) +
			") asking-for " + ip(targetIP))
	}

	fmt.Println("calling OpenNeo")
	dev, err := neotun.OpenNeo()
	if err != nil {
		say("OPEN FAIL: " + err.Error())
		fmt.Println("T36 done (open failed)")
		return
	}
	say("OPEN ok")
	say("waiting 25s for the OS to transmit - ping something in 100.64.0.0/10")

	seen := 0
	deadline := time.Now().Add(25 * time.Second)
	beat := time.Now()
	for time.Now().Before(deadline) {
		if _, perr := dev.PollOnce(func(fr neotun.Frame) {
			seen++
			logLine(fmt.Sprintf("FRAME eth=%04x len=%d dst=%s src=%s",
				fr.EtherType, len(fr.Payload)+14, mac(fr.Dst), mac(fr.Src)))
			if fr.EtherType == 0x0800 && len(fr.Payload) >= 20 {
				p := fr.Payload
				logLine(fmt.Sprintf("  IP proto=%d src=%s dst=%s",
					p[9],
					ip([4]byte{p[12], p[13], p[14], p[15]}),
					ip([4]byte{p[16], p[17], p[18], p[19]})))
			}
		}); perr != nil {
			logLine("POLL FAIL: " + perr.Error())
			break
		}
		if time.Since(beat) > 5*time.Second {
			beat = time.Now()
			fmt.Println("...alive " + summary(seen))
			logLine("...alive " + summary(seen))
		}
		time.Sleep(200 * time.Millisecond)
	}

	logLine(summary(seen))
	logLine("T36 done")
	dev.Close()
}