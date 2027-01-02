TS98 is a vibe-coded, experimental Tailscale client for Windows 98 Second Edition, Windows ME, and Windows 2000.

![TS98 running on Windows 98](screenshot.jpg)

To get started quickly, grab setup.exe [from the Releases page](https://github.com/thomsirveaux01/ts98/releases/tag/v1.0.0).   

It was made as part of an internal Hack Week in December 2026 (see blog post [here](https://tailscale.com/blog/hack-week-2026)). Code was written entirely with local models, mainly using Qwen3-27B and Qwen4-35B-A3B on Apple Silicon Macs. Words (other than a smattering of UI boilerplate) and art are human-generated.   

*This is not an official Tailscale client. If you're using old versions of Windows in a production environment for some reason, [subnet routers](https://tailscale.com/docs/features/subnet-routers) remain the "real" way to get devices onto your Tailnet that can't run the Tailscale client. Use TS98 at your own risk.*

---

TS98 uses [a fork of the real ‘tailscaled’ client](https://github.com/thomsirveaux01/tailscale-98) and [wireguard-go](https://github.com/thomsirveaux01/wireguard-go-98), plus forks of [Go](https://github.com/thomsirveaux01/Go-98) and [golang.org/x/sys](https://github.com/thomsirveaux01/x-sys-98) modified to work on Windows 98 SE and other elderly Windows versions. Part of that porting work meant compiling so that no SSE instructions ever execute on period hardware — build flags plus runtime CPUID checks — since most period-accurate machines and cycle-accurate emulators lack them.   

The app uses [a virtual networking adapter driver](https://github.com/thomsirveaux01/ts98-driver/tree/main) coded on a Windows 2000 SP4 VM running the Windows Server 2003 SP1 Driver Development Kit (DDK), the last one you could still use to build a 9x driver. There are separate INF files for 9x and NT-based Windows versions, though both use the same WDM NDIS 5.x .sys file.   

Testing was done on cycle-accurate 86Box VMs — a 300MHz Pentium II with 128MB of RAM for the 9x side, and a 333MHz Celeron with 512MB for Windows 2000. The app itself requires ~30MB of RAM to run and around 50MB of disk space.   

### What works

 - Setup flow. An NSIS 2.x-based installer puts the app on your system and installs the driver, and then the app’s configuration wizard handles the rest. Another EXE exists to keep the virtual adapter’s Tailscale IP address fresh over time.   
 - Tailscale and WireGuard. Real WireGuard-encrypted tunnels, mediated by the Tailscale control plane. Can communicate with both modern tailnet nodes and other TS98 nodes.  
 - Exit nodes. TS98 can route all traffic through exit nodes on your tailnet. A TS98 node cannot serve as an exit node itself.   
 - Taildrop. Send and receive files from modern systems and other TS98 nodes.   
 - Auto-starting tray agent and GUI. This is my attempt at a period-appropriate user interface that also keeps most of what’s good about the modern Windows and macOS Tailscale GUI.
 - Y2K compliant. 

### What needs work, or will probably be added eventually  

 - **32-bit Windows XP support**. Out of scope for an initial release, because I had to draw the line somewhere. I can confirm 1.0 installs but does NOT work correctly on XP.  
 - **Headscale support**. Want to have your own little universe of Windows 98 PCs without touching Tailscale’s infrastructure? Knock yourself out.   
 - **Subnet routers**. Not a priority, but the foundation is mostly there.  
 - **Some kind of updater**. Right now the only way to get updates (including upstream Tailscale updates) is to install a fresh copy of the app.   
 - **Performance and RAM optimization.**  

### What doesn’t work (and probably never will)  

 - Windows 95 and Windows 98 First Edition. Windows 95 doesn’t work with WDM drivers and Win98 FE doesn’t support NDIS 5.0. Same deal for older Windows NT versions.   
 - Windows XP 64-bit and Windows Vista/7/8 support. If I were going to try to support those operating systems I'd start with a Vista-compatible client and forks as a base, not this. 
 - Serve, Funnel, SSH, and Taildrive, among a few other Tailscale features. Not appropriate for an experimental client running on abandoned and insecure operating systems.   
 - *Being* an exit node. Again, not a good idea to route all of any device’s traffic through a 30-year-old OS.   

**Beware**: Windows 9x and 2000 are ancient OSes that haven’t received a security update since 2006 and 2010, respectively. TS98 is primarily a *toy* and is not intended to make these systems safe to use. They also store node keys in plain text on your disk, which could allow unauthorized access to your tailnet if they were taken and used. Revoke any TS98 node’s authentication if you suspect the devices have been compromised.   

### App structure  

 - setup.exe: The NSIS-based app installer for Windows 9x and 2000. Installs the app, installs the TS98 virtual network adapter, and configures some initial settings.   
 - Uninstall TS98.exe: Does setup but in reverse. As of 1.0, can remove the virtual NIC automatically in Windows 2000, but not in 9x. 

**Main app:**   

 - TS98.EXE: The app’s `tailscaled` fork and node daemon.   
 - TS98WIN.EXE: The user-facing app, including the system tray icon and GUI.   
 - TS98CLI.EXE: Command-line interface for the daemon.   
 - TS98DRV.EXE: Driver installer helper for Win9x, used during setup.  
 - TS98DRVN.EXE: Driver installer helper for Windows 2000 (and eventually XP).   
 - TS98FIX.EXE: “Repairs” the virtual adapter’s Tailscale IP address when it changes and prompts for a reboot on Win9x.   
 - TS98QUIT.EXE: Quits the daemon/app during installs and updates — a transient helper, copied to `C:\Windows` for the duration and deleted afterwards.   
 - TS98DSTATE folder: Stores app settings and the default account settings.   
 - TS98ACCT folder: Stores info for other authenticated but inactive accounts.  

**Driver:** 

- TS98MIN.SYS: Virtual network adapter driver file covering both 9x and 2000 (labeled as NT). Installed in `C:\Windows\System`. This driver makes it possible for Windows apps to communicate over the tailnet.
- TS98_9x.INF: INF file for installing the driver on Win9x.   
- TS98_NT.INF: INF file for installing the driver on Windows 2000.

**Logs:**

In `C:\Program Files\TS98\Logs\`:

- TS98D.LOG: TS98.EXE's persistent log. 4MB file size cap, to prevent it from eating precious drive space on legacy systems.
- TS98WIN.LOG: TS98WIN.EXE's log for tray/menu actions, daemon polling, setup wizard events, etc.
- TS98DQUIT.LOG: The daemon's session-end/quit log. Also the backup if TS98D.LOG fails to write.
- T98IPFIX.LOG: Log for the virtual adapter's IP address updater.

In either `C:\` or `C:\Windows` 

- TS98DRV.LOG: The log file for the virtual network adapter's driver installer.

### How to use TS98

After running setup.exe and rebooting (on Win9x; 2000 should not need a reboot), the first-run wizard will walk you through authenticating. Authenticate your node by using the provided Tailscale login URL on a modern browser (Internet Explorer is NOT supported) or by entering an auth key generated in the Tailscale admin console. 

Once authenticated, Windows 9x will need to reboot to apply your Tailscale IP address to the virtual adapter. Windows 2000 should apply the new IP without a restart.   

TS98’s tray icon shows its connection status, mirroring the official Tailscale clients. Faded gray means not authenticated or disconnected; black with the white “TS” monogram and dots means authenticated and connected; the same icon with a small arrow means you’re using an exit node. Exit nodes can be selected from the tray’s right-click menu or the main app.   

The main app view also mirrors the official UI for Windows 10/11. Nodes are organized in the sidebar by user, and you can search by node name. Pinned nodes appear at the top of the list at all times. Exit nodes are clearly marked.   

The app’s settings are used to determine whether TS98 starts when Windows does, whether the TS98 node will accept files over Taildrop, and where Taildrop files are saved.   

### Known quirks  

- The client can take a moment to update its status when connecting, disconnecting, or enabling an exit node.   

- Getting a new tailnet IP address always prompts for a restart on Windows 9x, because of how those OSes handle changing IPs.   

- On Windows 9x, the app’s uninstaller does not remove the TS98 virtual networking adapter; it can be removed manually through the Device Manager. (Windows 2000 removes it automatically.)   

- When sending a TS98 node a file through Taildrop, characters that older Windows versions don’t support (like Unicode) are stripped.   


### Maintenance plans  

It is my intent to add the listed features before declaring TS98 “complete,” and as I add those features I also intend to keep the client’s underlying Tailscale version updated to match the current stable release build.   

Beyond that, I would like to continue offering maintenance updates to keep TS98 synced with upstream stable Tailscale versions for as long as possible. But I make no promises of extended support, and I likely won’t fix bugs I can’t reproduce in my test environment.   

As with all vibe-coded projects by non-coders, I can say that this app launches and appears to work the way it’s supposed to, and I’ve taken as much care as possible to create a rich but period-appropriate UI. But I can’t vouch for code cleanliness, security, or stability, nor can I test on a wide range of real-world hardware.   

### Building from source

The app builds from this repo plus the four linked forks. Each fork's pin, exact delta from upstream, and rebase procedure are documented in its `WIN9X.md` or `GO98.md`.

- **TS98.EXE / TS98CLI.EXE** — built with the Go-98 toolchain: `GOOS=windows GOARCH=386 GO386=softfloat`. The daemon needs `-H windowsgui` (a console-subsystem daemon pops stray windows on 9x) and version-stamp linker flags read from `VERSION.txt`.
- **TS98WIN.EXE** — i686 mingw cross-build: `gcc -march=i586 -mno-sse -static`, resources compiled with `windres`. Icons must be BMP/DIB-format ICOs with alpha-derived AND masks; PNG-compressed ICOs don't load on 9x.
- **setup.exe** — NSIS 2.51 only, pointed at the assembled media folder. NSIS 3 installers crash at startup on 9x.
- **Driver** — Visual C++ 6.0 and the Windows Server 2003 SP1 DDK on a Windows 2000 machine; see the driver repo's build section.


### License

Code: MIT. The forks linked above carry their upstream licenses.
