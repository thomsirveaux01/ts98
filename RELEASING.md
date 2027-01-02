# Releasing TS98

1. **Version/build:** `gui/version.h` is the single source. The build number
   moves only on a deploy order.
2. **Media + update package:** `scripts/make-media98.sh` assembles the install
   media and writes the updater's two release assets: `ts98-update-<version>.zip`
   and `SHA256SUMS.txt`. Run with `GATE=1` and `GATE_DIR` pointed at the gate
   scripts so every shipped EXE is re-gated.
3. **Installer:** `setup.exe` is an NSIS 2.51 build from
   `installer/ts98setup.nsi` (built in the cross container). An NSIS 3.x stub
   crashes at startup on 9x -- verify the stub string before shipping.
4. **Tag and release:** tag `v<version>` on the release commit and create the
   GitHub release from it.
5. **Assets:** `setup.exe`, the full media zip, and -- for app-only releases --
   `ts98-update-<version>.zip` + `SHA256SUMS.txt` (the manifest must carry a
   `setup.exe` line too -- the updater verifies it before handing off). A
   release that carries a driver change omits the update zip; installed clients
   then offer a one-click "Download and install" that fetches `setup.exe`,
   verifies it, and runs the installer.
6. **What clients do with it:** the tray checks this repo's latest release at
   most daily (a hidden helper, `TS98UPD.EXE`), notifies through the tray menu,
   and installs only on a click -- unless the user turned on "Automatically
   download and install updates" in Settings.