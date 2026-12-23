/* ts98prbn -- Phase 0 probe (NT): stage TS98_NT.inf with SetupCopyOEMInf and
 * install/update the root-enumerated devnode with
 * UpdateDriverForPlugAndPlayDevices. Console subsystem on purpose.
 * Usage:
 *   TS98PRBN.EXE stage <inf-path>
 *   TS98PRBN.EXE update <inf-path> <hardware-id>
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <setupapi.h>

int main(int argc, char **argv)
{
    HMODULE h;
    setvbuf(stdout, NULL, _IONBF, 0);
    h = LoadLibraryA("setupapi.dll");
    if (!h) { printf("LoadLibrary setupapi.dll failed: %lu\n", GetLastError()); return 1; }

    if (argc >= 3 && strcmp(argv[1], "stage") == 0) {
        typedef BOOL (WINAPI *T1)(LPTSTR, LPTSTR, DWORD, DWORD, LPTSTR, DWORD, LPTSTR *);
        T1 p = (T1)GetProcAddress(h, "SetupCopyOEMInfA");
        if (!p) { printf("SetupCopyOEMInfA missing: %lu\n", GetLastError()); return 1; }
        SetLastError(0);
        BOOL ok = p(argv[2], NULL, 0 /*no source media path*/, 0 /*default style*/, NULL, 0, NULL);
        printf("stage: ret=%lu lasterr=%lu\n", (unsigned long)ok, (unsigned long)GetLastError());
        return ok ? 0 : 1;
    }
    if (argc >= 4 && strcmp(argv[1], "update") == 0) {
        typedef BOOL (WINAPI *T2)(HWND, LPCSTR, LPCSTR, DWORD, BOOL *);
        T2 p = (T2)GetProcAddress(h, "UpdateDriverForPlugAndPlayDevicesA");
        if (!p) { printf("UpdateDriverForPlugAndPlayDevicesA missing: %lu\n", GetLastError()); return 1; }
        BOOL reboot = FALSE;
        SetLastError(0);
        /* 0x3 = INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE */
        BOOL ok = p(NULL, argv[3], argv[2], 0x3, &reboot);
        printf("update hwid=%s: ret=%lu lasterr=%lu reboot=%lu\n",
               argv[3], (unsigned long)ok, (unsigned long)GetLastError(), (unsigned long)reboot);
        return ok ? 0 : 1;
    }
    printf("usage: TS98PRBN.EXE stage <inf> | update <inf> <hwid>\n");
    return 2;
}