/* ts98prb9 -- Phase 0 probe: can InstallHinfSection install TS98_9X.inf
 * non-interactively on Windows 98?  Console subsystem on purpose (prints
 * results). Usage: TS98PRB9.EXE <inf-path> [section ...]
 * Each section arg is passed to InstallHinfSectionA verbatim (e.g.
 * "DefaultInstall 132"). Prints BOOL + GetLastError per attempt.
 */
#include <windows.h>
#include <stdio.h>
#include <setupapi.h>

int main(int argc, char **argv)
{
    BOOL (WINAPI *pInstall)(HWND, LPCSTR, LPCSTR, INT);
    HMODULE h;
    int i, rc = 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        printf("usage: TS98PRB9 <inf> <section> [section...]\n");
        return 2;
    }
    h = LoadLibraryA("setupapi.dll");
    if (!h) { printf("LoadLibrary setupapi.dll failed: %lu\n", GetLastError()); return 1; }
    pInstall = (BOOL (WINAPI *)(HWND, LPCSTR, LPCSTR, INT))
        GetProcAddress(h, "InstallHinfSectionA");
    if (!pInstall) { printf("InstallHinfSectionA not exported: %lu\n", GetLastError()); return 1; }

    for (i = 2; i < argc; i++) {
        SetLastError(0);
        BOOL ok = pInstall(NULL, argv[1], argv[i], 0);
        DWORD le = GetLastError();
        printf("section \"%s\": ret=%lu lasterr=%lu\n", argv[i], (unsigned long)ok, (unsigned long)le);
        if (ok) rc = 0;
    }
    return rc;
}