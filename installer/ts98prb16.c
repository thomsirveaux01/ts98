/* ts98prb16 -- Phase 0 probe (9x): can the setupx Di* legacy API install
 * TS98_9X.inf non-interactively from a small 16-bit helper on Windows 98?
 *
 * Why 16-bit: the only 9x component that installs a NetClass NDIS adapter
 * from an INF is SETUPX.DLL, and the guest's copy is a 16-bit NE binary
 * (measured via vhdread + pefile, 2026-12-23: "Invalid NT Headers, probably
 * NE"). A 32-bit process cannot LoadLibrary it, so the install call must
 * come from 16-bit code. This is the same shape SoftEther and the Win98
 * DDK's IPNEW sample use; declarations below are written from the documented
 * setupx interface (export names per the DLL's export table, DEVICE_INFO
 * layout per the DDK header, DIF_/DI_ constants shared with SetupAPI.h).
 *
 * NE apps have no console subsystem, so every result goes to a log file:
 * C:\TS98P16.LOG (truncated each run). The name stays within FAT 8.3: the
 * 16-bit INT-21h file API cannot express a longer base name and the FAT
 * driver silently truncates it (measured ts98-dev 2026-12-23: opening
 * "TS98PRB16.LOG" from a Watcom NE app produced "TS98PRB1.LOG").
 *
 * Arguments come on the command line (WinMain's lpszCmdLine; console
 * environment variables do not reach a 16-bit NE app launched from it,
 * measured ts98-dev 2026-12-23):
 *   TS98PRB16 check
 *   TS98PRB16 stage "C:\path\TS98_9X.inf"
 *   TS98PRB16 install "C:\path\TS98_9X.inf" tsvirtualadadapter
 *
 * The install sequence follows the documented NetClass flow: register the
 * INF, create a device node under Enum\Network\Net\Temp with a
 * CompatibleIDs value, build the compatible-driver list, pick a driver,
 * then DIF_INSTALLDEVICE with quiet flags. Stack is linked at 32k per
 * KB Q310644 (DiCallClassInstaller faults below that on 98/ME).
 */

#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>


/* ---- setupx interface (16-bit) ---------------------------------------- */

typedef unsigned short  RETERR;           /* 16-bit int; OK == 0          */
typedef unsigned short  HKEY16;           /* 16-bit registry handle        */

#define RET_OK            0
#define HKLM16            0x8002          /* 16-bit HKLM handle            */
#define DIREG_DEV         0x00000001
#define REG_SZ_V          1

/* DIF_/DI_ values are shared between setupx and SetupAPI (the SetupAPI
 * headers say so explicitly for the setupx-only flag DI_NOSYNCPROCESSING). */
#define DIF_INSTALLDEVICE 0x00000002
#define DI_NOVCP          0x00000008
#define DI_QUIETINSTALL   0x00800000

/* Known RETERR base: the 500-range is the ERR_DI_* enum. */
#define DI_ERROR_BASE     500

/* DEVICE_INFO, 16-bit layout: LINE_LEN 256, device-node id 256,
 * class name 32, GUID string 50. Fields we touch are annotated; the rest
 * exist only to keep offsets right. */
#define LINE_LEN_         256
#define MAX_DEVNODE_ID_   256
#define MAX_CLASS_NAME_   32
#define MAX_GUID_STR_     50

typedef struct _DEVICE_INFO {
    unsigned short          cbSize;
    struct _DEVICE_INFO __far *lpNextDi;
    char                    szDescription[LINE_LEN_];
    unsigned long           dnDevnode;
    HKEY16                  hRegKey;
    char                    szRegSubkey[MAX_DEVNODE_ID_];
    char                    szClassName[MAX_CLASS_NAME_];
    unsigned long           Flags;
    unsigned short          hwndParent;
    void __far             *lpCompatDrvList;
    void __far             *lpClassDrvList;
    void __far             *lpSelectedDriver;
    unsigned short          atDriverPath;
    unsigned short          atTempInfFile;
    unsigned short          hinstClassInstaller;
    unsigned short          hinstClassPropProvidor;
    unsigned short          hinstDevicePropProvidor;
    unsigned short          hinstBasicPropProvidor;
    void __far             *fpClassInstaller;
    void __far             *fpClassEnumPropPages;
    void __far             *fpDeviceEnumPropPages;
    void __far             *fpEnumBasicProperties;
    unsigned long           dwSetupReserved;
    unsigned long           dwClassInstallReserved;
    void __far             *gicpGenInstallCallBack;
    long                    gicplParam;
    unsigned short          InfType;
    unsigned short          hinstPrivateProblemHandler;
    void __far             *fpPrivateProblemHandler;
    long                    lpClassInstallParams;
    struct _DEVICE_INFO __far *lpdiChildList;
    unsigned long           dwFlagsEx;
    void __far             *lpCompatDrvInfoList;
    void __far             *lpClassDrvInfoList;
    char                    szClassGUID[MAX_GUID_STR_];
} DEVICE_INFO;

typedef RETERR (__far *FN_DIINSTALLCLASS)(char *szInf, long dwFlags);
typedef RETERR (__far *FN_DICREATEDEVINFO)(DEVICE_INFO __far **lplpdi,
        char *szDesc, long dnDevnode, HKEY16 hkey,
        char *szRegSubkey, char *szClass, unsigned short hwndPar);
typedef RETERR (__far *FN_DICREATEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        HKEY16 *lphk, unsigned short w3, char *szSect,
        unsigned short wType);
typedef RETERR (__far *FN_DIBUILDCOMPATLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far *FN_DISELECTDEVICE)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far *FN_DICALLCLASSINSTALLER)(unsigned short wFctn,
        DEVICE_INFO __far *lpdi);
typedef RETERR (__far *FN_DIDESTROYDEVINFOLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far *FN_DIDELETEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        unsigned short wFlags);
typedef long  (__far *FN_REGSETVALUEEX)(HKEY16 hkey, char *szValue,
        unsigned short wRes, unsigned long dwType,
        unsigned char *pData, unsigned long cbData);

/* ---- small helpers --------------------------------------------------------
 * Small-model shape, matching the proven 16-bit installers: all strings we
 * own live in DGROUP (near). The DLL-allocated DEVICE_INFO is the only far
 * object; field writes through it are handled by the compiler. */

static unsigned fstrlen_(char *s)
{
    unsigned n = 0;
    while (*s++) n++;
    return n;
}

/* far-destination variant: writes through a far struct field keep the
 * selector; only the (near) source is dereferenced directly. */
static void fstrcpyFar(char __far *dst, char *src)
{
    while ((*dst++ = *src++) != '\0')
        ;
}

/* ---- logging ------------------------------------------------------------ */

/* Measured on ts98-dev 2026-12-23:
 * - Watcom's _lopen returns -1 inside the Win98 VM while open()/fopen() on
 *   the same path succeed -> the log uses plain open/_write/close.
 * - wvsprintf (the Win16 user.exe export) renders %s of a NEAR pointer as an
 *   empty string: it dereferences the argument as a FAR pointer, so a
 *   stack-local buffer reads as "" (measured via T10-T13: every %d landed,
 *   every %s came out empty; the static-CRT vsprintf on the same inputs is
 *   correct). logline therefore uses vsprintf, never wvsprintf. */
static int hLog = -1;

static void logline(char *fmt, ...)
{
    char buf[600];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsprintf(buf, fmt, ap);
    va_end(ap);
    if (hLog >= 0 && n > 0) {
        if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
        buf[n++] = '\r';
        buf[n++] = '\n';
        _write(hLog, buf, n);
    }
}

/* ---- setupx resolution -------------------------------------------------- */

static FN_DIINSTALLCLASS        pDiInstallClass;
static FN_DICREATEDEVINFO       pDiCreateDeviceInfo;
static FN_DICREATEDEVREGKEY     pDiCreateDevRegKey;
static FN_DIBUILDCOMPATLIST     pDiBuildCompatDrvList;
static FN_DISELECTDEVICE        pDiSelectDevice;
static FN_DICALLCLASSINSTALLER  pDiCallClassInstaller;
static FN_DIDESTROYDEVINFOLIST  pDiDestroyDeviceInfoList;
static FN_DIDELETEDEVREGKEY     pDiDeleteDevRegKey;
static FN_REGSETVALUEEX          pRegSetValueEx;

/* Resolve one export and log where it landed. Every call site passes the
 * variable, the typedef and the export name explicitly -- no token paste. */
#define RESOLVE_LOG_NULL(name) \
        logline("GetProcAddress " name " -> NULL")
#define RESOLVE_LOG_OK(name) \
        logline("GetProcAddress " name " -> ok")

static int resolveAll(void)
{
    HMODULE hSetupx, hAdvapi;
    int ok = 1;

    hSetupx = LoadLibrary("setupx.dll");
    if (hSetupx == NULL) {
        logline("LoadLibrary setupx.dll failed");
        return 0;
    }
    hAdvapi = LoadLibrary("advapi.dll");

    pDiInstallClass = (FN_DIINSTALLCLASS)(void *)
            GetProcAddress(hSetupx, "DiInstallClass");
    if (pDiInstallClass == NULL) { RESOLVE_LOG_NULL("DiInstallClass"); ok = 0; }
    else RESOLVE_LOG_OK("DiInstallClass");

    pDiCreateDeviceInfo = (FN_DICREATEDEVINFO)(void *)
            GetProcAddress(hSetupx, "DiCreateDeviceInfo");
    if (pDiCreateDeviceInfo == NULL) { RESOLVE_LOG_NULL("DiCreateDeviceInfo"); ok = 0; }
    else RESOLVE_LOG_OK("DiCreateDeviceInfo");

    pDiCreateDevRegKey = (FN_DICREATEDEVREGKEY)(void *)
            GetProcAddress(hSetupx, "DiCreateDevRegKey");
    if (pDiCreateDevRegKey == NULL) { RESOLVE_LOG_NULL("DiCreateDevRegKey"); ok = 0; }
    else RESOLVE_LOG_OK("DiCreateDevRegKey");

    pDiBuildCompatDrvList = (FN_DIBUILDCOMPATLIST)(void *)
            GetProcAddress(hSetupx, "DiBuildCompatDrvList");
    if (pDiBuildCompatDrvList == NULL) { RESOLVE_LOG_NULL("DiBuildCompatDrvList"); ok = 0; }
    else RESOLVE_LOG_OK("DiBuildCompatDrvList");

    pDiSelectDevice = (FN_DISELECTDEVICE)(void *)
            GetProcAddress(hSetupx, "DiSelectDevice");
    if (pDiSelectDevice == NULL) { RESOLVE_LOG_NULL("DiSelectDevice"); ok = 0; }
    else RESOLVE_LOG_OK("DiSelectDevice");

    pDiCallClassInstaller = (FN_DICALLCLASSINSTALLER)(void *)
            GetProcAddress(hSetupx, "DiCallClassInstaller");
    if (pDiCallClassInstaller == NULL) { RESOLVE_LOG_NULL("DiCallClassInstaller"); ok = 0; }
    else RESOLVE_LOG_OK("DiCallClassInstaller");

    pDiDestroyDeviceInfoList = (FN_DIDESTROYDEVINFOLIST)(void *)
            GetProcAddress(hSetupx, "DiDestroyDeviceInfoList");
    if (pDiDestroyDeviceInfoList == NULL) { RESOLVE_LOG_NULL("DiDestroyDeviceInfoList"); ok = 0; }
    else RESOLVE_LOG_OK("DiDestroyDeviceInfoList");

    pDiDeleteDevRegKey = (FN_DIDELETEDEVREGKEY)(void *)
            GetProcAddress(hSetupx, "DiDeleteDevRegKey");
    if (pDiDeleteDevRegKey == NULL) { RESOLVE_LOG_NULL("DiDeleteDevRegKey"); ok = 0; }
    else RESOLVE_LOG_OK("DiDeleteDevRegKey");

    if (hAdvapi == NULL) {
        logline("LoadLibrary advapi.dll failed");
        ok = 0;
    } else {
        pRegSetValueEx = (FN_REGSETVALUEEX)(void *)
                GetProcAddress(hAdvapi, "RegSetValueEx");
        if (pRegSetValueEx == NULL) {
            logline("GetProcAddress RegSetValueEx -> NULL");
            ok = 0;
        }
    }
    return ok;
}

/* ---- commands ----------------------------------------------------------- */

static int cmdStage(char *szInf)
{
    RETERR r;

    logline("stage: DiInstallClass(%s, 0)", szInf);
    r = pDiInstallClass(szInf, 0);
    logline("stage: DiInstallClass -> RETERR %lu%s", (unsigned long)r,
            r == RET_OK ? " (OK)" :
            (r >= DI_ERROR_BASE ? " (ERR_DI_* range)" : ""));
    return r == RET_OK;
}

static int cmdInstall(char *szInf, char *szDeviceId)
{
    DEVICE_INFO __far *lpdi = NULL;
    HKEY16 hKeyTmp;
    RETERR r;

    logline("install: inf=%s deviceid=%s", szInf, szDeviceId);

    r = pDiInstallClass(szInf, 0);
    logline("install: DiInstallClass -> %lu", (unsigned long)r);
    if (r != RET_OK)
        return 0;

    r = pDiCreateDeviceInfo(&lpdi, NULL, 0, 0,
            NULL, "Net", 0);
    logline("install: DiCreateDeviceInfo(Net) -> %lu", (unsigned long)r);
    if (r != RET_OK || lpdi == NULL)
        return 0;
    /* Layout check: the DLL fills cbSize and echoes the class name it was
     * given. If these do not read back, our struct offsets are wrong --
     * stop before touching anything else. */
    /* copy the far-resident class name to a near buffer before logging */
    {
        char szCls[MAX_CLASS_NAME_ + 1];
        unsigned i;
        for (i = 0; i < MAX_CLASS_NAME_; i++) {
            szCls[i] = lpdi->szClassName[i];
            if (lpdi->szClassName[i] == '\0') break;
        }
        szCls[i] = '\0';
        logline("install: lpdi->cbSize=%u lpdi->szClassName=%s",
                (unsigned)lpdi->cbSize, szCls);
    }
    if ((unsigned)lpdi->cbSize != sizeof(DEVICE_INFO)) {
        logline("install: ABORT - DEVICE_INFO size mismatch "
                "(dll %u vs probe %u)",
                (unsigned)lpdi->cbSize, (unsigned)sizeof(DEVICE_INFO));
        return 0;
    }

    lpdi->hRegKey = HKLM16;
    fstrcpyFar(lpdi->szRegSubkey, "Enum\\Network\\Net\\Temp");

    r = pDiCreateDevRegKey(lpdi, &hKeyTmp, 0, NULL, DIREG_DEV);
    logline("install: DiCreateDevRegKey -> %lu (hkey %04X)",
            (unsigned long)r, (unsigned)hKeyTmp);
    if (r != RET_OK)
        return 0;

    r = pRegSetValueEx(hKeyTmp, "CompatibleIDs", 0, REG_SZ_V,
            (unsigned char *)szDeviceId,
            (unsigned long)fstrlen_(szDeviceId) + 1);
    logline("install: RegSetValueEx CompatibleIDs -> %ld", r);
    if (r != 0)
        return 0;

    r = pDiBuildCompatDrvList(lpdi);
    logline("install: DiBuildCompatDrvList -> %lu", (unsigned long)r);
    if (lpdi->lpCompatDrvList != NULL) {
        lpdi->lpSelectedDriver = lpdi->lpCompatDrvList;
    } else {
        r = pDiSelectDevice(lpdi);
        logline("install: DiSelectDevice -> %lu", (unsigned long)r);
        if (r != RET_OK || lpdi->lpSelectedDriver == NULL)
            return 0;
    }

    lpdi->Flags |= (DI_NOVCP | DI_QUIETINSTALL);
    r = pDiCallClassInstaller(DIF_INSTALLDEVICE, lpdi);
    logline("install: DiCallClassInstaller(DIF_INSTALLDEVICE, "
            "flags %08lX) -> %lu", lpdi->Flags, (unsigned long)r);

    pDiDestroyDeviceInfoList(lpdi);
    return r == RET_OK;
}

/* ---- command-line tokenizing ----------------------------------------------
 * Measured on ts98-dev 2026-12-23: environment variables set in the console
 * do NOT reach a 16-bit NE app launched from it (getenv saw the TS98P_*
 * names as empty even after "set" + direct invoke). The command line handed
 * to WinMain in lpszCmdLine does arrive, so configuration travels there:
 *   TS98PRB16 check
 *   TS98PRB16 stage "C:\path\TS98_9X.inf"
 *   TS98PRB16 install "C:\path\TS98_9X.inf" tsvirtualadadapter
 * A quoted token may contain spaces; tokens are otherwise space-delimited. */

static char *nextTok(char *p, char *dst, int max)
{
    int n = 0;

    while (*p == ' ') p++;
    if (*p == '\0') return NULL;
    if (*p == '"') {
        p++;
        while (*p != '\0' && *p != '"' && n < max - 1) dst[n++] = *p++;
        if (*p == '"') p++;
    } else {
        while (*p != '\0' && *p != ' ' && n < max - 1) dst[n++] = *p++;
    }
    dst[n] = '\0';
    return p;
}

/* ---- entry ----------------------------------------------------------------
 * Own WinMain: with only main() defined, the CRT links its defwin wrapper
 * (bld/clib/defwin/c/wmain.c -> DefaultWinMain) which opens the visible
 * "Open Watcom Windows Application" default window instead of just running
 * main (observed on ts98-dev 2026-12-23). A real 16-bit app supplies
 * WinMain, and then the defwin wrapper is never pulled in.
 * Watcom's 16-bit parser is strict C89: every declaration must precede the
 * first statement of the block. */
int PASCAL WinMain(HINSTANCE hInst, HINSTANCE hPrevInst,
        LPSTR lpszCmdLine, int nCmdShow)
{
    char szInf[260];
    char szDev[260];
    char szCmd[64];
    char szLine[512];
    char __far *fp;
    char *p;
    char *cmd, *inf, *dev;
    int n, result = 1;

    /* O_TRUNC gives the fresh-run truncation the old _lopen call wanted */
    hLog = open("C:\\TS98P16.LOG", O_WRONLY | O_CREAT | O_TRUNC, 0);
    logline("ts98prb16 start");

    /* lpszCmdLine is a FAR string in 16-bit Windows: copy it into the
     * near szLine before tokenizing (reading through the far pointer is
     * compiler-handled; a near walk of a far pointer would truncate). */
    fp = lpszCmdLine;
    for (n = 0; n < (int)sizeof(szLine) - 1 && fp[n] != '\0'; n++)
        szLine[n] = fp[n];
    szLine[n] = '\0';

    p = szLine;
    cmd = nextTok(p, szCmd, (int)sizeof(szCmd));
    if (cmd != NULL) p = cmd;
    inf = nextTok(p, szInf, (int)sizeof(szInf));
    if (inf != NULL) p = inf;
    dev = nextTok(p, szDev, (int)sizeof(szDev));
    logline("cmdline=[%s] inf=[%s] dev=[%s]",
            szCmd, inf ? szInf : "", dev ? szDev : "");
    if (cmd == NULL) {
        logline("usage: TS98PRB16 check | stage <inf> | "
                "install <inf> <deviceid>");
        if (hLog >= 0) _close(hLog);
        return 1;
    }

    if (!resolveAll()) {
        logline("resolve: FAILED");
        if (hLog >= 0) _close(hLog);
        return 1;
    }
    logline("resolve: all exports present");

    if (_stricmp(szCmd, "check") == 0) {
        result = 0;                      /* resolveAll already passed */
    } else if (_stricmp(szCmd, "stage") == 0 && inf != NULL) {
        result = cmdStage(szInf);
    } else if (_stricmp(szCmd, "install") == 0 && inf != NULL && dev != NULL) {
        result = cmdInstall(szInf, szDev);
    } else {
        logline("bad command or missing inf/deviceid argument");
    }

    logline("ts98prb16 end, result=%d", result);
    if (hLog >= 0)
        _close(hLog);
    return result;
}
