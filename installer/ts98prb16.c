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

/* Call contract: Win16 APIs are PASCAL (Watcom's win16.h declares WINAPI as
 * __far __pascal) and string parameters are FAR pointers -- so the typedefs
 * are (__far PASCAL *FN_...) with char __far * strings.
 *
 * The fault history behind those typedefs is NOT a calling-convention bug.
 * Measured ts98-dev 2026-12-23 (probe T15, OMF disassembly via wdis): every
 * assignment here used to read (FN_X)(void *)GetProcAddress(...). Routing a
 * 32-bit FARPROC through the small model's 16-bit near void * makes Watcom
 * rebuild the pointer as DS:AX -- "mov word ptr -2[bp],ds" -- so every call
 * jumped into our own DGROUP instead of setupx.dll (GPF/divide-error at
 * garbage EIP), and the ==NULL check compared the DS word, so it never
 * fired: an "exports resolve" pass through that cast proved nothing.
 * Function pointers now cast straight from FARPROC with no data-pointer hop;
 * T15 verified the fix end-to-end (MessageBox called through a FARPROC
 * returns cleanly, args in order). */
typedef RETERR (__far PASCAL *FN_DIINSTALLCLASS)(char __far *szInf, long dwFlags);
/* Argument widths follow the real exports (Wine setupx.dll16.spec:
 * DiCreateDeviceInfo (ptr str long long str str word), DiCreateDevRegKey
 * (ptr ptr word str word) -- long/ptr slots are 32-bit, and the far-string
 * behavior of DiInstallClass confirms it). Measured the hard way on ts98-dev
 * 2026-12-23: hkey typed as a 16-bit HKEY16 shifted every later argument by
 * two bytes and DiCreateDeviceInfo faulted before returning -- the install
 * log's last line was the DiInstallClass one. hkey is 32-bit here; lphk is
 * a 32-bit far pointer. (SURegSetValueEx keeps a 16-bit hkey: its spec slot
 * is 'word'.)
 *
 * lplpdi is a FAR pointer to the output slot: SETUPX.DLL's real
 * DiCreateDeviceInfo ends in `retf 26` (measured off the export table
 * 2026-12-23 -- 26 bytes, matching Wine's 26-byte signature) and consumes
 * arg 1 as a segment:offset pair it stores the result through. Watcom's
 * `DEVICE_INFO __far **` is a NEAR pointer to a far pointer -- 2 bytes --
 * so es:si pointed past everything the caller pushed and the first result
 * store faulted. The typedef chain below (DDK-header style) makes arg 1 a
 * true 4-byte far pointer, 26 bytes total. */
typedef DEVICE_INFO __far *LPDEVICE_INFO;
typedef LPDEVICE_INFO __far *LPLPDEVICE_INFO;
typedef RETERR (__far PASCAL *FN_DICREATEDEVINFO)(LPLPDEVICE_INFO lplpdi,
        char __far *szDesc, long dnDevnode, unsigned long hkey,
        char __far *szRegSubkey, char __far *szClass,
        unsigned short hwndPar);
typedef RETERR (__far PASCAL *FN_DICREATEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        HKEY16 __far *lphk, unsigned short w3, char __far *szSect,
        unsigned short wType);
typedef RETERR (__far PASCAL *FN_DIBUILDCOMPATLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DISELECTDEVICE)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DICALLCLASSINSTALLER)(unsigned short wFctn,
        DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDESTROYDEVINFOLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDELETEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        unsigned short wFlags);
/* Registry value writes go through setupx's OWN SU* family, not advapi:
 * measured on ts98-dev 2026-12-23, the 98 SE guest has no 16-bit advapi.dll
 * at all (only ADVAPI32.DLL, which a 16-bit LoadLibrary cannot serve), and
 * the working reference installer -- SoftEther's vpn16.c, the source of our
 * INF's flow, built against the 98 DDK inc16 headers -- writes CompatibleIDs
 * with SURegSetValueEx and closes the key with SURegCloseKey. Export names
 * and argument shapes cross-checked against Wine's setupx.dll16.spec:
 * SURegSetValueEx (word str long long ptr long), the SUReg* family PASCAL
 * like the Di* family. Return is ERROR_SUCCESS semantics (0 = ok), not RETERR. */
typedef long  (__far PASCAL *FN_SUREGSETVALUEEX)(HKEY16 hkey, char __far *szValue,
        unsigned short wRes, unsigned long dwType,
        unsigned char __far *pData, unsigned long cbData);
typedef long  (__far PASCAL *FN_SUREGCLOSEKEY)(HKEY16 hkey);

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

/* far-source variant: same walk in the other direction, for copying a
 * far-resident string into a near buffer before logging it (vsprintf's %s
 * wants near). */
static void fstrcpyNear(char *dst, char __far *src)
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
 *   correct). logline therefore uses vsprintf, never wvsprintf.
 * - A GPF'd process never closes its log handle, and FAT records a file's
 *   size only at close -- a one-handle log reads as 0 bytes after a crash
 *   (measured: two GPF runs, log always 0). Each line is therefore opened,
 *   seeked to end, written and closed individually: the log on disk is then
 *   current up to the faulting line. */
static void logline(char *fmt, ...)
{
    char buf[600];
    va_list ap;
    int n, h;

    va_start(ap, fmt);
    n = vsprintf(buf, fmt, ap);
    va_end(ap);
    if (n <= 0)
        return;
    if (n > (int)sizeof(buf) - 2) n = (int)sizeof(buf) - 2;
    buf[n++] = '\r';
    buf[n++] = '\n';
    h = open("C:\\TS98P16.LOG", O_WRONLY | O_CREAT, 0);
    if (h < 0)
        return;
    _lseek(h, 0, SEEK_END);
    _write(h, buf, n);
    _close(h);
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
static FN_SUREGSETVALUEEX        pSURegSetValueEx;
static FN_SUREGCLOSEKEY          pSURegCloseKey;

/* Resolve one export and log where it landed. Every call site passes the
 * variable, the typedef and the export name explicitly -- no token paste. */
#define RESOLVE_LOG_NULL(name) \
        logline("GetProcAddress " name " -> NULL")
#define RESOLVE_LOG_OK(name) \
        logline("GetProcAddress " name " -> ok")

static int resolveAll(void)
{
    HMODULE hSetupx;
    int ok = 1;

    hSetupx = LoadLibrary("setupx.dll");
    if (hSetupx == NULL) {
        logline("LoadLibrary setupx.dll failed");
        return 0;
    }

    pDiInstallClass = (FN_DIINSTALLCLASS)
            GetProcAddress(hSetupx, "DiInstallClass");
    if (pDiInstallClass == NULL) { RESOLVE_LOG_NULL("DiInstallClass"); ok = 0; }
    else RESOLVE_LOG_OK("DiInstallClass");

    pDiCreateDeviceInfo = (FN_DICREATEDEVINFO)
            GetProcAddress(hSetupx, "DiCreateDeviceInfo");
    if (pDiCreateDeviceInfo == NULL) { RESOLVE_LOG_NULL("DiCreateDeviceInfo"); ok = 0; }
    else RESOLVE_LOG_OK("DiCreateDeviceInfo");

    pDiCreateDevRegKey = (FN_DICREATEDEVREGKEY)
            GetProcAddress(hSetupx, "DiCreateDevRegKey");
    if (pDiCreateDevRegKey == NULL) { RESOLVE_LOG_NULL("DiCreateDevRegKey"); ok = 0; }
    else RESOLVE_LOG_OK("DiCreateDevRegKey");

    pDiBuildCompatDrvList = (FN_DIBUILDCOMPATLIST)
            GetProcAddress(hSetupx, "DiBuildCompatDrvList");
    if (pDiBuildCompatDrvList == NULL) { RESOLVE_LOG_NULL("DiBuildCompatDrvList"); ok = 0; }
    else RESOLVE_LOG_OK("DiBuildCompatDrvList");

    pDiSelectDevice = (FN_DISELECTDEVICE)
            GetProcAddress(hSetupx, "DiSelectDevice");
    if (pDiSelectDevice == NULL) { RESOLVE_LOG_NULL("DiSelectDevice"); ok = 0; }
    else RESOLVE_LOG_OK("DiSelectDevice");

    pDiCallClassInstaller = (FN_DICALLCLASSINSTALLER)
            GetProcAddress(hSetupx, "DiCallClassInstaller");
    if (pDiCallClassInstaller == NULL) { RESOLVE_LOG_NULL("DiCallClassInstaller"); ok = 0; }
    else RESOLVE_LOG_OK("DiCallClassInstaller");

    pDiDestroyDeviceInfoList = (FN_DIDESTROYDEVINFOLIST)
            GetProcAddress(hSetupx, "DiDestroyDeviceInfoList");
    if (pDiDestroyDeviceInfoList == NULL) { RESOLVE_LOG_NULL("DiDestroyDeviceInfoList"); ok = 0; }
    else RESOLVE_LOG_OK("DiDestroyDeviceInfoList");

    pDiDeleteDevRegKey = (FN_DIDELETEDEVREGKEY)
            GetProcAddress(hSetupx, "DiDeleteDevRegKey");
    if (pDiDeleteDevRegKey == NULL) { RESOLVE_LOG_NULL("DiDeleteDevRegKey"); ok = 0; }
    else RESOLVE_LOG_OK("DiDeleteDevRegKey");

    pSURegSetValueEx = (FN_SUREGSETVALUEEX)
            GetProcAddress(hSetupx, "SURegSetValueEx");
    if (pSURegSetValueEx == NULL) {
        RESOLVE_LOG_NULL("SURegSetValueEx"); ok = 0;
    } else RESOLVE_LOG_OK("SURegSetValueEx");

    pSURegCloseKey = (FN_SUREGCLOSEKEY)
            GetProcAddress(hSetupx, "SURegCloseKey");
    if (pSURegCloseKey == NULL) {
        RESOLVE_LOG_NULL("SURegCloseKey"); ok = 0;
    } else RESOLVE_LOG_OK("SURegCloseKey");

    return ok;
}

/* ---- commands ----------------------------------------------------------- */

static int cmdStage(char __far *szInf)
{
    char szN[260];
    RETERR r;

    fstrcpyNear(szN, szInf);
    logline("stage: DiInstallClass(%s, 0)", szN);
    r = pDiInstallClass(szInf, 0);
    logline("stage: DiInstallClass -> RETERR %lu%s", (unsigned long)r,
            r == RET_OK ? " (OK)" :
            (r >= DI_ERROR_BASE ? " (ERR_DI_* range)" : ""));
    return r == RET_OK;
}

static int cmdInstall(char __far *szInf, char __far *szDeviceId)
{
    char szInfN[260];
    char szDevN[64];
    char __far szNet[8];
    char __far szCompat[32];
    DEVICE_INFO __far *lpdi = NULL;
    HKEY16 hKeyTmp;
    RETERR r;

    fstrcpyNear(szInfN, szInf);
    fstrcpyNear(szDevN, szDeviceId);
    fstrcpyFar(szNet, "Net");
    fstrcpyFar(szCompat, "CompatibleIDs");
    logline("install: inf=%s deviceid=%s", szInfN, szDevN);

    r = pDiInstallClass(szInf, 0);
    logline("install: DiInstallClass -> %lu", (unsigned long)r);
    if (r != RET_OK)
        return 0;

    r = pDiCreateDeviceInfo(&lpdi, NULL, 0, 0,
            NULL, szNet, 0);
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

    r = pSURegSetValueEx(hKeyTmp, szCompat, 0, REG_SZ_V,
            (unsigned char __far *)szDeviceId,
            (unsigned long)fstrlen_(szDevN) + 1);
    logline("install: SURegSetValueEx CompatibleIDs -> %ld", r);
    if (r != 0)
        return 0;

    r = pDiBuildCompatDrvList(lpdi);
    logline("install: DiBuildCompatDrvList -> %lu", (unsigned long)r);

    /* SoftEther's cleanup position: close the Temp key and delete it once
     * the compat list is built, before device selection. */
    logline("install: SURegCloseKey -> %ld",
            (long)pSURegCloseKey(hKeyTmp));
    logline("install: DiDeleteDevRegKey(DIREG_DEV) -> %lu",
            (unsigned long)pDiDeleteDevRegKey(lpdi, DIREG_DEV));
    lpdi->hRegKey = 0;
    lpdi->szRegSubkey[0] = '\0';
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
/* Far copies of the arguments: setupx reads its string parameters as
 * segment+offset, so the near token buffers must be mirrored into far
 * storage before the call. Static (not local) because a local __far array
 * would come off the 1k heap. */
static char __far g_szInf[260];
static char __far g_szDev[260];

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

    /* truncate for the fresh run; logline reopens per line */
    {
        int h = open("C:\\TS98P16.LOG", O_WRONLY | O_CREAT | O_TRUNC, 0);
        if (h >= 0) _close(h);
    }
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
        logline("usage: TS98PRB16 check, stage <inf>, "
                "install <inf> <deviceid>");
        return 1;
    }

    if (!resolveAll()) {
        logline("resolve: FAILED");
        return 1;
    }
    logline("resolve: all exports present");

    if (_stricmp(szCmd, "check") == 0) {
        result = 0;                      /* resolveAll already passed */
    } else if (_stricmp(szCmd, "stage") == 0 && inf != NULL) {
        fstrcpyFar(g_szInf, szInf);
        result = cmdStage(g_szInf);
    } else if (_stricmp(szCmd, "install") == 0 && inf != NULL && dev != NULL) {
        fstrcpyFar(g_szInf, szInf);
        fstrcpyFar(g_szDev, szDev);
        result = cmdInstall(g_szInf, g_szDev);
    } else {
        logline("bad command or missing inf/deviceid argument");
    }

    logline("ts98prb16 end, result=%d", result);
    return result;
}
