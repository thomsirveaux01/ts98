/* ts98drv -- shipping driver install/update helper (9x), called by
 * setup.exe. Installs or updates the ts98 virtual network adapter from
 * TS98_9X.inf, non-interactively, via SETUPX.DLL's class-installer API.
 *
 * This is the install path proven end-to-end on the Win98 guest 2026-12-23 (the
 * TS98PRB16 probe: fresh install accepted across reboot, adapter bound,
 * tailnet IP applied). The probe's check/stage/dump/spec commands and its
 * registry-read family are development scaffolding and are not here; what
 * remains is the documented NetClass flow only (the Win98 DDK's IPNEW
 * sample, IPNDI.CPP, is the shape): register the source location for the
 * copy engine (LDD), register the INF, create a device node under
 * Enum\Network\Net\Temp with a CompatibleIDs value, point the compat-list
 * build at our INF only (atDriverPath + DI_ENUMSINGLEINF), build the
 * compatible-driver list, select the driver, then DIF_INSTALLDEVICE quiet
 * with the engine's own file copy enabled.
 *
 * Why 16-bit: the only 9x component that installs a NetClass NDIS adapter
 * from an INF is SETUPX.DLL, and the guest's copy is a 16-bit NE binary
 * (measured via vhdread + pefile, 2026-12-23). A 32-bit process cannot
 * LoadLibrary it, so the install call must come from 16-bit code.
 *
 * Usage:  TS98DRV.EXE "C:\path\TS98_9X.inf" ["C:\path\to\srcdir"]
 *         TS98DRV.EXE remove
 *   remove = uninstaller mode: DIF_REMOVE the adapter instance through
 *     the same engine, verify by re-enumeration, unlink the deployed
 *     .sys and the version stamp (see the removal section). No INF is
 *     needed; the instance key names everything. Logs to
 *     C:\WINDOWS\TS98DRV.LOG (NSIS relocates it) instead of beside an
 *     INF. Exit 0 = removed or already absent, 1 = failure.
 *   srcdir = folder holding the .sys the INF copies (registered as the
 *   copy engine's source disk 1 -- the INF deliberately carries no
 *   embedded path, so an unattended installer must supply it). When the
 *   second argument is absent, srcdir defaults to the INF's own folder:
 *   the INF and the .sys ship together by design. Measured 2026-12-23:
 *   a second quoted argument with spaces did NOT survive the NSIS
 *   ExecWait -> NTVDM -> WinMain path (the helper saw only the INF, the
 *   LDD registration was skipped, and the copy engine raised the
 *   labeled-disk Insert Disk prompt), so one argument is the contract.
 *
 * Exit code: 0 = the sequence completed; 1 = a stage failed hard. The
 * DiCallClassInstaller return code alone is NOT the verdict: measured on
 * the Win98 guest 2026-12-23 it returned 414 on every COMPLETED install while
 * the instance list grew and the adapter worked. Only 500-range codes
 * (the DDK's ERR_DI_* enum) are treated as failure here; everything else
 * is logged and passed through.
 *
 * Log: <INF folder>\TS98DRV.LOG (truncated each run); the installer
 * stages the INF under C:\WINDOWS\TS98STG and relocates the log to the
 * install dir's Logs\ afterwards -- the helper's own 16-bit open()
 * cannot write into a spaced install dir. Stamp:
 * C:\WINDOWS\TS98DRV.VER -- spaceless, and stable across a change of
 * install dir so the version gate keeps working. The C:\TS98DRV.LOG /
 * C:\TS98DRV.VER defaults are the fallback for a manual run with a
 * separatorless INF. NE apps have no console; the base
 * names stay within FAT 8.3 because the 16-bit file API cannot express
 * a longer base name (measured: "TS98PRB16.LOG" opened as
 * "TS98PRB1.LOG").
 *
 * Build: build16.sh (OpenWatcom arml64 host, wcc -zq + global-directive
 * wlink response file; see the script header for the measured quirks).
 * Stack is linked at 56k: KB Q310644 says DiCallClassInstaller faults
 * below 32k, and a GPF at 32k was measured on the Win98 guest 2026-12-23. The
 * option is not the whole story -- watcom's 16-bit linker reserves the
 * option PLUS the frame requirement inside the 64k segment ceiling
 * (measured 2026-12-23: 60k + 4336 of frames = E2021, 240 bytes over;
 * 2026-12-26 the remove-mode functions grew frames past 58k + 144,
 * hence 56k, which still leaves ~1.8k of headroom). Revisit before
 * raising either number.
 *
 * Every calling-convention and width note below is MEASURED against the
 * guest's SETUPX.DLL, not from memory or Wine's spec; the probe's commit
 * history (ts98 repo, g98#131 follow-ups) has the full fault history.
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
/* setupx handles are 32-bit VALUES even in 16-bit code: measured off
 * SETUPX.DLL 2026-12-23 -- SURegCloseKey is `retf 4` and forwards [bp+6]
 * as a dword; DiCreateDevRegKey stores its result through *lphk with
 * `mov dword ptr es:[bx]`. */
typedef unsigned long   HKEYSX;           /* setupx registry handle        */

#define RET_OK            0
#define HKLMSX            0x80000002UL    /* HKLM; the DLL writes this dword
                                           * into lpdi->hRegKey itself.     */
#define DIREG_DEV         0x00000001
#define REG_SZ_V          1

/* DIF_/DI_ values per the 98 DDK's SETUPX.H (C:\98DDK\inc\win98\inc16
 * on the dev guest). An earlier probe build had DI_NOFILECOPY as 0x10 --
 * officially DI_DIDCOMPAT -- which starved the copy engine (ERR_GEN_DO_FILES
 * = 414). Values below are transcribed from the DDK header. */
#define DIF_INSTALLDEVICE 0x00000002
/* The removal function code, 0x00000005 in the DIF_ numbering shared by
 * the NT setupapi.h family (verified in the cross toolchain's header:
 * DIF_INSTALLDEVICE 2, DIF_REMOVE 5). The 98 DDK's own SETUPX.H went
 * away with the old dev guest and could not be re-checked; the install
 * codes transcribed from it matched the NT values exactly, so the
 * numbering carries over. As always in this flow the return code is NOT
 * the verdict (414 on every completed install) -- remove judges by
 * re-enumeration. */
#define DIF_REMOVE        0x00000005

/* DIF_REMOVE's class install parameters, per the 98 DDK's IPNEW sample
 * (src\net\ipnew\IPNDI.CPP, RemoveDevice): cbSize, dwFlags,
 * dwConfigID -- layout verified against the DDK's own inc16 SETUPX.H
 * (recovered 2026-12-26). 16-bit UINT is 2 bytes, so sizeof is 10; a
 * wrong size would answer ERR_DI_BAD_REMOVEDEVICE_PARAMS, which the
 * log never showed. NECESSARY BUT NOT SUFFICIENT, measured on the Win98 guest
 * 2026-12-26: with the params AND a hand-built DEVICE_INFO the call
 * still returned RET_OK and removed nothing -- the target struct's
 * contents (see findEnumNode) are what NetDI actually acts on. The
 * pointer must be FAR: the class installer is another module, so
 * &g_removeParams (declared __far) is a proper selector:offset pair. */
typedef struct _REMOVEDEVICE_PARAMS {
    unsigned short  cbSize;
    unsigned long   dwFlags;
    unsigned long   dwConfigID;
} REMOVEDEVICE_PARAMS;

#define DI_REMOVEDEVICE_GLOBAL 0x00000001
#define DI_ENUMSINGLEINF  0x00010000
#define DI_QUIETINSTALL   0x00800000
#define DI_ERROR_BASE     500             /* ERR_DI_* enum starts here */

/* DEVICE_INFO, 16-bit layout: LINE_LEN 256, device-node id 256,
 * class name 32, GUID string 50. The DLL fills cbSize=698; cmdInstall
 * verifies it against sizeof before touching anything (a 2-byte-wide hRegKey
 * field once made the struct 696 and shifted every later field -- the
 * check exists because of that). */
#define LINE_LEN_         256
#define MAX_DEVNODE_ID_   256
#define MAX_CLASS_NAME_   32
#define MAX_GUID_STR_     50

typedef struct _DEVICE_INFO {
    unsigned short          cbSize;
    struct _DEVICE_INFO __far *lpNextDi;
    char                    szDescription[LINE_LEN_];
    unsigned long           dnDevnode;
    HKEYSX                  hRegKey;      /* 4 bytes: the DLL writes HKLM as
                                           * `mov dword ptr es:[bx+0x10a],
                                           * 0x80000002`. */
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

/* Win16 APIs are PASCAL with FAR string parameters. Function pointers are
 * cast straight from FARPROC with no data-pointer hop: routing a 32-bit
 * FARPROC through the small model's near void * made Watcom rebuild the
 * pointer as DS:AX and every call jumped into our own DGROUP (measured via
 * OMF disassembly, ts98 repo g98#131 follow-ups). Argument widths follow
 * the real exports' retf sizes, measured off SETUPX.DLL 2026-12-23. */
typedef RETERR (__far PASCAL *FN_DIINSTALLCLASS)(char __far *szInf, long dwFlags);
typedef DEVICE_INFO __far *LPDEVICE_INFO;
typedef LPDEVICE_INFO __far *LPLPDEVICE_INFO;
typedef RETERR (__far PASCAL *FN_DICREATEDEVINFO)(LPLPDEVICE_INFO lplpdi,
        char __far *szDesc, long dnDevnode, unsigned long hkey,
        char __far *szRegSubkey, char __far *szClass,
        unsigned short hwndPar);
typedef RETERR (__far PASCAL *FN_DICREATEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        HKEYSX __far *lphk, unsigned short w3, char __far *szSect,
        unsigned short wType);
typedef RETERR (__far PASCAL *FN_DIGETCLASSDEVS)(LPLPDEVICE_INFO lplpdi,
        char __far *szClass, unsigned short hwndPar, unsigned short wFlags);
typedef RETERR (__far PASCAL *FN_DIBUILDCOMPATLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DISELECTDEVICE)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DICALLCLASSINSTALLER)(unsigned short wFctn,
        DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDESTROYDEVINFOLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDELETEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        unsigned short wFlags);
/* LDD services: the copy engine resolves [SourceDisksFiles] through
 * logical disks; LDID 1 is LDID_SRCPATH. Exports verified in the guest's
 * SETUPX.DLL (ordinals 33-38, 508). */
typedef unsigned short (__far PASCAL *FN_CTLSETLDDPATH)(unsigned short ldid,
        char __far *szPath);
typedef unsigned short (__far PASCAL *FN_CTLGETLDDPATH)(unsigned short ldid,
        char __far *szBuf);
/* Registry writes go through setupx's OWN SU* family: the 98 SE guest has
 * no 16-bit advapi.dll at all, and the 98 DDK's inc16 headers document the
 * SU* family as the 16-bit registry interface. Return is 16-BIT (AX only;
 * a `long` typedef read DX leftovers as if they were the result --
 * measured 2026-12-23). ERROR_SUCCESS semantics, not RETERR. */
typedef unsigned short (__far PASCAL *FN_SUREGSETVALUEEX)(HKEYSX hkey,
        char __far *szValue, unsigned long wRes, unsigned long dwType,
        unsigned char __far *pData, unsigned long cbData);
typedef unsigned short (__far PASCAL *FN_SUREGCLOSEKEY)(HKEYSX hkey);

/* Registry READ family + the class-key opener: the 98 DDK's inc16
 * SETUPX.H declares SURegOpenKey/SURegEnumKey/SURegQueryValueEx beside
 * the SURegSet* pair, with the same measured conventions (PASCAL, far
 * strings, 32-bit slots, 16-bit AX return). Used by the remove path
 * only; the install path never calls them. */
typedef unsigned short (__far PASCAL *FN_SUREGOPENKEY)(HKEYSX hkey,
        char __far *szSubKey, HKEYSX __far *lphkResult);
typedef unsigned short (__far PASCAL *FN_SUREGENUMKEY)(HKEYSX hkey,
        unsigned long dwIdx, char __far *szBuf, unsigned long cbBuf);
typedef unsigned short (__far PASCAL *FN_SUREGQUERYVALUEEX)(HKEYSX hkey,
        char __far *szValueName, unsigned long __far *lpwReserved,
        unsigned long __far *lpdwType, unsigned char __far *lpbData,
        unsigned long __far *ldwBufSize);
typedef RETERR (__far PASCAL *FN_DIOPENCLASSREGKEY)(HKEYSX __far *lphk,
        char __far *szClassName);

/* The INF's CompatibleIDs value -- the device id cmdInstall registers.
 * TS98_9X.inf and this helper ship together; keep them in sync. */
#define TS98_DEVICE_ID "tsvirtualadadapter"

/* The INF's %Ts98.DeviceDesc% -- what a live instance's DEVICE_INFO
 * description reads as. Keep in sync with TS98_9X.inf. */
#define TS98_DEVICE_DESC "ts98 Virtual Network Adapter"

/* ---- small helpers (small model; owned strings live in DGROUP) --------- */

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

/* far-source variant: copies a far-resident string into a near buffer
 * before logging it (vsprintf's %s wants near). */
static void fstrcpyNear(char *dst, char __far *src)
{
    while ((*dst++ = *src++) != '\0')
        ;
}

/* ---- logging -------------------------------------------------------------
 * Measured on the Win98 guest 2026-12-23: _lopen returns -1 inside the VM while
 * open() succeeds; wvsprintf renders a NEAR pointer's %s as empty, so
 * vsprintf is used; a GPF'd process never closes its handle and FAT
 * records size at close, so each line is opened, seeked to end, written
 * and closed individually -- the log on disk is then current up to the
 * faulting line. */
/* WinMain derives the log path from the INF's own folder and points
 * the stamp at C:\WINDOWS; the C:\ defaults are the fallback for a
 * manual run with a separatorless INF. Measured 2026-12-23: loose
 * files at the C:\ root are detritus the human has to hunt down. */
static char g_logPath[280] = "C:\\TS98DRV.LOG";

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
    /* Try the real path first, fall back per line. A one-shot latch
     * was measured losing every line after the first when the derived
     * path could not be opened (the Win98 guest 2026-12-26: the log held only
     * its header line). Two opens per line is nothing next to a silent
     * stage log. */
    h = open(g_logPath, O_WRONLY | O_CREAT, 0);
    if (h < 0)
        h = open("C:\\TS98DRV.LOG", O_WRONLY | O_CREAT, 0);
    if (h < 0)
        return;
    _lseek(h, 0, SEEK_END);
    _write(h, buf, n);
    _close(h);
}

/* ---- setupx resolution ---------------------------------------------------- */

static FN_DIINSTALLCLASS        pDiInstallClass;
static FN_DICREATEDEVINFO       pDiCreateDeviceInfo;
static FN_DICREATEDEVREGKEY     pDiCreateDevRegKey;
static FN_DIGETCLASSDEVS        pDiGetClassDevs;
static FN_DIBUILDCOMPATLIST     pDiBuildCompatDrvList;
static FN_DISELECTDEVICE        pDiSelectDevice;
static FN_DICALLCLASSINSTALLER  pDiCallClassInstaller;
static FN_DIDESTROYDEVINFOLIST  pDiDestroyDeviceInfoList;
static FN_DIDELETEDEVREGKEY     pDiDeleteDevRegKey;
static FN_CTLSETLDDPATH         pCtlSetLddPath;
static FN_CTLGETLDDPATH         pCtlGetLddPath;
static FN_SUREGSETVALUEEX        pSURegSetValueEx;
static FN_SUREGCLOSEKEY          pSURegCloseKey;
static FN_SUREGOPENKEY           pSURegOpenKey;
static FN_SUREGENUMKEY           pSURegEnumKey;
static FN_SUREGQUERYVALUEEX      pSURegQueryValueEx;
static FN_DIOPENCLASSREGKEY      pDiOpenClassRegKey;

/* Shared format strings: per-site concatenated literals once filled
 * DGROUP past its 64K limit (wlink E3173, measured on the probe). */
static char szResolveNull[] = "resolve: %s -> NULL";
static char szResolveOk[]   = "resolve: %s -> ok";

#define RESOLVE_ONE(var, type, name) \
    var = (type)GetProcAddress(hSetupx, name); \
    if (var == NULL) { logline(szResolveNull, name); ok = 0; } \
    else logline(szResolveOk, name)

static int resolveAll(void)
{
    HMODULE hSetupx;
    int ok = 1;

    hSetupx = LoadLibrary("setupx.dll");
    if (hSetupx == NULL) {
        logline("LoadLibrary setupx.dll failed");
        return 0;
    }

    RESOLVE_ONE(pDiInstallClass,       FN_DIINSTALLCLASS,       "DiInstallClass");
    RESOLVE_ONE(pDiCreateDeviceInfo,    FN_DICREATEDEVINFO,     "DiCreateDeviceInfo");
    RESOLVE_ONE(pDiCreateDevRegKey,     FN_DICREATEDEVREGKEY,   "DiCreateDevRegKey");
    RESOLVE_ONE(pDiGetClassDevs,        FN_DIGETCLASSDEVS,      "DiGetClassDevs");
    RESOLVE_ONE(pDiBuildCompatDrvList,  FN_DIBUILDCOMPATLIST,   "DiBuildCompatDrvList");
    RESOLVE_ONE(pDiSelectDevice,        FN_DISELECTDEVICE,      "DiSelectDevice");
    RESOLVE_ONE(pDiCallClassInstaller,  FN_DICALLCLASSINSTALLER,"DiCallClassInstaller");
    RESOLVE_ONE(pDiDestroyDeviceInfoList, FN_DIDESTROYDEVINFOLIST, "DiDestroyDeviceInfoList");
    RESOLVE_ONE(pDiDeleteDevRegKey,     FN_DIDELETEDEVREGKEY,   "DiDeleteDevRegKey");
    RESOLVE_ONE(pCtlSetLddPath,         FN_CTLSETLDDPATH,       "CtlSetLddPath");
    RESOLVE_ONE(pCtlGetLddPath,         FN_CTLGETLDDPATH,       "CtlGetLddPath");
    RESOLVE_ONE(pSURegSetValueEx,       FN_SUREGSETVALUEEX,     "SURegSetValueEx");
    RESOLVE_ONE(pSURegCloseKey,         FN_SUREGCLOSEKEY,       "SURegCloseKey");
    /* The remove family: absence disables removal but must not fail an
     * install run, so a NULL here is logged, not fatal. */
    pSURegOpenKey = (FN_SUREGOPENKEY)
            GetProcAddress(hSetupx, "SURegOpenKey");
    pSURegEnumKey = (FN_SUREGENUMKEY)
            GetProcAddress(hSetupx, "SURegEnumKey");
    pSURegQueryValueEx = (FN_SUREGQUERYVALUEEX)
            GetProcAddress(hSetupx, "SURegQueryValueEx");
    pDiOpenClassRegKey = (FN_DIOPENCLASSREGKEY)
            GetProcAddress(hSetupx, "DiOpenClassRegKey");
    if (pSURegOpenKey == NULL || pSURegEnumKey == NULL
            || pSURegQueryValueEx == NULL || pDiOpenClassRegKey == NULL)
        logline("resolve: remove-family incomplete (install unaffected)");
    return ok;
}

/* Case-insensitive compare for the instance-description match. */
static int descicmp(char *a, char *b)
{
    unsigned char ca, cb;

    for (;;) {
        ca = (unsigned char)*a;
        cb = (unsigned char)*b;
        if (ca >= 'a' && ca <= 'z') ca -= 32;
        if (cb >= 'a' && cb <= 'z') cb -= 32;
        if (ca != cb || ca == '\0')
            return (int)ca - (int)cb;
        a++;
        b++;
    }
}

/* Is OUR adapter present right now? DiGetClassDevs lists every NetClass
 * instance; match the description against the INF's device description.
 * The stamp and the deployed .sys cannot answer this: both outlive a
 * Device Manager removal (see the version-gate note). -1 = the list
 * could not be read. */
static int adapterInstalled(void)
{
    DEVICE_INFO __far *lp = NULL;
    DEVICE_INFO __far *cur;
    char __far szNet[8];
    char desc[LINE_LEN_];
    int found = 0;

    fstrcpyFar(szNet, "Net");
    if (pDiGetClassDevs(&lp, szNet, 0, 0) != RET_OK)
        return -1;
    for (cur = lp; cur != NULL; cur = cur->lpNextDi) {
        fstrcpyNear(desc, cur->szDescription);
        if (descicmp(desc, TS98_DEVICE_DESC) == 0) {
            found = 1;
            break;
        }
    }
    pDiDestroyDeviceInfoList(lp);
    return found;
}

/* Count the installed NetClass instances -- the probe's ground truth for
 * "did the instance materialize?", since DiCallClassInstaller's return
 * code is not the outcome (414 on every completed run). */
static int countNetDevs(void)
{
    DEVICE_INFO __far *lp = NULL;
    DEVICE_INFO __far *cur;
    char __far szNet[8];
    int n = 0;

    fstrcpyFar(szNet, "Net");
    if (pDiGetClassDevs(&lp, szNet, 0, 0) != RET_OK)
        return -1;
    for (cur = lp; cur != NULL; cur = cur->lpNextDi)
        n++;
    pDiDestroyDeviceInfoList(lp);
    return n;
}

/* Same count for any class -- NetTrans carries the engine's protocol-
 * binding instances ("TCP/IP -> ts98 ..."), made at boot. The remove log
 * compares counts before and after DIF_REMOVE to record whether the
 * engine unbinds them or leaves TCP/IP slots consumed. */
static int countClassDevs(char *szClassName)
{
    DEVICE_INFO __far *lp = NULL;
    DEVICE_INFO __far *cur;
    char __far sz[32];
    int n = 0;

    fstrcpyFar(sz, szClassName);
    if (pDiGetClassDevs(&lp, sz, 0, 0) != RET_OK)
        return -1;
    for (cur = lp; cur != NULL; cur = cur->lpNextDi)
        n++;
    pDiDestroyDeviceInfoList(lp);
    return n;
}

/* Remove-mode buffers: near and static -- far locals would come off the
 * 1k heap, and DGROUP is tight (the probe overflowed it once, E3173). */
static char g_szVName[80];
static char g_szDesc[LINE_LEN_ + 8];
static char g_szSub[48];

/* The persistent instance key name (e.g. "0003") under the Net class key
 * whose DriverDesc is ours; 1 = found (name in outName), 0 = none,
 * -1 = the lookup could not run. Walk pattern: the probe's dump command,
 * measured working on the Win98 guest 2026-12-23 -- DiOpenClassRegKey opens the
 * class root (raw HKLM GUID paths return rc=1011 on this DLL), then
 * SURegEnumKey/SURegOpenKey/SURegQueryValueEx read each instance's
 * DriverDesc. */
static int findClassInstance(char *outName, int max)
{
    HKEYSX hClass = 0, hDev = 0;
    char __far szNet[8];
    unsigned long cb;
    unsigned long i;
    int k;

    if (pDiOpenClassRegKey == NULL || pSURegOpenKey == NULL
            || pSURegEnumKey == NULL || pSURegQueryValueEx == NULL)
        return -1;
    fstrcpyFar(szNet, "Net");
    if (pDiOpenClassRegKey(&hClass, szNet) != RET_OK || hClass == 0)
        return -1;
    for (i = 0; i < 64; i++) {
        g_szSub[0] = '\0';
        if (pSURegEnumKey(hClass, i, g_szSub, (unsigned long)sizeof(g_szSub))
                != 0)
            break;
        hDev = 0;
        if (pSURegOpenKey(hClass, g_szSub, &hDev) != 0 || hDev == 0)
            continue;
        fstrcpyFar(g_szVName, "DriverDesc");
        cb = (unsigned long)sizeof(g_szDesc);
        g_szDesc[0] = '\0';
        if (pSURegQueryValueEx(hDev, g_szVName, NULL, NULL,
                g_szDesc, &cb) == 0
                && descicmp(g_szDesc, TS98_DEVICE_DESC) == 0) {
            (void)pSURegCloseKey(hDev);
            (void)pSURegCloseKey(hClass);
            for (k = 0; g_szSub[k] != '\0' && k < max - 1; k++)
                outName[k] = g_szSub[k];
            outName[k] = '\0';
            return 1;
        }
        (void)pSURegCloseKey(hDev);
    }
    (void)pSURegCloseKey(hClass);
    return 0;
}

/* ---- version gate ------------------------------------------------------
 * Every DiCallClassInstaller run of this flow ADDS an adapter instance
 * (measured on the Win98 guest 2026-12-23: 5 -> 7 -> 8 across repeated runs,
 * ending in "your computer only allows 6 instances of TCP/IP"). The gate
 * keeps repeat installs from stacking instances -- but ONLY when our
 * adapter is actually installed: a Device Manager removal leaves the
 * stamp and the deployed .sys behind, and a stamp-only gate then skips
 * an install the system still needs (measured the Win98 guest 2026-12-26: the
 * human uninstalled the adapter and setup skipped the install entirely).
 * With a live instance:
 *   stamp >= INF DriverVer          -> skip (same or newer installed)
 *   deployed .sys identical to the staged one -> stamp, skip
 *   otherwise                       -> install; stamp on success
 * The stamp (C:\WINDOWS\TS98DRV.VER, set in WinMain) is written only
 * after a completed install. Version source of truth: the INF's
 * DriverVer line ("DriverVer = MM/DD/YYYY, X.Y.Z.W"). */

static char g_infBuf[2048];      /* the INF is ~2.5 KB; DriverVer is at top */
static char szInfVer[32];

/* Exact-case "DriverVer" search: the INF is ours and ships with the
 * helper; an unparseable INF simply disables the stamp fast path and the
 * byte compare still guards. */
static int readInfVer(char *path)
{
    int h, n, i = 0;
    char *p, *c;

    h = open(path, O_RDONLY, 0);
    if (h < 0) {
        /* measured 2026-12-23: the 16-bit open() fails on long-path
         * components ("Program Files") and on paths containing spaces;
         * the installer now stages the INF under a spaceless folder --
         * this line is the tripwire if that ever regresses. */
        logline("readInfVer: open(%s) FAILED", path);
        return 0;
    }
    while (i < (int)sizeof(g_infBuf) - 1) {
        n = read(h, g_infBuf + i, (int)sizeof(g_infBuf) - 1 - i);
        if (n <= 0)
            break;
        i += n;
    }
    close(h);
    g_infBuf[i] = '\0';

    p = g_infBuf;
    while ((p = strstr(p, "DriverVer")) != NULL) {
        c = strchr(p, '=');
        if (c == NULL)
            return 0;
        c = strchr(c, ',');
        if (c == NULL)
            return 0;
        c++;
        /* the INF writes "12/23/2026, 1.0.0.1" -- a space follows the
         * comma; without skipping it the digit loop ends at i=0 and the
         * stamp gate silently disables itself (measured the Win98 guest
         * 2026-12-26: "DriverVer not parseable" on the shipping INF). */
        while (*c == ' ')
            c++;
        i = 0;
        while (*c >= '0' && *c <= '9' || *c == '.' || *c == '-')
            if (i < (int)sizeof(szInfVer) - 1)
                szInfVer[i++] = *c++;
        szInfVer[i] = '\0';
        return i > 0;
    }
    return 0;
}

static char g_stampPath[280] = "C:\\TS98DRV.VER";

static int readStamp(char *out, int max)
{
    int h, n;

    h = open(g_stampPath, O_RDONLY, 0);
    if (h < 0)
        return 0;
    n = read(h, out, max - 1);
    close(h);
    if (n <= 0)
        return 0;
    out[n] = '\0';
    return 1;
}

static void writeStamp(char *ver)
{
    int h;

    h = open(g_stampPath, O_WRONLY | O_CREAT | O_TRUNC, 0);
    if (h >= 0) {
        _write(h, ver, fstrlen_(ver));
        _close(h);
    }
}

/* Next decimal run in a dotted version string; absent parts read 0. */
static int nextNum(char **pp)
{
    char *p = *pp;
    int v = 0, got = 0;

    for (; *p; p++) {
        if (*p >= '0' && *p <= '9') {
            v = v * 10 + (*p - '0');
            got = 1;
        } else if (got)
            break;
    }
    *pp = p;
    return v;
}

/* -1 / 0 / +1 over up to four dotted parts. */
static int verCmp(char *a, char *b)
{
    int i, x, y;

    for (i = 0; i < 4; i++) {
        x = nextNum(&a);
        y = nextNum(&b);
        if (x != y)
            return x < y ? -1 : 1;
    }
    return 0;
}

/* Chunked byte compare; no length API needed, one side hitting EOF
 * first is a mismatch. */
static int filesIdentical(char *a, char *b)
{
    char ba[1024], bb[1024];
    int fa, fb, ra, rb, same = 0;

    fa = open(a, O_RDONLY, 0);
    fb = open(b, O_RDONLY, 0);
    if (fa < 0 || fb < 0)
        goto done;
    for (;;) {
        ra = read(fa, ba, (int)sizeof ba);
        rb = read(fb, bb, (int)sizeof bb);
        if (ra != rb)
            break;
        if (ra == 0) {
            same = 1;
            break;
        }
        if (memcmp(ba, bb, (unsigned)ra) != 0)
            break;
    }
done:
    if (fa >= 0)
        close(fa);
    if (fb >= 0)
        close(fb);
    return same;
}

/* ---- the install ----------------------------------------------------------
 * Sequence per the DDK's IPNEW sample. Stages that hard-fail return 0;
 * the final DIF_INSTALLDEVICE is judged by the instance count and the
 * error range, not by its bare return code. */
static int cmdInstall(char __far *szInf, char *szSrc)
{
    char szInfN[260];
    char szPath[260];
    char szGot[260];
    DEVICE_INFO __far *lpdi = NULL;
    HKEYSX hKeyTmp;                 /* 4-byte slot: the DLL stores through it */
    unsigned short atInf;
    RETERR r;
    int before, after;

    fstrcpyNear(szInfN, szInf);
    logline("install: inf=%s", szInfN);
    before = countNetDevs();
    logline("install: net instances before=%d", before);

    /* Version gate first: a same-version repeat must not add an
     * instance -- but only with a live adapter instance (see the gate
     * note: removal leaves stamp and .sys behind). */
    {
        char stamp[32];
        char stagedSys[280];
        int inst = adapterInstalled();

        logline("gate: adapter installed=%d", inst);
        if (inst != 1) {
            logline("gate: no live adapter instance -- installing");
        } else if (readInfVer(szInfN)) {
            logline("version: inf DriverVer = %s", szInfVer);
            if (readStamp(stamp, (int)sizeof stamp)
                    && verCmp(stamp, szInfVer) >= 0) {
                logline("version gate: installed %s >= %s -- skip",
                        stamp, szInfVer);
                return 1;
            }
            if (szSrc != NULL && szSrc[0] != '\0') {
                if (szSrc[fstrlen_(szSrc) - 1] == '\\')
                    sprintf(stagedSys, "%sTS98MIN.SYS", szSrc);
                else
                    sprintf(stagedSys, "%s\\TS98MIN.SYS", szSrc);
                if (filesIdentical(stagedSys, "C:\\WINDOWS\\SYSTEM\\TS98MIN.SYS")) {
                    logline("version gate: deployed .sys identical to staged "
                            "(%s) -- stamp and skip", szInfVer);
                    writeStamp(szInfVer);
                    return 1;
                }
            }
        } else {
            logline("version: DriverVer not parseable -- no stamp gate");
        }
    }

    /* Register the source location for the copy engine BEFORE the install
     * runs: the INF's [SourceDisksNames] entry for disk 1 carries no
     * embedded path by design, so an unattended installer registers it
     * here (LDID 1 = LDID_SRCPATH). */
    if (szSrc != NULL && szSrc[0] != '\0') {
        RETERR rs;
        fstrcpyNear(szPath, szSrc);
        rs = (pCtlSetLddPath != NULL) ? pCtlSetLddPath(1, szPath) : 0xFFFF;
        if (pCtlGetLddPath != NULL) {
            szGot[0] = '\0';
            (void)pCtlGetLddPath(1, szGot);   /* read back what stuck */
        }
        logline("ldd: set(1, %s) -> %u [%s]", szPath, (unsigned)rs, szGot);
    }

    r = pDiInstallClass(szInf, 0);
    logline("install: DiInstallClass -> %lu", (unsigned long)r);
    if (r != RET_OK)
        return 0;

    r = pDiCreateDeviceInfo(&lpdi, NULL, 0, 0,
            NULL, (char __far *)"Net", 0);
    logline("install: DiCreateDeviceInfo(Net) -> %lu", (unsigned long)r);
    if (r != RET_OK || lpdi == NULL)
        return 0;
    /* Layout guard: the DLL fills cbSize and echoes the class name. If
     * these do not read back, our struct offsets are wrong -- stop before
     * touching anything else. */
    if ((unsigned)lpdi->cbSize != sizeof(DEVICE_INFO)) {
        logline("install: ABORT - DEVICE_INFO size mismatch "
                "(dll %u vs helper %u)",
                (unsigned)lpdi->cbSize, (unsigned)sizeof(DEVICE_INFO));
        return 0;
    }

    lpdi->hRegKey = HKLMSX;
    fstrcpyFar(lpdi->szRegSubkey, "Enum\\Network\\Net\\Temp");

    r = pDiCreateDevRegKey(lpdi, &hKeyTmp, 0, NULL, DIREG_DEV);
    logline("install: DiCreateDevRegKey -> %lu (hkey %08lX)",
            (unsigned long)r, (unsigned long)hKeyTmp);
    if (r != RET_OK)
        return 0;

    r = pSURegSetValueEx(hKeyTmp, (char __far *)"CompatibleIDs", 0, REG_SZ_V,
            (unsigned char __far *)TS98_DEVICE_ID,
            (unsigned long)fstrlen_(TS98_DEVICE_ID) + 1);
    logline("install: SURegSetValueEx CompatibleIDs -> %u", (unsigned)r);
    if (r != 0)
        return 0;

    /* Point the compat-list build at OUR INF only (DDK sample and
     * SETUPX.H: atDriverPath is "Global ATOM containing the path to this
     * device's INF"; DI_ENUMSINGLEINF limits the scan to that INF). */
    atInf = GlobalAddAtom(szInf);
    if (atInf != 0) {
        lpdi->atDriverPath = atInf;
        lpdi->Flags |= DI_ENUMSINGLEINF;
    }

    r = pDiBuildCompatDrvList(lpdi);
    logline("install: DiBuildCompatDrvList -> %lu", (unsigned long)r);

    /* The DDK sample's cleanup position (IPNDI.CPP): close the Temp key
     * and delete it once the compat list is built, before device
     * selection -- "or else net setup thinks this device already exists." */
    logline("install: SURegCloseKey -> %u",
            (unsigned)pSURegCloseKey(hKeyTmp));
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

    /* Official copy path: no DI_NOFILECOPY -- the class installer runs
     * the INF's CopyFiles/Ndi\Install sections and resolves disk 1
     * through the LDD registered above. DI_QUIETINSTALL keeps it headless. */
    lpdi->Flags |= DI_QUIETINSTALL;
    r = pDiCallClassInstaller(DIF_INSTALLDEVICE, lpdi);
    logline("install: DiCallClassInstaller(DIF_INSTALLDEVICE, "
            "flags %08lX) -> %lu", lpdi->Flags, (unsigned long)r);
    after = countNetDevs();
    logline("install: net instances after=%d", after);

    pDiDestroyDeviceInfoList(lpdi);

    /* Verdict: a 500-range code is the DDK's ERR_DI_* failure enum; 414
     * (below the base) was measured on every completed run and is passed
     * through. A fresh install must also show the instance appear. */
    if ((unsigned)r >= DI_ERROR_BASE && (unsigned)r < DI_ERROR_BASE + 100) {
        logline("install: FAILED - ERR_DI range code %lu", (unsigned long)r);
        return 0;
    }
    if (before >= 0 && after == before) {
        logline("install: WARNING - instance count did not grow "
                "(update-in-place? fresh install failed?)");
    }
    if (szInfVer[0] != '\0')
        writeStamp(szInfVer);
    return 1;
}

/* The enumerated node's own fields -- what IPNEW's RemoveDevice feeds
 * DIF_REMOVE. Measured on the Win98 guest 2026-12-26: a hand-built DEVICE_INFO
 * (desc NULL, dnDevnode 0, Class-path subkey, +DI_QUIETINSTALL) made
 * NetDI answer DIF_REMOVE with RET_OK and remove NOTHING (instance,
 * Enum node, and NetTrans bindings all intact after the call). The
 * sample builds its target from the engine's OWN enumeration instead:
 * DiGetClassDevs, match the node, then DiCreateDeviceInfo from the
 * matched entry's description, dnDevnode, hRegKey, ENUM-branch
 * szRegSubkey, class name, and hwndParent (98 DDK SRC\NET\IPNEW,
 * IPNDI.CPP RemoveDevice + GetDeviceInfo; SETUPX.H documents
 * szRegSubkey as rooted "usually some place in the \\ENUM branch" and
 * dnDevnode as the DevNode address). Same match rule as
 * adapterInstalled: the INF's device description. */
static char g_rmDesc[LINE_LEN_];
static char __far g_rmSubkey[MAX_DEVNODE_ID_];
static char __far g_rmClass[MAX_CLASS_NAME_];
static unsigned long g_rmDevnode;
static unsigned long g_rmHKey;
static unsigned short g_rmHwnd;

/* 1 = found and copied, 0 = no matching node, -1 = list unreadable. */
static int findEnumNode(void)
{
    DEVICE_INFO __far *lp = NULL;
    DEVICE_INFO __far *cur;
    char __far szNet[8];
    char desc[LINE_LEN_];
    int found = 0;

    fstrcpyFar(szNet, "Net");
    if (pDiGetClassDevs(&lp, szNet, 0, 0) != RET_OK)
        return -1;
    for (cur = lp; cur != NULL; cur = cur->lpNextDi) {
        fstrcpyNear(desc, cur->szDescription);
        if (descicmp(desc, TS98_DEVICE_DESC) == 0) {
            fstrcpyNear(g_rmDesc, cur->szDescription);
            fstrcpyFar(g_rmSubkey, cur->szRegSubkey);
            fstrcpyFar(g_rmClass, cur->szClassName);
            g_rmDevnode = cur->dnDevnode;
            g_rmHKey = (unsigned long)cur->hRegKey;
            g_rmHwnd = cur->hwndParent;
            found = 1;
            break;
        }
    }
    pDiDestroyDeviceInfoList(lp);
    return found;
}

/* ---- the removal ----------------------------------------------------------
 * IPNEW-shaped: the DIF_REMOVE target is a DEVICE_INFO rebuilt from the
 * engine's enumeration of the live node (findEnumNode), not a
 * hand-built one. The class-key DriverDesc walk (findClassInstance) is
 * kept only as a log breadcrumb.
 *
 * "Everything the install created", in order:
 *   1. the adapter instance (class key + its Enum node): the engine
 *      removes it under DIF_REMOVE; verified by re-enumeration, never by
 *      the return code
 *   2. C:\WINDOWS\SYSTEM\TS98MIN.SYS (the INF's CopyFiles target):
 *      unlinked here; the NSIS uninstaller also tries, belt and braces
 *   3. the version-gate stamp: unlinked here, so a later install is not
 *      gated by a stamp for an adapter that no longer exists
 *   4. NetTrans instances (the engine's "TCP/IP -> ts98" bindings, made
 *      at boot): counted before and after so the log records whether
 *      DIF_REMOVE unbinds them or leaves TCP/IP slots consumed
 * Left in place: the DiInstallClass INF registration in the engine's own
 * database -- no documented 16-bit counterpart export is known, and the
 * next install overwrites it. */
static int cmdRemove(void)
{
    DEVICE_INFO __far *lpdi = NULL;
    char instName[48];
    int before, after, ntBefore, ntAfter, found, present;
    RETERR r;

    before = countNetDevs();
    ntBefore = countClassDevs("NetTrans");
    logline("remove: net instances before=%d nettrans before=%d",
            before, ntBefore);

    /* Existence is the engine's enumeration, never the DriverDesc walk:
     * phase 0 measured the walk reporting "gone" while the instance
     * lived (g98#134). The walk below only supplies the instance NAME
     * that DIF_REMOVE needs as its target. */
    present = adapterInstalled();
    logline("remove: adapterInstalled before=%d", present);
    if (present == 0) {
        /* Already absent is the desired end state, not an error. */
        logline("remove: no ts98 instance -- nothing to remove");
        return 1;
    }
    found = findClassInstance(instName, (int)sizeof(instName));
    logline("remove: class instance [%s] (found=%d)", instName, found);
    if (found <= 0) {
        /* Enumerated but unnameable: cannot target the removal. */
        logline("remove: instance lookup unavailable (enumerated=%d)",
                present);
        return 0;
    }

    {
        int ef = findEnumNode();
        char subNear[MAX_DEVNODE_ID_];

        logline("remove: enum node -> %d", ef);
        if (ef <= 0) {
            logline("remove: no enumerated node -- cannot target");
            return 0;
        }
        fstrcpyNear(subNear, g_rmSubkey);
        logline("remove: enum node devnode=%08lX hkey=%08lX subkey=[%s]",
                g_rmDevnode, g_rmHKey, subNear);
        r = pDiCreateDeviceInfo(&lpdi, g_rmDesc, (long)g_rmDevnode,
                g_rmHKey, g_rmSubkey, g_rmClass, g_rmHwnd);
    }
    logline("remove: DiCreateDeviceInfo -> %lu", (unsigned long)r);
    if (r != RET_OK || lpdi == NULL)
        return 0;
    if ((unsigned)lpdi->cbSize != sizeof(DEVICE_INFO)) {
        logline("remove: ABORT - DEVICE_INFO size mismatch "
                "(dll %u vs helper %u)",
                (unsigned)lpdi->cbSize, (unsigned)sizeof(DEVICE_INFO));
        return 0;
    }
    /* No flag surgery here: IPNEW's RemoveDevice sets none (the
     * hand-built DI_QUIETINSTALL variant measured as a silent no-op). */
    /* The params struct is what makes NetDI actually remove (see the
     * type's header note). Static and __far: &g_removeParams is then a
     * selector:offset pair the class installer can dereference. */
    {
        static REMOVEDEVICE_PARAMS __far g_removeParams;

        g_removeParams.cbSize = sizeof(REMOVEDEVICE_PARAMS);
        g_removeParams.dwFlags = DI_REMOVEDEVICE_GLOBAL;
        g_removeParams.dwConfigID = 0;
        lpdi->lpClassInstallParams = (long)&g_removeParams;
        logline("remove: params cbSize=%u dwFlags=%08lX far=%08lX",
                (unsigned)g_removeParams.cbSize,
                (unsigned long)g_removeParams.dwFlags,
                (unsigned long)lpdi->lpClassInstallParams);
    }
    r = pDiCallClassInstaller(DIF_REMOVE, lpdi);
    logline("remove: DiCallClassInstaller(DIF_REMOVE, [%s], flags %08lX) "
            "-> %lu", instName, (unsigned long)lpdi->Flags, (unsigned long)r);
    pDiDestroyDeviceInfoList(lpdi);

    /* The verdict: the engine's OWN enumeration (adapterInstalled --
     * DiGetClassDevs + description match, the version gate's mechanism),
     * NOT the DriverDesc registry walk. g98#134 phase 0, measured on
     * the Win98 guest 2026-12-26: after the (params-less) remove the walk
     * reported the instance gone while DiGetClassDevs -- and Device
     * Manager -- still listed it; the false verdict shipped a "clean"
     * uninstall with the driver stranded. 1 = still present (failure),
     * 0 = gone (success), -1 = list unreadable (failure). */
    found = adapterInstalled();
    logline("remove: adapterInstalled after call=%d", found);
    after = countNetDevs();
    ntAfter = countClassDevs("NetTrans");
    logline("remove: net instances after=%d nettrans after=%d",
            after, ntAfter);

    /* Files, not registry -- ours to unlink, and ONLY once the instance
     * is actually gone: deleting them after a failed remove (measured
     * the Win98 guest 2026-12-26) leaves a registered adapter whose driver
     * image no longer exists -- worse than the stranded original. */
    if (found != 0) {
        logline("remove: adapter still present -- keeping files");
        return 0;
    }
    if (unlink("C:\\WINDOWS\\SYSTEM\\TS98MIN.SYS") == 0)
        logline("remove: deleted C:\\WINDOWS\\SYSTEM\\TS98MIN.SYS");
    else
        logline("remove: TS98MIN.SYS delete FAILED -- in use?");
    if (unlink(g_stampPath) == 0)
        logline("remove: deleted stamp %s", g_stampPath);
    else
        logline("remove: stamp %s not deleted (may not exist)", g_stampPath);

    return found == 0;   /* cmdRemove: 1 = completed; WinMain inverts */
}

/* ---- command-line tokenizing ----------------------------------------------
 * Environment variables do NOT reach a 16-bit NE app launched from a
 * console (measured 2026-12-23); configuration travels on the command
 * line handed to WinMain. A quoted token may contain spaces. */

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

/* Far copies of the INF path: setupx reads its string parameters as
 * segment+offset, so the near token buffer must be mirrored into far
 * storage before the call. Static (not local) because a local __far array
 * would come off the 1k heap. */
static char __far g_szInf[260];

/* Default srcdir = the INF's own folder. "C:\DIR\F.inf" -> "C:\DIR";
 * a drive-root INF ("C:\F.inf") keeps "C:\" (a bare "C:" would mean the
 * copy engine's current directory on C:, not the root). */
static void deriveSrcDir(char *inf, char *src, int max)
{
    char *p = inf + fstrlen_(inf);
    int n;

    while (p > inf && p[-1] != '\\')
        p--;
    if (p == inf) {              /* no separator: no folder part */
        src[0] = '\0';
        return;
    }
    /* the last separator sits at p[-1]; the folder without it is
     * inf[0 .. p-2], length p-1. A drive root keeps its "C:\". */
    n = (int)(p - inf) - 1;
    if (n < 3)
        n = 3;
    if (n > max - 1)
        n = max - 1;
    memcpy(src, inf, n);
    src[n] = '\0';
}

/* Watcom's 16-bit parser is strict C89: every declaration must precede the
 * first statement of the block. Own WinMain so the CRT's defwin wrapper
 * (visible default window) is never pulled in. */
int PASCAL WinMain(HINSTANCE hInst, HINSTANCE hPrevInst,
        LPSTR lpszCmdLine, int nCmdShow)
{
    char szInf[260];
    char szSrc[260];
    char szLine[512];
    char __far *fp;
    char *p;
    char *inf, *src;
    int n, result;
    int srcDerived = 0;
    int removeMode;

    /* command line first: the log path depends on the INF location */

    /* lpszCmdLine is a FAR string in 16-bit Windows: copy into the near
     * buffer before tokenizing. */
    fp = lpszCmdLine;
    for (n = 0; n < (int)sizeof(szLine) - 1 && fp[n] != '\0'; n++)
        szLine[n] = fp[n];
    szLine[n] = '\0';

    p = szLine;
    inf = nextTok(p, szInf, (int)sizeof(szInf));
    if (inf == NULL) {
        logline("usage: TS98DRV <inf-path> [srcdir] | remove");
        return 1;
    }
    p = inf;
    /* "remove" replaces the INF token: one argument is the contract, and
     * removal needs no INF -- the instance key names everything. */
    removeMode = (descicmp(szInf, "remove") == 0);
    if (!removeMode) {
        src = nextTok(p, szSrc, (int)sizeof(szSrc));
        if (src == NULL) {
            deriveSrcDir(szInf, szSrc, (int)sizeof(szSrc));
            src = szSrc;
            srcDerived = 1;
        }
    }

    {
        char dir[260];
        char win[64];

        if (GetWindowsDirectory(win, (int)sizeof(win) - 1) == 0
                || win[0] == '\0')
            sprintf(win, "C:\\WINDOWS");
        /* Stamp: a spaceless system path. The install dir may contain
         * spaces (its default does), which the 16-bit open() refuses;
         * C:\WINDOWS also survives a change of install dir, so the
         * version gate keeps working across reinstalls elsewhere. */
        if (win[fstrlen_(win) - 1] == '\\')
            sprintf(g_stampPath, "%sTS98DRV.VER", win);
        else
            sprintf(g_stampPath, "%s\\TS98DRV.VER", win);

        if (removeMode) {
            /* No INF to sit beside: the log goes in the Windows dir
             * (spaceless, 16-bit-open()-reachable); NSIS relocates it
             * after the run, same as the install path. */
            if (win[fstrlen_(win) - 1] == '\\')
                sprintf(g_logPath, "%sTS98DRV.LOG", win);
            else
                sprintf(g_logPath, "%s\\TS98DRV.LOG", win);
        } else {
            /* Log goes beside the INF: the installer stages the INF (and
             * the .sys) under a spaceless folder precisely so the 16-bit
             * file API can reach them, and NSIS relocates the log to the
             * install dir after the run. A separatorless INF keeps the
             * C:\ defaults. */
            fstrcpyNear(dir, szInf);
            deriveSrcDir(dir, dir, (int)sizeof(dir));
            if (dir[0] != '\0') {
                if (dir[fstrlen_(dir) - 1] == '\\')
                    sprintf(g_logPath, "%sTS98DRV.LOG", dir);
                else
                    sprintf(g_logPath, "%s\\TS98DRV.LOG", dir);
            }
        }
        /* truncate the log each run (open succeeds only once the folder
         * exists; logline falls back to C:\ otherwise) */
        {
            int h = open(g_logPath, O_WRONLY | O_CREAT | O_TRUNC, 0);
            if (h >= 0)
                _close(h);
        }
        logline("log=%s stamp=%s", g_logPath, g_stampPath);
    }
    /* early lines are logged only once the log path is final, so the
     * per-run truncate above cannot discard them */
    logline("cmdline=[%s]", szLine);
    if (srcDerived)
        logline("srcdir derived from inf path: [%s]", szSrc);

    if (!resolveAll()) {
        logline("resolve: FAILED");
        return 1;
    }
    logline("resolve: all exports present");

    if (removeMode) {
        result = cmdRemove();
    } else {
        fstrcpyFar(g_szInf, szInf);
        result = cmdInstall(g_szInf, src);
    }

    /* cmdInstall: 1 = the sequence completed, 0 = a stage failed hard.
     * The process exit code is the inverse (0 = completed, per the
     * header contract the installer checks). The first guest run of the
     * staging flow measured the inversion: a completed install exited
     * 1 and setup.exe reported "The adapter install returned 1" for
     * it (seen on the Win98 guest 2026-12-26). */
    logline("ts98drv end, completed=%d", result);
    return result ? 0 : 1;
}
