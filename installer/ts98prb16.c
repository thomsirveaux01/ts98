/* ts98prb16 -- Phase 0 probe (9x): can the setupx Di* legacy API install
 * TS98_9X.inf non-interactively from a small 16-bit helper on Windows 98?
 *
 * Why 16-bit: the only 9x component that installs a NetClass NDIS adapter
 * from an INF is SETUPX.DLL, and the guest's copy is a 16-bit NE binary
 * (measured via vhdread + pefile, 2026-12-23: "Invalid NT Headers, probably
 * NE"). A 32-bit process cannot LoadLibrary it, so the install call must
 * come from 16-bit code. This is the shape of the Win98 DDK's IPNEW sample
 * (C:\98DDK\src\net\ipnew, IPNDI.CPP); declarations below are taken from
 * the DDK's own inc16 headers (SETUPX.H: DEVICE_INFO layout, DIF_/DI_
 * constants, LDD services), cross-checked against the guest's SETUPX.DLL
 * export table.
 *
 * NE apps have no console subsystem, so every result goes to a log file:
 * C:\TS98P16.LOG (truncated each run). The name stays within FAT 8.3: the
 * 16-bit INT-21h file API cannot express a longer base name and the FAT
 * driver silently truncates it (measured the Win98 guest 2026-12-23: opening
 * "TS98PRB16.LOG" from a Watcom NE app produced "TS98PRB1.LOG").
 *
 * Arguments come on the command line (WinMain's lpszCmdLine; console
 * environment variables do not reach a 16-bit NE app launched from it,
 * measured the Win98 guest 2026-12-23):
 *   TS98PRB16 check
 *   TS98PRB16 stage "C:\path\TS98_9X.inf"
 *   TS98PRB16 install "C:\path\TS98_9X.inf" tsvirtualadadapter [srcdir]
 *
 * The install sequence follows the documented NetClass flow (IPNEW's
 * IPNDI.CPP): register the source location for the copy engine (LDD),
 * register the INF, create a device node under Enum\Network\Net\Temp with
 * a CompatibleIDs value, point the compat-list build at our INF only
 * (atDriverPath + DI_ENUMSINGLEINF), build the compatible-driver list,
 * pick a driver, then DIF_INSTALLDEVICE with the quiet flag and the
 * engine's own file copy enabled. Stack is linked at 32k per KB Q310644
 * (DiCallClassInstaller faults below that on 98/ME; the DDK sample's
 * MAKEFILE uses the same 32768).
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
 * `mov dword ptr es:[bx]`. Wine's spec marks both SU* stubs, so its 'word'
 * widths there are guesses; the DLL is the authority. */
typedef unsigned long   HKEYSX;           /* setupx registry handle        */

#define RET_OK            0
#define HKLMSX            0x80000002UL    /* HKLM; the DLL writes this dword
                                           * into lpdi->hRegKey itself.     */
#define DIREG_DEV         0x00000001
#define REG_SZ_V          1

/* DIF_/DI_ values per the 98 DDK's SETUPX.H (C:\98DDK\inc\win98\inc16
 * on the dev guest). An earlier build of this probe had DI_NOFILECOPY as
 * 0x10 -- officially DI_DIDCOMPAT, a status flag -- so the copy engine
 * was never told to skip and ran against an unresolvable source disk
 * (ERR_GEN_DO_FILES = 414). Values below are transcribed from the DDK
 * header, not from memory. */
#define DIF_INSTALLDEVICE 0x00000002
#define DI_NOVCP          0x00000008
#define DI_ENUMSINGLEINF  0x00010000
#define DI_QUIETINSTALL   0x00800000
#define DI_NOFILECOPY     0x01000000
#define DI_FORCECOPY      0x02000000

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
    HKEYSX                  hRegKey;      /* 4 bytes: the DLL writes HKLM as
                                           * `mov dword ptr es:[bx+0x10a],
                                           * 0x80000002`. A 2-byte field here
                                           * made the struct 696 vs the DLL's
                                           * cbSize 698 and shifted every later
                                           * field 2 bytes low. */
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
 * Measured the Win98 guest 2026-12-23 (probe T15, OMF disassembly via wdis): every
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
 * behavior of DiInstallClass confirms it). Measured the hard way on the Win98 guest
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
        HKEYSX __far *lphk, unsigned short w3, char __far *szSect,
        unsigned short wType);
/* DiGetClassDevs: enumerate a class's installed instances (Wine spec 304:
 * ptr str word word). Used to answer "did the instance materialize?" with a
 * live before/after count instead of guessing from DiCallClassInstaller's
 * return code. */
typedef RETERR (__far PASCAL *FN_DIGETCLASSDEVS)(LPLPDEVICE_INFO lplpdi,
        char __far *szClass, unsigned short hwndPar, unsigned short wFlags);
typedef RETERR (__far PASCAL *FN_DIBUILDCOMPATLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DISELECTDEVICE)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DICALLCLASSINSTALLER)(unsigned short wFctn,
        DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDESTROYDEVINFOLIST)(DEVICE_INFO __far *lpdi);
typedef RETERR (__far PASCAL *FN_DIDELETEDEVREGKEY)(DEVICE_INFO __far *lpdi,
        unsigned short wFlags);
/* SETUPX.H declares both of these "RETERR WINAPI PASCAL" explicitly --
 * same far/PASCAL shape as the rest of the Di* family. Used by dump. */
typedef RETERR (__far PASCAL *FN_DIOPENCLASSREGKEY)(HKEYSX __far *lphk,
        char __far *szClassName);
typedef RETERR (__far PASCAL *FN_DIOPENDEVREGKEY)(DEVICE_INFO __far *lpdi,
        HKEYSX __far *lphk, unsigned short wFlags);
/* Logical Disk Descriptor services (98 DDK SETUPX.H): the copy engine
 * resolves an INF's [SourceDisksFiles] entries through logical disks;
 * an installer that knows where the source folder lives registers its
 * path with CtlSetLddPath. LDID 1 is LDID_SRCPATH ("source of
 * installation"). LOGDISKID is a 16-bit UINT in the inc16 headers. All
 * Ctl* are the same PASCAL/far shape as the Di* family; export names
 * verified present in the guest's SETUPX.DLL (ordinals 33-38, 508). */
typedef unsigned short (__far PASCAL *FN_CTLSETLDDPATH)(unsigned short ldid,
        char __far *szPath);
typedef unsigned short (__far PASCAL *FN_CTLGETLDDPATH)(unsigned short ldid,
        char __far *szBuf);
typedef unsigned short (__far PASCAL *FN_CTLADDDLD)(
        void __far *pldd);   /* LOGDISKDESC layout; only used if set-path fails */
/* Registry value writes go through setupx's OWN SU* family, not advapi:
 * measured on the Win98 guest 2026-12-23, the 98 SE guest has no 16-bit advapi.dll
 * at all (only ADVAPI32.DLL, which a 16-bit LoadLibrary cannot serve), and
 * the 98 DDK's inc16 headers document the SU* family as the 16-bit registry
 * interface -- the install writes CompatibleIDs with SURegSetValueEx and
 * closes the key with SURegCloseKey. Widths measured
 * off the real exports 2026-12-23, NOT Wine's spec (both are unimplemented
 * stubs there, so its widths are guesses): SURegSetValueEx ends in
 * `retf 0x18` (24 bytes) and reads hkey/dwReserved/dwType/cbData as dwords;
 * SURegCloseKey is `retf 4`. PASCAL like the Di* family. Return is
 * ERROR_SUCCESS semantics (0 = ok), not RETERR.
 *
 * Return is 16-BIT (AX only), measured on the Win98 guest 2026-12-23: a `long`
 * typedef read 977469440 (0x3A430000) from SURegSetValueEx while AX was 0 --
 * 0x3A430000 is in no error table (Win32 codes are < 16 bits, ERR_DI starts
 * at 500), and the sibling SURegCloseKey on the same path returned a clean
 * 0: the high word is whatever DX happened to hold. Compare AX only. */
typedef unsigned short (__far PASCAL *FN_SUREGSETVALUEEX)(HKEYSX hkey,
        char __far *szValue, unsigned long wRes, unsigned long dwType,
        unsigned char __far *pData, unsigned long cbData);
typedef unsigned short (__far PASCAL *FN_SUREGCLOSEKEY)(HKEYSX hkey);

/* ---- registry READ family (98 DDK SETUPX.H declares SURegOpenKey,
 * SURegEnumKey, SURegEnumValue, SURegQueryValueEx beside the SURegSet*
 * pair above). Same family convention as the measured Set/Close exports:
 * PASCAL, far strings, 32-bit slots, 16-bit AX return. Used read-only by
 * the dump command; the install path never touches these. */
typedef unsigned short (__far PASCAL *FN_SUREGOPENKEY)(HKEYSX hkey,
        char __far *szSubKey, HKEYSX __far *lphkResult);
typedef unsigned short (__far PASCAL *FN_SUREGENUMKEY)(HKEYSX hkey,
        unsigned long dwIdx, char __far *szBuf, unsigned long cbBuf);
typedef unsigned short (__far PASCAL *FN_SUREGENUMVALUE)(HKEYSX hkey,
        unsigned long dwIdx, char __far *szValue,
        unsigned long __far *lpcbValue, unsigned long __far *lpwReserved,
        unsigned long __far *lpdwType, unsigned char __far *lpbData,
        unsigned long __far *lpcbData);
typedef unsigned short (__far PASCAL *FN_SUREGQUERYVALUEEX)(HKEYSX hkey,
        char __far *szValueName, unsigned long __far *lpwReserved,
        unsigned long __far *lpdwType, unsigned char __far *lpbData,
        unsigned long __far *ldwBufSize);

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

/* Measured on the Win98 guest 2026-12-23:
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
static FN_DIGETCLASSDEVS        pDiGetClassDevs;
static FN_DIBUILDCOMPATLIST     pDiBuildCompatDrvList;
static FN_DISELECTDEVICE        pDiSelectDevice;
static FN_DICALLCLASSINSTALLER  pDiCallClassInstaller;
static FN_DIDESTROYDEVINFOLIST  pDiDestroyDeviceInfoList;
static FN_DIDELETEDEVREGKEY     pDiDeleteDevRegKey;
static FN_CTLSETLDDPATH         pCtlSetLddPath;
static FN_CTLGETLDDPATH         pCtlGetLddPath;
static FN_CTLADDDLD             pCtlAddLdd;
static FN_SUREGSETVALUEEX        pSURegSetValueEx;
static FN_SUREGCLOSEKEY          pSURegCloseKey;
static FN_SUREGOPENKEY           pSURegOpenKey;
static FN_SUREGENUMKEY           pSURegEnumKey;
static FN_SUREGENUMVALUE         pSURegEnumValue;
static FN_SUREGQUERYVALUEEX      pSURegQueryValueEx;
static FN_DIOPENCLASSREGKEY      pDiOpenClassRegKey;
static FN_DIOPENDEVREGKEY        pDiOpenDevRegKey;

/* Resolve one export and log where it landed. Every call site passes the
 * variable, the typedef and the export name explicitly -- no token paste.
 * The format strings are shared (%s for the name): per-site concatenated
 * literals once filled DGROUP past its 64K limit (wlink E3173). */
#define RESOLVE_LOG_NULL(name) \
        logline("resolve: %s -> NULL", name)
#define RESOLVE_LOG_OK(name) \
        logline("resolve: %s -> ok", name)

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

    pDiGetClassDevs = (FN_DIGETCLASSDEVS)
            GetProcAddress(hSetupx, "DiGetClassDevs");
    if (pDiGetClassDevs == NULL) { RESOLVE_LOG_NULL("DiGetClassDevs"); ok = 0; }
    else RESOLVE_LOG_OK("DiGetClassDevs");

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

    pCtlSetLddPath = (FN_CTLSETLDDPATH)
            GetProcAddress(hSetupx, "CtlSetLddPath");
    if (pCtlSetLddPath == NULL) RESOLVE_LOG_NULL("CtlSetLddPath");
    else RESOLVE_LOG_OK("CtlSetLddPath");

    pCtlGetLddPath = (FN_CTLGETLDDPATH)
            GetProcAddress(hSetupx, "CtlGetLddPath");
    if (pCtlGetLddPath == NULL) RESOLVE_LOG_NULL("CtlGetLddPath");
    else RESOLVE_LOG_OK("CtlGetLddPath");

    pCtlAddLdd = (FN_CTLADDDLD)
            GetProcAddress(hSetupx, "CtlAddLdd");
    if (pCtlAddLdd == NULL) RESOLVE_LOG_NULL("CtlAddLdd");
    else RESOLVE_LOG_OK("CtlAddLdd");

    pDiOpenClassRegKey = (FN_DIOPENCLASSREGKEY)
            GetProcAddress(hSetupx, "DiOpenClassRegKey");
    if (pDiOpenClassRegKey == NULL) RESOLVE_LOG_NULL("DiOpenClassRegKey");
    else RESOLVE_LOG_OK("DiOpenClassRegKey");

    pDiOpenDevRegKey = (FN_DIOPENDEVREGKEY)
            GetProcAddress(hSetupx, "DiOpenDevRegKey");
    if (pDiOpenDevRegKey == NULL) RESOLVE_LOG_NULL("DiOpenDevRegKey");
    else RESOLVE_LOG_OK("DiOpenDevRegKey");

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

/* Enumerate a class's installed instances and log one line each; returns
 * the count (or -1). Called before and after the install so the log shows
 * whether the instance materialized, whatever DiCallClassInstaller returns. */
static int logClassDevs(const char *tag, char __far *szClass)
{
    DEVICE_INFO __far *lp = NULL;
    RETERR e;
    int n = 0;

    if (pDiGetClassDevs == NULL)
        return -1;
    e = pDiGetClassDevs(&lp, szClass, 0, 0);
    if (e != RET_OK) {
        logline("enum %s: DiGetClassDevs -> %u", tag, (unsigned)e);
        return -1;
    }
    while (lp != NULL && n < 32) {
        char szD[48];
        int j = 0;
        for (; j < 47 && lp->szDescription[j] != '\0'; j++)
            szD[j] = lp->szDescription[j];
        szD[j] = '\0';
        logline("enum %s: [%d] %s", tag, n, szD);
        n++;
        lp = lp->lpNextDi;
    }
    logline("enum %s: count=%d", tag, n);
    return n;
}

/* ---- dump command: read back what the install wrote -----------------------
 * Evidence for the log: the actual Class\Net\NNNN key values and the Enum
 * instance key contents, not just "the adapter works." Read-only.
 *
 * Far statics for every buffer the DLL reads or writes through (the
 * cmdInstall szCompat lesson: near stack buffers read as garbage through
 * far-parameter calls). Calls are strictly sequential, so the buffers are
 * shared; if the linker reports DGROUP overflow, shrink the buffers. */
/* Buffer sizes are MAX WRITE SIZES, not preferences: the DLL writes up to
 * *lpcbData bytes through these, so each must be >= the g_cbData cap at
 * every call site. Shrinking g_pbData to 48 while dumpValues allowed 127
 * overflowed into the adjacent g_dwType/g_cbData globals and the readback
 * printed data bytes as type/len (measured the Win98 guest 2026-12-23). The far
 * statics live outside DGROUP -- shrinking them never fixed E3173. */
static char __far g_szPath[192];         /* key path / DriverDesc buffer */
static char __far g_szSub[40];           /* subkey/instance name in flight */
static char __far g_szVName[48];         /* value name / temp far string */
static unsigned char __far g_pbData[128];/* binary value data */
static unsigned long g_dwType;
static unsigned long g_cbName;
static unsigned long g_cbData;

/* One shared hex table: per-site copies of the literal cost DGROUP bytes
 * (E3173 territory -- stack=60k in wlink16.lnk leaves little data room). */
static const char g_rgHex[] = "0123456789ABCDEF";

/* Log every value under h under a path tag. SURegEnumValue supplies NAMES
 * only: its type/size out-params read back garbage on this DLL (measured
 * the Win98 guest 2026-12-23 -- names decode perfectly, type/len come back as
 * pointer-shaped junk), while SURegQueryValueEx is measured correct (it
 * read DriverDesc cleanly in the same run). So: EnumValue per index for the
 * name, then QueryValueEx for type+data. 259 = no more items. */
static void dumpValues(HKEYSX h, char *tag)
{
    unsigned long i;
    unsigned long needed;
    char szName[81];
    char szText[129];

    for (i = 0; i < 48; i++) {
        unsigned short r;
        g_cbName = 47;
        g_cbData = 0;
        g_dwType = 0;
        r = pSURegEnumValue(h, i, g_szVName, &g_cbName, NULL,
                &g_dwType, NULL, &g_cbData);
        if (r != 0 && r != 122 && r != 234) {
            if (i == 0)
                logline("dump: %s: value scan rc=%u (no values?)", tag, (unsigned)r);
            break;
        }
        fstrcpyNear(szName, g_szVName);
        /* type+data via the measured-good QueryValueEx */
        g_cbData = 127;
        g_cbName = 47;
        fstrcpyFar(g_szVName, szName);
        r = pSURegQueryValueEx(h, g_szVName, NULL, &g_dwType,
                g_pbData, &g_cbData);
        needed = g_cbData;
        if (r != 0) {
            logline("dump: %s: %s (query rc %u)",
                    tag, szName, (unsigned)r);
            continue;
        }
        /* The export thunk writes a 16-BIT type into the slot (measured
         * 2026-12-23: the high word is whatever the neighboring global
         * held), so compare the low word only. */
        if ((g_dwType & 0xFFFF) == 1) {     /* REG_SZ */
            unsigned int k;
            for (k = 0; k < 127 && k + 1 < g_cbData; k++)
                szText[k] = (char)g_pbData[k];
            szText[k] = '\0';
            logline("dump: %s: %s type=%lu len=%lu \"%s\"",
                    tag, szName, (unsigned)g_dwType,
                    (unsigned)needed, szText);
        } else {
            char hex[64];
            unsigned int k, pos = 0;
            unsigned int m = (g_cbData < 16) ? (unsigned int)g_cbData : 16;
            hex[0] = '\0';
            for (k = 0; k < m; k++) {
                unsigned int b = (unsigned int)g_pbData[k] & 0xFF;
                hex[pos++] = g_rgHex[b >> 4];
                hex[pos++] = g_rgHex[b & 0xF];
                hex[pos++] = ' ';
            }
            hex[pos] = '\0';
            logline("dump: %s: %s type=%lu len=%lu [%s]",
                    tag, szName, (unsigned)g_dwType,
                    (unsigned)needed, hex);
        }
    }
}

/* Hex-dump the first bytes of resolved exports so their real argument
 * widths can be read off the prologue/epilogue host-side. The control is
 * SURegSetValueEx, whose shape is already measured and known to work. */
static void specDump(const char *name, void __far *fn)
{
    char __far *p;
    unsigned int i;
    char line[64];
    unsigned int pos = 0;

    if (fn == NULL) {
        logline("spec: %s = NULL", name);
        return;
    }
    p = (char __far *)fn;
    for (i = 0; i < 64; i += 16) {
        unsigned int j;
        pos = 0;
        for (j = 0; j < 16; j++) {
            unsigned int b = (unsigned int)p[i + j] & 0xFF;
            line[pos++] = g_rgHex[b >> 4];
            line[pos++] = g_rgHex[b & 0xF];
            line[pos++] = ' ';
        }
        line[pos] = '\0';
        logline("spec: %s +%02X: %s", name, i, line);
    }
}

static int cmdSpec(void)
{
    HMODULE hSetupx;

    hSetupx = LoadLibrary("setupx.dll");
    if (hSetupx == NULL) { logline("spec: LoadLibrary failed"); return 0; }
    specDump("SURegSetValueEx", (void __far *)
            GetProcAddress(hSetupx, "SURegSetValueEx"));
    specDump("SURegOpenKey", (void __far *)
            GetProcAddress(hSetupx, "SURegOpenKey"));
    specDump("SURegEnumKey", (void __far *)
            GetProcAddress(hSetupx, "SURegEnumKey"));
    specDump("SURegEnumValue", (void __far *)
            GetProcAddress(hSetupx, "SURegEnumValue"));
    specDump("SURegQueryValueEx", (void __far *)
            GetProcAddress(hSetupx, "SURegQueryValueEx"));
    return 1;
}

static int cmdDump(void)
{
    HMODULE hSetupx;
    HKEYSX hClass = 0, hDev = 0;
    /* Separate declarators: Watcom binds __far to the FIRST declarator
     * only, so "DEVICE_INFO __far *lp, *lpMine" makes lpMine NEAR and the
     * assignment truncates the far pointer (W112, measured 2026-12-23 --
     * it read the subkey as an empty string through the truncated
     * pointer). */
    DEVICE_INFO __far *lp = NULL;
    DEVICE_INFO __far *lpMine = NULL;
    unsigned short r;
    int found = 0;

    /* The SU* read family is resolved HERE, not in resolveAll: dump is the
     * only consumer, and a missing read export must not fail check/install
     * runs. Each call site NULL-checks before use. */
    hSetupx = LoadLibrary("setupx.dll");
    if (hSetupx == NULL) { logline("dump: LoadLibrary failed"); return 0; }
    pSURegOpenKey = (FN_SUREGOPENKEY)
            GetProcAddress(hSetupx, "SURegOpenKey");
    pSURegEnumKey = (FN_SUREGENUMKEY)
            GetProcAddress(hSetupx, "SURegEnumKey");
    pSURegEnumValue = (FN_SUREGENUMVALUE)
            GetProcAddress(hSetupx, "SURegEnumValue");
    pSURegQueryValueEx = (FN_SUREGQUERYVALUEEX)
            GetProcAddress(hSetupx, "SURegQueryValueEx");
    logline("dump: SU exports open=%p enumkey=%p enumval=%p qv=%p",
            (void *)pSURegOpenKey, (void *)pSURegEnumKey,
            (void *)pSURegEnumValue, (void *)pSURegQueryValueEx);

    /* --- 1. Class-instance evidence: the enumeration lists every installed
     * Net-class device with the registry subkey the DLL associates with it.
     * This is measured-contract territory (DiGetClassDevs ran green in the
     * install path), and its output IS the Enum-instance evidence. */
    if (pDiGetClassDevs == NULL) {
        logline("dump: DiGetClassDevs unresolved");
        return 0;
    }
    /* class name is a FAR string; NULL class returns an empty list
     * (measured 2026-12-23: rc=0 with no entries, while "Net" enumerates) */
    fstrcpyFar(g_szVName, "Net");
    r = pDiGetClassDevs(&lp, g_szVName, 0, 0);
    logline("dump: DiGetClassDevs(Net) -> %u", (unsigned)r);
    if (r == RET_OK) {
        for (; lp != NULL; lp = lp->lpNextDi) {
            char szD[LINE_LEN_ + 1];
            char szK[MAX_DEVNODE_ID_ + 1];
            unsigned int k;
            for (k = 0; k < LINE_LEN_ && lp->szDescription[k] != '\0'; k++)
                szD[k] = lp->szDescription[k];
            szD[k] = '\0';
            for (k = 0; k < MAX_DEVNODE_ID_ && lp->szRegSubkey[k] != '\0'; k++)
                szK[k] = lp->szRegSubkey[k];
            szK[k] = '\0';
            logline("dump: dev [%s] subkey [%s]", szD, szK);
            {
                char szLow[LINE_LEN_ + 1];
                strcpy(szLow, szD);
                strlwr(szLow);
                if (strstr(szLow, "ts98") != NULL)
                    lpMine = lp;
            }
        }
    }

    /* --- 2. The enumeration printed the ts98 instance's Enum subkey; open
     * THAT key with SURegOpenKey (measured working: SURegOpenKey(HKLM,
     * "Enum") -> 0 on the Win98 guest 2026-12-23) and dump its values. The far
     * subkey from the struct copies into the far buffer byte by byte. */
    if (lpMine != NULL && pSURegOpenKey != NULL && pSURegEnumValue != NULL) {
        /* Direct field reads -- the same pattern section 1 prints with.
         * (A `char __far *` hop off the struct member read as an empty
         * string here: measured 2026-12-23, the open "succeeded" because
         * the path buffer was empty and SURegOpenKey(HKLM, "") opens the
         * HKLM root -- which then honestly reports no values.) */
        char szTag[MAX_DEVNODE_ID_ + 8];
        unsigned int k, m = 0;
        for (k = 0; lpMine->szRegSubkey[k] != '\0'
                && k < (unsigned)sizeof(g_szPath) - 1; k++) {
            g_szPath[k] = lpMine->szRegSubkey[k];
            if (m < MAX_DEVNODE_ID_) szTag[m++] = lpMine->szRegSubkey[k];
        }
        g_szPath[k] = '\0';
        szTag[m] = '\0';
        strcat(szTag, " (Enum)");
        r = pSURegOpenKey(HKLMSX, g_szPath, &hDev);
        logline("dump: SURegOpenKey(HKLM, [%s]) -> %u (hkey %08lX)",
                szTag, (unsigned)r, (unsigned long)hDev);
        if (r == 0 && hDev != 0) {
            logline("dump: === %s ===", szTag);
            dumpValues(hDev, szTag);
            (void)pSURegCloseKey(hDev);
            found = 1;
        }
    } else {
        logline("dump: no ts98 instance to open (mine=%p)", (void *)lpMine);
    }

    /* --- 3. The Class side, walked from the DiOpenClassRegKey handle
     * (measured working; the raw HKLM GUID path returns rc=1011 on this
     * DLL, logged in the v1/v2 runs). Enumerate NNNN children, read each
     * DriverDesc, dump the ts98 one plus its subkeys. Subkey names are
     * concatenated from short literals: the fully spelled list put DGROUP
     * 19 bytes over (E3173, measured 2026-12-23 -- stack=60k in
     * wlink16.lnk leaves little data room and the far buffers live
     * outside DGROUP, so shrinking them changed nothing). */
    if (pDiOpenClassRegKey != NULL && pSURegOpenKey != NULL &&
            pSURegEnumKey != NULL && pSURegQueryValueEx != NULL &&
            pSURegEnumValue != NULL) {
        static char *const rgL1[] = { "Ndi", "NDIS", "Bindings" };
        static char *const rgL2[] = { "Interfaces", "Install", "Params" };
        static char *const rgL3[] = { "NetworkAddress" };  /* under Params */
        char szSub2[48];
        fstrcpyFar(g_szVName, "Net");
        r = pDiOpenClassRegKey(&hClass, g_szVName);
        logline("dump: DiOpenClassRegKey(Net) -> %u (hkey %08lX)",
                (unsigned)r, (unsigned long)hClass);
        if (r == RET_OK && hClass != 0) {
            unsigned long ci;
            int s, t;
            for (ci = 0; ci < 64; ci++) {
                if (pSURegEnumKey(hClass, ci, g_szSub, 40) != 0)
                    break;
                if (pSURegOpenKey(hClass, g_szSub, &hDev) != 0 || hDev == 0)
                    continue;
                g_cbData = 191;   /* <= sizeof(g_szPath); DLL writes through it */
                fstrcpyFar(g_szVName, "DriverDesc");
                r = pSURegQueryValueEx(hDev, g_szVName, NULL, &g_dwType,
                        g_szPath, &g_cbData);
                if (r == 0) {
                    char szDesc[260];
                    char szTag[80];
                    fstrcpyNear(szDesc, g_szPath);
                    strlwr(szDesc);
                    if (strstr(szDesc, "ts98") != NULL) {
                        fstrcpyNear(szTag, g_szSub);
                        strcat(szTag, " (Class)");
                        logline("dump: === %s [%s] ===", szTag, szDesc);
                        dumpValues(hDev, szTag);
                        for (s = 0;
                                s < (int)(sizeof(rgL1) / sizeof(rgL1[0]));
                                s++) {
                            HKEYSX hTmp = 0;
                            fstrcpyFar(g_szVName, rgL1[s]);
                            if (pSURegOpenKey(hDev, g_szVName, &hTmp) != 0 ||
                                    hTmp == 0)
                                continue;
                            fstrcpyNear(szTag, rgL1[s]);
                            dumpValues(hTmp, szTag);
                            /* one level under Ndi only */
                            if (strcmp(rgL1[s], "Ndi") == 0) {
                                for (t = 0;
                                        t < (int)(sizeof(rgL2) /
                                                sizeof(rgL2[0])); t++) {
                                    HKEYSX hTmp2 = 0;
                                    fstrcpyFar(g_szVName, rgL2[t]);
                                    if (pSURegOpenKey(hTmp, g_szVName,
                                                &hTmp2) != 0 || hTmp2 == 0)
                                        continue;
                                    strcpy(szSub2, rgL1[s]);
                                    strcat(szSub2, "\\");
                                    strcat(szSub2, rgL2[t]);
                                    fstrcpyNear(szTag, szSub2);
                                    dumpValues(hTmp2, szTag);
                                    if (strcmp(rgL2[t], "Params") == 0) {
                                        HKEYSX hTmp3 = 0;
                                        fstrcpyFar(g_szVName, rgL3[0]);
                                        if (pSURegOpenKey(hTmp2, g_szVName,
                                                    &hTmp3) == 0 && hTmp3 != 0) {
                                            strcat(szTag, "\\");
                                            strcat(szTag, rgL3[0]);
                                            dumpValues(hTmp3, szTag);
                                            (void)pSURegCloseKey(hTmp3);
                                        }
                                    }
                                    (void)pSURegCloseKey(hTmp2);
                                }
                            }
                            (void)pSURegCloseKey(hTmp);
                        }
                        found = 1;
                    }
                } else {
                    logline("dump: class subkey DriverDesc rc=%u", (unsigned)r);
                }
                (void)pSURegCloseKey(hDev);
                hDev = 0;
            }
            (void)pSURegCloseKey(hClass);
            hClass = 0;
        }
    }

    logline("dump: found=%d", found);
    return found;
}

static int cmdInstall(char __far *szInf, char __far *szDeviceId,
        char *szSrc)
{
    char szInfN[260];
    char szDevN[64];
    char __far szNet[8];
    char __far szCompat[32];
    char szPath[260];
    char szGot[260];
    DEVICE_INFO __far *lpdi = NULL;
    HKEYSX hKeyTmp;                 /* 4-byte slot: the DLL stores through it */
    unsigned short atInf;
    RETERR r;

    fstrcpyNear(szInfN, szInf);
    fstrcpyNear(szDevN, szDeviceId);
    fstrcpyFar(szNet, "Net");
    fstrcpyFar(szCompat, "CompatibleIDs");
    logline("install: inf=%s deviceid=%s", szInfN, szDevN);
    logClassDevs("net-before", szNet);

    /* Register the source location for the copy engine BEFORE the install
     * runs (98 DDK SETUPX.H, LDD services): the INF's [SourceDisksNames]
     * entry for disk 1 carries no embedded path -- Have Disk asks the
     * user for it, and an unattended installer registers it here. LDID 1
     * is LDID_SRCPATH. The earlier 414 (ERR_GEN_DO_FILES) was the copy
     * engine reaching disk 1 with nowhere to find it. */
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

    lpdi->hRegKey = HKLMSX;
    fstrcpyFar(lpdi->szRegSubkey, "Enum\\Network\\Net\\Temp");

    r = pDiCreateDevRegKey(lpdi, &hKeyTmp, 0, NULL, DIREG_DEV);
    logline("install: DiCreateDevRegKey -> %lu (hkey %08lX)",
            (unsigned long)r, (unsigned long)hKeyTmp);
    if (r != RET_OK)
        return 0;

    r = pSURegSetValueEx(hKeyTmp, szCompat, 0, REG_SZ_V,
            (unsigned char __far *)szDeviceId,
            (unsigned long)fstrlen_(szDevN) + 1);
    logline("install: SURegSetValueEx CompatibleIDs -> %u", (unsigned)r);
    if (r != 0)
        return 0;

    /* Point the compat-list build at OUR INF only (98 DDK sample and
     * SETUPX.H: atDriverPath is "Global ATOM containing the path to this
     * device's INF"; DI_ENUMSINGLEINF limits DiBuildCompatDrvList's scan
     * to that INF instead of the whole system INF database). */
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
     * through the LDD registered above. DI_QUIETINSTALL keeps it
     * headless. (The old build's bogus 0x10 flag plus NOVCP left the
     * engine attempting copies with no source: 414.) */
    lpdi->Flags |= DI_QUIETINSTALL;
    r = pDiCallClassInstaller(DIF_INSTALLDEVICE, lpdi);
    logline("install: DiCallClassInstaller(DIF_INSTALLDEVICE, "
            "flags %08lX) -> %lu", lpdi->Flags, (unsigned long)r);
    /* Measured the Win98 guest 2026-12-23: the return code is NOT the outcome --
     * DiCallClassInstaller returned 414 on every completed run while
     * DiGetClassDevs showed the instance appearing (count 7 -> 8, a new
     * "ts98 Virtual Network Adapter" in the list). 414 is unidentified but
     * non-fatal; judge the install by the instance list, not this code. */
    logClassDevs("net-after", szNet);

    pDiDestroyDeviceInfoList(lpdi);
    return r == RET_OK;
}

/* ---- command-line tokenizing ----------------------------------------------
 * Measured on the Win98 guest 2026-12-23: environment variables set in the console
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
 * main (observed on the Win98 guest 2026-12-23). A real 16-bit app supplies
 * WinMain, and then the defwin wrapper is never pulled in.
 * Watcom's 16-bit parser is strict C89: every declaration must precede the
 * first statement of the block. */
/* Far copies of the arguments: setupx reads its string parameters as
 * segment+offset, so the near token buffers must be mirrored into far
 * storage before the call. Static (not local) because a local __far array
 * would come off the 1k heap. */
static char __far g_szInf[260];
static char __far g_szDev[260];
/* (The source-dir argument stays a near stack buffer in WinMain: it is
 * only ever copied into a local and handed to CtlSetLddPath, never passed
 * to setupx as a far string, and a third far static overflowed DGROUP --
 * measured: "default data segment exceeds maximum size by 259 bytes".) */

int PASCAL WinMain(HINSTANCE hInst, HINSTANCE hPrevInst,
        LPSTR lpszCmdLine, int nCmdShow)
{
    char szInf[260];
    char szDev[260];
    char szSrc[260];
    char szCmd[64];
    char szLine[512];
    char __far *fp;
    char *p;
    char *cmd, *inf, *dev, *src;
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
    if (dev != NULL) p = dev;
    src = nextTok(p, szSrc, (int)sizeof(szSrc));
    logline("cmdline=[%s] inf=[%s] dev=[%s]",
            szCmd, inf ? szInf : "", dev ? szDev : "");
    if (cmd == NULL) {
        logline("usage: TS98PRB16 check, stage <inf>, "
                "install <inf> <dev> [srcdir], dump");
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
        result = cmdInstall(g_szInf, g_szDev,
                src != NULL ? szSrc : NULL);
    } else if (_stricmp(szCmd, "dump") == 0) {
        result = cmdDump();
    } else if (_stricmp(szCmd, "spec") == 0) {
        result = cmdSpec();
    } else {
        logline("bad command or missing inf/deviceid argument");
    }

    logline("ts98prb16 end, result=%d", result);
    return result;
}
