#include <asm/prctl.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <stdarg.h>
#include <unistd.h>
#include "internal.h"

typedef struct _SYSTEM_INFO {
    union {
        DWORD dwOemId;
        struct {
            WORD wProcessorArchitecture;
            WORD wReserved;
        };
    };
    DWORD dwPageSize;
    void *lpMinimumApplicationAddress;
    void *lpMaximumApplicationAddress;
    ULONG_PTR dwActiveProcessorMask;
    DWORD dwNumberOfProcessors;
    DWORD dwProcessorType;
    DWORD dwAllocationGranularity;
    WORD wProcessorLevel;
    WORD wProcessorRevision;
} SYSTEM_INFO;

typedef struct {
    ULONG dwOSVersionInfoSize;
    ULONG dwMajorVersion;
    ULONG dwMinorVersion;
    ULONG dwBuildNumber;
    ULONG dwPlatformId;
    WCHAR szCSDVersion[128];
} OSVERSIONINFOW;

typedef struct {
    DWORD dwOSVersionInfoSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformId;
    CHAR szCSDVersion[128];
    WORD wServicePackMajor;
    WORD wServicePackMinor;
    WORD wSuiteMask;
    BYTE wProductType;
    BYTE wReserved;
} OSVERSIONINFOEXA;

__winfnc NTSTATUS RtlGetVersion(OSVERSIONINFOW *ver) {
    ver->dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
    ver->dwMajorVersion = 10;
    ver->dwMinorVersion = 0;
    ver->dwBuildNumber = 17134;
    ver->dwPlatformId = 2; //VER_PLATFORM_WIN32_NT
    return 0;
}
WINAPI(RtlGetVersion)

__winfnc ULONGLONG VerSetConditionMask(ULONGLONG cond_mask, DWORD type_mask, BYTE condition) {
    return cond_mask;
}
WINAPI(VerSetConditionMask)

__winfnc void GetSystemInfo(SYSTEM_INFO *info) {
    info->wProcessorArchitecture = 9; //PROCESSOR_ARCHITECTURE_AMD64
    info->dwPageSize = 4096;
    info->lpMinimumApplicationAddress = (void*) 0;
    info->lpMaximumApplicationAddress = (void*) UINTPTR_MAX;
    info->dwActiveProcessorMask = 0b1;
    info->dwNumberOfProcessors = 1;
    info->dwProcessorType = 8664; //PROCESSOR_AMD_X8664
    info->dwAllocationGranularity = 8;
    info->wProcessorLevel = 0;
    info->wProcessorRevision = 0;
}
WINAPI(GetSystemInfo)

__winfnc BOOL VerifyVersionInfoW(ULONGLONG condition_mask, DWORD type_mask, ULONGLONG cond_mask) {
    //TODO
    return TRUE;
}
WINAPI(VerifyVersionInfoW)

__winfnc BOOL ConvertStringSecurityDescriptorToSecurityDescriptorW(const char16_t *str, DWORD rev, void *descrpt, ULONG *descrpt_size) {
    //TODO
    if(descrpt_size) *descrpt_size = 0;
    return TRUE;
}
WINAPI(ConvertStringSecurityDescriptorToSecurityDescriptorW)
/* GetSystemFirmwareTable - used by the 110 (FS7605) driver to read SMBIOS ('RSMB').
 * Linux only exposes the raw table to root, so synthesize type 0 (BIOS) and type 1
 * (system) structures from the world-readable /sys/class/dmi/id instead. */
#define FW_PROVIDER_RSMB 0x52534D42

static size_t smbios_read_attr(const char *name, char *out, size_t cap) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/class/dmi/id/%s", name);
    out[0] = 0;
    FILE *f = fopen(path, "r");
    if(!f) return 0;
    if(!fgets(out, (int) cap, f)) out[0] = 0;
    fclose(f);
    size_t len = strlen(out);
    while(len > 0 && (out[len-1] == '\n' || out[len-1] == ' ')) out[--len] = 0;
    return len;
}

//Append a string to the string set; returns its 1-based index (0 for empty strings)
static uint8_t smbios_add_str(uint8_t *buf, size_t *off, uint8_t *next_idx, const char *s) {
    if(!s || !*s) return 0;
    size_t len = strlen(s);
    memcpy(buf + *off, s, len + 1);
    *off += len + 1;
    return (*next_idx)++;
}

static size_t smbios_synthesize(uint8_t *buf) {
    char vendor[128], version[128], date[64], release[32], ec[32];
    char sys_vendor[128], product[128], pversion[128], serial[128], sku[128], family[128];
    smbios_read_attr("bios_vendor", vendor, sizeof(vendor));
    smbios_read_attr("bios_version", version, sizeof(version));
    smbios_read_attr("bios_date", date, sizeof(date));
    smbios_read_attr("bios_release", release, sizeof(release));
    smbios_read_attr("ec_firmware_release", ec, sizeof(ec));
    smbios_read_attr("sys_vendor", sys_vendor, sizeof(sys_vendor));
    smbios_read_attr("product_name", product, sizeof(product));
    smbios_read_attr("product_version", pversion, sizeof(pversion));
    //The driver combines product name + serial number (probably as a host identity) and
    //misbehaves if either is missing. The real serial is root-only, so always use a stable
    //placeholder derived from /etc/machine-id - identical for root and non-root runs.
    {
        char mid[64] = {0};
        FILE *mf = fopen("/etc/machine-id", "r");
        if(mf) { if(!fgets(mid, sizeof(mid), mf)) mid[0] = 0; fclose(mf); }
        mid[12] = 0;
        snprintf(serial, sizeof(serial), "LNX%s", mid[0] ? mid : "000000000000");
    }
    smbios_read_attr("product_sku", sku, sizeof(sku));
    smbios_read_attr("product_family", family, sizeof(family));

    size_t off = 0;
    uint8_t idx;

    //Type 0: BIOS information (SMBIOS 2.4+ layout, 0x18 bytes)
    size_t t0 = off;
    memset(buf + t0, 0, 0x18);
    buf[t0 + 0] = 0; buf[t0 + 1] = 0x18; buf[t0 + 2] = 0x00; buf[t0 + 3] = 0x00;
    buf[t0 + 6] = 0x00; buf[t0 + 7] = 0xE8; //Starting address segment 0xE800
    buf[t0 + 9] = 0xFF; //ROM size: see extended size
    buf[t0 + 0xA] = 0x08; //Characteristics: "BIOS characteristics not supported"
    int maj = 0xFF, min = 0xFF;
    if(sscanf(release, "%d.%d", &maj, &min) != 2) maj = min = 0xFF;
    buf[t0 + 0x14] = (uint8_t) maj; buf[t0 + 0x15] = (uint8_t) min;
    if(sscanf(ec, "%d.%d", &maj, &min) != 2) maj = min = 0xFF;
    buf[t0 + 0x16] = (uint8_t) maj; buf[t0 + 0x17] = (uint8_t) min;
    off += 0x18;
    idx = 1;
    buf[t0 + 4] = smbios_add_str(buf, &off, &idx, vendor);
    buf[t0 + 5] = smbios_add_str(buf, &off, &idx, version);
    buf[t0 + 8] = smbios_add_str(buf, &off, &idx, date);
    if(idx == 1) buf[off++] = 0;
    buf[off++] = 0;

    //Type 1: System information (0x1B bytes); UUID is root-only, leave it zeroed
    size_t t1 = off;
    memset(buf + t1, 0, 0x1B);
    buf[t1 + 0] = 1; buf[t1 + 1] = 0x1B; buf[t1 + 2] = 0x01; buf[t1 + 3] = 0x00;
    buf[t1 + 0x18] = 0x06; //Wake-up type: power switch
    off += 0x1B;
    idx = 1;
    buf[t1 + 4] = smbios_add_str(buf, &off, &idx, sys_vendor);
    buf[t1 + 5] = smbios_add_str(buf, &off, &idx, product);
    buf[t1 + 6] = smbios_add_str(buf, &off, &idx, pversion);
    buf[t1 + 7] = smbios_add_str(buf, &off, &idx, serial);
    buf[t1 + 0x19] = smbios_add_str(buf, &off, &idx, sku);
    buf[t1 + 0x1A] = smbios_add_str(buf, &off, &idx, family);
    if(idx == 1) buf[off++] = 0;
    buf[off++] = 0;

    //Type 127: end of table
    buf[off++] = 127; buf[off++] = 4; buf[off++] = 0x02; buf[off++] = 0x00;
    buf[off++] = 0; buf[off++] = 0;
    return off;
}

//Cached RawSMBIOSData blob (8 byte header + table), built once
static uint8_t smbios_blob[8 + 65536];
static UINT smbios_total = 0;
static bool smbios_real = false;
static const char *smbios_src = NULL;

static void smbios_load(void) {
    if(smbios_total) return;

    size_t tbl_len = 0;
    uint8_t ver_maj = 3, ver_min = 0, ver_rev = 0;
    smbios_src = "synthesized";

    //Prefer the real firmware table (as Windows returns it): the 110 driver derives the key
    //protecting its pairing data from the SMBIOS system serial, so a fake one breaks pairing
    //data written by Windows. Root can read it directly; otherwise TUDOR_SMBIOS_DMI may name a
    //readable copy of /sys/firmware/dmi/tables/DMI (with TUDOR_SMBIOS_DMI_EP for the entry point).
    const char *dmi_path = getenv("TUDOR_SMBIOS_DMI"), *ep_path = getenv("TUDOR_SMBIOS_DMI_EP");
    if(!dmi_path || access(dmi_path, R_OK) != 0) { dmi_path = "/sys/firmware/dmi/tables/DMI"; ep_path = "/sys/firmware/dmi/tables/smbios_entry_point"; }
    FILE *df = fopen(dmi_path, "rb");
    if(df) {
        tbl_len = fread(smbios_blob + 8, 1, sizeof(smbios_blob) - 8, df);
        fclose(df);
        if(tbl_len > 0) { smbios_src = dmi_path; smbios_real = true; }
        uint8_t ep[32];
        FILE *ef = ep_path ? fopen(ep_path, "rb") : NULL;
        if(ef) {
            size_t ep_len = fread(ep, 1, sizeof(ep), ef);
            fclose(ef);
            if(ep_len >= 10 && memcmp(ep, "_SM3_", 5) == 0) { ver_maj = ep[7]; ver_min = ep[8]; ver_rev = ep[9]; }
            else if(ep_len >= 8 && memcmp(ep, "_SM_", 4) == 0) { ver_maj = ep[6]; ver_min = ep[7]; }
        }
    }
    if(tbl_len == 0) tbl_len = smbios_synthesize(smbios_blob + 8);
    smbios_blob[0] = 0; //Used20CallingMethod
    smbios_blob[1] = ver_maj; smbios_blob[2] = ver_min; //SMBIOS version
    smbios_blob[3] = ver_rev; //DmiRevision
    smbios_blob[4] = tbl_len & 0xff; smbios_blob[5] = (tbl_len >> 8) & 0xff; smbios_blob[6] = 0; smbios_blob[7] = 0;
    smbios_total = (UINT) (8 + tbl_len);
    log_debug("Loaded SMBIOS table: %u bytes [%s]", smbios_total, smbios_src);
}

//Load (and cache) the SMBIOS table now, e.g. before entering a sandbox without file access.
//Returns true if the real firmware table was loaded (and not a synthesized one).
bool tudor_load_smbios(void) {
    smbios_load();
    return smbios_real;
}

__winfnc UINT GetSystemFirmwareTable(DWORD provider, DWORD table_id, void *out_buf, DWORD buf_size) {
    if(provider != FW_PROVIDER_RSMB) {
        log_warn("GetSystemFirmwareTable: unsupported provider 0x%08x", provider);
        winerr_set_code(0x32); //ERROR_NOT_SUPPORTED
        return 0;
    }

    smbios_load();
    log_debug("GetSystemFirmwareTable('RSMB', 0x%08x, %u) -> %u bytes [%s]", table_id, buf_size, smbios_total, smbios_src);
    if(!out_buf || buf_size < smbios_total) return smbios_total;
    memcpy(out_buf, smbios_blob, smbios_total);
    return smbios_total;
}
WINAPI(GetSystemFirmwareTable)

/* CallNtPowerInformation - the 110 driver queries SystemPowerCapabilities (level 4)
 * and only looks at AoAc (modern standby); its own failure fallback is AoAc = 0. */
__winfnc LONG CallNtPowerInformation(int level, void *in_buf, ULONG in_len, void *out_buf, ULONG out_len) {
    if(level == 4 /* SystemPowerCapabilities */) {
        if(!out_buf || out_len < 0x4c) return (LONG) 0xC0000023; //STATUS_BUFFER_TOO_SMALL
        uint8_t *caps = (uint8_t*) out_buf;
        memset(caps, 0, 0x4c);
        caps[0] = 1; //PowerButtonPresent
        caps[2] = 1; //LidPresent
        caps[5] = 1; //SystemS3
        caps[6] = 1; //SystemS4
        caps[7] = 1; //SystemS5
        caps[0x14] = 0; //AoAc (modern standby) - matches the driver's own fallback
        caps[0x1e] = 1; //SystemBatteriesPresent
        log_debug("CallNtPowerInformation(SystemPowerCapabilities) -> success");
        return 0;
    }
    log_warn("CallNtPowerInformation: unsupported level %d", level);
    return (LONG) 0xC0000002; //STATUS_NOT_IMPLEMENTED
}
WINAPI(CallNtPowerInformation)

/* UuidFromStringW (rpcrt4) - parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" into a GUID */
__winfnc LONG UuidFromStringW(const char16_t *str, uint8_t *uuid) {
    if(!uuid) return 1705; //RPC_S_INVALID_STRING_UUID
    if(!str || !str[0]) { memset(uuid, 0, 16); return 0; } //NULL or empty -> nil UUID (as rpcrt4 does)
    char dbg[80]; int di = 0;
    for(; di < 79 && str[di]; di++) dbg[di] = str[di] < 0x80 ? (char) str[di] : '?';
    dbg[di] = 0;
    log_debug("UuidFromStringW('%s')", dbg);
    char s[37];
    for(int i = 0; i < 36; i++) {
        if(!str[i] || str[i] > 0x7f) return 1705;
        s[i] = (char) str[i];
    }
    s[36] = 0;
    if(str[36]) return 1705;
    unsigned int d1, d2, d3, b[8];
    char tail;
    if(s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-') return 1705;
    if(sscanf(s, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x%c", &d1, &d2, &d3,
              &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7], &tail) != 11) return 1705;
    uuid[0] = d1 & 0xff; uuid[1] = (d1 >> 8) & 0xff; uuid[2] = (d1 >> 16) & 0xff; uuid[3] = d1 >> 24;
    uuid[4] = d2 & 0xff; uuid[5] = d2 >> 8;
    uuid[6] = d3 & 0xff; uuid[7] = d3 >> 8;
    for(int i = 0; i < 8; i++) uuid[8 + i] = (uint8_t) b[i];
    log_debug("UuidFromStringW(%s) -> OK", s);
    return 0; //RPC_S_OK
}
WINAPI(UuidFromStringW)
