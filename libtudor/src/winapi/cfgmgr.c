#include <string.h>
#include "internal.h"

/* CfgMgr32 (SETUPAPI.dll / api-ms-win-devices-config) - used by the 110 driver's
 * CBiometricDevice::DoDeviceUpdate to look up PnP device nodes. There is no Windows PnP
 * tree here, so report empty device lists and missing nodes/properties, never success
 * for anything that would change device state. */
#define CR_SUCCESS 0x00
#define CR_NO_SUCH_DEVNODE 0x0D
#define CR_FAILURE 0x13
#define CR_NO_SUCH_VALUE 0x25

static void cm_log_w(const char *fnc, const char16_t *str, ULONG flags) {
    char buf[256]; int i = 0;
    for(; str && i < 255 && str[i]; i++) buf[i] = str[i] < 0x80 ? (char) str[i] : '?';
    buf[i] = 0;
    log_debug("%s('%s', flags 0x%x)", fnc, str ? buf : "(null)", flags);
}

__winfnc DWORD CM_Get_Device_ID_List_SizeW(ULONG *len, const char16_t *filter, ULONG flags) {
    cm_log_w("CM_Get_Device_ID_List_SizeW", filter, flags);
    *len = 1;
    return CR_SUCCESS;
}
WINAPI(CM_Get_Device_ID_List_SizeW)

__winfnc DWORD CM_Get_Device_ID_ListW(const char16_t *filter, char16_t *buf, ULONG len, ULONG flags) {
    cm_log_w("CM_Get_Device_ID_ListW", filter, flags);
    if(buf && len > 0) buf[0] = 0;
    if(buf && len > 1) buf[1] = 0;
    return CR_SUCCESS;
}
WINAPI(CM_Get_Device_ID_ListW)

__winfnc DWORD CM_Get_Device_Interface_List_SizeA(ULONG *len, GUID *iface, const char *dev_id, ULONG flags) {
    log_debug("CM_Get_Device_Interface_List_SizeA(%08x..., '%s', 0x%x)", iface ? iface->PartA : 0, dev_id ? dev_id : "(null)", flags);
    *len = 1;
    return CR_SUCCESS;
}
WINAPI(CM_Get_Device_Interface_List_SizeA)

__winfnc DWORD CM_Get_Device_Interface_ListA(GUID *iface, const char *dev_id, char *buf, ULONG len, ULONG flags) {
    log_debug("CM_Get_Device_Interface_ListA(%08x..., '%s', 0x%x)", iface ? iface->PartA : 0, dev_id ? dev_id : "(null)", flags);
    if(buf && len > 0) buf[0] = 0;
    if(buf && len > 1) buf[1] = 0;
    return CR_SUCCESS;
}
WINAPI(CM_Get_Device_Interface_ListA)

__winfnc DWORD CM_Locate_DevNodeW(DWORD *devinst, const char16_t *dev_id, ULONG flags) {
    cm_log_w("CM_Locate_DevNodeW", dev_id, flags);
    if(devinst) *devinst = 0;
    return CR_NO_SUCH_DEVNODE;
}
WINAPI(CM_Locate_DevNodeW)

__winfnc DWORD CM_Get_DevNode_PropertyW(DWORD devinst, const void *key, ULONG *type, BYTE *buf, ULONG *size, ULONG flags) {
    log_debug("CM_Get_DevNode_PropertyW(0x%x)", devinst);
    return CR_NO_SUCH_DEVNODE;
}
WINAPI(CM_Get_DevNode_PropertyW)

__winfnc DWORD CM_Get_Device_Interface_PropertyW(const char16_t *iface, const void *key, ULONG *type, BYTE *buf, ULONG *size, ULONG flags) {
    cm_log_w("CM_Get_Device_Interface_PropertyW", iface, flags);
    return CR_NO_SUCH_VALUE;
}
WINAPI(CM_Get_Device_Interface_PropertyW)

__winfnc DWORD CM_Setup_DevNode(DWORD devinst, ULONG flags) {
    log_warn("CM_Setup_DevNode(0x%x, 0x%x) - refusing", devinst, flags);
    return CR_FAILURE;
}
WINAPI(CM_Setup_DevNode)

__winfnc DWORD CM_Query_And_Remove_SubTreeA(DWORD devinst, void *veto_type, char *veto_name, ULONG name_len, ULONG flags) {
    log_warn("CM_Query_And_Remove_SubTreeA(0x%x, 0x%x) - refusing", devinst, flags);
    return CR_FAILURE;
}
WINAPI(CM_Query_And_Remove_SubTreeA)

/* SetupGetInfDriverStoreLocationW - DoDeviceUpdate uses the driver store folder to load
 * SynaEFIResDll.dll (firmware / SBL patches). Report the INF as not found so that no
 * firmware update is ever attempted from Linux. */
__winfnc BOOL SetupGetInfDriverStoreLocationW(const char16_t *inf, void *alt_platform, const char16_t *locale, char16_t *buf, DWORD buf_size, DWORD *req_size) {
    cm_log_w("SetupGetInfDriverStoreLocationW", inf, 0);
    log_warn("Not providing the driver store location - firmware updates are disabled");
    winerr_set_code(2); //ERROR_FILE_NOT_FOUND
    return FALSE;
}
WINAPI(SetupGetInfDriverStoreLocationW)
