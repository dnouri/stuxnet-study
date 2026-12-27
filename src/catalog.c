/*
 * catalog.c -- small, literal tables that make the dossier easy to browse.
 *
 * These are study data, not dispatch tables for a working worm.  Sizes are
 * those printed for the March 2010 variant in Table 8 of the dossier.
 */
#include "stuxnet.h"

const stux_export_desc stux_exports[] = {
    {  1u, "Infect connected removable drives; start the RPC server" },
    {  2u, "Hook APIs used while Step 7 project files are opened" },
    {  4u, "Initialise the removal routine (export 18)" },
    {  5u, "Verify that MrxCls.sys is installed" },
    {  6u, "Return the threat version from the configuration block" },
    {  7u, "Jump to export 6" },
    {  9u, "Run or update from an infected Step 7 project (Xutils paths)" },
    { 10u, "Run or update from Step 7 projects (GracS/Xutils, zip archives)" },
    { 14u, "Main wrapper for Step 7 project file infection" },
    { 15u, "First entry point when the main DLL is loaded" },
    { 16u, "Main installation routine" },
    { 17u, "Replace Step 7's s7otbxdx.dll with the malicious proxy" },
    { 18u, "Remove Stuxnet files and drivers from the system" },
    { 19u, "Infect removable drives immediately" },
    { 22u, "Run the network propagation routines" },
    { 24u, "Check Internet connectivity with DNS queries" },
    { 27u, "Part of the peer-to-peer RPC server" },
    { 28u, "Gather the system report for command and control" },
    { 29u, "Send the system report to a command-and-control server" },
    { 31u, "Run or update from an infected Step 7 project (GracS paths)" },
    { 32u, "Same as export 1, without waiting for the event signal" }
};

const size_t stux_export_count =
    sizeof(stux_exports) / sizeof(stux_exports[0]);

/*
 * Resource 201 is MrxCls.sys (the boot-start load-point driver) and resource
 * 242 is MrxNet.sys (the file-hiding driver).  The dossier's Table 4, the
 * Load Point section, the Rootkit section and Table 12 disagree about those
 * two labels; the Table 12 mapping is used here and the conflict is recorded
 * in docs/fidelity.md.
 */
const stux_resource_desc stux_resources[] = {
    { 201u, "mrxcls.sys",                 "Boot-start load-point driver",          26616u },
    { 202u, "filename withheld; xyz.dll is only the dossier alias", "DLL dropped into Step 7 projects", 14848u },
    { 203u, "GracS/cc_tlg7.sav (CAB)",    "WinCC project bootstrap DLL",             5237u },
    { 205u, "MRxCls registry Data value", "Encoded load-point configuration",         433u },
    { 208u, "s7otbxdx.dll",               "Malicious Step 7 / PLC proxy",           298000u },
    { 209u, "winmic.fts",                 "25-byte data file in %Windir%\\help",        25u },
    { 210u, "injection template PE",      "Populated to load the main DLL",           9728u },
    { 221u, "MS08-067 module",            "SMB / Server Service exploit module",    145920u },
    { 222u, "MS10-061 module",            "Print Spooler exploit module",           102400u },
    { 240u, "LNK template",               "Builds the four removable-drive shortcuts", 4171u },
    { 241u, "~WTR4141.tmp",               "USB loader (hides files, loads payload)",   25720u },
    { 242u, "mrxnet.sys",                 "File-hiding rootkit driver",             17400u },
    { 250u, "MS10-073 module",            "Win32k.sys privilege-escalation module",  40960u }
};

const size_t stux_resource_count =
    sizeof(stux_resources) / sizeof(stux_resources[0]);

const stux_load_target stux_load_targets[] = {
    { "services.exe",    "%Windir%\\inf\\oem7A.PNF", "Copy of the main Stuxnet DLL" },
    { "S7tgtopx.exe",    "%Windir%\\inf\\oem7A.PNF", "SIMATIC Manager; same DLL image" },
    { "CCProjectMgr.exe","%Windir%\\inf\\oem7A.PNF", "WinCC project manager; same DLL image" },
    { "explorer.exe",    "%Windir%\\inf\\oem7m.PNF", "Unknown image; not seen dropped by Stuxnet" }
};

const size_t stux_load_target_count =
    sizeof(stux_load_targets) / sizeof(stux_load_targets[0]);

const char *const stux_s7_intercepted_exports[STUX_S7_INTERCEPTED_EXPORTS] = {
    "s7blk_read",
    "s7blk_write",
    "s7blk_findfirst",
    "s7blk_findnext",
    "s7blk_delete",
    "s7db_open",
    "s7db_close",
    "s7ag_read_szl",
    "s7_event",
    "s7ag_test",
    "s7ag_link_in",
    "s7ag_bub_cycl_read_create",
    "s7ag_bub_read_var",
    "s7ag_bub_write_var",
    "s7ag_bub_read_var_seg",
    "s7ag_bub_write_var_seg"
};
