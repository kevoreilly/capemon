#ifndef __CONFIG_H
#define __CONFIG_H

/*
Cuckoo Sandbox - Automated Malware Analysis
Copyright (C) 2010-2012 Cuckoo Sandbox Developers

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
*/

#define EXCLUSION_MAX	128
#define BREAKPOINT_MAX	0x100
#define SYSBP_MAX		0x400

// Anti-analysis related items so we can be consistent across various APIs
#define SPOOFED_DISK_SIZE	0x10000000000ull // 1TB
#define RECOVERY_PARTITION_SIZE	0x1f2af000  // Taken from random Win10 install

#define SPOOFED_GPU_RAM_WMI 0xfff00000L // 4293918720; WMI uses lVal (long) so we have an "overflowed" value, 
#define SPOOFED_GPU_RAM 0x100000000l  // 4GB
#define SPOOFED_GPU_NAME L"NVIDIA GTX 1650"

#define SPOOFED_RAM 0x100000000l  // 4GB
#define SPOOFED_RAM_RESERVED 0x410000

#define SPOOFED_CPU_CORE_NUM 4

// Defines to string representation of above vars so we don't need to do useless converts
#define WIDE_SPOOFED_RAM L"4294967296"
#define WIDE_SPOOFED_RAM_IN_KB L"4194304"
#define WIDE_DISK_LOGICAL_SIZE L"1098988720128" // SPOOFED_DISK_SIZE - RECOVERY_PARTITION_SIZE

#define SPOOFED_REFRESH_RATE 60


struct _g_config {
	// name of the pipe to communicate with cuckoo
	wchar_t pipe_name[MAX_PATH];

	char logserver[MAX_PATH];

	// results directory, has to be hidden
	char results[MAX_PATH];

	// results directory, has to be hidden
	wchar_t w_results[MAX_PATH];

	// analyzer directory, has to be hidden
	char analyzer[MAX_PATH];

	// analyzer directory, has to be hidden
	wchar_t w_analyzer[MAX_PATH];

	// python directory, has to be hidden
	char pythonpath[MAX_PATH];

	// python directory, has to be hidden
	wchar_t w_pythonpath[MAX_PATH];

	// capemon DLL directory
	wchar_t dllpath[MAX_PATH];

	// file of interest
	wchar_t *file_of_interest;

	// URL of interest
	wchar_t *url_of_interest;

	// Referrer for initial URL request
	wchar_t *w_referrer;
	char *referrer;

	// folder that the profile of the current user is a junction to, e.g. C:\Users\name
	wchar_t *w_real_profile;

	// if this mutex exists then we're shutting down
	char shutdown_mutex[MAX_PATH];

	// event set by analyzer when our process is potentially going to be terminated
	// capemon itself will flush logs at this point, but the analyzer may take additional
	// actions, like process dumping
	char terminate_event_name[MAX_PATH];

	// is this the first process or not?
	int first_process;

	// analyzer supports LOADED messages tagged with a process creation identity
	int loaded_process_identity;

	// do we want to ignore "file of interest" and other forms of log reduction?
	int full_logs;

	// should we attempt anti-anti-sandbox/VM tricks ?
	int no_stealth;

	// how many milliseconds since startup
	unsigned int startup_time;

	// system volume serial number (for reproducing Milicenso)
	unsigned int serial_number;

	// system32 create time (for reproducing Milicenso)
	FILETIME sys32_ctime;

	// system volume information create time (for reproducing Milicenso)
	FILETIME sysvol_ctime;

	// do we force sleep-skipping despite threads?
	int force_sleepskip;

	// do we force flushing of each log?
	int force_flush;

	// Debugging level (1 = display exceptions, 2 = display all exceptions)
	int debug;

	// limit applied hooks (for hook testing)
	unsigned int hook_range;

	// Default hook type (may be overridden for specific functions)
	int hook_type;

	// Hook trampoline allocated in low (<2GB) memory (64-bit)
	int hook_low;

	// Attempt to restore modified hooks detected by unhook thread
	int hook_restore;

	// Disable hook content
	int disable_hook_content;

	// Disable api hooks based on excessive rate
	unsigned int api_rate_cap;
	// Disable api hooks based on excessive count
	unsigned int api_cap;

	// server ip and port
	//unsigned int host_ip;
	//unsigned short host_port;

	// Language override
	int lang;

	// User geographical location override (GEOCLASS_NATION GeoID)
	int geoid;

	// Spoofed CPU core count
	unsigned int spoofed_cpu_count;

	// protected processes
	unsigned int protected_pids;

	// ntdll write protection
	unsigned int ntdll_protect;

	// ntdll unhook protection (NtReadFile-based)
	unsigned int ntdll_unhook;

	// hook write protection
	unsigned int hook_protect;

	// ntdll remap protection
	unsigned int ntdll_remap;

	// Dumped payloads limit
	unsigned int dump_limit;

	// Dropped files limit
	unsigned int dropped_limit;

	BOOLEAN suspend_logging;

	char *excluded_apinames[EXCLUSION_MAX];
	char *included_apinames[EXCLUSION_MAX];
	wchar_t *excluded_dllnames[EXCLUSION_MAX];
	char *base_on_apiname[EXCLUSION_MAX];
 	char *dump_on_apinames[EXCLUSION_MAX];
 	wchar_t *coverage_modules[EXCLUSION_MAX];
	// modules (base names) whose requests for executable memory are never trapped, beyond the built-in JIT/runtime list
	wchar_t *exec_trap_jit[EXCLUSION_MAX];
	int dump_on_api_type;

	// exception logging (RtlDispatchException hook)
	int log_exceptions;
	// vectored exception handler hook
	int log_vexcept;

	// behavioural payload extraction options
	int unpacker;
	int injection;
	// trap first execution of memory made executable: 1 = requests from non-system callers, 2 = all requests
	int exec_trap;

	// should we dump each process on exit/analysis timeout?
	int procdump;
	int procmemdump;

	// should we attempt import reconstruction on each process dump? (slow)
	int import_reconstruction;

	// should we terminate processes after dumping on terminate_event?
	int terminate_processes;

	// should we unhook (restore hooks) instead of leaving them installed on terminate_event?
	int unhook_on_terminate;

	// dump regions containing c2
	int dump_config_region;

	// prevent monitoring child processes
	int single_process;

	// breakpoint logging to behavior log
	int log_breakpoints;

	// branch tracing
	int branch_trace;

	// for monitor testing
	int standalone;

	// interactive desktop
	int interactive;

	// for dumping of crypto API buffers
	int dump_crypto;

	// for dumping of crypto API ImportKey buffers
	int dump_keys;

	// syscall hooks
	int syscall;

	// Enable debugger
	int debugger;

	// Enable interactive debugger (CAPEsolo)
	int idbg;

	// Fake RDTSC
	int fake_rdtsc;

	// NOP RDTSCP
	int nop_rdtscp;

	// Requested user-mode CPU instruction emulation config (default: "auto")
	char cpu_emulate[128];

	// Active user-mode CPU instruction emulation bitmask (CAPE/Emulator.h EMU_FEAT_*)
	unsigned __int64 cpu_emulate_mask;

	// Adobe Reader settings
	int pdf;

	// TLS secret dump mode
	int tlsdump;

	// Registry API dump mode
	int regdump;

	// YARA scans
	int yarascan;
	int yara_timeout;

	// AMSI dumps (Win10+)
	int amsidump;

	// .NET JIT cache dumps
	unsigned int jit_dumps;

	// Minimal hook set
	int minhook;

	// Zero hook set
	int zerohook;

	// Native hook set
	int native;

	// Microsoft Office hook set
	int office;

	// Mozilla Firefox hook set
	int firefox;

	// Google Chrome hook set
	int chrome;

	// Microsoft Edge hook set
	int edge;

	// Internet Explorer hook set
	int iexplore;

	// MSI hook set
	int msi;

	// Allow scans/dumps with loader lock held
	int loaderlock_scans;

	// Specify custom trace stepping behavior
	int stepmode;

	// Enable Windows Loader snaps output
	int snaps;

	// Enable WOW64 monitor
	int wowmon;

	int break_on_thread;
	char *break_on_apiname;
	char *break_on_modname;
	char break_on_return[MAX_PATH];
	BOOLEAN break_on_return_set;
	BOOLEAN break_on_jit;
	// .NET API tracing (hook_dotnet_api.c): behaviour-log records for allowlisted BCL methods
	BOOLEAN dotnet_api_trace;
	// also trace the high-volume string helpers (Convert.FromBase64String, Encoding.GetString)
	BOOLEAN dotnet_api_strings;

	// debugger breakpoints
	PVOID bp0, bp1, bp2, bp3;
	BOOLEAN zerobp0, zerobp1, zerobp2, zerobp3;
	// break-on-return: brX
	PVOID br0, br1, br2, br3;
	// count
	unsigned int count0, count1, count2, count3;
	// Hit count
	unsigned int hc0, hc1, hc2, hc3;
	// Dump type
	int dumptype0, dumptype1, dumptype2, dumptype3;
	// breakpoint address as VA instead of RVA
	int bpva0, bpva1, bpva2, bpva3;
	// Type strings
	char typestring[MAX_PATH], typestring0[MAX_PATH], typestring1[MAX_PATH], typestring2[MAX_PATH], typestring3[MAX_PATH];
	PVOID bp[BREAKPOINT_MAX], sysbp[SYSBP_MAX];
	char *action[BREAKPOINT_MAX];
	BOOLEAN modulenames;
	BOOLEAN loopskip;
	int softbpmode;
	int sysbpmode;
	// search string
	char str[MAX_PATH];

	int trace_all;
	int step_out;
	int file_offsets;
	int no_logs;
	int disable_logging;
	int base_on_alloc;
	int base_on_caller;
	int trace_times;
	char *trace_into_api[EXCLUSION_MAX];
	int hook_watch;
	char board_vendor[128];
	char board_product[128];
	char board_serial[128];
	char disk_model[128];
	char disk_serial[128];
	char bios_vendor[128];
	char bios_serial[128];
	int sleep_skip_seconds;
	int go_hooks;
	int crypto_hooks;
	int watchdog;
	int watchdog_interval;
};

extern struct _g_config g_config;

void read_config(void);

#endif
