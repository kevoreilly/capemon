#include <stdio.h>
#include "..\ntapi.h"
#include <windows.h>
#include "CAPE.h"
#include "Debugger.h"
#include "..\config.h"
#include "..\config.h"
#include "..\hooking.h"

extern void hook_disable();
extern void hook_enable();
extern PIMAGE_NT_HEADERS GetNtHeaders(PVOID BaseAddress);
extern int operate_on_backtrace(ULONG_PTR _esp, ULONG_PTR _ebp, void *extra, int(*func)(void *, ULONG_PTR));
extern BOOL is_in_dll_range(ULONG_PTR addr);

extern PVOID ImageBase;
extern BOOLEAN g_dll_main_complete;
extern lookup_t g_dotnet_jit;
extern UNICODE_STRING *get_module_name(ULONG_PTR addr);	// misc.c
extern BOOL inside_hook(LPVOID Address);


//**************************************************************************************
// Execute trap
//
// An optional (exec-trap=1|2) means of capturing shellcode at the moment it is first
// executed, however control reaches it. When memory in this process is made executable
// through the allocation or protection hooks, the request is granted without the execute
// bit and the protection that was asked for is recorded. The first instruction fetch from
// the region then raises an access violation with an execute fault code, which arrives at
// the RtlDispatchException hook ahead of any handler belonging to the sample. There the
// region is dumped, the requested protection is restored and execution resumes.
//
// Unlike the hardware breakpoints used with unpacker=2 this is not limited to four
// regions and does not depend on knowing the entry address in advance.
//**************************************************************************************
#define EXECTRAP_REGION_LIMIT	3	// traps per allocation, e.g. for sleep masks re-protecting each cycle
#define EXECTRAP_RECENT			8
#define EXECTRAP_HASH_LIMIT		(64 * 1024 * 1024)	// ranges larger than this are not hashed

#ifndef EXCEPTION_EXECUTE_FAULT
#define EXCEPTION_EXECUTE_FAULT 8
#endif
#define EXECTRAP_PROCESS_CFG_POLICY	7	// PROCESS_MITIGATION_POLICY ProcessControlFlowGuardPolicy
#define EXECTRAP_CFG_ENABLED		1	// PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY.EnableControlFlowGuard
#define EXECTRAP_PROCESS_EXECUTE_FLAGS	0x22	// PROCESSINFOCLASS ProcessExecuteFlags

// ProcessExecuteFlags bits. The names are the kernel's and read backwards:
// MEM_EXECUTE_OPTION_DISABLE disables execution of non-executable pages (DEP on),
// MEM_EXECUTE_OPTION_ENABLE enables it (DEP off).
#ifndef MEM_EXECUTE_OPTION_DISABLE
#define MEM_EXECUTE_OPTION_DISABLE					0x1
#endif
#ifndef MEM_EXECUTE_OPTION_ENABLE
#define MEM_EXECUTE_OPTION_ENABLE					0x2
#endif
#ifndef MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION
#define MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION	0x4
#endif
#ifndef MEM_EXECUTE_OPTION_PERMANENT
#define MEM_EXECUTE_OPTION_PERMANENT				0x8
#endif

#define EXECTRAP_STATUS_ACCESS_DENIED		((NTSTATUS)0xC0000022L)
#define EXECTRAP_STATUS_INVALID_PARAMETER	((NTSTATUS)0xC000000DL)

typedef struct _EXECTRAP
{
	struct _EXECTRAP	*Next;
	PVOID				Base;
	SIZE_T				Size;
	PVOID				AllocationBase;
	ULONG				Requested;	// what the sample asked for (and believes it has)
	ULONG				Applied;	// what was actually applied
	DWORD				ArmHash;	// content hash when armed by a protection change, 0 if not taken
} EXECTRAP, *PEXECTRAP;

typedef struct _EXECTRAP_RECENT_RANGE
{
	PVOID				Base;
	SIZE_T				Size;
} EXECTRAP_RECENT_RANGE;

typedef struct _EXECTRAP_LAST_DUMP
{
	PVOID				RangeBase;
	DWORD				Hash;
} EXECTRAP_LAST_DUMP;

typedef int (WINAPI *_GetSystemDEPPolicy)(void);	// returns DEP_SYSTEM_POLICY_TYPE
typedef BOOL (WINAPI *_GetProcessMitigationPolicy)(HANDLE hProcess, int MitigationPolicy, PVOID lpBuffer, SIZE_T dwLength);
typedef NTSTATUS (WINAPI *_ExecTrapNtQueryInformationProcess)(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength);
typedef NTSTATUS (WINAPI *_ExecTrapNtSetInformationProcess)(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength);

static PEXECTRAP ExecTrapList;
static volatile LONG ExecTrapSpinLock;
static EXECTRAP_RECENT_RANGE ExecTrapRecent[EXECTRAP_RECENT];
static unsigned int ExecTrapRecentIndex;
lookup_t g_exectrap_counts;		// allocation base -> number of traps taken
lookup_t g_exectrap_dumps;		// allocation base -> EXECTRAP_LAST_DUMP

// Set once by ExecTrapInit()
static BOOL ExecTrapInitialised;
// The canary showed that executing a non-executable page faults here
static BOOL ExecTrapLive;
static PVOID ExecTrapCanaryPage;
// Control Flow Guard is fixed when the process starts, so its state is read once.
// TRUE when CFG is enforced, or when its state could not be determined.
static BOOL ExecTrapCfgBlocksTraps;
static _ExecTrapNtQueryInformationProcess pExecTrapQueryProcess;
static _ExecTrapNtSetInformationProcess pExecTrapSetProcess;
static DWORD ExecTrapQueryLookupError;

// 32-bit only. Real DEP is kept on so execute traps can fire, while the sample
// sees and changes a virtual DEP state through NtSetInformationProcess and
// GetProcessDEPPolicy. When that virtual state is "DEP off", execute faults on
// pages that are not trapped are emulated as DEP-off: execute is granted.
static BOOL ExecTrapVirtualDepActive;
static volatile ULONG ExecTrapVirtualExecuteFlags;
static volatile LONG ExecTrapEmulateDepOff;

// Modules implementing the Windows memory APIs: frames in these are skipped when
// looking for the module that requested executable memory. Set by ExecTrapInit().
typedef struct _EXECTRAP_MODULE_RANGE
{
	const char			*Name;
	ULONG_PTR			Start;
	ULONG_PTR			End;
} EXECTRAP_MODULE_RANGE;

static EXECTRAP_MODULE_RANGE ExecTrapPlumbing[] =
{
	{ "ntdll", 0, 0 },
	{ "kernelbase", 0, 0 },
	{ "kernel32", 0, 0 },
};

// JIT compilers and managed/script runtimes. They make memory executable as
// part of normal operation, so their own requests are never trapped. Code they
// generate that calls the memory APIs itself (e.g. a P/Invoke shellcode loader
// in PowerShell or C#) is not in these modules and is still trapped.
// Extend with exec-trap-jit=name1:name2 for other engines, e.g. an Electron
// application's executable, which carries V8 in its main image.
static const wchar_t *ExecTrapJitModules[] =
{
	L"clr.dll",				// .NET Framework 4.x runtime
	L"clrjit.dll",			// .NET JIT compiler
	L"mscorwks.dll",		// .NET Framework 2.0-3.5 runtime
	L"mscorjit.dll",		// .NET Framework 2.0-3.5 JIT compiler
	L"coreclr.dll",			// .NET Core / .NET 5+ runtime
	L"jscript9.dll",		// Internet Explorer 9+ JavaScript (Chakra)
	L"jscript9legacy.dll",	// Windows 11 IE mode JavaScript
	L"chakra.dll",			// legacy Edge JavaScript
	L"chrome.dll",			// Chrome (V8)
	L"chrome_child.dll",	// older Chrome renderer (V8)
	L"msedge.dll",			// Edge and WebView2 (V8)
	L"libcef.dll",			// Chromium Embedded Framework applications (V8)
	L"xul.dll",				// Firefox (SpiderMonkey), installed beside firefox.exe
	L"mozjs.dll",			// older SpiderMonkey builds
	L"jvm.dll",				// Java HotSpot
	L"node.exe",			// Node.js (V8 in the main image)
	NULL
};

lookup_t g_exectrap_jit_logged;	// module name entry -> logged once

static void ExecTrapAcquire(void)
{
	unsigned int Spins = 0;
	while (InterlockedCompareExchange(&ExecTrapSpinLock, 1, 0) != 0)
	{
		if (++Spins & 0xfff)
			YieldProcessor();
		else
			SwitchToThread();
	}
}

static void ExecTrapRelease(void)
{
	InterlockedExchange(&ExecTrapSpinLock, 0);
}

static void ExecTrapAlign(PVOID *Base, SIZE_T *Size)
{
	ULONG_PTR Start, End;

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	Start = (ULONG_PTR)*Base & ~((ULONG_PTR)SystemInfo.dwPageSize - 1);
	End = ((ULONG_PTR)*Base + *Size + SystemInfo.dwPageSize - 1) & ~((ULONG_PTR)SystemInfo.dwPageSize - 1);

	*Base = (PVOID)Start;
	*Size = (SIZE_T)(End - Start);
}

static DWORD ExecTrapHash(PVOID Base, SIZE_T Size)
{
	// FNV-1a over a range, used to tell whether content changed between dumps.
	// Returns 0 (unknown) for an empty, oversized or unreadable range.
	DWORD Hash = 2166136261u;
	PUCHAR Buffer = (PUCHAR)Base;
	SIZE_T i;

	if (!Base || !Size || Size > EXECTRAP_HASH_LIMIT)
		return 0;

	__try
	{
		for (i = 0; i < Size; i++)
		{
			Hash ^= Buffer[i];
			Hash *= 16777619u;
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}

	return Hash ? Hash : 1;
}

static BOOL ExecTrapFlagsDepOn(ULONG Flags)
{
	// As the kernel decides it for a process (MiCanGrantExecute), less the
	// system-wide AlwaysOn/AlwaysOff overrides, which the canary accounts for
	return (Flags & MEM_EXECUTE_OPTION_DISABLE) && !(Flags & MEM_EXECUTE_OPTION_ENABLE);
}

#ifndef _WIN64
typedef enum _EXECTRAP_FLAGS_READ
{
	EXECTRAP_FLAGS_READ_OK,
	EXECTRAP_FLAGS_LOOKUP_FAILED,	// NtQueryInformationProcess could not be resolved
	EXECTRAP_FLAGS_QUERY_FAILED		// NtQueryInformationProcess returned an error status
} EXECTRAP_FLAGS_READ;

static EXECTRAP_FLAGS_READ ExecTrapReadExecuteFlags(PULONG Flags, NTSTATUS *Status, PDWORD LookupError)
{
	// The real execute flags, read from the kernel. GetProcessDEPPolicy is not
	// used as it reports the sample's virtual state (see its hook).
	*Flags = 0;
	*Status = 0;
	*LookupError = 0;

	if (!pExecTrapQueryProcess)
	{
		*LookupError = ExecTrapQueryLookupError;
		return EXECTRAP_FLAGS_LOOKUP_FAILED;
	}

	*Status = pExecTrapQueryProcess(GetCurrentProcess(), EXECTRAP_PROCESS_EXECUTE_FLAGS, Flags, sizeof(*Flags), NULL);
	if (!NT_SUCCESS(*Status))
		return EXECTRAP_FLAGS_QUERY_FAILED;

	return EXECTRAP_FLAGS_READ_OK;
}

static const char *ExecTrapSystemDepPolicyName(int Policy)
{
	// DEP_SYSTEM_POLICY_TYPE values
	switch (Policy)
	{
		case 0:	return "AlwaysOff";
		case 1:	return "AlwaysOn";
		case 2:	return "OptIn";
		case 3:	return "OptOut";
	}
	return "unknown";
}

static void ExecTrapLogExecuteFlags(const char *When, ULONG Flags)
{
	DebugOutput("ExecTrap: Execute flags 0x%x %s: DEP %s, ATL thunk emulation %s, permanent %s.\n", Flags, When,
		ExecTrapFlagsDepOn(Flags) ? "on" : "off",
		(Flags & MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION) ? "disabled" : "allowed",
		(Flags & MEM_EXECUTE_OPTION_PERMANENT) ? "yes" : "no");
}

static BOOL ExecTrapSetRealExecuteFlags(ULONG Flags, NTSTATUS *Status)
{
	// Bypass our own NtSetInformationProcess hook, which virtualises the sample's requests
	if (!pExecTrapSetProcess)
		return FALSE;
	hook_disable();
	*Status = pExecTrapSetProcess(GetCurrentProcess(), EXECTRAP_PROCESS_EXECUTE_FLAGS, &Flags, sizeof(Flags));
	hook_enable();
	return NT_SUCCESS(*Status);
}

static BOOL ExecTrapInitDep(HMODULE Kernel32, PULONG Original, PBOOL EnabledByUs)
{
	// 32-bit: make sure DEP is on for this process so that execute traps can
	// fire, remembering what the sample would otherwise have had.
	// Returns TRUE if the original execute flags are known.
	_GetSystemDEPPolicy pGetSystemDEPPolicy;
	PIMAGE_NT_HEADERS NtHeaders = GetNtHeaders((PVOID)GetModuleHandle(NULL));
	ULONG Wanted, Now;
	NTSTATUS Status;
	DWORD LookupError;

	*EnabledByUs = FALSE;

	pGetSystemDEPPolicy = Kernel32 ? (_GetSystemDEPPolicy)GetProcAddress(Kernel32, "GetSystemDEPPolicy") : NULL;

	// For diagnosis: with the default client policy (OptIn) a 32-bit image built
	// without /NXCOMPAT starts with DEP off
#ifdef DEBUG_COMMENTS
	DebugOutput("ExecTrap: 32-bit process; system DEP policy %s; main image NX_COMPAT %s.\n",
		pGetSystemDEPPolicy ? ExecTrapSystemDepPolicyName(pGetSystemDEPPolicy()) : "unavailable",
		NtHeaders ? ((NtHeaders->OptionalHeader.DllCharacteristics & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) ? "set" : "not set") : "unreadable");
#endif

	switch (ExecTrapReadExecuteFlags(Original, &Status, &LookupError))
	{
		case EXECTRAP_FLAGS_READ_OK:
			break;
		case EXECTRAP_FLAGS_LOOKUP_FAILED:
			DebugOutput("ExecTrap: NtQueryInformationProcess could not be resolved (error %d): execute flags unknown, DEP left as it is.\n", LookupError);
			return FALSE;
		case EXECTRAP_FLAGS_QUERY_FAILED:
			DebugOutput("ExecTrap: NtQueryInformationProcess(ProcessExecuteFlags) failed, status 0x%x: execute flags unknown, DEP left as it is.\n", Status);
			return FALSE;
	}

	ExecTrapLogExecuteFlags("at initialisation", *Original);

	if (ExecTrapFlagsDepOn(*Original))
		return TRUE;

	if (*Original & MEM_EXECUTE_OPTION_PERMANENT)
	{
		DebugOutput("ExecTrap: DEP is permanently off for this process and cannot be enabled.\n");
		return TRUE;
	}

	if (!pExecTrapSetProcess)
	{
		DebugOutput("ExecTrap: NtSetInformationProcess could not be resolved: DEP cannot be enabled.\n");
		return TRUE;
	}

	// DEP on, not permanent, ATL thunk emulation as it was
	Wanted = MEM_EXECUTE_OPTION_DISABLE | (*Original & MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION);

	if (!ExecTrapSetRealExecuteFlags(Wanted, &Status))
	{
		DebugOutput("ExecTrap: Enabling DEP (execute flags 0x%x) failed, status 0x%x (refused under system policy AlwaysOff).\n", Wanted, Status);
		return TRUE;
	}

	*EnabledByUs = TRUE;

	if (ExecTrapReadExecuteFlags(&Now, &Status, &LookupError) == EXECTRAP_FLAGS_READ_OK)
		ExecTrapLogExecuteFlags("after enabling DEP", Now);
	else
		DebugOutput("ExecTrap: DEP enabled (execute flags 0x%x) but re-reading the flags failed, status 0x%x.\n", Wanted, Status);

	return TRUE;
}
#endif

typedef enum _EXECTRAP_CANARY
{
	EXECTRAP_CANARY_LIVE,				// execute fault at the canary page
	EXECTRAP_CANARY_NO_FAULT,			// the ret ran: NX is not enforced
	EXECTRAP_CANARY_OTHER_EXCEPTION,	// some other exception was raised
	EXECTRAP_CANARY_ALLOC_FAILED		// the canary page could not be allocated
} EXECTRAP_CANARY;

static int ExecTrapCanaryFilter(EXCEPTION_POINTERS *Info, PDWORD Code, PULONG_PTR Info0, PULONG_PTR Info1)
{
	*Code = Info->ExceptionRecord->ExceptionCode;
	*Info0 = Info->ExceptionRecord->NumberParameters > 0 ? Info->ExceptionRecord->ExceptionInformation[0] : 0;
	*Info1 = Info->ExceptionRecord->NumberParameters > 1 ? Info->ExceptionRecord->ExceptionInformation[1] : 0;
	return EXCEPTION_EXECUTE_HANDLER;
}

static EXECTRAP_CANARY ExecTrapCanary(PVOID *CanaryAddress, PDWORD Code, PULONG_PTR Info0, PULONG_PTR Info1, PDWORD Error)
{
	// Execute a ret from a read/write page. This tests everything an execute
	// trap needs at once: NX exposed to the guest, a PAE kernel on 32-bit
	// Windows, and DEP in effect for this process. On x64 a fault in a page with
	// no unwind data is unwound as a leaf function, back to this frame.
	volatile EXECTRAP_CANARY Result = EXECTRAP_CANARY_NO_FAULT;
	PUCHAR Page;

	*CanaryAddress = NULL;
	*Code = 0;
	*Info0 = 0;
	*Info1 = 0;
	*Error = 0;

	hook_disable();

	Page = (PUCHAR)VirtualAlloc(NULL, SystemInfo.dwPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!Page)
	{
		*Error = GetLastError();
		hook_enable();
		return EXECTRAP_CANARY_ALLOC_FAILED;
	}

	Page[0] = 0xC3;	// ret
	ExecTrapCanaryPage = Page;
	*CanaryAddress = Page;

	__try
	{
		((void (*)(void))Page)();
	}
	__except(ExecTrapCanaryFilter(GetExceptionInformation(), Code, Info0, Info1))
	{
		if (*Code == EXCEPTION_ACCESS_VIOLATION && *Info0 == EXCEPTION_EXECUTE_FAULT && *Info1 == (ULONG_PTR)Page)
			Result = EXECTRAP_CANARY_LIVE;
		else
			Result = EXECTRAP_CANARY_OTHER_EXCEPTION;
	}

	ExecTrapCanaryPage = NULL;
	VirtualFree(Page, 0, MEM_RELEASE);

	hook_enable();

	return Result;
}

//**************************************************************************************
void ExecTrapInit(void)
//**************************************************************************************
{
	HMODULE Kernel32 = GetModuleHandleA("kernel32"), Ntdll = GetModuleHandleA("ntdll");
	_GetProcessMitigationPolicy pGetProcessMitigationPolicy;
	DWORD CfgPolicy = 0, CanaryCode, CanaryError;
	ULONG_PTR CanaryInfo0, CanaryInfo1;
	PVOID CanaryAddress;
	EXECTRAP_CANARY Canary;
#ifndef _WIN64
	ULONG Original = 0;
	BOOL OriginalKnown, EnabledByUs = FALSE;
#endif

	unsigned int i;

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	for (i = 0; i < ARRAYSIZE(ExecTrapPlumbing); i++)
	{
		HMODULE Module = GetModuleHandleA(ExecTrapPlumbing[i].Name);
		PIMAGE_NT_HEADERS NtHeaders = Module ? GetNtHeaders((PVOID)Module) : NULL;
		if (NtHeaders)
		{
			ExecTrapPlumbing[i].Start = (ULONG_PTR)Module;
			ExecTrapPlumbing[i].End = (ULONG_PTR)Module + NtHeaders->OptionalHeader.SizeOfImage;
		}
		else
			DebugOutput("ExecTrap: %s not found (module 0x%p): its frames will not be skipped when finding the requester.\n", ExecTrapPlumbing[i].Name, Module);
	}

	pExecTrapQueryProcess = Ntdll ? (_ExecTrapNtQueryInformationProcess)GetProcAddress(Ntdll, "NtQueryInformationProcess") : NULL;
	if (!pExecTrapQueryProcess)
		ExecTrapQueryLookupError = GetLastError();
	pExecTrapSetProcess = Ntdll ? (_ExecTrapNtSetInformationProcess)GetProcAddress(Ntdll, "NtSetInformationProcess") : NULL;

	// Control Flow Guard: an indirect call checked by CFG into memory that was not
	// executable when allocated is not a valid call target. That is a fast-fail,
	// which cannot be caught, so the sample dies before the execute fault we rely on.
	pGetProcessMitigationPolicy = Kernel32 ? (_GetProcessMitigationPolicy)GetProcAddress(Kernel32, "GetProcessMitigationPolicy") : NULL;

	if (!pGetProcessMitigationPolicy)
	{
		ExecTrapCfgBlocksTraps = FALSE;
#ifdef DEBUG_COMMENTS
		DebugOutput("ExecTrap: GetProcessMitigationPolicy is not exported (error %d): Windows earlier than 8, no Control Flow Guard.\n", GetLastError());
#endif
	}
	else if (!pGetProcessMitigationPolicy(GetCurrentProcess(), EXECTRAP_PROCESS_CFG_POLICY, &CfgPolicy, sizeof(CfgPolicy)))
	{
		DWORD Error = GetLastError();
		if (Error == ERROR_INVALID_PARAMETER)
		{
			ExecTrapCfgBlocksTraps = FALSE;
#ifdef DEBUG_COMMENTS
			DebugOutput("ExecTrap: ProcessControlFlowGuardPolicy is not supported by this Windows version (error %d): no Control Flow Guard.\n", Error);
#endif
		}
		else
		{
			ExecTrapCfgBlocksTraps = TRUE;
#ifdef DEBUG_COMMENTS
			DebugOutput("ExecTrap: GetProcessMitigationPolicy(ProcessControlFlowGuardPolicy) failed, error %d: Control Flow Guard state unknown, execute traps will not be set.\n", Error);
#endif
		}
	}
	else if (CfgPolicy & EXECTRAP_CFG_ENABLED)
	{
		ExecTrapCfgBlocksTraps = TRUE;
#ifdef DEBUG_COMMENTS
		DebugOutput("ExecTrap: Control Flow Guard is enabled (policy flags 0x%x): execute traps will not be set.\n", CfgPolicy);
#endif
	}
	else
	{
		ExecTrapCfgBlocksTraps = FALSE;
#ifdef DEBUG_COMMENTS
		DebugOutput("ExecTrap: Control Flow Guard is not enabled (policy flags 0x%x).\n", CfgPolicy);
#endif
	}

#ifndef _WIN64
	OriginalKnown = ExecTrapInitDep(Kernel32, &Original, &EnabledByUs);
#endif

	Canary = ExecTrapCanary(&CanaryAddress, &CanaryCode, &CanaryInfo0, &CanaryInfo1, &CanaryError);

	switch (Canary)
	{
		case EXECTRAP_CANARY_LIVE:
			ExecTrapLive = TRUE;
			DebugOutput("ExecTrap: Canary execute fault raised as expected: execute traps are live.\n");
			break;
		case EXECTRAP_CANARY_NO_FAULT:
			DebugOutput("ExecTrap: Canary ran from a non-executable page without faulting: NX is not enforced (not exposed to the guest, a non-PAE 32-bit kernel, or DEP off). Execute traps will not be set.\n");
			break;
		case EXECTRAP_CANARY_OTHER_EXCEPTION:
			DebugOutput("ExecTrap: Canary raised exception 0x%x (information 0x%Ix, 0x%Ix) rather than an execute fault at canary page 0x%p. Execute traps will not be set.\n", CanaryCode, CanaryInfo0, CanaryInfo1, CanaryAddress);
			break;
		case EXECTRAP_CANARY_ALLOC_FAILED:
			DebugOutput("ExecTrap: Canary page could not be allocated, error %d. Execute traps will not be set.\n", CanaryError);
			break;
	}

#ifndef _WIN64
#ifdef DEBUG_COMMENTS
	if (!ExecTrapLive && EnabledByUs)
	{
		NTSTATUS Status;
		// We changed the process for nothing: put DEP back as it was
		if (ExecTrapSetRealExecuteFlags(Original, &Status))
			DebugOutput("ExecTrap: Execute flags restored to 0x%x as traps are not live.\n", Original);
		else
			DebugOutput("ExecTrap: Restoring execute flags 0x%x failed, status 0x%x: DEP stays on for this process although traps are not live.\n", Original, Status);
	}
#endif

	if (ExecTrapLive && OriginalKnown)
	{
		ExecTrapVirtualExecuteFlags = Original;
		ExecTrapEmulateDepOff = ExecTrapFlagsDepOn(Original) ? 0 : 1;
		ExecTrapVirtualDepActive = TRUE;
		if (ExecTrapEmulateDepOff)
			DebugOutput("ExecTrap: The sample would run without DEP: emulating DEP-off (execute faults outside trapped ranges are allowed and dumped).\n");
		else
			DebugOutput("ExecTrap: The sample runs with DEP on: execute faults outside trapped ranges are passed on as DEP would.\n");
	}
	else if (ExecTrapLive)
		DebugOutput("ExecTrap: Original execute flags unknown: the sample's DEP state is not virtualised.\n");
#endif

	ExecTrapInitialised = TRUE;
}

//**************************************************************************************
BOOL ExecTrapGetVirtualDep(PULONG Flags)
//**************************************************************************************
{
	// The execute flags the sample believes it has, if they are virtualised
	if (!ExecTrapVirtualDepActive)
		return FALSE;
	*Flags = ExecTrapVirtualExecuteFlags;
	return TRUE;
}

//**************************************************************************************
NTSTATUS ExecTrapSetVirtualDep(ULONG Flags, PBOOL Handled)
//**************************************************************************************
{
	// A request from the sample to change its execute flags. Applied to the
	// virtual state only, with the kernel's rules, so real DEP stays on.
	*Handled = FALSE;

	if (!ExecTrapVirtualDepActive)
		return 0;

	*Handled = TRUE;

	if (ExecTrapVirtualExecuteFlags & MEM_EXECUTE_OPTION_PERMANENT)
	{
		DebugOutput("ExecTrap: Sample request for execute flags 0x%x refused: its flags 0x%x are permanent (emulated STATUS_ACCESS_DENIED).\n", Flags, ExecTrapVirtualExecuteFlags);
		return EXECTRAP_STATUS_ACCESS_DENIED;
	}

	if ((Flags & (MEM_EXECUTE_OPTION_ENABLE | MEM_EXECUTE_OPTION_DISABLE)) != MEM_EXECUTE_OPTION_ENABLE &&
		(Flags & (MEM_EXECUTE_OPTION_ENABLE | MEM_EXECUTE_OPTION_DISABLE)) != MEM_EXECUTE_OPTION_DISABLE)
	{
		DebugOutput("ExecTrap: Sample request for execute flags 0x%x refused: exactly one of ENABLE and DISABLE must be set (emulated STATUS_INVALID_PARAMETER).\n", Flags);
		return EXECTRAP_STATUS_INVALID_PARAMETER;
	}

	ExecTrapVirtualExecuteFlags = Flags;
	InterlockedExchange(&ExecTrapEmulateDepOff, ExecTrapFlagsDepOn(Flags) ? 0 : 1);

	DebugOutput("ExecTrap: Sample set execute flags 0x%x: DEP %s for the sample (emulated); real DEP stays on.\n", Flags, ExecTrapFlagsDepOn(Flags) ? "on" : "off");

	return 0;
}

typedef enum _EXECTRAP_DEP
{
	EXECTRAP_DEP_ENABLED,
	EXECTRAP_DEP_DISABLED,			// query succeeded, DEP off
	EXECTRAP_DEP_LOOKUP_FAILED,		// NtQueryInformationProcess could not be resolved
	EXECTRAP_DEP_QUERY_FAILED		// NtQueryInformationProcess returned an error status
} EXECTRAP_DEP;

static EXECTRAP_DEP ExecTrapDepCheck(PULONG Flags, NTSTATUS *Status, PDWORD LookupError)
{
	// Real DEP state on every decision: init turned it on, but the sample can
	// still change it with a direct syscall
	*Flags = 0;
	*Status = 0;
	*LookupError = 0;
#ifdef _WIN64
	// DEP is always enforced for 64-bit processes
	return EXECTRAP_DEP_ENABLED;
#else
	switch (ExecTrapReadExecuteFlags(Flags, Status, LookupError))
	{
		case EXECTRAP_FLAGS_LOOKUP_FAILED:
			return EXECTRAP_DEP_LOOKUP_FAILED;
		case EXECTRAP_FLAGS_QUERY_FAILED:
			return EXECTRAP_DEP_QUERY_FAILED;
		case EXECTRAP_FLAGS_READ_OK:
			break;
	}

	return ExecTrapFlagsDepOn(*Flags) ? EXECTRAP_DEP_ENABLED : EXECTRAP_DEP_DISABLED;
#endif
}

//**************************************************************************************
ULONG ExecTrapStripProtect(ULONG Protect)
//**************************************************************************************
{
	// Returns the non-executable equivalent of an executable protection with no
	// modifiers, otherwise zero. Callers needing to know why it is zero use
	// ExecTrapWanted(), which reports each case.
	switch (Protect)
	{
		case PAGE_EXECUTE:
		case PAGE_EXECUTE_READ:
			return PAGE_READONLY;
		case PAGE_EXECUTE_READWRITE:
			return PAGE_READWRITE;
		case PAGE_EXECUTE_WRITECOPY:
			return PAGE_WRITECOPY;
	}

	return 0;
}

static BOOL ExecTrapInPlumbing(ULONG_PTR Address)
{
	unsigned int i;
	for (i = 0; i < ARRAYSIZE(ExecTrapPlumbing); i++)
		if (Address >= ExecTrapPlumbing[i].Start && Address < ExecTrapPlumbing[i].End)
			return TRUE;
	return FALSE;
}

static int ExecTrapRequesterCallback(void *Extra, ULONG_PTR Address)
{
	// First return address outside the monitor and the memory API modules
	if (!Address || inside_hook((PVOID)Address) || InsideMonitor(NULL, (PVOID)Address) || ExecTrapInPlumbing(Address))
		return 0;
	*(ULONG_PTR *)Extra = Address;
	return 1;
}

static BOOL ExecTrapIsJitModule(UNICODE_STRING *ModuleName)
{
	unsigned int i;
	size_t Length;

	if (!ModuleName || !ModuleName->Buffer || !ModuleName->Length)
		return FALSE;

	Length = ModuleName->Length / sizeof(WCHAR);

	for (i = 0; ExecTrapJitModules[i]; i++)
		if (wcslen(ExecTrapJitModules[i]) == Length && !_wcsnicmp(ModuleName->Buffer, ExecTrapJitModules[i], Length))
			return TRUE;

	for (i = 0; i < ARRAYSIZE(g_config.exec_trap_jit) && g_config.exec_trap_jit[i]; i++)
		if (wcslen(g_config.exec_trap_jit[i]) == Length && !_wcsnicmp(ModuleName->Buffer, g_config.exec_trap_jit[i], Length))
			return TRUE;

	return FALSE;
}

//**************************************************************************************
BOOL ExecTrapWanted(PVOID Address, ULONG Protect, ULONG_PTR StackPointer, ULONG_PTR FramePointer)
//**************************************************************************************
{
	// Decide whether a request to make memory executable should be trapped.
	// Address is the requested address, which may be NULL for a new allocation.
	// StackPointer and FramePointer are the hook's, for finding the requester:
	// the first caller outside the monitor and the memory API modules.
	// Every reason for not trapping is logged with the values that led to it,
	// except requests from JIT/runtime modules (logged once per module) and,
	// with exec-trap=1, from other loaded modules (DEBUG_COMMENTS only).
	MEMORY_BASIC_INFORMATION MemInfo;
	ULONG_PTR Requester = 0;
	UNICODE_STRING *RequesterModule;
	unsigned int *Count;
	DWORD LookupError, QueryError;
	ULONG ExecuteFlags;
	NTSTATUS Status;
	ULONG Modifiers = Protect & ~0xFFUL;

	if (!g_config.exec_trap)
		return FALSE;

	if (!(Protect & EXECUTABLE_FLAGS))
		return FALSE;

	if (!g_dll_main_complete)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): monitor initialisation not complete.\n", Address, Protect);
		return FALSE;
	}

	if (!ExecTrapInitialised)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): ExecTrapInit has not run.\n", Address, Protect);
		return FALSE;
	}

	if (!ExecTrapLive)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): execute traps are not live in this process (see the canary result at initialisation).\n", Address, Protect);
		return FALSE;
	}

	// Who asked: the first caller outside the monitor and the memory API modules
	if (StackPointer)
		operate_on_backtrace(StackPointer, FramePointer, &Requester, ExecTrapRequesterCallback);

	if (!Requester)
	{
		if (g_config.exec_trap < 2)
		{
			DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): requester not found on the stack (exec-trap=1 needs it).\n", Address, Protect);
			return FALSE;
		}
		RequesterModule = NULL;
	}
	else
		RequesterModule = get_module_name(Requester);

	// JIT compilers and runtimes, in either mode
	if (ExecTrapIsJitModule(RequesterModule))
	{
		if (!lookup_get(&g_exectrap_jit_logged, (ULONG_PTR)RequesterModule, NULL))
		{
			lookup_add(&g_exectrap_jit_logged, (ULONG_PTR)RequesterModule, 1);
			DebugOutput("ExecTrap: Not trapping requests from JIT/runtime module %wZ (first at 0x%p, requester 0x%p); further requests from it are not logged.\n", RequesterModule, Address, (PVOID)Requester);
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): requested by JIT/runtime module %wZ at 0x%p.\n", Address, Protect, RequesterModule, (PVOID)Requester);
#endif
		return FALSE;
	}

	// exec-trap=1 traps requests made from unbacked memory, the main image or
	// DLLs beside it; exec-trap=2 also those made by other loaded modules
	if (g_config.exec_trap < 2 && Requester && is_in_dll_range(Requester))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): requested by loaded module %wZ at 0x%p (exec-trap=1).\n", Address, Protect, RequesterModule, (PVOID)Requester);
#endif
		return FALSE;
	}

	if (Modifiers)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): carries modifier flags 0x%x (PAGE_GUARD, PAGE_TARGETS_* etc.), left unchanged.\n", Address, Protect, Modifiers);
		return FALSE;
	}

	if (!ExecTrapStripProtect(Protect))
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): no non-executable equivalent for this protection.\n", Address, Protect);
		return FALSE;
	}

	switch (ExecTrapDepCheck(&ExecuteFlags, &Status, &LookupError))
	{
		case EXECTRAP_DEP_ENABLED:
			break;
		case EXECTRAP_DEP_DISABLED:
			DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): real DEP is now off (execute flags 0x%x), changed outside the hooks since initialisation.\n", Address, Protect, ExecuteFlags);
			return FALSE;
		case EXECTRAP_DEP_LOOKUP_FAILED:
			DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): NtQueryInformationProcess unavailable (lookup error %d), DEP state unknown.\n", Address, Protect, LookupError);
			return FALSE;
		case EXECTRAP_DEP_QUERY_FAILED:
			DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): NtQueryInformationProcess(ProcessExecuteFlags) failed, status 0x%x, DEP state unknown.\n", Address, Protect, Status);
			return FALSE;
	}

	if (ExecTrapCfgBlocksTraps)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): Control Flow Guard enabled or its state unknown (see initialisation output).\n", Address, Protect);
		return FALSE;
	}

	// A new allocation at an address of the system's choosing
	if (!Address)
		return TRUE;

	if (is_in_dll_range((ULONG_PTR)Address))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): address is in a known module range.\n", Address, Protect);
#endif
		return FALSE;
	}

	if (!VirtualQuery(Address, &MemInfo, sizeof(MemInfo)))
	{
		QueryError = GetLastError();
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): VirtualQuery failed, error %d.\n", Address, Protect, QueryError);
		return FALSE;
	}

	// A new allocation at a requested address
	if (MemInfo.State == MEM_FREE)
		return TRUE;

	if (MemInfo.Type == MEM_IMAGE)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): image-backed memory (allocation 0x%p).\n", Address, Protect, MemInfo.AllocationBase);
		return FALSE;
	}

	if (MemInfo.AllocationBase == ImageBase || MemInfo.AllocationBase == (PVOID)GetModuleHandle(NULL))
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): main image (allocation 0x%p).\n", Address, Protect, MemInfo.AllocationBase);
		return FALSE;
	}

	if (lookup_get(&g_dotnet_jit, (ULONG_PTR)MemInfo.AllocationBase, 0))
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): .NET JIT cache region (allocation 0x%p).\n", Address, Protect, MemInfo.AllocationBase);
		return FALSE;
	}

	Count = (unsigned int *)lookup_get(&g_exectrap_counts, (ULONG_PTR)MemInfo.AllocationBase, NULL);
	if (Count && *Count >= EXECTRAP_REGION_LIMIT)
	{
		DebugOutput("ExecTrap: Not trapping 0x%p (protection 0x%x): allocation 0x%p has already been trapped %d times (limit %d).\n", Address, Protect, MemInfo.AllocationBase, *Count, EXECTRAP_REGION_LIMIT);
		return FALSE;
	}

	return TRUE;
}

static void ExecTrapGiveBack(PVOID Base, SIZE_T Size, ULONG Requested, const char *Reason)
{
	// A range was given a non-executable protection but cannot be (or is no
	// longer) tracked, so no fault in it would be handled: give the sample the
	// protection it asked for
	DWORD OldProtect;

	hook_disable();
	if (VirtualProtect(Base, Size, Requested, &OldProtect))
		DebugOutput("ExecTrap: %s: restored protection 0x%x to 0x%p-0x%p untrapped.\n", Reason, Requested, Base, (PUCHAR)Base + Size);
	else
		DebugOutput("ExecTrap: %s: FAILED to restore protection 0x%x to 0x%p-0x%p (error %d), execution there will fault.\n", Reason, Requested, Base, (PUCHAR)Base + Size, GetLastError());
	hook_enable();
}

static PEXECTRAP ExecTrapRemoveRangeLocked(PVOID Base, SIZE_T Size, PEXECTRAP *Spare, PEXECTRAP LostTail)
{
	// Remove [Base, Base+Size) from the armed ranges, trimming or splitting
	// entries which are only partly covered. Called with the lock held.
	// Returns a chain of unlinked entries for the caller to free. If a split
	// is needed and no spare entry is available, the tail that could not be
	// kept is returned in LostTail (Size non-zero) for the caller to give back.
	ULONG_PTR Start = (ULONG_PTR)Base, End = (ULONG_PTR)Base + Size;
	PEXECTRAP *Link = &ExecTrapList, Entry, Removed = NULL;

	memset(LostTail, 0, sizeof(*LostTail));

	while ((Entry = *Link) != NULL)
	{
		ULONG_PTR EntryStart = (ULONG_PTR)Entry->Base, EntryEnd = (ULONG_PTR)Entry->Base + Entry->Size;

		if (End <= EntryStart || Start >= EntryEnd)
		{
			Link = &Entry->Next;
			continue;
		}

		if (Start <= EntryStart && End >= EntryEnd)
		{
			// entirely covered
			*Link = Entry->Next;
			Entry->Next = Removed;
			Removed = Entry;
			continue;
		}

		// The content hash taken when armed no longer describes a trimmed range
		Entry->ArmHash = 0;

		if (Start <= EntryStart)
		{
			// head covered
			Entry->Base = (PVOID)End;
			Entry->Size = (SIZE_T)(EntryEnd - End);
		}
		else if (End >= EntryEnd)
		{
			// tail covered
			Entry->Size = (SIZE_T)(Start - EntryStart);
		}
		else
		{
			// middle covered: keep the head in this entry and the tail in the spare
			Entry->Size = (SIZE_T)(Start - EntryStart);
			if (Spare && *Spare)
			{
				PEXECTRAP Tail = *Spare;
				*Spare = NULL;
				*Tail = *Entry;
				Tail->Base = (PVOID)End;
				Tail->Size = (SIZE_T)(EntryEnd - End);
				Tail->Next = Entry->Next;
				Entry->Next = Tail;
				Link = &Tail->Next;
				continue;
			}
			*LostTail = *Entry;
			LostTail->Next = NULL;
			LostTail->Base = (PVOID)End;
			LostTail->Size = (SIZE_T)(EntryEnd - End);
		}

		Link = &Entry->Next;
	}

	return Removed;
}

static void ExecTrapFreeChain(PEXECTRAP Entry)
{
	while (Entry)
	{
		PEXECTRAP Next = Entry->Next;
		free(Entry);
		Entry = Next;
	}
}

//**************************************************************************************
void ExecTrapDisarmRange(PVOID Base, SIZE_T Size)
//**************************************************************************************
{
	// Forget any traps in a range whose protection has been superseded or which
	// has been decommitted. The protection of the pages in the range is not touched.
	PEXECTRAP Spare, Removed;
	EXECTRAP LostTail;

	if (!ExecTrapList || !Base || !Size)
		return;

	ExecTrapAlign(&Base, &Size);

	Spare = (PEXECTRAP)calloc(1, sizeof(EXECTRAP));

	ExecTrapAcquire();
	Removed = ExecTrapRemoveRangeLocked(Base, Size, &Spare, &LostTail);
	ExecTrapRelease();

	ExecTrapFreeChain(Removed);
	if (Spare)
		free(Spare);

	if (LostTail.Size)
		ExecTrapGiveBack(LostTail.Base, LostTail.Size, LostTail.Requested, "Out of memory splitting an armed range on disarm");
}

//**************************************************************************************
void ExecTrapDisarmAllocation(PVOID AllocationBase)
//**************************************************************************************
{
	// Forget all traps and trap history for an allocation which has been released
	PEXECTRAP *Link, Entry, Removed = NULL;

	if (!AllocationBase)
		return;

	if (lookup_get(&g_exectrap_counts, (ULONG_PTR)AllocationBase, NULL))
		lookup_del(&g_exectrap_counts, (ULONG_PTR)AllocationBase);

	if (lookup_get(&g_exectrap_dumps, (ULONG_PTR)AllocationBase, NULL))
		lookup_del(&g_exectrap_dumps, (ULONG_PTR)AllocationBase);

	if (!ExecTrapList)
		return;

	ExecTrapAcquire();
	Link = &ExecTrapList;
	while ((Entry = *Link) != NULL)
	{
		if (Entry->AllocationBase == AllocationBase)
		{
			*Link = Entry->Next;
			Entry->Next = Removed;
			Removed = Entry;
		}
		else
			Link = &Entry->Next;
	}
	ExecTrapRelease();

	ExecTrapFreeChain(Removed);
}

//**************************************************************************************
void ExecTrapArm(PVOID Base, SIZE_T Size, ULONG Requested, ULONG Applied, BOOL HashContent)
//**************************************************************************************
{
	// Record that [Base, Base+Size) has been given protection 'Applied' in place
	// of the executable protection 'Requested'. Every path that fails to record
	// the trap gives the sample the protection it asked for. HashContent is set
	// for protection changes, where the content is already in place (and is
	// dumped by the unpacker at that point); new allocations are empty.
	MEMORY_BASIC_INFORMATION MemInfo;
	PEXECTRAP Entry, Spare, Removed;
	EXECTRAP LostTail;

	if (!Base || !Size)
	{
		DebugOutput("ExecTrap: Arm called with empty range (base 0x%p, size 0x%Ix), nothing applied to restore.\n", Base, Size);
		return;
	}

	ExecTrapAlign(&Base, &Size);

	if (!VirtualQuery(Base, &MemInfo, sizeof(MemInfo)))
	{
		char Reason[64];
		_snprintf(Reason, sizeof(Reason), "VirtualQuery failed when arming (error %d)", GetLastError());
		ExecTrapGiveBack(Base, Size, Requested, Reason);
		return;
	}

	Entry = (PEXECTRAP)calloc(1, sizeof(EXECTRAP));
	if (!Entry)
	{
		ExecTrapGiveBack(Base, Size, Requested, "Out of memory recording trap");
		return;
	}

	Spare = (PEXECTRAP)calloc(1, sizeof(EXECTRAP));

	Entry->Base = Base;
	Entry->Size = Size;
	Entry->AllocationBase = MemInfo.AllocationBase;
	Entry->Requested = Requested;
	Entry->Applied = Applied;
	Entry->ArmHash = HashContent ? ExecTrapHash(Base, Size) : 0;

	ExecTrapAcquire();
	Removed = ExecTrapRemoveRangeLocked(Base, Size, &Spare, &LostTail);
	Entry->Next = ExecTrapList;
	ExecTrapList = Entry;
	ExecTrapRelease();

	ExecTrapFreeChain(Removed);
	if (Spare)
		free(Spare);

	if (LostTail.Size)
		ExecTrapGiveBack(LostTail.Base, LostTail.Size, LostTail.Requested, "Out of memory splitting an armed range on re-arm");

	DebugOutput("ExecTrap: Armed 0x%p-0x%p (allocation 0x%p), requested protection 0x%x, applied 0x%x.\n", Base, (PUCHAR)Base + Size, MemInfo.AllocationBase, Requested, Applied);
}

typedef enum _EXECTRAP_ENTRY_STATE
{
	EXECTRAP_ENTRY_VALID,
	EXECTRAP_ENTRY_QUERY_FAILED,
	EXECTRAP_ENTRY_NOT_COMMITTED,
	EXECTRAP_ENTRY_ALLOCATION_CHANGED,
	EXECTRAP_ENTRY_PROTECTION_CHANGED
} EXECTRAP_ENTRY_STATE;

static EXECTRAP_ENTRY_STATE ExecTrapEntryState(PEXECTRAP Entry, PMEMORY_BASIC_INFORMATION MemInfo, PDWORD Error)
{
	// Guard against memory freed, unmapped or re-protected by a route which
	// bypassed the hooks: the pages must still be as we left them
	*Error = 0;
	memset(MemInfo, 0, sizeof(*MemInfo));

	if (!VirtualQuery(Entry->Base, MemInfo, sizeof(*MemInfo)))
	{
		*Error = GetLastError();
		return EXECTRAP_ENTRY_QUERY_FAILED;
	}

	if (MemInfo->State != MEM_COMMIT)
		return EXECTRAP_ENTRY_NOT_COMMITTED;

	if (MemInfo->AllocationBase != Entry->AllocationBase)
		return EXECTRAP_ENTRY_ALLOCATION_CHANGED;

	// A copy-on-write page becomes read/write once written to
	if (MemInfo->Protect != Entry->Applied && !(Entry->Applied == PAGE_WRITECOPY && MemInfo->Protect == PAGE_READWRITE))
		return EXECTRAP_ENTRY_PROTECTION_CHANGED;

	return EXECTRAP_ENTRY_VALID;
}

static void ExecTrapLogEntryState(const char *Context, PEXECTRAP Entry, EXECTRAP_ENTRY_STATE State, PMEMORY_BASIC_INFORMATION MemInfo, DWORD Error)
{
	switch (State)
	{
		case EXECTRAP_ENTRY_VALID:
			break;
		case EXECTRAP_ENTRY_QUERY_FAILED:
			DebugOutput("ExecTrap: %s: armed range 0x%p-0x%p could not be queried, error %d.\n", Context, Entry->Base, (PUCHAR)Entry->Base + Entry->Size, Error);
			break;
		case EXECTRAP_ENTRY_NOT_COMMITTED:
			DebugOutput("ExecTrap: %s: armed range 0x%p-0x%p is no longer committed (state 0x%x).\n", Context, Entry->Base, (PUCHAR)Entry->Base + Entry->Size, MemInfo->State);
			break;
		case EXECTRAP_ENTRY_ALLOCATION_CHANGED:
			DebugOutput("ExecTrap: %s: armed range 0x%p-0x%p now belongs to allocation 0x%p, was 0x%p.\n", Context, Entry->Base, (PUCHAR)Entry->Base + Entry->Size, MemInfo->AllocationBase, Entry->AllocationBase);
			break;
		case EXECTRAP_ENTRY_PROTECTION_CHANGED:
			DebugOutput("ExecTrap: %s: armed range 0x%p-0x%p has protection 0x%x, applied 0x%x (changed outside the hooks).\n", Context, Entry->Base, (PUCHAR)Entry->Base + Entry->Size, MemInfo->Protect, Entry->Applied);
			break;
	}
}

//**************************************************************************************
BOOL ExecTrapQuery(PVOID Address, PULONG Protect)
//**************************************************************************************
{
	// If Address lies in an armed range, return the protection the sample
	// believes it has, for reporting as the 'old' protection in protect calls
	PEXECTRAP Entry;
	EXECTRAP Copy;
	MEMORY_BASIC_INFORMATION MemInfo;
	EXECTRAP_ENTRY_STATE State;
	DWORD Error;
	BOOL Found = FALSE;

	if (!ExecTrapList || !Address)
		return FALSE;

	ExecTrapAcquire();
	for (Entry = ExecTrapList; Entry; Entry = Entry->Next)
	{
		if ((ULONG_PTR)Address >= (ULONG_PTR)Entry->Base && (ULONG_PTR)Address < (ULONG_PTR)Entry->Base + Entry->Size)
		{
			Copy = *Entry;
			Found = TRUE;
			break;
		}
	}
	ExecTrapRelease();

	if (!Found)
		return FALSE;

	State = ExecTrapEntryState(&Copy, &MemInfo, &Error);
	if (State != EXECTRAP_ENTRY_VALID)
	{
		ExecTrapLogEntryState("Dropping stale trap on protection change", &Copy, State, &MemInfo, Error);
		ExecTrapDisarmRange(Copy.Base, Copy.Size);
		return FALSE;
	}

	*Protect = Copy.Requested;
	return TRUE;
}

static void ExecTrapDump(PVOID Address, ULONG Protect, PVOID RangeBase, SIZE_T RangeSize, DWORD ArmHash)
{
	// Dump the region containing Address on its first execution. RangeBase and
	// RangeSize are the trapped (or emulated) range, used to tell whether its
	// content has changed since it was last dumped.
	PTRACKEDREGION TrackedRegion;
	SIZE_T AccessibleSize;
	EXECTRAP_LAST_DUMP *LastDump;
	DWORD Hash;

	TrackedRegion = GetTrackedRegion(Address);

	if (!TrackedRegion)
	{
		TrackedRegion = AddTrackedRegion(Address, Protect);
		if (!TrackedRegion)
		{
			DebugOutput("ExecTrap: Not dumping at 0x%p: AddTrackedRegion failed (see any preceding AddTrackedRegion output).\n", Address);
			return;
		}
	}

	if (TrackedRegion->AllocationBase == ImageBase || TrackedRegion->AllocationBase == (PVOID)GetModuleHandle(NULL))
	{
		DebugOutput("ExecTrap: Not dumping at 0x%p: region 0x%p is the main image.\n", Address, TrackedRegion->AllocationBase);
		return;
	}

	if (lookup_get(&g_dotnet_jit, (ULONG_PTR)TrackedRegion->AllocationBase, 0))
	{
		DebugOutput("ExecTrap: Not dumping at 0x%p: region 0x%p is a .NET JIT cache region.\n", Address, TrackedRegion->AllocationBase);
		return;
	}

	AccessibleSize = GetAccessibleSize(TrackedRegion->AllocationBase);
	if (!AccessibleSize)
	{
		DebugOutput("ExecTrap: Not dumping at 0x%p: region 0x%p is not accessible from its base.\n", Address, TrackedRegion->AllocationBase);
		return;
	}

	if (!ScanForNonZero(TrackedRegion->AllocationBase, AccessibleSize))
	{
		DebugOutput("ExecTrap: Not dumping at 0x%p: region 0x%p (0x%Ix accessible bytes) is all zero.\n", Address, TrackedRegion->AllocationBase, AccessibleSize);
		return;
	}

	Hash = ExecTrapHash(RangeBase, RangeSize);

	if (Hash)
	{
		LastDump = (EXECTRAP_LAST_DUMP *)lookup_get(&g_exectrap_dumps, (ULONG_PTR)TrackedRegion->AllocationBase, NULL);
		if (LastDump && LastDump->RangeBase == RangeBase && LastDump->Hash == Hash)
		{
			DebugOutput("ExecTrap: Not dumping at 0x%p: content of 0x%p-0x%p unchanged since its last trap dump.\n", Address, RangeBase, (PUCHAR)RangeBase + RangeSize);
			return;
		}

		if (ArmHash && Hash == ArmHash && TrackedRegion->PagesDumped)
		{
			DebugOutput("ExecTrap: Not dumping at 0x%p: content of 0x%p-0x%p unchanged since it was made executable, when region 0x%p was dumped.\n", Address, RangeBase, (PUCHAR)RangeBase + RangeSize, TrackedRegion->AllocationBase);
			return;
		}
	}
	else
		DebugOutput("ExecTrap: Content of 0x%p-0x%p could not be hashed (empty, over 0x%x bytes, or unreadable): dumping without a duplicate check.\n", RangeBase, (PUCHAR)RangeBase + RangeSize, EXECTRAP_HASH_LIMIT);

	// First execution is the authoritative moment to capture the region, so
	// dump it even if it was dumped earlier (e.g. when it was made executable,
	// before being decoded). The number of traps per allocation is limited.
	TrackedRegion->PagesDumped = FALSE;
	TrackedRegion->CanDump = TRUE;

	ProcessTrackedRegion(TrackedRegion);

	if (TrackedRegion->PagesDumped)
	{
		DebugOutput("ExecTrap: Dumped region at 0x%p on first execution at 0x%p.\n", TrackedRegion->AllocationBase, Address);

		if (Hash)
		{
			LastDump = (EXECTRAP_LAST_DUMP *)lookup_get(&g_exectrap_dumps, (ULONG_PTR)TrackedRegion->AllocationBase, NULL);
			if (!LastDump)
				LastDump = (EXECTRAP_LAST_DUMP *)lookup_add(&g_exectrap_dumps, (ULONG_PTR)TrackedRegion->AllocationBase, sizeof(EXECTRAP_LAST_DUMP));
			if (LastDump)
			{
				LastDump->RangeBase = RangeBase;
				LastDump->Hash = Hash;
			}
			else
				DebugOutput("ExecTrap: Out of memory recording the dump of region 0x%p, a repeat with the same content will be dumped again.\n", TrackedRegion->AllocationBase);
		}
	}
	else
		DebugOutput("ExecTrap: Region at 0x%p not dumped on first execution at 0x%p: ProcessTrackedRegion declined or failed (its output above gives the reason; none means a system-path mapped image judged unmodified).\n", TrackedRegion->AllocationBase, Address);
}

static unsigned int ExecTrapCountTrap(PVOID AllocationBase)
{
	unsigned int *Count = (unsigned int *)lookup_get(&g_exectrap_counts, (ULONG_PTR)AllocationBase, NULL);
	if (!Count)
		Count = (unsigned int *)lookup_add(&g_exectrap_counts, (ULONG_PTR)AllocationBase, sizeof(unsigned int));
	if (!Count)
	{
		DebugOutput("ExecTrap: Out of memory counting traps for allocation 0x%p, the per-allocation limit will not apply to it.\n", AllocationBase);
		return 0;
	}
	return ++(*Count);
}

static BOOL ExecTrapEmulateNoDep(PVOID Address, ULONG_PTR FaultPage)
{
	// The sample would run without DEP and executed a page that is not trapped:
	// do what the processor would have done without DEP and let it execute.
	// Returns TRUE if the faulting instruction can be retried.
	MEMORY_BASIC_INFORMATION MemInfo;
	ULONG Base, Modifiers, Executable;
	DWORD OldProtect;
	unsigned int Count;

	if (!VirtualQuery((PVOID)FaultPage, &MemInfo, sizeof(MemInfo)))
	{
		DebugOutput("ExecTrap: DEP-off emulation: execute fault at 0x%p, VirtualQuery failed, error %d, passing exception on.\n", Address, GetLastError());
		return FALSE;
	}

	if (MemInfo.State != MEM_COMMIT)
	{
		DebugOutput("ExecTrap: DEP-off emulation: execute fault at 0x%p in memory that is not committed (state 0x%x), a fault without DEP too, passing exception on.\n", Address, MemInfo.State);
		return FALSE;
	}

	// Made executable by another thread meanwhile
	if (MemInfo.Protect & EXECUTABLE_FLAGS)
		return TRUE;

	Base = MemInfo.Protect & 0xFF;
	Modifiers = MemInfo.Protect & ~0xFFUL;

	switch (Base)
	{
		case PAGE_READONLY:
			Executable = PAGE_EXECUTE_READ;
			break;
		case PAGE_READWRITE:
			Executable = PAGE_EXECUTE_READWRITE;
			break;
		case PAGE_WRITECOPY:
			Executable = PAGE_EXECUTE_WRITECOPY;
			break;
		default:
			DebugOutput("ExecTrap: DEP-off emulation: execute fault at 0x%p in a page with protection 0x%x, which has no read access and faults without DEP too, passing exception on.\n", Address, MemInfo.Protect);
			return FALSE;
	}

	Executable |= Modifiers;

	if (!VirtualProtect((PVOID)FaultPage, SystemInfo.dwPageSize, Executable, &OldProtect))
	{
		DebugOutput("ExecTrap: DEP-off emulation: granting protection 0x%x to page 0x%p failed, error %d, passing exception at 0x%p on.\n", Executable, (PVOID)FaultPage, GetLastError(), Address);
		return FALSE;
	}

	DebugOutput("ExecTrap: DEP-off emulation: execution at 0x%p in %s memory (allocation 0x%p, protection 0x%x), page granted protection 0x%x.\n", Address,
		MemInfo.Type == MEM_IMAGE ? "image" : MemInfo.Type == MEM_MAPPED ? "mapped" : "private", MemInfo.AllocationBase, MemInfo.Protect, Executable);

	if (MemInfo.Type == MEM_IMAGE)
	{
		// e.g. a packer running code from a section without execute permission;
		// images are left to the unpacker's own image handling
		DebugOutput("ExecTrap: DEP-off emulation: not dumping image memory at 0x%p.\n", Address);
		return TRUE;
	}

	Count = ExecTrapCountTrap(MemInfo.AllocationBase);
	if (Count > EXECTRAP_REGION_LIMIT)
	{
		DebugOutput("ExecTrap: DEP-off emulation: not dumping at 0x%p, allocation 0x%p has reached the limit of %d trap dumps.\n", Address, MemInfo.AllocationBase, EXECTRAP_REGION_LIMIT);
		return TRUE;
	}

	ExecTrapDump(Address, Executable, (PVOID)FaultPage, SystemInfo.dwPageSize, 0);

	return TRUE;
}

//**************************************************************************************
BOOL ExecTrapExceptionHandler(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context)
//**************************************************************************************
{
	// Called from the RtlDispatchException hook. Returns TRUE if the exception
	// was an execute fault this handler dealt with, in which case the faulting
	// instruction can simply be retried: either in an armed range, now made
	// executable again, or (emulating DEP-off) in a page now made executable.
	PVOID Address;
	ULONG_PTR FaultPage;
	PEXECTRAP *Link, Entry, Hit = NULL;
	MEMORY_BASIC_INFORMATION MemInfo;
	EXECTRAP_ENTRY_STATE State = EXECTRAP_ENTRY_VALID;
	DWORD OldProtect, StateError = 0, RangeError = 0, PageError = 0, RecentError = 0;
	BOOL Restored = FALSE, RangeRestored = FALSE, InRecent = FALSE, RecentQueried = FALSE;
	unsigned int i, PagesFailed = 0;

	if (!g_config.exec_trap)
		return FALSE;

	if (!ExceptionRecord || ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || ExceptionRecord->NumberParameters < 2)
		return FALSE;

	if (ExceptionRecord->ExceptionInformation[0] != EXCEPTION_EXECUTE_FAULT)
		return FALSE;

	Address = (PVOID)ExceptionRecord->ExceptionInformation[1];

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	FaultPage = (ULONG_PTR)Address & ~((ULONG_PTR)SystemInfo.dwPageSize - 1);

	// The initialisation canary must reach its own handler
	if (ExecTrapCanaryPage && FaultPage == (ULONG_PTR)ExecTrapCanaryPage)
		return FALSE;

	hook_disable();

	ExecTrapAcquire();

	for (Link = &ExecTrapList; (Entry = *Link) != NULL; Link = &Entry->Next)
	{
		if ((ULONG_PTR)Address >= (ULONG_PTR)Entry->Base && (ULONG_PTR)Address < (ULONG_PTR)Entry->Base + Entry->Size)
		{
			*Link = Entry->Next;
			Hit = Entry;
			break;
		}
	}

	if (Hit)
	{
		State = ExecTrapEntryState(Hit, &MemInfo, &StateError);

		// If the range could not be queried we cannot tell whether it is ours,
		// but restoring the protection asked for is still the safe course
		if (State == EXECTRAP_ENTRY_VALID || State == EXECTRAP_ENTRY_QUERY_FAILED)
		{
			// Restore what was asked for while the lock is held, so that another
			// thread faulting on the same range finds it executable once it gets in
			RangeRestored = VirtualProtect(Hit->Base, Hit->Size, Hit->Requested, &OldProtect);
			Restored = RangeRestored;

			if (!RangeRestored)
			{
				// The range is no longer uniform: do what we can page by page
				ULONG_PTR Page;
				RangeError = GetLastError();
				for (Page = (ULONG_PTR)Hit->Base; Page < (ULONG_PTR)Hit->Base + Hit->Size; Page += SystemInfo.dwPageSize)
				{
					if (VirtualProtect((PVOID)Page, SystemInfo.dwPageSize, Hit->Requested, &OldProtect))
					{
						if (Page == FaultPage)
							Restored = TRUE;
					}
					else
					{
						PagesFailed++;
						if (Page == FaultPage)
							PageError = GetLastError();
					}
				}
			}

			ExecTrapRecent[ExecTrapRecentIndex % EXECTRAP_RECENT].Base = Hit->Base;
			ExecTrapRecent[ExecTrapRecentIndex % EXECTRAP_RECENT].Size = Hit->Size;
			ExecTrapRecentIndex++;
		}
	}
	else
	{
		// Not armed: but was it released a moment ago by another thread?
		for (i = 0; i < EXECTRAP_RECENT; i++)
		{
			if (ExecTrapRecent[i].Base && (ULONG_PTR)Address >= (ULONG_PTR)ExecTrapRecent[i].Base && (ULONG_PTR)Address < (ULONG_PTR)ExecTrapRecent[i].Base + ExecTrapRecent[i].Size)
			{
				InRecent = TRUE;
				RecentQueried = VirtualQuery(Address, &MemInfo, sizeof(MemInfo)) != 0;
				if (!RecentQueried)
					RecentError = GetLastError();
				else if (MemInfo.State == MEM_COMMIT && (MemInfo.Protect & EXECUTABLE_FLAGS))
					Restored = TRUE;
				break;
			}
		}
	}

	ExecTrapRelease();

	if (!Hit)
	{
		// Logged outside the lock
		if (InRecent && !Restored)
		{
			if (!RecentQueried)
				DebugOutput("ExecTrap: Execute fault at 0x%p in a recently released trap range: VirtualQuery failed, error %d, passing exception on.\n", Address, RecentError);
			else
				DebugOutput("ExecTrap: Execute fault at 0x%p in a recently released trap range: now state 0x%x protection 0x%x, not executable, passing exception on.\n", Address, MemInfo.State, MemInfo.Protect);
		}

		// Not one of ours: emulate DEP-off if the sample would be running without DEP
		if (!InRecent && ExecTrapEmulateDepOff)
			Restored = ExecTrapEmulateNoDep(Address, FaultPage);

		hook_enable();
		return Restored;
	}

	if (State != EXECTRAP_ENTRY_VALID)
		ExecTrapLogEntryState(State == EXECTRAP_ENTRY_QUERY_FAILED ? "Execute fault, restoring anyway" : "Execute fault, passing exception on", Hit, State, &MemInfo, StateError);

	if (State != EXECTRAP_ENTRY_VALID && State != EXECTRAP_ENTRY_QUERY_FAILED)
	{
		free(Hit);
		hook_enable();
		return FALSE;
	}

	if (!RangeRestored)
	{
		if (Restored)
			DebugOutput("ExecTrap: Restoring protection 0x%x to 0x%p-0x%p as a whole failed (error %d); restored page by page with %d page(s) failing, faulting page restored.\n", Hit->Requested, Hit->Base, (PUCHAR)Hit->Base + Hit->Size, RangeError, PagesFailed);
		else
		{
			DebugOutput("ExecTrap: Restoring protection 0x%x to 0x%p-0x%p failed as a whole (error %d) and for the faulting page 0x%p (error %d), %d page(s) failing; passing exception at 0x%p on.\n", Hit->Requested, Hit->Base, (PUCHAR)Hit->Base + Hit->Size, RangeError, (PVOID)FaultPage, PageError, PagesFailed, Address);
			free(Hit);
			hook_enable();
			return FALSE;
		}
	}

	ExecTrapCountTrap(Hit->AllocationBase);

	DebugOutput("ExecTrap: First execution at 0x%p in range 0x%p-0x%p (allocation 0x%p, thread %d), protection 0x%x restored.\n", Address, Hit->Base, (PUCHAR)Hit->Base + Hit->Size, Hit->AllocationBase, GetCurrentThreadId(), Hit->Requested);

	ExecTrapDump(Address, Hit->Requested, Hit->Base, Hit->Size, Hit->ArmHash);

	free(Hit);

	hook_enable();

	return TRUE;
}

// Before an allocation or protection call in this process: if the request makes
// memory executable and should be trapped, replace *Protect with its
// non-executable equivalent
void exec_trap_pre(exec_trap_call_t *call, PVOID *BaseAddress, PULONG Protect, BOOL query_old)
{
	lasterror_t lasterrors;
	PVOID Address = NULL;
	ULONG Stripped;

	memset(call, 0, sizeof(*call));
	call->requested = *Protect;

	if (!g_config.exec_trap)
		return;

	// Non-executable requests only need looking at for protection changes,
	// to report the spoofed old protection of a range that is already trapped.
	// ExecTrapWanted() reports why an executable request is not trapped.
	if (!(*Protect & EXECUTABLE_FLAGS) && !query_old)
		return;

	__try {
		if (BaseAddress)
			Address = *BaseAddress;
	}
	__except(EXCEPTION_EXECUTE_HANDLER) {
		DebugOutput("ExecTrap: Not trapping (protection 0x%x): BaseAddress pointer 0x%p supplied by the caller is not readable.\n", *Protect, BaseAddress);
		return;
	}

	get_lasterrors(&lasterrors);

	if (query_old)
		call->old_valid = ExecTrapQuery(Address, &call->old);

	if (*Protect & EXECUTABLE_FLAGS) {
		hook_info_t *hookinfo = hook_info();
		if (ExecTrapWanted(Address, *Protect, hookinfo->stack_pointer, hookinfo->frame_pointer)) {
			Stripped = ExecTrapStripProtect(*Protect);
			call->trap = TRUE;
			*Protect = Stripped;
		}
	}

	set_lasterrors(&lasterrors);
}

// After the call: record the trap and put back the caller's view of things
void exec_trap_post(exec_trap_call_t *call, BOOL success, PVOID Base, SIZE_T Size, PULONG Protect, PULONG OldProtect, BOOL is_protect)
{
	lasterror_t lasterrors;

	if (!g_config.exec_trap)
		return;

	if (success) {
		get_lasterrors(&lasterrors);
		// a successful change of protection supersedes any trap on these pages
		if (is_protect)
			ExecTrapDisarmRange(Base, Size);
		if (call->trap)
			ExecTrapArm(Base, Size, call->requested, *Protect, is_protect);
		set_lasterrors(&lasterrors);
		if (call->old_valid && OldProtect)
			*OldProtect = call->old;
	}
	else if (call->trap)
		DebugOutput("ExecTrap: Request at 0x%p for protection 0x%x failed with the execute bit withheld (status in the API log entry); nothing armed.\n", Base, call->requested);

	if (call->trap)
		*Protect = call->requested;
}
