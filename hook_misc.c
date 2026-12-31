/*
Cuckoo Sandbox - Automated Malware Analysis
Copyright (C) 2010-2015 Cuckoo Sandbox Developers, Optiv, Inc. (brad.spengler@optiv.com)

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

#include <stdio.h>
#include "ntapi.h"
#include "hooking.h"
#include "log.h"
#include "pipe.h"
#include "misc.h"
#include "hook_file.h"
#include "hook_sleep.h"
#include "config.h"
#include "ignore.h"
#include "powerbase.h"
#include <tlhelp32.h>
#include "CAPE\CAPE.h"
#include "CAPE\Injection.h"
#include "CAPE\Debugger.h"
#include "CAPE\ExecTrap.h"
#include "CAPE\YaraHarness.h"

#define STATUS_BAD_COMPRESSION_BUFFER ((NTSTATUS)0xC0000242L)
#define MAX_CLIPBOARD_BUFFER_OF_INTEREST 256
extern char *our_process_name;
extern void ProcessMessage(DWORD ProcessId, DWORD ThreadId);
extern const char* GetLanguageName(LANGID langID);

extern BOOL TraceRunning;

extern BOOL Trace(struct _EXCEPTION_POINTERS* ExceptionInfo);

LPTOP_LEVEL_EXCEPTION_FILTER TopLevelExceptionFilter;
DWORD ExportAddress;

extern ULONG_PTR base_of_dll_of_interest;
extern NTSTATUS (WINAPI *Old_NtDelayExecution)(BOOLEAN, PLARGE_INTEGER);

typedef void (CALLBACK *rundll_export_t)(HWND, HINSTANCE, LPSTR, int);
typedef NTSTATUS (NTAPI *query_thread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static rundll_export_t pTargetExport;

// Should a thread with this start address keep rundll32 alive?
static BOOL is_sample_thread(PVOID start)
{
	MEMORY_BASIC_INFORMATION mbi;
	wchar_t path[MAX_PATH];
	wchar_t *name;
	DWORD length;

	if (!start || !VirtualQuery(start, &mbi, sizeof(mbi)))
		return FALSE;

	// freed since the thread started, as by a loader that relocates and releases itself
	if (mbi.State == MEM_FREE)
		return TRUE;

	if (mbi.AllocationBase == (PVOID)GetModuleHandleA("ntdll") || mbi.AllocationBase == (PVOID)g_our_dll_base)
		return FALSE;

	if (mbi.Type != MEM_IMAGE)
		return TRUE;

	// fails for manually mapped images, which count
	length = GetModuleFileNameW((HMODULE)mbi.AllocationBase, path, MAX_PATH);
	if (!length || length >= MAX_PATH || !path_is_system(path))
		return TRUE;

	// Sample threads can also start in these system modules: CreateThread on an API
	// such as LoadLibrary or WinExec, or _beginthreadex and std::thread via the CRT
	name = wcsrchr(path, L'\\');
	name = name ? name + 1 : path;

	return !_wcsicmp(name, L"kernel32.dll") || !_wcsicmp(name, L"kernelbase.dll") ||
		!_wcsicmp(name, L"ucrtbase.dll") || !_wcsnicmp(name, L"msvcr", 5);
}

static BOOL sample_threads_alive(void)
{
	BOOL alive = FALSE;
	THREADENTRY32 te = { sizeof(te) };
	query_thread_t query = (query_thread_t)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationThread");
	HANDLE snapshot;

	hook_disable();

	snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
	if (query && snapshot != INVALID_HANDLE_VALUE && Thread32First(snapshot, &te)) {
		do {
			PVOID start = NULL;
			HANDLE thread;

			if (te.th32OwnerProcessID != GetCurrentProcessId() || te.th32ThreadID == GetCurrentThreadId())
				continue;

			thread = OpenThread(THREAD_QUERY_INFORMATION | SYNCHRONIZE, FALSE, te.th32ThreadID);
			if (!thread)
				continue;

			// 9 = ThreadQuerySetWin32StartAddress
			if (WaitForSingleObject(thread, 0) == WAIT_TIMEOUT &&
				query(thread, 9, &start, sizeof(start), NULL) >= 0 &&
				is_sample_thread(start))
				alive = TRUE;

			CloseHandle(thread);
		} while (!alive && Thread32Next(snapshot, &te));
	}

	if (snapshot != INVALID_HANDLE_VALUE)
		CloseHandle(snapshot);

	hook_enable();

	return alive;
}

// Stands in for the target export when rundll32 calls it. This must live in .trhook:
// any other capemon frame on the stack makes called_by_hook() drop the export's API calls.
#ifdef _MSC_VER
#pragma code_seg(push, ".trhook")
#endif

static void CALLBACK ExportGuard(HWND hwnd, HINSTANCE hinst, LPSTR cmdline, int show)
{
	LARGE_INTEGER interval;
	interval.QuadPart = -100 * 10000; // 100ms

	__try {
		pTargetExport(hwnd, hinst, cmdline, show);
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		DebugOutput("ExportGuard: export raised exception 0x%x", GetExceptionCode());
	}

	// rundll32 exits once we return, which would kill threads started by DllMain or the export.
	// Old_ so the wait is neither logged nor sleep-skipped; alertable so queued APCs still run.
	while (sample_threads_alive()) {
		if (Old_NtDelayExecution)
			Old_NtDelayExecution(TRUE, &interval);
		else
			SleepEx(100, TRUE);
	}
}

#ifdef _MSC_VER
#pragma code_seg(pop)
#endif

// Swap in ExportGuard if this is rundll32 itself resolving an export of the target DLL
static void guard_target_export(HMODULE module, PVOID *address)
{
	MEMORY_BASIC_INFORMATION mbi;

	if (!g_config.first_process || !base_of_dll_of_interest || (ULONG_PTR)module != base_of_dll_of_interest)
		return;

	if (!path_is_system(our_process_path_w) || _stricmp(our_process_name, "rundll32.exe"))
		return;

	// ignore lookups made by the sample
	if (!VirtualQuery((PVOID)hook_info()->main_caller_retaddr, &mbi, sizeof(mbi)) ||
		mbi.AllocationBase != (PVOID)GetModuleHandle(NULL))
		return;

	pTargetExport = (rundll_export_t)*address;
	*address = (PVOID)ExportGuard;
	DebugOutput("ExportGuard: guarding export at 0x%p", pTargetExport);
}


HOOKDEF(HHOOK, WINAPI, SetWindowsHookExA,
	__in  int idHook,
	__in  HOOKPROC lpfn,
	__in  HINSTANCE hMod,
	__in  DWORD dwThreadId
) {

	HHOOK ret;

	if (hMod && lpfn && dwThreadId) {
		DWORD pid = get_pid_by_tid(dwThreadId);
		if (pid != GetCurrentProcessId())
			ProcessMessage(pid, 0);
	}

	ret = Old_SetWindowsHookExA(idHook, lpfn, hMod, dwThreadId);
	LOQ_nonnull("system", "ippi", "HookIdentifier", idHook, "ProcedureAddress", lpfn,
		"ModuleAddress", hMod, "ThreadId", dwThreadId);
	return ret;
}

HOOKDEF(HHOOK, WINAPI, SetWindowsHookExW,
	__in  int idHook,
	__in  HOOKPROC lpfn,
	__in  HINSTANCE hMod,
	__in  DWORD dwThreadId
) {

	HHOOK ret;

	if (hMod && lpfn && dwThreadId) {
		DWORD pid = get_pid_by_tid(dwThreadId);
		if (pid != GetCurrentProcessId())
			ProcessMessage(pid, 0);
	}

	ret = Old_SetWindowsHookExW(idHook, lpfn, hMod, dwThreadId);
	LOQ_nonnull("system", "ippi", "HookIdentifier", idHook, "ProcedureAddress", lpfn,
		"ModuleAddress", hMod, "ThreadId", dwThreadId);
	return ret;
}

HOOKDEF(BOOL, WINAPI, UnhookWindowsHookEx,
	__in  HHOOK hhk
) {

	BOOL ret = Old_UnhookWindowsHookEx(hhk);
	LOQ_bool("hooking", "p", "HookHandle", hhk);
	return ret;
}

HOOKDEF(LPTOP_LEVEL_EXCEPTION_FILTER, WINAPI, SetUnhandledExceptionFilter,
	_In_  LPTOP_LEVEL_EXCEPTION_FILTER lpTopLevelExceptionFilter
) {
	BOOL ret = 1;
	LPTOP_LEVEL_EXCEPTION_FILTER res;

	if (g_config.debug)
		res = NULL;
	else {
		res = Old_SetUnhandledExceptionFilter(lpTopLevelExceptionFilter);
		TopLevelExceptionFilter = lpTopLevelExceptionFilter;
	}

	LOQ_bool("hooking", "p", "ExceptionFilter", lpTopLevelExceptionFilter);
	return res;
}

#define ALLOW_UNHANDLED_EXCEPTIONS 1

HOOKDEF(LONG, WINAPI, UnhandledExceptionFilter,
	__in PEXCEPTION_POINTERS ExceptionInfo
) {
	LONG ret;
	if (ALLOW_UNHANDLED_EXCEPTIONS)
		ret = Old_UnhandledExceptionFilter(ExceptionInfo);
	else
		ret = EXCEPTION_EXECUTE_HANDLER;
	if (ExceptionInfo && !ExceptionInfo->ExceptionRecord->NumberParameters && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "ppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags);
	else if (ExceptionInfo->ExceptionRecord->NumberParameters == 1 && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "pppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "ExceptionInformation", ExceptionInfo->ExceptionRecord->ExceptionInformation[0]);
	else if (ExceptionInfo->ExceptionRecord->NumberParameters == 2 && (ExceptionInfo->ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
		LOQ_zero("process", "ppppp", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation[1]);
	return ret;
}

PVECTORED_EXCEPTION_HANDLER SampleVectoredHandler;

LONG WINAPI New_VectoredExceptionFilter(struct _EXCEPTION_POINTERS* ExceptionInfo)
{
	LONG ret = 0;
	if ((ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress >= g_our_dll_base && (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size))
		return EXCEPTION_CONTINUE_SEARCH;
	else
	{
#ifdef _WIN64
		PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Rip;
#else
		PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Eip;
#endif
		ret = SampleVectoredHandler(ExceptionInfo);
#ifdef _WIN64
		PVOID NewCIP = (PVOID)ExceptionInfo->ContextRecord->Rip;
#else
		PVOID NewCIP = (PVOID)ExceptionInfo->ContextRecord->Eip;
#endif
		if (ret == EXCEPTION_CONTINUE_EXECUTION) {
			char disassembly[256] = {0};
			disassemble(CIP, disassembly, sizeof(disassembly));
			if (g_config.log_vexcept && NewCIP != CIP)
				LOQ_void("system", "pppipppps", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "NumberParameters", ExceptionInfo->ExceptionRecord->NumberParameters, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation[1], "PreviousIP", CIP, "NewIP", NewCIP, "Instruction", disassembly);
			else if (g_config.log_vexcept)
				LOQ_void("system", "pppipps", "ExceptionCode", ExceptionInfo->ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionInfo->ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionInfo->ExceptionRecord->ExceptionFlags, "NumberParameters", ExceptionInfo->ExceptionRecord->NumberParameters, "ExceptionInformation[0]", ExceptionInfo->ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionInfo->ExceptionRecord->ExceptionInformation, "Instruction", disassembly);
			if (TraceRunning)
				SetSingleStepMode(ExceptionInfo->ContextRecord, Trace);
		}
		return ret;
	}
}

HOOKDEF(PVOID, WINAPI, RtlAddVectoredExceptionHandler,
	__in	ULONG First,
	__out   PVECTORED_EXCEPTION_HANDLER Handler
) {
	PVOID ret = 0;

	if (!SampleVectoredHandler) {
		SampleVectoredHandler = Handler;
		ret = Old_RtlAddVectoredExceptionHandler(First, New_VectoredExceptionFilter);
	}
	else
		ret = Old_RtlAddVectoredExceptionHandler(First, Handler);

	LOQ_nonnull("hooking", "ip", "First", First, "Handler", Handler);

	return ret;
}

HOOKDEF(ULONG, WINAPI, RtlRemoveVectoredExceptionHandler,
	__in	PVOID Handle
) {
	ULONG ret = 0;

	ret = Old_RtlRemoveVectoredExceptionHandler(Handle);

	LOQ_bool("hooking", "p", "Handle", Handle);

	return ret;
}

HOOKDEF(UINT, WINAPI, SetErrorMode,
	_In_ UINT uMode
) {
	UINT ret = 0;

	if (!g_config.debug)
	ret = Old_SetErrorMode(uMode);

	//LOQ_void("system", "h", "Mode", uMode);
	disable_tail_call_optimization();
	return ret;
}

// Called with the loader lock held
HOOKDEF(NTSTATUS, WINAPI, LdrGetDllHandle,
	__in_opt	PWORD pwPath,
	__in_opt	PVOID Unused,
	__in		PUNICODE_STRING ModuleFileName,
	__out	   PHANDLE pHModule
) {
	NTSTATUS ret = Old_LdrGetDllHandle(pwPath, Unused, ModuleFileName, pHModule);
	LOQ_ntstatus("system", "oP", "FileName", ModuleFileName, "ModuleHandle", pHModule);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetDllHandleEx,
	__in ULONG Flags,
	__in_opt PWSTR DllPath,
	__in PULONG DllCharacteristics,
	__in PUNICODE_STRING DllName,
	__out_opt PVOID *DllHandle
) {
	NTSTATUS ret = Old_LdrGetDllHandleEx(Flags, DllPath, DllCharacteristics, DllName, DllHandle);
	if (DllHandle)
		LOQ_ntstatus("system", "oP", "DllName", DllName, "DllHandle", DllHandle);
	else
		LOQ_ntstatus("system", "o", "DllName", DllName);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetProcedureAddress,
	__in		HMODULE ModuleHandle,
	__in_opt	PANSI_STRING FunctionName,
	__in_opt	WORD Ordinal,
	__out	   PVOID *FunctionAddress
) {
	NTSTATUS ret = Old_LdrGetProcedureAddress(ModuleHandle, FunctionName, Ordinal, FunctionAddress);

	if (FunctionName != NULL && FunctionName->Length == 13 && FunctionName->Buffer != NULL &&
		(!strncmp(FunctionName->Buffer, "EncodePointer", 13) || !strncmp(FunctionName->Buffer, "DecodePointer", 13)))
		return ret;

	if (ExportAddress && Ordinal == 1 && path_is_system(our_process_path_w) && !_stricmp(our_process_name, "rundll32.exe")) {
		*FunctionAddress = (PVOID)((PBYTE)ModuleHandle + ExportAddress);
		DebugOutput("LdrGetProcedureAddress: Patched export address to 0x%p", *FunctionAddress);
		ret = 0;
	}

	LOQ_ntstatus("system", "opSiP", "ModuleName", get_basename_of_module(ModuleHandle), "ModuleHandle", ModuleHandle,
		"FunctionName", FunctionName != NULL ? FunctionName->Length : 0, FunctionName != NULL ? FunctionName->Buffer : NULL,
		"Ordinal", Ordinal, "FunctionAddress", FunctionAddress);

	if (NT_SUCCESS(ret))
		guard_target_export(ModuleHandle, FunctionAddress);

	if (hook_info()->main_caller_retaddr && g_config.first_process && FunctionName != NULL && FunctionName->Buffer != NULL && (ret == 0xc000007a || ret == 0xc0000139) && FunctionName->Length == 7 &&
		!_strnicmp(FunctionName->Buffer, "DllMain", 7) && wcsicmp(our_process_path_w, g_config.file_of_interest)) {
		log_flush();
		ExitThread(0);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LdrGetProcedureAddressForCaller,
	__in		HMODULE ModuleHandle,
	__in_opt	PANSI_STRING FunctionName,
	__in_opt	WORD Ordinal,
	__out		PVOID *FunctionAddress,
	__in		BOOL bValue,
	__in		PVOID *CallbackAddress
) {
	NTSTATUS ret = Old_LdrGetProcedureAddressForCaller(ModuleHandle, FunctionName, Ordinal, FunctionAddress, bValue, CallbackAddress);

	if (FunctionName != NULL && FunctionName->Length == 13 && FunctionName->Buffer != NULL &&
		(!strncmp(FunctionName->Buffer, "EncodePointer", 13) || !strncmp(FunctionName->Buffer, "DecodePointer", 13)))
		return ret;

	if (ExportAddress && Ordinal == 1 && path_is_system(our_process_path_w) && !_stricmp(our_process_name, "rundll32.exe")) {
		*FunctionAddress = (PVOID)((PBYTE)ModuleHandle + ExportAddress);
		DebugOutput("LdrGetProcedureAddress: Patched export address to 0x%p", *FunctionAddress);
		ret = 0;
	}

	LOQ_ntstatus("system", "opSiP", "ModuleName", get_basename_of_module(ModuleHandle), "ModuleHandle", ModuleHandle,
		"FunctionName", FunctionName != NULL ? FunctionName->Length : 0, FunctionName != NULL ? FunctionName->Buffer : NULL,
		"Ordinal", Ordinal, "FunctionAddress", FunctionAddress);

	if (NT_SUCCESS(ret))
		guard_target_export(ModuleHandle, FunctionAddress);

	if (hook_info()->main_caller_retaddr && g_config.first_process && FunctionName != NULL && FunctionName->Buffer != NULL && (ret == 0xc000007a || ret == 0xc0000139) && FunctionName->Length == 7 &&
		!_strnicmp(FunctionName->Buffer, "DllMain", 7) && wcsicmp(our_process_path_w, g_config.file_of_interest)) {
		log_flush();
		ExitThread(0);
	}

	return ret;
}

HOOKDEF(BOOL, WINAPI, DeviceIoControl,
	__in		 HANDLE hDevice,
	__in		 DWORD dwIoControlCode,
	__in_opt	 LPVOID lpInBuffer,
	__in		 DWORD nInBufferSize,
	__out_opt	LPVOID lpOutBuffer,
	__in		 DWORD nOutBufferSize,
	__out_opt	LPDWORD lpBytesReturned,
	__inout_opt  LPOVERLAPPED lpOverlapped
) {
	BOOL ret;
	ENSURE_DWORD(lpBytesReturned);

	ret = Old_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer,
		nInBufferSize, lpOutBuffer, nOutBufferSize, lpBytesReturned,
		lpOverlapped);
	LOQ_bool("device", "phbb", "DeviceHandle", hDevice, "IoControlCode", dwIoControlCode,
		"InBuffer", nInBufferSize, lpInBuffer,
		"OutBuffer", *lpBytesReturned, lpOutBuffer);

	if (!g_config.no_stealth && ret && lpOutBuffer)
		perform_device_fakery(lpOutBuffer, *lpBytesReturned, dwIoControlCode);

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtShutdownSystem,
	__in  UINT Action
) {
	DWORD ret = 0;
	LOQ_zero("system", "i", "Action", Action);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtSetSystemPowerState,
	__in  UINT SystemAction,
	__in  UINT MinSystemState,
	__in  UINT Flags
) {
	DWORD ret = 0;
	LOQ_zero("system", "iih", "SystemAction", SystemAction, "MinSystemState", MinSystemState, "Flags", Flags);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, ExitWindowsEx,
	__in  UINT uFlags,
	__in  DWORD dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "hi", "Flags", uFlags, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateShutdownW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwGracePeriod,
	_In_	 DWORD  dwShutdownFlags,
	_In_	 DWORD  dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuihh", "MachineName", lpMachineName, "Message", lpMessage, "GracePeriod", dwGracePeriod, "ShutdownFlags", dwShutdownFlags, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateSystemShutdownW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwTimeout,
	_In_	 BOOL	bForceAppsClosed,
	_In_	 BOOL	bRebootAfterShutdown
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuiii", "MachineName", lpMachineName, "Message", lpMessage, "Timeout", dwTimeout, "ForceAppsClosed", bForceAppsClosed, "RebootAfterShutdown", bRebootAfterShutdown);
	pipe("SHUTDOWN:");
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, NtRaiseHardError,
	IN NTSTATUS 	ErrorStatus,
	IN ULONG 	NumberOfParameters,
	IN ULONG 	UnicodeStringParameterMask,
	IN PULONG_PTR 	Parameters,
	IN ULONG 	ValidResponseOptions,
	OUT PULONG 	Response
) {
	DWORD ret = 0;
	LOQ_zero("system", "hi", "ErrorStatus", ErrorStatus, "ResponseOptions", ValidResponseOptions);

	if (ValidResponseOptions == OptionShutdownSystem)
		pipe("SHUTDOWN:");

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, InitiateSystemShutdownExW,
	_In_opt_ LPWSTR lpMachineName,
	_In_opt_ LPWSTR lpMessage,
	_In_	 DWORD  dwTimeout,
	_In_	 BOOL	bForceAppsClosed,
	_In_	 BOOL	bRebootAfterShutdown,
	_In_	 DWORD	dwReason
) {
	DWORD ret = 0;
	LOQ_zero("system", "uuiiih", "MachineName", lpMachineName, "Message", lpMessage, "Timeout", dwTimeout, "ForceAppsClosed", bForceAppsClosed, "RebootAfterShutdown", bRebootAfterShutdown, "Reason", dwReason);
	pipe("SHUTDOWN:");
	return ret;
}

static int num_isdebuggerpresent;

HOOKDEF(BOOL, WINAPI, IsDebuggerPresent,
	void
) {

	BOOL ret = Old_IsDebuggerPresent();
	num_isdebuggerpresent++;
	if (num_isdebuggerpresent < 20)
		LOQ_bool("system", "");
	else if (num_isdebuggerpresent == 20)
		LOQ_bool("system", "s", "Status", "Log limit reached");
#ifndef _WIN64
	else if (num_isdebuggerpresent == 1000) {
		lasterror_t lasterror;

		get_lasterrors(&lasterror);
		__try {
			hook_info_t *hookinfo = hook_info();
			PUCHAR p = (PUCHAR)hookinfo->main_caller_retaddr - 6;
			if (p[0] == 0xff && p[1] == 0x15 && p[6] == 0x49) {
				DWORD oldprot;
				VirtualProtect(p, 6, PAGE_EXECUTE_READWRITE, &oldprot);
				memcpy(p, "\x31\xc0\x31\xc9\x41\x90", 6);
				VirtualProtect(p, 6, oldprot, &oldprot);
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			;
		}
		set_lasterrors(&lasterror);
	}
#endif

	return ret;
}

HOOKDEF(BOOL, WINAPI, LookupPrivilegeValueW,
	__in_opt  LPWSTR lpSystemName,
	__in	  LPWSTR lpName,
	__out	 PLUID lpLuid
) {

	BOOL ret = Old_LookupPrivilegeValueW(lpSystemName, lpName, lpLuid);
	LOQ_bool("system", "uu", "SystemName", lpSystemName, "PrivilegeName", lpName);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtClose,
	__in	HANDLE Handle
) {
	NTSTATUS ret;
	if (Handle == g_log_handle) {
		ret = STATUS_INVALID_HANDLE;
		LOQ_ntstatus("system", "ps", "Handle", Handle, "Alert", "Tried to close Cuckoo's log handle");
		return ret;
	}
	ret = Old_NtClose(Handle);
	LOQ_ntstatus("system", "p", "Handle", Handle);
	if(NT_SUCCESS(ret)) {
		remove_file_from_log_tracking(Handle);
		DumpSectionViewsForHandle(Handle);
		file_close(Handle);
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtDuplicateObject,
	__in	   HANDLE SourceProcessHandle,
	__in	   HANDLE SourceHandle,
	__in_opt   HANDLE TargetProcessHandle,
	__out_opt  PHANDLE TargetHandle,
	__in	   ACCESS_MASK DesiredAccess,
	__in	   ULONG HandleAttributes,
	__in	   ULONG Options
	) {
	NTSTATUS ret = Old_NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle,
		TargetHandle, DesiredAccess, HandleAttributes, Options);
	if (TargetHandle)
		LOQ_ntstatus("system", "pppPh", "SourceProcessHandle", SourceProcessHandle, "SourceHandle", SourceHandle, "TargetProcessHandle", TargetProcessHandle, "TargetHandle", TargetHandle, "Options", Options);
	else
		LOQ_ntstatus("system", "pph", "SourceProcessHandle", SourceProcessHandle, "SourceHandle", SourceHandle, "Options", Options);

	if (NT_SUCCESS(ret)) {
		if (TargetProcessHandle == NtCurrentProcess() && TargetHandle) {
			handle_duplicate(SourceHandle, *TargetHandle);
			handle_duplicate(SourceHandle, *TargetHandle);
		}
		if (SourceProcessHandle == NtCurrentProcess() && (Options & DUPLICATE_CLOSE_SOURCE)) {
			remove_file_from_log_tracking(SourceHandle);
			file_close(SourceHandle);
		}
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, SaferIdentifyLevel,
	_In_	   DWORD				  dwNumProperties,
	_In_opt_   PVOID				  pCodeProperties,
	_Out_	  PVOID				  pLevelHandle,
	_Reserved_ LPVOID				 lpReserved
) {
	BOOL ret;
	ret = Old_SaferIdentifyLevel(dwNumProperties, pCodeProperties, pLevelHandle, lpReserved);
	LOQ_bool("misc", "");
	return ret;
}


HOOKDEF(NTSTATUS, WINAPI, NtMakeTemporaryObject,
	__in	 HANDLE ObjectHandle
	) {
	NTSTATUS ret = Old_NtMakeTemporaryObject(ObjectHandle);
	LOQ_ntstatus("system", "p", "ObjectHandle", ObjectHandle);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtMakePermanentObject,
	__in	 HANDLE ObjectHandle
	) {
	NTSTATUS ret = Old_NtMakePermanentObject(ObjectHandle);
	LOQ_ntstatus("system", "p", "ObjectHandle", ObjectHandle);
	return ret;
}

HOOKDEF(BOOL, WINAPI, WriteConsoleA,
	_In_		HANDLE hConsoleOutput,
	_In_		const VOID *lpBuffer,
	_In_		DWORD nNumberOfCharsToWrite,
	_Out_	   LPDWORD lpNumberOfCharsWritten,
	_Reserved_  LPVOID lpReseverd
) {
	BOOL ret = Old_WriteConsoleA(hConsoleOutput, lpBuffer,
		nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReseverd);
	LOQ_bool("system", "pS", "ConsoleHandle", hConsoleOutput,
		"Buffer", nNumberOfCharsToWrite, lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, WriteConsoleW,
	_In_		HANDLE hConsoleOutput,
	_In_		const VOID *lpBuffer,
	_In_		DWORD nNumberOfCharsToWrite,
	_Out_	   LPDWORD lpNumberOfCharsWritten,
	_Reserved_  LPVOID lpReseverd
) {
	BOOL ret = Old_WriteConsoleW(hConsoleOutput, lpBuffer,
		nNumberOfCharsToWrite, lpNumberOfCharsWritten, lpReseverd);
	LOQ_bool("system", "pU", "ConsoleHandle", hConsoleOutput,
		"Buffer", nNumberOfCharsToWrite, lpBuffer);
	return ret;
}

HOOKDEF(int, WINAPI, GetSystemMetrics,
	_In_  int nIndex
) {
	int ret = Old_GetSystemMetrics(nIndex);

	if (!g_config.no_stealth) {
		if (nIndex == SM_CXSCREEN || nIndex == SM_CXVIRTUALSCREEN)
			ret = 1920;
		else if (nIndex == SM_CYSCREEN || nIndex == SM_CYVIRTUALSCREEN)
			ret = 1080;
	}

	if (nIndex == SM_CXSCREEN || nIndex == SM_CXVIRTUALSCREEN || nIndex == SM_CYSCREEN ||
		nIndex == SM_CYVIRTUALSCREEN || nIndex == SM_REMOTECONTROL || nIndex == SM_REMOTESESSION ||
		nIndex == SM_SHUTTINGDOWN || nIndex == SM_SWAPBUTTON)
		LOQ_nonzero("misc", "i", "SystemMetricIndex", nIndex);
	return ret;
}

typedef int (WINAPI * __GetSystemMetrics)(__in int nIndex);

__GetSystemMetrics _GetSystemMetrics;

DWORD WINAPI our_GetSystemMetrics(
	__in int nIndex
) {
	if (!_GetSystemMetrics) {
		_GetSystemMetrics = (__GetSystemMetrics)GetProcAddress(LoadLibraryA("user32"), "GetSystemMetrics");
	}
	return _GetSystemMetrics(nIndex);
}

static LARGE_INTEGER last_skipped;
static int num_to_spoof;
static int num_spoofed;
static int lastx;
static int lasty;

HOOKDEF(BOOL, WINAPI, GetCursorPos,
	_Out_ LPPOINT lpPoint
) {
	ENSURE_STRUCT(lpPoint, POINT);
	BOOL ret = Old_GetCursorPos(lpPoint);

	/* work around the fact that skipping sleeps prevents the human module from making the system look active */
	if (ret && time_skipped.QuadPart != last_skipped.QuadPart) {
		int xres, yres;
		xres = our_GetSystemMetrics(0);
		yres = our_GetSystemMetrics(1);
		if (!num_to_spoof)
			num_to_spoof = (random() % 20) + 10;
		if (num_spoofed < num_to_spoof) {
			lpPoint->x = random() % xres;
			lpPoint->y = random() % yres;
			num_spoofed++;
		}
		else {
			lpPoint->x = lastx;
			lpPoint->y = lasty;
			lastx = lpPoint->x;
			lasty = lpPoint->y;
		}
		last_skipped.QuadPart = time_skipped.QuadPart;
	}
	else if (last_skipped.QuadPart == 0) {
		last_skipped.QuadPart = time_skipped.QuadPart;
	}

	if (ret){
			LOQ_bool("misc", "ii", "x", lpPoint != NULL ? lpPoint->x : 0,
				 "y", lpPoint != NULL ? lpPoint->y : 0);
	}
	else{
		LOQ_bool("misc", "ii", "x", 0, "y", 0);
	}
	return ret;
}

HOOKDEF(DWORD, WINAPI, GetLastError,
	void
)
{
	DWORD ret = Old_GetLastError();
	LOQ_void("misc", "");
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetComputerNameA,
	_Out_	LPSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetComputerNameA(lpBuffer, lpnSize);
	LOQ_bool("misc", "s", "ComputerName", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetComputerNameW,
	_Out_	LPWSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetComputerNameW(lpBuffer, lpnSize);
	LOQ_bool("misc", "u", "ComputerName", lpBuffer);
	return ret;
}

// A standalone machine has no DNS domain, which some samples take for a sandbox. Give them a common
// one, picked from the computer name so that every process of the analysis sees the same domain.
static const wchar_t* fake_dns_domain(const wchar_t* computername)
{
	static const wchar_t* domains[] = {
		L"corp.local", L"ad.local", L"office.local", L"domain.local",
		L"corp.lan", L"office.lan", L"hq.local", L"intranet.local",
		L"ad.internal", L"corp.internal", L"company.local", L"internal.lan"
	};
	DWORD hash = 5381;

	while (*computername)
		hash = hash * 33 + *computername++;
	return domains[hash % ARRAYSIZE(domains)];
}

HOOKDEF(BOOL, WINAPI, GetComputerNameExW,
	__in	int NameType,
	__out	LPWSTR lpBuffer,
	__out	LPDWORD nSize
) {
	DWORD bufsize = 0;
	if (nSize && *nSize)
		bufsize = *nSize;
	BOOL ret = Old_GetComputerNameExW(NameType, lpBuffer, nSize);
	if (!g_config.no_stealth && ret && nSize && !*nSize && (NameType == ComputerNameDnsDomain || NameType == ComputerNamePhysicalDnsDomain)) {
		wchar_t computername[MAX_COMPUTERNAME_LENGTH + 1] = { 0 };
		DWORD length = ARRAYSIZE(computername);
		Old_GetComputerNameExW(ComputerNameNetBIOS, computername, &length);
		const wchar_t* domain = fake_dns_domain(computername);
		length = (DWORD)wcslen(domain);
		if (length < bufsize) {
			wcsncpy(lpBuffer, domain, length + 1);
			*nSize = length;
		}
	}
	LOQ_bool("misc", "u", "ComputerName", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetUserNameA,
	_Out_	LPSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetUserNameA(lpBuffer, lpnSize);
	LOQ_bool("misc", "s", "Name", lpBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetUserNameW,
	_Out_	LPWSTR lpBuffer,
	_Inout_  LPDWORD lpnSize
) {
	BOOL ret = Old_GetUserNameW(lpBuffer, lpnSize);
	LOQ_bool("misc", "u", "Name", lpBuffer);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtLoadDriver,
	__in PUNICODE_STRING DriverServiceName
) {
	NTSTATUS ret = Old_NtLoadDriver(DriverServiceName);
	LOQ_ntstatus("misc", "o", "DriverServiceName", DriverServiceName);
	return ret;
}

static unsigned int asynckeystate_logcount;

HOOKDEF(SHORT, WINAPI, GetAsyncKeyState,
	__in int vKey
) {
	SHORT ret = Old_GetAsyncKeyState(vKey);
	if (asynckeystate_logcount < 50 && ((vKey >= 0x30 && vKey <= 0x39) || (vKey >= 0x41 && vKey <= 0x5a))) {
		asynckeystate_logcount++;
		LOQ_nonzero("windows", "i", "KeyCode", vKey);
	}
	else if (asynckeystate_logcount == 50) {
		asynckeystate_logcount++;
		LOQ_nonzero("windows", "is", "KeyCode", vKey, "Status", "Log limit reached");
	}
	return ret;
}

#define PLUGX_SIGNATURE 0x5658	// 'XV'

HOOKDEF(NTSTATUS, WINAPI, RtlDecompressBuffer,
	__in USHORT CompressionFormat,
	__out PUCHAR UncompressedBuffer,
	__in ULONG UncompressedBufferSize,
	__in PUCHAR CompressedBuffer,
	__in ULONG CompressedBufferSize,
	__out PULONG FinalUncompressedSize
) {
	NTSTATUS ret = Old_RtlDecompressBuffer(CompressionFormat, UncompressedBuffer, UncompressedBufferSize,
		CompressedBuffer, CompressedBufferSize, FinalUncompressedSize);

	LOQ_ntstatus("misc", "pch", "UncompressedBufferAddress", UncompressedBuffer, "UncompressedBuffer",
		*FinalUncompressedSize, UncompressedBuffer, "UncompressedBufferLength", *FinalUncompressedSize);

	if ((NT_SUCCESS(ret) || ret == STATUS_BAD_COMPRESSION_BUFFER) && (*FinalUncompressedSize > 0)) {
		if (g_config.unpacker) {
			DebugOutput("RtlDecompressBuffer hook: scanning region 0x%p size 0x%x.\n", UncompressedBuffer, *FinalUncompressedSize);
			if (g_config.yarascan)
				YaraScan(UncompressedBuffer, *FinalUncompressedSize);
			CapeMetaData->DumpType = COMPRESSION;
			DumpPEsInRange(UncompressedBuffer, *FinalUncompressedSize);
			CapeMetaData->DumpType = UNPACKED_SHELLCODE;
			DumpMemory(UncompressedBuffer, *FinalUncompressedSize);
		}
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, RtlCompressBuffer,
	_In_  USHORT CompressionFormatAndEngine,
	_In_  PUCHAR UncompressedBuffer,
	_In_  ULONG  UncompressedBufferSize,
	_Out_ PUCHAR CompressedBuffer,
	_In_  ULONG  CompressedBufferSize,
	_In_  ULONG  UncompressedChunkSize,
	_Out_ PULONG FinalCompressedSize,
	_In_  PVOID  WorkSpace
) {
	NTSTATUS ret = Old_RtlCompressBuffer(CompressionFormatAndEngine, UncompressedBuffer, UncompressedBufferSize,
		CompressedBuffer, CompressedBufferSize, UncompressedChunkSize, FinalCompressedSize, WorkSpace);

	LOQ_ntstatus("misc", "pbh", "UncompressedBufferAddress", UncompressedBuffer, "UncompressedBuffer",
		ret ? 0 : UncompressedBufferSize, UncompressedBuffer, "UncompressedBufferLength", ret ? 0 : UncompressedBufferSize);

	return ret;

}

HOOKDEF(void, WINAPI, GetSystemInfo,
	__out LPSYSTEM_INFO lpSystemInfo
) {
	int ret = 0;

	Old_GetSystemInfo(lpSystemInfo);

	if (!g_config.no_stealth && lpSystemInfo->dwNumberOfProcessors < g_config.spoofed_cpu_count)
		lpSystemInfo->dwNumberOfProcessors = g_config.spoofed_cpu_count;

	LOQ_void("misc", "");

	return;
}

HOOKDEF(void, WINAPI, GetNativeSystemInfo,
	__out LPSYSTEM_INFO lpSystemInfo
) {
	int ret = 0;

	Old_GetNativeSystemInfo(lpSystemInfo);

	if (!g_config.no_stealth && lpSystemInfo->dwNumberOfProcessors < g_config.spoofed_cpu_count)
		lpSystemInfo->dwNumberOfProcessors = g_config.spoofed_cpu_count;

	LOQ_void("misc", "");

	return;
}

HOOKDEF(DWORD, WINAPI, GetActiveProcessorCount,
	__in WORD GroupNumber
) {
	DWORD ret = Old_GetActiveProcessorCount(GroupNumber);

	if (!g_config.no_stealth && ret && ret < g_config.spoofed_cpu_count)
		ret = g_config.spoofed_cpu_count;

	LOQ_nonzero("misc", "ii", "GroupNumber", GroupNumber, "ProcessorCount", ret);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtSetInformationProcess,
	__in HANDLE ProcessHandle,
	__in PROCESSINFOCLASS ProcessInformationClass,
	__in PVOID ProcessInformation,
	__in ULONG ProcessInformationLength
) {
	NTSTATUS ret = 0;
	BOOL exec_trap_handled = FALSE;
	BOOL info_readable = FALSE;
	ULONG info_value = 0;

	if ((ProcessInformationClass == ProcessExecuteFlags || ProcessInformationClass == ProcessBreakOnTermination) &&
		ProcessInformationLength == sizeof(ULONG) && ProcessInformation) {
		__try {
			info_value = *(ULONG *)ProcessInformation;
			info_readable = TRUE;
		}
		__except(EXCEPTION_EXECUTE_HANDLER) {
			info_readable = FALSE;
		}
	}

	// With execute traps live in a 32-bit process, real DEP stays on and the
	// sample's own DEP changes are applied to its virtual DEP state instead
	if (g_config.exec_trap && ProcessInformationClass == ProcessExecuteFlags && info_readable &&
		(ProcessHandle == NtCurrentProcess() || pid_from_process_handle(ProcessHandle) == GetCurrentProcessId())) {
		ret = ExecTrapSetVirtualDep(info_value, &exec_trap_handled);
	}

	if (!exec_trap_handled && (!g_config.syscall || ProcessInformationClass != ProcessInstrumentationCallback))
		ret = Old_NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength);
	if ((ProcessInformationClass == ProcessExecuteFlags || ProcessInformationClass == ProcessBreakOnTermination) && ProcessInformationLength == 4 && info_readable)
		LOQ_ntstatus("process", "ii", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", (int)info_value);
	else
		LOQ_ntstatus("process", "ib", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", ProcessInformationLength, ProcessInformation);
	return ret;
}

#ifndef _WIN64
HOOKDEF(BOOL, WINAPI, GetProcessDEPPolicy,
	__in  HANDLE hProcess,
	__out LPDWORD lpFlags,
	__out PBOOL lpPermanent
) {
	BOOL ret = FALSE;
	ULONG flags;

	// Report the sample's virtual DEP state where execute traps keep real DEP on
	if (g_config.exec_trap && lpFlags && lpPermanent && (hProcess == GetCurrentProcess() || pid_from_process_handle(hProcess) == GetCurrentProcessId()) && ExecTrapGetVirtualDep(&flags)) {
		BOOL dep_on = (flags & MEM_EXECUTE_OPTION_DISABLE) && !(flags & MEM_EXECUTE_OPTION_ENABLE);
		__try {
			*lpFlags = (dep_on ? PROCESS_DEP_ENABLE : 0) | ((flags & MEM_EXECUTE_OPTION_DISABLE_THUNK_EMULATION) ? PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION : 0);
			*lpPermanent = (flags & MEM_EXECUTE_OPTION_PERMANENT) ? TRUE : FALSE;
			ret = TRUE;
		}
		__except(EXCEPTION_EXECUTE_HANDLER) {
			ret = Old_GetProcessDEPPolicy(hProcess, lpFlags, lpPermanent);
		}
	}
	else
		ret = Old_GetProcessDEPPolicy(hProcess, lpFlags, lpPermanent);

	LOQ_bool("process", "phi", "ProcessHandle", hProcess, "Flags", (ret && lpFlags) ? *lpFlags : 0, "Permanent", (ret && lpPermanent) ? *lpPermanent : 0);

	return ret;
}
#endif

HOOKDEF(NTSTATUS, WINAPI, NtQueryInformationProcess,
	IN HANDLE ProcessHandle,
	IN PROCESSINFOCLASS ProcessInformationClass,
	OUT PVOID ProcessInformation,
	IN ULONG ProcessInformationLength,
	OUT PULONG ReturnLength OPTIONAL
) {
	NTSTATUS ret = Old_NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
	LOQ_ntstatus("process", "ib", "ProcessInformationClass", ProcessInformationClass, "ProcessInformation", ProcessInformationLength, ProcessInformation);
	return ret;
}

#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#define SMBIOS_PROVIDER			0x52534D42	// 'RSMB'
#define SMBIOS_MEMORY_DEVICE	17
#define SMBIOS_END_OF_TABLE		127
#define SMBIOS_MEMORY_DEVICE_LENGTH	0x1B	// up to PartNumber (SMBIOS 2.3)

typedef struct _FIRMWARE_TABLE_INFORMATION {
	ULONG ProviderSignature;
	ULONG Action;
	ULONG TableID;
	ULONG TableBufferLength;
	UCHAR TableBuffer[ANYSIZE_ARRAY];
} FIRMWARE_TABLE_INFORMATION, *PFIRMWARE_TABLE_INFORMATION;

typedef struct _RAW_SMBIOS_DATA {
	BYTE Used20CallingMethod;
	BYTE MajorVersion;
	BYTE MinorVersion;
	BYTE DmiRevision;
	DWORD Length;
	BYTE Table[ANYSIZE_ARRAY];
} RAW_SMBIOS_DATA, *PRAW_SMBIOS_DATA;

// Copy an SMBIOS table giving populated memory devices the speed, manufacturer, serial and part number that every
// physical module reports: hypervisors leave them out. Returns the new length, 0 if the table is malformed.
static DWORD FillMemoryDevices(PBYTE Out, DWORD OutSize, const BYTE *In, DWORD InSize)
{
	static const char *Strings[] = { "Samsung", "03A1C7E5", "M378A5244CB0-CTD" };
	static const BYTE Fields[] = { 0x17, 0x18, 0x1A };	// Manufacturer, SerialNumber, PartNumber
	DWORD i = 0, o = 0;

	while (i + 4 <= InSize) {
		BYTE Type = In[i], Length = In[i + 1];
		DWORD End = i + Length;
		BYTE Count = 0;

		if (Length < 4)
			return 0;
		while (End + 1 < InSize && (In[End] || In[End + 1])) {
			if (!In[End])
				Count++;
			End++;
		}
		if (End + 1 >= InSize)
			return 0;
		if (End > i + Length)
			Count++;
		// room for this structure, its strings and the ones we may add
		if (o + (End - i) + 128 > OutSize)
			return 0;

		PBYTE Device = Out + o;
		memcpy(Device, In + i, Length);
		o += Length;
		BOOL Populated = Type == SMBIOS_MEMORY_DEVICE && Length >= 0x15 && *(PWORD)(Device + 0x0C);
		if (Populated && Length < SMBIOS_MEMORY_DEVICE_LENGTH) {
			memset(Out + o, 0, SMBIOS_MEMORY_DEVICE_LENGTH - Length);
			o += SMBIOS_MEMORY_DEVICE_LENGTH - Length;
			Device[1] = SMBIOS_MEMORY_DEVICE_LENGTH;
		}
		if (End > i + Length) {
			memcpy(Out + o, In + i + Length, End - (i + Length));
			o += End - (i + Length);
			Out[o++] = 0;
		}
		if (Populated) {
			if (!*(PWORD)(Device + 0x15))
				*(PWORD)(Device + 0x15) = 2666;
			for (unsigned int f = 0; f < ARRAYSIZE(Fields); f++) {
				if (Device[Fields[f]])
					continue;
				size_t Size = strlen(Strings[f]) + 1;
				memcpy(Out + o, Strings[f], Size);
				o += (DWORD)Size;
				Device[Fields[f]] = ++Count;
			}
		}
		if (!Count)
			Out[o++] = 0;
		Out[o++] = 0;
		i = End + 2;
		if (Type == SMBIOS_END_OF_TABLE)
			break;
	}

	return o;
}

typedef NTSTATUS (WINAPI *NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);

// The raw SMBIOS table as the sample should see it, NULL to use the real one. To be freed by the caller.
static PRAW_SMBIOS_DATA GetSpoofedSmbios(NtQuerySystemInformation_t Query, PULONG Size)
{
	const ULONG BufferSize = 0x20000;
	PRAW_SMBIOS_DATA Spoofed = NULL;
	PFIRMWARE_TABLE_INFORMATION Info = Query ? calloc(1, BufferSize) : NULL;

	if (!Info)
		return NULL;
	Info->ProviderSignature = SMBIOS_PROVIDER;
	Info->Action = 1;	// SystemFirmwareTable_Get
	Info->TableBufferLength = BufferSize - FIELD_OFFSET(FIRMWARE_TABLE_INFORMATION, TableBuffer);

	ULONG ReturnLength = 0;
	NTSTATUS Status = Query(SystemFirmwareTableInformation, Info, BufferSize, &ReturnLength);
	PRAW_SMBIOS_DATA Raw = (PRAW_SMBIOS_DATA)Info->TableBuffer;

	if (NT_SUCCESS(Status) && Info->TableBufferLength > (ULONG)FIELD_OFFSET(RAW_SMBIOS_DATA, Table) && Raw->Length <= Info->TableBufferLength - FIELD_OFFSET(RAW_SMBIOS_DATA, Table)) {
		DWORD OutSize = Raw->Length + 0x4000;
		Spoofed = calloc(1, FIELD_OFFSET(RAW_SMBIOS_DATA, Table) + OutSize);
		if (Spoofed) {
			memcpy(Spoofed, Raw, FIELD_OFFSET(RAW_SMBIOS_DATA, Table));
			Spoofed->Length = FillMemoryDevices(Spoofed->Table, OutSize, Raw->Table, Raw->Length);
			*Size = FIELD_OFFSET(RAW_SMBIOS_DATA, Table) + Spoofed->Length;
			if (!Spoofed->Length) {
				free(Spoofed);
				Spoofed = NULL;
			}
		}
	}
	free(Info);
	return Spoofed;
}

HOOKDEF(NTSTATUS, WINAPI, NtQuerySystemInformation,
	_In_ ULONG SystemInformationClass,
	_Inout_ PVOID SystemInformation,
	_In_ ULONG SystemInformationLength,
	_Out_opt_ PULONG ReturnLength
) {
	NTSTATUS ret;
	char *buf;
	lasterror_t lasterror;
	ENSURE_ULONG(ReturnLength);

	if (!g_config.no_stealth && SystemInformationClass == SystemFirmwareTableInformation && SystemInformation &&
		SystemInformationLength >= (ULONG)FIELD_OFFSET(FIRMWARE_TABLE_INFORMATION, TableBuffer)) {
		PFIRMWARE_TABLE_INFORMATION Info = (PFIRMWARE_TABLE_INFORMATION)SystemInformation;
		ULONG Size = 0;
		PRAW_SMBIOS_DATA Smbios = NULL;
		if (Info->ProviderSignature == SMBIOS_PROVIDER && Info->Action == 1)
			Smbios = GetSpoofedSmbios((NtQuerySystemInformation_t)Old_NtQuerySystemInformation, &Size);
		if (Smbios) {
			ret = STATUS_BUFFER_TOO_SMALL;
			if (SystemInformationLength - FIELD_OFFSET(FIRMWARE_TABLE_INFORMATION, TableBuffer) >= Size) {
				memcpy(Info->TableBuffer, Smbios, Size);
				ret = STATUS_SUCCESS;
			}
			Info->TableBufferLength = Size;
			*ReturnLength = FIELD_OFFSET(FIRMWARE_TABLE_INFORMATION, TableBuffer) + Size;
			free(Smbios);
			LOQ_ntstatus("misc", "i", "SystemInformationClass", SystemInformationClass);
			return ret;
		}
	}

	if (SystemInformationClass != SystemProcessInformation || SystemInformation == NULL) {
normal_call:
		ret = Old_NtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
		LOQ_ntstatus("misc", "i", "SystemInformationClass", SystemInformationClass);

		if (!g_config.no_stealth && SystemInformationClass == SystemHypervisorDetailInformation) {
			if (SystemInformation && SystemInformationLength > 0) {
				memset(SystemInformation, 0, SystemInformationLength);
			}
			if (ReturnLength) {
				*ReturnLength = 0;
			}
			return 0xC0000003L; // STATUS_INVALID_INFO_CLASS
		}

		if (!g_config.no_stealth && SystemInformationClass == SystemBasicInformation && SystemInformationLength >= sizeof(SYSTEM_BASIC_INFORMATION) && NT_SUCCESS(ret)) {
			PSYSTEM_BASIC_INFORMATION p = (PSYSTEM_BASIC_INFORMATION)SystemInformation;
			unsigned int target_cpus = g_config.spoofed_cpu_count > 127 ? 127 : g_config.spoofed_cpu_count;
			if ((unsigned char)p->NumberOfProcessors < target_cpus)
				p->NumberOfProcessors = (CCHAR)target_cpus;
		}

		/* This is nearly arbitrary and simply designed to test whether the Upatre author(s) or others
		are reading this code */
		if (!g_config.no_stealth && SystemInformationClass == SystemProcessorPerformanceInformation &&
			NT_SUCCESS(ret) && SystemInformationLength >= (sizeof(LARGE_INTEGER) * 3)) {
			PSYSTEM_PROCESSOR_PERFORMANCE_INFORMATION perf_info = (PSYSTEM_PROCESSOR_PERFORMANCE_INFORMATION)SystemInformation;
			perf_info->IdleTime.HighPart |= 2;
		}
		else if (!g_config.no_stealth && SystemInformationClass == SystemPerformanceInformation &&
			NT_SUCCESS(ret) && SystemInformationLength >= sizeof(LARGE_INTEGER)) {
			PLARGE_INTEGER perf_info = (PLARGE_INTEGER)SystemInformation;
			perf_info->HighPart |= 2;
		}

		return ret;
	}

	get_lasterrors(&lasterror);
	buf = calloc(1, SystemInformationLength);
	set_lasterrors(&lasterror);
	if (buf == NULL)
		goto normal_call;

	ret = Old_NtQuerySystemInformation(SystemInformationClass, buf, SystemInformationLength, ReturnLength);
	LOQ_ntstatus("misc", "i", "SystemInformationClass", SystemInformationClass);

	if (SystemInformationLength >= sizeof(SYSTEM_PROCESS_INFORMATION) && NT_SUCCESS(ret)) {
		PSYSTEM_PROCESS_INFORMATION our_p = (PSYSTEM_PROCESS_INFORMATION)buf;
		char *their_last_p = NULL;
		char *their_p = (char *)SystemInformation;
		ULONG lastlen = 0;
		while (1) {
			if (!is_protected_pid((DWORD)(ULONG_PTR)our_p->UniqueProcessId)) {
				PSYSTEM_PROCESS_INFORMATION tmp;
				if (our_p->NextEntryOffset)
					lastlen = our_p->NextEntryOffset;
				else
					lastlen = *ReturnLength - (ULONG)((char *)our_p - buf);
				// make sure we copy all data associated with the entry
				memcpy(their_p, our_p, lastlen);
				tmp = (PSYSTEM_PROCESS_INFORMATION)their_p;
				tmp->NextEntryOffset = lastlen;
				// adjust the only pointer field in the struct so that it points into the user's buffer,
				// but only if the pointer exists, otherwise we'd rewrite a NULL pointer to something not NULL
				if (tmp->ImageName.Buffer)
					tmp->ImageName.Buffer = (PWSTR)(((ULONG_PTR)tmp->ImageName.Buffer - (ULONG_PTR)our_p) + (ULONG_PTR)their_p);
				their_last_p = their_p;
				their_p += lastlen;
			}
			if (!our_p->NextEntryOffset)
				break;
			our_p = (PSYSTEM_PROCESS_INFORMATION)((PCHAR)our_p + our_p->NextEntryOffset);
		}
		if (their_last_p) {
			PSYSTEM_PROCESS_INFORMATION tmp;
			tmp = (PSYSTEM_PROCESS_INFORMATION)their_last_p;
			*ReturnLength = (ULONG)(their_last_p + tmp->NextEntryOffset - (char *)SystemInformation);
			tmp->NextEntryOffset = 0;
		}
	}

	free(buf);

	return ret;
}

static GUID _CLSID_DiskDrive = { 0x4d36e967, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_CDROM = { 0x4d36e965, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_Display = { 0x4d36e968, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_FDC = { 0x4d36e969, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_HDC = { 0x4d36e96a, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };
static GUID _CLSID_FloppyDisk = { 0x4d36e980, 0xe325, 0x11ce, 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 };

static char *known_object(IID *cls)
{
	if (!memcmp(cls, &_CLSID_DiskDrive, sizeof(*cls)))
		return "DiskDrive";
	else if (!memcmp(cls, &_CLSID_CDROM, sizeof(*cls)))
		return "CDROM";
	else if (!memcmp(cls, &_CLSID_Display, sizeof(*cls)))
		return "Display";
	else if (!memcmp(cls, &_CLSID_FDC, sizeof(*cls)))
		return "FDC";
	else if (!memcmp(cls, &_CLSID_HDC, sizeof(*cls)))
		return "HDC";
	else if (!memcmp(cls, &_CLSID_FloppyDisk, sizeof(*cls)))
		return "FloppyDisk";

	return NULL;
}

HOOKDEF(HDEVINFO, WINAPI, SetupDiGetClassDevsA,
	_In_opt_ const GUID   *ClassGuid,
	_In_opt_	   PCSTR Enumerator,
	_In_opt_	   HWND   hwndParent,
	_In_		   DWORD  Flags
) {
	IID id1;
	char idbuf[40];
	char *known;
	lasterror_t lasterror;
	HDEVINFO ret = Old_SetupDiGetClassDevsA(ClassGuid, Enumerator, hwndParent, Flags);

	get_lasterrors(&lasterror);

	if (ClassGuid) {
		memcpy(&id1, ClassGuid, sizeof(id1));
		uuid_to_string(id1, idbuf);

		if ((known = known_object(&id1)))
			LOQ_handle("misc", "ss", "ClassGuid", idbuf, "Known", known);
		else
			LOQ_handle("misc", "s", "ClassGuid", idbuf);

		set_lasterrors(&lasterror);
	}
	return ret;
}

HOOKDEF(HDEVINFO, WINAPI, SetupDiGetClassDevsW,
	_In_opt_ const GUID   *ClassGuid,
	_In_opt_	   PCWSTR Enumerator,
	_In_opt_	   HWND   hwndParent,
	_In_		   DWORD  Flags
) {
	IID id1;
	char idbuf[40];
	char *known;
	lasterror_t lasterror;

	get_lasterrors(&lasterror);

	HDEVINFO ret = Old_SetupDiGetClassDevsW(ClassGuid, Enumerator, hwndParent, Flags);
	if (ClassGuid) {
		memcpy(&id1, ClassGuid, sizeof(id1));
		uuid_to_string(id1, idbuf);

		if ((known = known_object(&id1)))
			LOQ_handle("misc", "ss", "ClassGuid", idbuf, "Known", known);
		else
			LOQ_handle("misc", "s", "ClassGuid", idbuf);

		set_lasterrors(&lasterror);
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, SetupDiGetDeviceRegistryPropertyA,
	_In_	  HDEVINFO		 DeviceInfoSet,
	_In_	  PSP_DEVINFO_DATA DeviceInfoData,
	_In_	  DWORD			Property,
	_Out_opt_ PDWORD		   PropertyRegDataType,
	_Out_opt_ PBYTE			PropertyBuffer,
	_In_	  DWORD			PropertyBufferSize,
	_Out_opt_ PDWORD		   RequiredSize
) {
	BOOL ret;
	ENSURE_DWORD(PropertyRegDataType);
	ENSURE_DWORD(RequiredSize);

	ret = Old_SetupDiGetDeviceRegistryPropertyA(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);

	if (!g_config.no_stealth && ret && PropertyBuffer) {
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "VBOX", "DELL_");
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "QEMU", "DELL");
		replace_ci_string_in_buf(PropertyBuffer, *RequiredSize, "VMWARE", "DELL__");
	}

	if (PropertyBuffer)
		LOQ_bool("misc", "ir", "Property", Property, "PropertyBuffer", *PropertyRegDataType, PropertyBufferSize, PropertyBuffer);

	return ret;
}


HOOKDEF(BOOL, WINAPI, SetupDiGetDeviceRegistryPropertyW,
	_In_	  HDEVINFO		 DeviceInfoSet,
	_In_	  PSP_DEVINFO_DATA DeviceInfoData,
	_In_	  DWORD			Property,
	_Out_opt_ PDWORD		   PropertyRegDataType,
	_Out_opt_ PBYTE			PropertyBuffer,
	_In_	  DWORD			PropertyBufferSize,
	_Out_opt_ PDWORD		   RequiredSize
) {
	BOOL ret;
	ENSURE_DWORD(PropertyRegDataType);
	ENSURE_DWORD(RequiredSize);

	ret = Old_SetupDiGetDeviceRegistryPropertyW(DeviceInfoSet, DeviceInfoData, Property, PropertyRegDataType, PropertyBuffer, PropertyBufferSize, RequiredSize);

	if (!g_config.no_stealth && ret && PropertyBuffer) {
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"VBOX", L"DELL_");
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"QEMU", L"DELL");
		replace_ci_wstring_in_buf((PWCHAR)PropertyBuffer, *RequiredSize / sizeof(WCHAR), L"VMWARE", L"DELL__");
	}

	if (PropertyBuffer)
		LOQ_bool("misc", "iR", "Property", Property, "PropertyBuffer", *PropertyRegDataType, PropertyBufferSize, PropertyBuffer);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SetupDiBuildDriverInfoList,
	_In_	HDEVINFO		 DeviceInfoSet,
	_Inout_ PSP_DEVINFO_DATA DeviceInfoData,
	_In_	DWORD			DriverType
) {
	BOOL ret;
	ret = Old_SetupDiBuildDriverInfoList(DeviceInfoSet, DeviceInfoData, DriverType);
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, DecodeImageEx,
	__in PVOID pStream, // IStream *
	__in PVOID pMap, // IMapMIMEToCLSID *
	__in PVOID pEventSink, // IUnknown *
	__in_opt LPCWSTR pszMIMETypeParam
) {
	HRESULT ret = Old_DecodeImageEx(pStream, pMap, pEventSink, pszMIMETypeParam);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, DecodeImage,
	__in PVOID pStream, // IStream *
	__in PVOID pMap, // IMapMIMEToCLSID *
	__in PVOID pEventSink // IUnknown *
) {
	HRESULT ret = Old_DecodeImage(pStream, pMap, pEventSink);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, LsaOpenPolicy,
	PLSA_UNICODE_STRING SystemName,
	PVOID ObjectAttributes,
	ACCESS_MASK DesiredAccess,
	PVOID PolicyHandle
) {
	NTSTATUS ret = Old_LsaOpenPolicy(SystemName, ObjectAttributes, DesiredAccess, PolicyHandle);
	LOQ_ntstatus("misc", "");
	return ret;
}

HOOKDEF(DWORD, WINAPI, WNetGetProviderNameW,
	__in DWORD dwNetType,
	__out LPWSTR lpProviderName,
	__inout LPDWORD lpBufferSize
) {
	DWORD ret;
	WCHAR *tmp = calloc(1, (*lpBufferSize + 1) * sizeof(wchar_t));

	if (tmp == NULL)
		return Old_WNetGetProviderNameW(dwNetType, lpProviderName, lpBufferSize);

	ret = Old_WNetGetProviderNameW(dwNetType, tmp, lpBufferSize);

	LOQ_zero("misc", "iu", "NetType", dwNetType, "ProviderName", ret == NO_ERROR ? tmp : L"");

	// WNNC_NET_RDR2SAMPLE, used for vbox detection
	if (!g_config.no_stealth && ret && dwNetType == 0x250000) {
		lasterror_t lasterrors;

		ret = ERROR_NO_NETWORK;
		lasterrors.Win32Error = ERROR_NO_NETWORK;
		lasterrors.NtstatusError = STATUS_ENTRYPOINT_NOT_FOUND;
		lasterrors.Eflags = 0;
	}
	else if (ret == NO_ERROR && lpProviderName) {
		wcscpy(lpProviderName, tmp);
	}

	free(tmp);

	return ret;
}

HOOKDEF(DWORD, WINAPI, RasValidateEntryNameW,
	_In_ LPCWSTR lpszPhonebook,
	_In_ LPCWSTR lpszEntry
) {
	DWORD ret = Old_RasValidateEntryNameW(lpszPhonebook, lpszEntry);
	LOQ_zero("misc", "uu", "Phonebook", lpszPhonebook, "Entry", lpszEntry);
	return ret;
}

HOOKDEF(DWORD, WINAPI, RasConnectionNotificationW,
	_In_ PVOID hrasconn,
	_In_ HANDLE   hEvent,
	_In_ DWORD	dwFlags
) {
	DWORD ret = Old_RasConnectionNotificationW(hrasconn, hEvent, dwFlags);
	LOQ_zero("misc", "");
	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemTimeToTzSpecificLocalTime,
	_In_opt_ LPTIME_ZONE_INFORMATION lpTimeZone,
	_In_	 LPSYSTEMTIME			lpUniversalTime,
	_Out_	LPSYSTEMTIME			lpLocalTime
) {
	BOOL ret = Old_SystemTimeToTzSpecificLocalTime(lpTimeZone, lpUniversalTime, lpLocalTime);
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(HRESULT, WINAPI, CLSIDFromProgID,
	_In_ LPCOLESTR lpszProgID,
	_Out_ LPCLSID lpclsid
) {
	HRESULT ret = Old_CLSIDFromProgID(lpszProgID, lpclsid);
	LOQ_hresult("misc", "u", "ProgID", lpszProgID);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, CLSIDFromProgIDEx,
	_In_ LPCOLESTR lpszProgID,
	_Out_ LPCLSID lpclsid
) {
	HRESULT ret = Old_CLSIDFromProgIDEx(lpszProgID, lpclsid);
	LOQ_hresult("misc", "u", "ProgID", lpszProgID);
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetCurrentHwProfileW,
	_Out_ LPHW_PROFILE_INFO lpHwProfileInfo
) {
	BOOL ret = Old_GetCurrentHwProfileW(lpHwProfileInfo);
	LOQ_bool("misc", "uu", "ProfileGUID", lpHwProfileInfo->szHwProfileGuid, "ProfileName", lpHwProfileInfo->szHwProfileName);
	return ret;
}

HOOKDEF(BOOL, WINAPI, IsUserAdmin,
	void
) {
	BOOL ret = Old_IsUserAdmin();
	LOQ_bool("misc", "");
	return ret;
}

HOOKDEF(void, WINAPI, GlobalMemoryStatus,
	_Out_ LPMEMORYSTATUS lpBuffer
) {
	BOOL ret = TRUE;
	Old_GlobalMemoryStatus(lpBuffer);
	if (!g_config.no_stealth && lpBuffer->dwTotalPhys < SPOOFED_RAM)
		lpBuffer->dwTotalPhys = (SIZE_T)SPOOFED_RAM;
	LOQ_void("misc", "ii", "MemoryLoad", lpBuffer->dwMemoryLoad, "TotalPhysicalMB", lpBuffer->dwTotalPhys / (1024 * 1024));
}

HOOKDEF(BOOL, WINAPI, GlobalMemoryStatusEx,
	_Out_ LPMEMORYSTATUSEX lpBuffer
) {
	BOOL ret = Old_GlobalMemoryStatusEx(lpBuffer);
	if (ret && !g_config.no_stealth && lpBuffer->ullTotalPhys < SPOOFED_RAM)
		lpBuffer->ullTotalPhys = SPOOFED_RAM;
	LOQ_void("misc", "ii", "MemoryLoad", lpBuffer->dwMemoryLoad, "TotalPhysicalMB", lpBuffer->ullTotalPhys / (1024 * 1024));
	return ret;
}

HOOKDEF(BOOL, WINAPI, GetPhysicallyInstalledSystemMemory,
	_Out_ PULONGLONG TotalMemoryInKilobytes
) {
	BOOL ret = Old_GetPhysicallyInstalledSystemMemory(TotalMemoryInKilobytes);
	if (ret && !g_config.no_stealth && (*TotalMemoryInKilobytes * 1024) < SPOOFED_RAM)
		*TotalMemoryInKilobytes = SPOOFED_RAM / 1024;
	LOQ_void("misc", "i", "TotalMemoryInKilobytes", *TotalMemoryInKilobytes);
	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemParametersInfoA,
	_In_	UINT  uiAction,
	_In_	UINT  uiParam,
	_Inout_ PVOID pvParam,
	_In_	UINT  fWinIni
) {
	BOOL ret = Old_SystemParametersInfoA(uiAction, uiParam, pvParam, fWinIni);
	if (ret && (uiAction == SPI_SETDESKWALLPAPER || uiAction == SPI_GETDESKWALLPAPER))
		LOQ_bool("misc", "hhs", "Action", uiAction, "uiParam", uiParam, "pvParam", pvParam);
	else
		LOQ_bool("misc", "hh", "Action", uiAction, "uiParam", uiParam);

	return ret;
}

HOOKDEF(BOOL, WINAPI, SystemParametersInfoW,
	_In_	UINT  uiAction,
	_In_	UINT  uiParam,
	_Inout_ PVOID pvParam,
	_In_	UINT  fWinIni
) {
	BOOL ret = Old_SystemParametersInfoW(uiAction, uiParam, pvParam, fWinIni);
	if (ret && (uiAction == SPI_SETDESKWALLPAPER || uiAction == SPI_GETDESKWALLPAPER))
		LOQ_bool("misc", "hhu", "Action", uiAction, "uiParam", uiParam, "pvParam", pvParam);
	else
		LOQ_bool("misc", "hh", "Action", uiAction, "uiParam", uiParam);

	return ret;
}

HOOKDEF(HRESULT, WINAPI, PStoreCreateInstance,
	_Out_ PVOID **ppProvider,
	_In_  VOID *pProviderID,
	_In_  VOID *pReserved,
	_In_  DWORD dwFlags
) {
	HRESULT ret = Old_PStoreCreateInstance(ppProvider, pProviderID, pReserved, dwFlags);
	LOQ_hresult("misc", "");
	return ret;
}

HOOKDEF(void, WINAPIV, srand,
	unsigned int seed
)
{
	int ret = 0;	// needed for LOQ_void

	Old_srand(seed);

	LOQ_void("misc", "h", "seed", seed);
}

HOOKDEF(LPSTR, WINAPI, lstrcpynA,
  _Out_ LPSTR   lpString1,
  _In_  LPSTR   lpString2,
  _In_  int	 iMaxLength
)
{
	LPSTR ret;

	ret = Old_lstrcpynA(lpString1, lpString2, iMaxLength);

	LOQ_nonzero("misc", "u", "String", lpString1);

	return ret;
}

HOOKDEF(int, WINAPI, lstrcmpiA,
  _In_  LPCSTR   lpString1,
  _In_  LPCSTR   lpString2
)
{
	int ret;

	ret = Old_lstrcmpiA(lpString1, lpString2);

	LOQ_nonzero("misc", "ss", "String1", lpString1, "String2", lpString2);

	return ret;
}

HOOKDEF(HRSRC, WINAPI, FindResourceExA,
	HMODULE hModule,
	LPCSTR lpType,
	LPCSTR lpName,
	WORD wLanguage
)
{
	HRSRC ret = Old_FindResourceExA(hModule, lpType, lpName, wLanguage);

	char type_id[8];
	if (IS_INTRESOURCE(lpType)) {
		snprintf(type_id, sizeof type_id, "#%hu", (WORD)lpType);
		lpType = type_id;
	}

	char name_id[8];
	if (IS_INTRESOURCE(lpName)) {
		snprintf(name_id, sizeof name_id, "#%hu", (WORD)lpName);
		lpName = name_id;
	}

	LOQ_handle("misc", "pssh", "Module", hModule, "Type", lpType, "Name", lpName, "Language", wLanguage);

	return ret;
}

HOOKDEF(HRSRC, WINAPI, FindResourceExW,
	HMODULE hModule,
	LPCWSTR lpType,
	LPCWSTR lpName,
	WORD wLanguage
)
{
	HRSRC ret = Old_FindResourceExW(hModule, lpType, lpName, wLanguage);

	wchar_t type_id[8];
	if (IS_INTRESOURCE(lpType)) {
		swprintf_s(type_id, sizeof(type_id), L"#%hu", (WORD)lpType);
		lpType = type_id;
	}

	wchar_t name_id[8];
	if (IS_INTRESOURCE(lpName)) {
		swprintf_s(name_id, sizeof(name_id), L"#%hu", (WORD)lpName);
		lpName = name_id;
	}

	LOQ_handle("misc", "puuh", "Module", hModule, "Type", lpType, "Name", lpName, "Language", wLanguage);

	return ret;
}

HOOKDEF(HGLOBAL, WINAPI, LoadResource,
  _In_opt_ HMODULE hModule,
  _In_	 HRSRC   hResInfo
)
{
	HGLOBAL ret = Old_LoadResource(hModule, hResInfo);

	LOQ_handle("misc", "pp", "Module", hModule, "ResourceInfo", hResInfo);

	return ret;
}

HOOKDEF(LPVOID, WINAPI, LockResource,
  _In_ HGLOBAL hResData
)
{
	LPVOID ret = Old_LockResource(hResData);

	LOQ_nonnull("misc", "p", "ResourceData", hResData);

	return ret;
}

HOOKDEF(DWORD, WINAPI, SizeofResource,
	_In_opt_ HMODULE hModule,
	_In_	 HRSRC   hResInfo
)
{
	DWORD ret = Old_SizeofResource(hModule, hResInfo);

	LOQ_nonzero("misc", "pp", "ModuleHandle", hModule, "ResourceInfo", hResInfo);

	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumResourceTypesExA,
	_In_opt_ HMODULE		 hModule,
	_In_	 ENUMRESTYPEPROC lpEnumFunc,
	_In_	 LONG_PTR		lParam,
	_In_	 DWORD		   dwFlags,
	_In_	 LANGID		  LangId
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "ppphh",
		"ModuleHandle", hModule,
		"EnumFunc", lpEnumFunc,
		"Parameter", lParam,
		"Flags", dwFlags,
		"LangId", LangId
	);
	return Old_EnumResourceTypesExA(hModule, lpEnumFunc, lParam, dwFlags, LangId);;
}

HOOKDEF(BOOL, WINAPI, EnumResourceTypesExW,
	_In_opt_ HMODULE		 hModule,
	_In_	 ENUMRESTYPEPROC lpEnumFunc,
	_In_	 LONG_PTR		lParam,
	_In_	 DWORD		   dwFlags,
	_In_	 LANGID		  LangId
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "ppphh",
		"ModuleHandle", hModule,
		"EnumFunc", lpEnumFunc,
		"Parameter", lParam,
		"Flags", dwFlags,
		"LangId", LangId
	);
	return Old_EnumResourceTypesExW(hModule, lpEnumFunc, lParam, dwFlags, LangId);;
}

HOOKDEF(BOOL, WINAPI, EnumCalendarInfoA,
	CALINFO_ENUMPROCA lpCalInfoEnumProc,
	LCID			  Locale,
	CALID			 Calendar,
	CALTYPE		   CalType
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phhh",
		"CalInfoEnumProc", lpCalInfoEnumProc,
		"Locale", Locale,
		"Calendar", Calendar,
		"CalType", CalType
	);
	return Old_EnumCalendarInfoA(lpCalInfoEnumProc, Locale, Calendar, CalType);
}

HOOKDEF(BOOL, WINAPI, EnumCalendarInfoW,
	CALINFO_ENUMPROCA lpCalInfoEnumProc,
	LCID			  Locale,
	CALID			 Calendar,
	CALTYPE		   CalType
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phhh",
		"CalInfoEnumProc", lpCalInfoEnumProc,
		"Locale", Locale,
		"Calendar", Calendar,
		"CalType", CalType
	);
	return Old_EnumCalendarInfoW(lpCalInfoEnumProc, Locale, Calendar, CalType);
}

HOOKDEF(BOOL, WINAPI, EnumTimeFormatsA,
	TIMEFMT_ENUMPROCA lpTimeFmtEnumProc,
	LCID			  Locale,
	DWORD			 dwFlags
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phh",
		"TimeFmtEnumProc", lpTimeFmtEnumProc,
		"Locale", Locale,
		"Flags", dwFlags
	);
	return Old_EnumTimeFormatsA(lpTimeFmtEnumProc, Locale, dwFlags);
}

HOOKDEF(BOOL, WINAPI, EnumTimeFormatsW,
	TIMEFMT_ENUMPROCA lpTimeFmtEnumProc,
	LCID			  Locale,
	DWORD			 dwFlags
) {
	BOOL ret = TRUE;
	LOQ_bool("misc", "phh",
		"TimeFmtEnumProc", lpTimeFmtEnumProc,
		"Locale", Locale,
		"Flags", dwFlags
	);
	return Old_EnumTimeFormatsW(lpTimeFmtEnumProc, Locale, dwFlags);
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateTransaction,
	PHANDLE			TransactionHandle,
	ACCESS_MASK		DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	LPGUID			 Uow,
	HANDLE			 TmHandle,
	ULONG			  CreateOptions,
	ULONG			  IsolationLevel,
	ULONG			  IsolationFlags,
	PLARGE_INTEGER	 Timeout,
	PUNICODE_STRING	Description
) {
	NTSTATUS ret = Old_NtCreateTransaction(TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle, CreateOptions, IsolationLevel, IsolationFlags, Timeout, Description);
	LOQ_ntstatus("misc", "PhObphhhio",
		"TransactionHandle", TransactionHandle,
		"DesiredAccess", DesiredAccess,
		"ObjectAttributes", ObjectAttributes,
		"UnitOfWork", sizeof (GUID), Uow,
		"TmHandle", TmHandle,
		"CreateOptions", CreateOptions,
		"IsolationLevel", IsolationLevel,
		"IsolationFlags", IsolationFlags,
		"Timeout", Timeout,
		"Description", Description
	);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenTransaction,
	PHANDLE			TransactionHandle,
	ACCESS_MASK		DesiredAccess,
	POBJECT_ATTRIBUTES ObjectAttributes,
	LPGUID			 Uow,
	HANDLE			 TmHandle
) {
	NTSTATUS ret = Old_NtOpenTransaction(TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle);
	LOQ_ntstatus("misc", "PhObp",
		"TransactionHandle", TransactionHandle,
		"DesiredAccess", DesiredAccess,
		"ObjectAttributes", ObjectAttributes,
		"UnitOfWork", sizeof (GUID), Uow,
		"TmHandle", TmHandle
	);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtRollbackTransaction,
	HANDLE  TransactionHandle,
	BOOLEAN Wait
) {
	NTSTATUS ret = Old_NtRollbackTransaction(TransactionHandle, Wait);
	LOQ_ntstatus("misc", "pi", "TransactionHandle", TransactionHandle, "Wait", Wait);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCommitTransaction,
	HANDLE  TransactionHandle,
	BOOLEAN Wait
) {
	NTSTATUS ret = Old_NtCommitTransaction(TransactionHandle, Wait);
	LOQ_ntstatus("misc", "pi", "TransactionHandle", TransactionHandle, "Wait", Wait);
	return ret;
}

HOOKDEF(BOOL, WINAPI, RtlSetCurrentTransaction,
	_In_ HANDLE	 TransactionHandle
) {
	BOOL ret = Old_RtlSetCurrentTransaction(TransactionHandle);
	LOQ_bool("misc", "p", "TransactionHandle", TransactionHandle);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, OleConvertOLESTREAMToIStorage,
	IN LPOLESTREAM		  lpolestream,
	OUT LPSTORAGE		   pstg,
	IN const DVTARGETDEVICE *ptd
) {
	void *buf = NULL; uintptr_t len = 0;

	HRESULT ret = Old_OleConvertOLESTREAMToIStorage(lpolestream, pstg, ptd);

#ifndef _WIN64
	if (lpolestream != NULL) {
		buf = (PVOID)*((uint8_t *) lpolestream + 8);
		len = *((uint8_t *) lpolestream + 12);
	}
#endif

	LOQ_bool("misc", "b", "OLE2", len, buf);
	return ret;
}

HOOKDEF(HANDLE, WINAPI, HeapCreate,
  _In_ DWORD  flOptions,
  _In_ SIZE_T dwInitialSize,
  _In_ SIZE_T dwMaximumSize
)
{
	HANDLE ret;
	ret = Old_HeapCreate(flOptions, dwInitialSize, dwMaximumSize);
	LOQ_nonnull("misc", "ihh", "Options", flOptions, "InitialSize", dwInitialSize, "MaximumSize", dwMaximumSize);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsAlloc,
	_In_ PFLS_CALLBACK_FUNCTION lpCallback
) {
	BOOL ret = Old_FlsAlloc(lpCallback);
	LOQ_bool("misc", "p", "Callback", lpCallback);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsSetValue,
	_In_	 DWORD dwFlsIndex,
	_In_opt_ PVOID lpFlsData
) {
	BOOL ret = Old_FlsSetValue(dwFlsIndex, lpFlsData);
	LOQ_bool("misc", "ip", "Index", dwFlsIndex, "Data", lpFlsData);
	return ret;
}


HOOKDEF(PVOID, WINAPI, FlsGetValue,
	_In_	 DWORD dwFlsIndex
) {
	PVOID ret = Old_FlsGetValue(dwFlsIndex);
	LOQ_nonnull("misc", "ip", "Index", dwFlsIndex, "ReturnValue", ret);
	return ret;
}

HOOKDEF(BOOL, WINAPI, FlsFree,
	_In_	 DWORD dwFlsIndex
) {
	BOOL ret = Old_FlsFree(dwFlsIndex);
	LOQ_bool("misc", "ip", "Index", dwFlsIndex);
	return ret;
}


HOOKDEF(PVOID, WINAPI, LocalAlloc,
	_In_ UINT uFlags,
	_In_ SIZE_T uBytes)
{
	PVOID ret = Old_LocalAlloc(uFlags, uBytes);
	LOQ_nonnull("misc", "ii", "Flags", uFlags, "Bytes", uBytes);
	return ret;
}

HOOKDEF(VOID, WINAPI, LocalFree,
	HLOCAL hMem)
{
	int ret = 0;
	Old_LocalFree(hMem);
	LOQ_void("misc", "p", "SourceBuffer", hMem);
}

#define MSGFLT_ADD 1
#define MSGFLT_REMOVE 2
HOOKDEF(BOOL, WINAPI, ChangeWindowMessageFilter,
	UINT  message,
	DWORD dwFlag
)
{
	BOOL ret;
	if (dwFlag != MSGFLT_REMOVE && dwFlag != MSGFLT_ADD) {
		ret = FALSE;
		SetLastError(ERROR_INVALID_PARAMETER);
	}
	else
		ret = Old_ChangeWindowMessageFilter(message, dwFlag);
	LOQ_bool("misc", "ii", "message", message, "dwFlag", dwFlag);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, rtcEnvironBstr,
	struct envstruct *es
)
{
	LPWSTR ret = Old_rtcEnvironBstr(es);
	LOQ_bool("misc", "uu", "EnvVar", es->envstr, "EnvStr", ret);
	if (ret && !wcsicmp(es->envstr, L"userdomain"))
		// replace first char so it differs from computername
		*ret = '#';
	return ret;
}

HOOKDEF(HKL, WINAPI, GetKeyboardLayout,
	DWORD idThread
)
{
	HKL ret = Old_GetKeyboardLayout(idThread);
	if (g_config.lang)
		ret = (HKL)(DWORD_PTR)g_config.lang;
	const char* LanguageName = NULL;
	if (ret)
		LanguageName = GetLanguageName((LANGID)ret);
	if (LanguageName)
		LOQ_nonnull("misc", "ps", "KeyboardLayout", (DWORD_PTR)ret & 0xFFFF, "LanguageName", LanguageName);
	else
		LOQ_nonnull("misc", "p", "KeyboardLayout", (DWORD_PTR)ret & 0xFFFF);
	return ret;
}

HOOKDEF(VOID, WINAPI, RtlMoveMemory,
	_Out_	   VOID UNALIGNED *Destination,
	_In_  const VOID UNALIGNED *Source,
	_In_		SIZE_T		 Length
)
{
	int ret = 0;
	Old_RtlMoveMemory(Destination, Source, Length);
	LOQ_void("misc", "bppi", "Destination", Length, Destination, "Source", Source, "destination", Destination, "Length", Length);
	return;
}

HOOKDEF(void, WINAPI, OutputDebugStringA,
	LPCSTR lpOutputString
)
{
	int ret = 0;
	Old_OutputDebugStringA(lpOutputString);
	LOQ_void("misc", "s", "OutputString", lpOutputString);
	return;
}

HOOKDEF(void, WINAPI, OutputDebugStringW,
	LPCWSTR lpOutputString
)
{
	int ret = 0;
	Old_OutputDebugStringW(lpOutputString);
	LOQ_void("misc", "u", "OutputString", lpOutputString);
	return;
}

HOOKDEF(void, WINAPI, SysFreeString,
	BSTR bstrString
)
{
	int ret = 0;
	if (SysStringLen(bstrString) > 3)
		LOQ_void("misc", "u", "String", bstrString);
	Old_SysFreeString(bstrString);
	return;
}

HOOKDEF_NOTAIL(WINAPI, ScriptIsComplex,
	const WCHAR *pwcInChars,
	int cInChars,
	DWORD dwFlags
)
{
	DWORD ret = 0;
	if (cInChars > 1)
		LOQ_void("misc", "uii", "pwcInChars", pwcInChars, "cInChars", cInChars, "dwFlags", dwFlags);
	return ret;
}

HOOKDEF(int, WINAPI, StrCmpNICW,
	_In_ LPCWSTR pszStr1,
	_In_ LPCWSTR pszStr2,
	_In_ int nChar
)
{
	int ret;
	ret = Old_StrCmpNICW(pszStr1, pszStr2, nChar);
	LOQ_nonzero("misc", "uui", "String1", pszStr1, "String2", pszStr2, "nChar", nChar);
	return ret;
}

HOOKDEF(HRESULT, WINAPI, VarBstrCat,
	_In_ BSTR bstrLeft,
	_In_ BSTR bstrRight,
	_In_ LPBSTR pbstrResult
)
{
	HRESULT ret = Old_VarBstrCat(bstrLeft, bstrRight, pbstrResult);
	LOQ_void("misc", "uuu", "bstrLeft", bstrLeft, "bstrRight", bstrRight, "pbstrResult", *pbstrResult);
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, rtcCreateObject2,
	WORD *arg1,
	LPCOLESTR arg2,
	wchar_t arg3
)
{
	DWORD ret = 0;
	LOQ_void("misc", "u", "ProgID", arg2);
	return ret;
}

HOOKDEF(BOOL, WINAPI, RtlDosPathNameToNtPathName_U,
	_In_	   PCWSTR DosFileName,
	_Out_	  PUNICODE_STRING NtFileName,
	_Out_opt_  PWSTR* FilePath,
	_Out_opt_  VOID* DirectoryInfo
)
{
	BOOL ret = Old_RtlDosPathNameToNtPathName_U(DosFileName, NtFileName, FilePath, DirectoryInfo);
	LOQ_bool("misc", "u", "DosFileName", DosFileName);
	return ret;
}

HOOKDEF_NOTAIL(WINAPI, DownloadFile,
	LPCSTR url,
	LPCSTR path,
	int flag
)
{
	DWORD ret = 0;
	LOQ_void("network", "ssi", "URL", url,"Path", path, "Flag",flag);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryLicenseValue,
	__in		PUNICODE_STRING Name,
	__in_opt	ULONG* Type,
	__in_opt	PVOID Buffer,
	__in		ULONG Length,
	__in		ULONG* DataLength
) {
	WCHAR VMDetection[] = L"Kernel-VMDetection-Private";
	NTSTATUS ret = Old_NtQueryLicenseValue(Name, Type, Buffer, Length, DataLength);
	if (!g_config.no_stealth && NT_SUCCESS(ret) && Buffer && Name && Name->Buffer && Name->Length == sizeof(VMDetection) - sizeof(WCHAR) && !wcsncmp(Name->Buffer, VMDetection, Name->Length / sizeof(WCHAR)))
		*(PBOOL)Buffer = FALSE;
	LOQ_ntstatus("system", "oP", "Name", Name, "Type", Type);
	return ret;
}

HOOKDEF(LPSTR, WINAPI, GetCommandLineA,
	void
) {
	LPSTR ret = Old_GetCommandLineA();
	LOQ_nonnull("misc", "s", "CommandLine", ret);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, GetCommandLineW,
	void
) {
	LPWSTR ret = Old_GetCommandLineW();
	LOQ_nonnull("misc", "u", "CommandLine", ret);
	return ret;
}

HOOKDEF(LPWSTR, WINAPI, CommandLineToArgvW,
	__in LPWSTR lpCmdLine,
	__out int *pNumArgs
) {
	LPWSTR ret = Old_CommandLineToArgvW(lpCmdLine, pNumArgs);
	LOQ_nonnull("misc", "ui", "CommandLine", lpCmdLine, "NumArgs", *pNumArgs);
	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumDisplayDevicesA,
	_In_	LPCSTR  lpDevice,
	_In_	DWORD  iDevNum,
	_Out_   PDISPLAY_DEVICEA lpDisplayDevice,
	_In_	DWORD  dwFlags
) {
	const char* keywords[] = {
		"microsoft hyper-v video",
		"virtual",
		"vmware",
		"standard vga graphics adapter",
		"microsoft basic display adapter"
	};
	int keywords_size = sizeof(keywords) / sizeof(keywords[0]);

	const char replacement[] = "NVIDIA GeForce RTX 3060";

	BOOL ret = Old_EnumDisplayDevicesA(lpDevice, iDevNum, lpDisplayDevice, dwFlags);
	if (!g_config.no_stealth && ret && lpDisplayDevice) {
		for (int i = 0; i < keywords_size; i++) {
			if (stristr(lpDisplayDevice->DeviceString, keywords[i]) != NULL) {
				snprintf(lpDisplayDevice->DeviceString, strlen(replacement) + 1, replacement);
				break;
			}
		}
	}
	LOQ_bool("misc", "s", "DeviceString", lpDisplayDevice->DeviceString);
	return ret;
}

HOOKDEF(BOOL, WINAPI, EnumDisplayDevicesW,
	_In_opt_ LPCWSTR          lpDevice,
	_In_     DWORD            iDevNum,
	_Inout_  PDISPLAY_DEVICEW lpDisplayDevice,
	_In_     DWORD            dwFlags
) {
	static const wchar_t* keywords[] = {
		L"microsoft hyper-v video",
		L"virtual",
		L"vmware",
		L"standard vga graphics adapter",
		L"microsoft basic display adapter",
		L"virtualbox",
		L"vbox",
		L"qemu",
		L"citrix"
	};
	const int keywords_size = sizeof(keywords) / sizeof(keywords[0]);
	static const wchar_t replacement_string[] = L"NVIDIA GeForce RTX 3060";
	static const wchar_t replacement_id[] = L"PCI\\VEN_10DE&DEV_2504&SUBSYS_88371458&REV_A1";

	BOOL ret = Old_EnumDisplayDevicesW(lpDevice, iDevNum, lpDisplayDevice, dwFlags);

	if (!g_config.no_stealth && ret && lpDisplayDevice && lpDisplayDevice->cb >= sizeof(DISPLAY_DEVICEW)) {
		// Ensure DeviceString is null-terminated before scanning it
		lpDisplayDevice->DeviceString[_countof(lpDisplayDevice->DeviceString) - 1] = L'\0';

		for (int i = 0; i < keywords_size; i++) {
			if (wcsistr(lpDisplayDevice->DeviceString, keywords[i]) != NULL) {
				wcscpy_s(lpDisplayDevice->DeviceString, _countof(lpDisplayDevice->DeviceString), replacement_string);
				wcscpy_s(lpDisplayDevice->DeviceID, _countof(lpDisplayDevice->DeviceID), replacement_id);
				DebugOutput("EnumDisplayDevicesW: Spoofed virtual machine graphics adapter to %S.\n", replacement_string);
				break;
			}
		}
	}

	LOQ_bool("windows", "uiu", "Device", lpDevice, "DevNum", iDevNum, "DeviceString", lpDisplayDevice ? lpDisplayDevice->DeviceString : NULL);
	return ret;
}

HOOKDEF(UINT, WINAPI, MsiInstallProductA,
	_In_	LPCSTR	szPackagePath,
	_In_	LPCSTR	szCommandLine
) {
	UINT ret = Old_MsiInstallProductA(szPackagePath, szCommandLine);
	LOQ_zero("misc", "ss", "PackagePath", szPackagePath, "CommandLine", szCommandLine);
	return ret;
}

HOOKDEF(UINT, WINAPI, MsiInstallProductW,
	_In_	LPCWSTR	szPackagePath,
	_In_	LPCWSTR	szCommandLine
) {
	UINT ret = Old_MsiInstallProductW(szPackagePath, szCommandLine);
	LOQ_zero("misc", "uu", "PackagePath", szPackagePath, "CommandLine", szCommandLine);
	return ret;
}

HOOKDEF(ULONG, __fastcall, vDbgPrintExWithPrefixInternal,
	__in  PCH Prefix,
	__in  ULONG ComponentId,
	__in  ULONG Level,
	__in  PCHAR Format,
	__in  va_list arglist,
	__in  BOOLEAN HandleBreakpoint
) {
	UCHAR Buffer[512];
	size_t cb = strlen(Prefix);
	strcpy(Buffer, Prefix);
	cb = _vsnprintf(Buffer + cb, sizeof(Buffer) - cb, Format, arglist) + cb;

	if (cb == -1) {
		cb = sizeof(Buffer);
		Buffer[sizeof(Buffer) - 1] = '\n';
	}

	DebugOutput("%s", Buffer);

	return Old_vDbgPrintExWithPrefixInternal(Prefix, ComponentId, Level, Format, arglist, HandleBreakpoint);
}

HOOKDEF(DWORD, WINAPI, MapFileAndCheckSumA,
	_In_  PCSTR  Filename,
	_Out_ PDWORD HeaderSum,
	_Out_ PDWORD CheckSum
) {
	DWORD ret = Old_MapFileAndCheckSumA(Filename, HeaderSum, CheckSum);

	if (HeaderSum && CheckSum)
		*CheckSum = *HeaderSum;

	if (HeaderSum && CheckSum)
		LOQ_zero("misc", "fhh", "Filename", Filename, "HeaderSum", *HeaderSum, "CheckSum", *CheckSum);
	else
		LOQ_zero("misc", "f", "Filename", Filename);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtPowerInformation,
	__in		POWER_INFORMATION_LEVEL InformationLevel,
	__in_opt	PVOID				   InputBuffer,
	__in		ULONG				   InputBufferLength,
	__out_opt	PVOID				   OutputBuffer,
	__in		ULONG				   OutputBufferLength
) {
	NTSTATUS ret = Old_NtPowerInformation(InformationLevel, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength);
	if (!g_config.no_stealth && ret == 0 && OutputBuffer && InformationLevel == SystemPowerCapabilities && OutputBufferLength >= sizeof(SYSTEM_POWER_CAPABILITIES)) {
		// Most VM systems does not support either S0 or S3 sleep, which can be used to detect the presence of a VM.
		// S0, S4 and S5 being enabled is typical for a normal Modern Standby machine. 
		SYSTEM_POWER_CAPABILITIES* ptr = (SYSTEM_POWER_CAPABILITIES *)OutputBuffer;
		ptr->AoAc = 1;
		ptr->SystemS4 = 1;
		ptr->SystemS5 = 1;
		ptr->ThermalControl = 1;
	}
	LOQ_ntstatus("device", "ibb",
		"InformationLevel", InformationLevel,
		"InputBuffer", InputBufferLength, InputBuffer,
		"OutputBuffer", OutputBufferLength, OutputBuffer);
	return ret;
}

HOOKDEF(BOOL, WINAPI, OpenClipboard,
	_In_opt_ HWND hWndNewOwner
){
	BOOL ret = Old_OpenClipboard(hWndNewOwner);
	LOQ_bool("misc", ""); 
	return ret;
}

HOOKDEF(HANDLE, WINAPI, GetClipboardData,
	_In_ UINT uFormat
){
	HANDLE ret = Old_GetClipboardData(uFormat);
	if (ret == NULL)
		return ret;

	if (uFormat == CF_UNICODETEXT) {
		LPWSTR clip_buff = (LPWSTR)GlobalLock(ret);
		if (clip_buff == NULL)
			return ret;
		size_t textLen = wcsnlen(clip_buff, MAX_CLIPBOARD_BUFFER_OF_INTEREST) + 1;
		LPWSTR local_buff = (LPWSTR)malloc(textLen * sizeof(WCHAR));
		if (local_buff) {
			wcsncpy_s(local_buff, textLen, clip_buff, _TRUNCATE);
			GlobalUnlock(ret);
			LOQ_handle("misc", "iu", "Format", uFormat, "Data", local_buff);
			free(local_buff);
		} else {
			GlobalUnlock(ret);
		}
	} else if (uFormat == CF_TEXT || uFormat == CF_OEMTEXT) {
		char* clip_buff = (char*)GlobalLock(ret);
		if (clip_buff == NULL)
			return ret;
		size_t textLen = strnlen(clip_buff, MAX_CLIPBOARD_BUFFER_OF_INTEREST) + 1;
		char* local_buff = (char*)malloc(textLen * sizeof(char));
		if (local_buff) {
			strncpy_s(local_buff, textLen, clip_buff, _TRUNCATE);
			GlobalUnlock(ret);
			if (uFormat == CF_TEXT) {
				LOQ_handle("misc", "is", "Format", uFormat, "Data", local_buff);
			} else {
				char conv_buff[MAX_CLIPBOARD_BUFFER_OF_INTEREST];
				OemToCharBuffA(local_buff, conv_buff, (DWORD)MAX_CLIPBOARD_BUFFER_OF_INTEREST);
				LOQ_handle("misc", "is", "Format", uFormat, "Data", conv_buff);
			}
			free(local_buff);
		} else {
			GlobalUnlock(ret);
		}
	} else {
		LOQ_handle("misc", "i", "Format", uFormat);
	}
	return ret;
}

HOOKDEF(HANDLE, WINAPI, SetClipboardData,
	_In_	 UINT   uFormat,
	_In_opt_ HANDLE hMem
){
	// Log what the malware is writing before the call, since the system
	// takes ownership of hMem after SetClipboardData succeeds.
	if (hMem != NULL) {
		if (uFormat == CF_UNICODETEXT) {
			LPWSTR clip_buff = (LPWSTR)GlobalLock(hMem);
			if (clip_buff != NULL) {
				size_t textLen = wcsnlen(clip_buff, MAX_CLIPBOARD_BUFFER_OF_INTEREST) + 1;
				LPWSTR local_buff = (LPWSTR)malloc(textLen * sizeof(WCHAR));
				if (local_buff) {
					wcsncpy_s(local_buff, textLen, clip_buff, _TRUNCATE);
					GlobalUnlock(hMem);
					HANDLE ret = Old_SetClipboardData(uFormat, hMem);
					LOQ_handle("misc", "iu", "Format", uFormat, "Data", local_buff);
					free(local_buff);
					return ret;
				}
				GlobalUnlock(hMem);
			}
		} else if (uFormat == CF_TEXT || uFormat == CF_OEMTEXT) {
			char* clip_buff = (char*)GlobalLock(hMem);
			if (clip_buff != NULL) {
				size_t textLen = strnlen(clip_buff, MAX_CLIPBOARD_BUFFER_OF_INTEREST) + 1;
				char* local_buff = (char*)malloc(textLen * sizeof(char));
				if (local_buff) {
					strncpy_s(local_buff, textLen, clip_buff, _TRUNCATE);
					GlobalUnlock(hMem);
					HANDLE ret = Old_SetClipboardData(uFormat, hMem);
					if (uFormat == CF_TEXT) {
						LOQ_handle("misc", "is", "Format", uFormat, "Data", local_buff);
					} else {
						char conv_buff[MAX_CLIPBOARD_BUFFER_OF_INTEREST];
						OemToCharBuffA(local_buff, conv_buff, (DWORD)MAX_CLIPBOARD_BUFFER_OF_INTEREST);
						LOQ_handle("misc", "is", "Format", uFormat, "Data", conv_buff);
					}
					free(local_buff);
					return ret;
				}
				GlobalUnlock(hMem);
			}
		}
	}

	HANDLE ret = Old_SetClipboardData(uFormat, hMem);
	if (ret == NULL)
		return ret;
	LOQ_handle("misc", "i", "Format", uFormat);
	return ret;
}

static void OverwriteMemoryPattern(PBYTE buf, DWORD size, const char* pPattern, const char* pReplace) {
	if (!buf || size == 0 || !pPattern || !pReplace) return;
	size_t patLen = strlen(pPattern);
	size_t repLen = strlen(pReplace);
	if (patLen != repLen || patLen == 0 || (size_t)size < patLen) return;

	for (DWORD i = 0; i <= size - patLen; i++) {
		if (memcmp(&buf[i], pPattern, patLen) == 0) {
			memcpy(&buf[i], pReplace, patLen);
		}
	}
}

HOOKDEF(UINT, WINAPI, EnumSystemFirmwareTables,
	_In_  DWORD FirmwareTableProviderSignature,
	_Out_ PVOID FirmwareTableBuffer,
	_In_  DWORD BufferSize
) {
	UINT ret = Old_EnumSystemFirmwareTables(FirmwareTableProviderSignature, FirmwareTableBuffer, BufferSize);
	LOQ_void("misc", "");

	// Filter out WAET (Windows ACPI Emulated devices Table) from ACPI signatures list
	if (ret > 0 && FirmwareTableProviderSignature == 0x41435049 && FirmwareTableBuffer && BufferSize >= ret) {
		PDWORD pSigs = (PDWORD)FirmwareTableBuffer;
		UINT count = ret / sizeof(DWORD);
		UINT write_idx = 0;
		for (UINT i = 0; i < count; i++) {
			if (pSigs[i] == 0x54454157) { // 'WAET' in little-endian representation
				continue; // Skip WAET signature completely
			}
			pSigs[write_idx++] = pSigs[i];
		}
		ret = write_idx * sizeof(DWORD);
	}
	return ret;
}

HOOKDEF(UINT, WINAPI, GetSystemFirmwareTable,
	_In_  DWORD FirmwareTableProviderSignature,
	_In_  DWORD FirmwareTableID,
	_Out_ PVOID FirmwareTableBuffer,
	_In_  DWORD BufferSize
) {
	// If queried for WAET, return 0 (table not found)
	if (!g_config.no_stealth && FirmwareTableProviderSignature == 0x41435049 && FirmwareTableID == 0x54454157) {
		UINT ret = 0;
		LOQ_void("misc", "");
		SetLastError(ERROR_NOT_FOUND);
		return 0;
	}

	UINT ret = Old_GetSystemFirmwareTable(FirmwareTableProviderSignature, FirmwareTableID, FirmwareTableBuffer, BufferSize);
	LOQ_void("misc", "");

	if (!g_config.no_stealth && ret > 0 && FirmwareTableProviderSignature == SMBIOS_PROVIDER) {
		// kernel32 gets the table through NtQuerySystemInformation, not hooked for nested calls
		ULONG Size = 0;
		PRAW_SMBIOS_DATA Smbios = GetSpoofedSmbios((NtQuerySystemInformation_t)Old_NtQuerySystemInformation, &Size);
		if (Smbios) {
			if (FirmwareTableBuffer && BufferSize >= Size)
				memcpy(FirmwareTableBuffer, Smbios, Size);
			free(Smbios);
			ret = Size;
		}
	}

	if (ret > 0 && FirmwareTableBuffer && BufferSize >= ret) {
		PBYTE buf = (PBYTE)FirmwareTableBuffer;
		if (FirmwareTableProviderSignature == 0x41435049) { // ACPI
			OverwriteMemoryPattern(buf, ret, "VBOX__", "INTEL_");
			OverwriteMemoryPattern(buf, ret, "VMWARE", "INTEL_");
			OverwriteMemoryPattern(buf, ret, "QEMU__", "INTEL_");
			OverwriteMemoryPattern(buf, ret, "BOCHS_", "INTEL_");
			OverwriteMemoryPattern(buf, ret, "vbox__", "intel_");
			OverwriteMemoryPattern(buf, ret, "vmware", "intel_");
			OverwriteMemoryPattern(buf, ret, "qemu__", "intel_");
			OverwriteMemoryPattern(buf, ret, "bochs_", "intel_");
		}
		else if (FirmwareTableProviderSignature == 0x52534D42) { // RSMB (Raw SMBIOS)
			OverwriteMemoryPattern(buf, ret, "VMware", "Intel ");
			OverwriteMemoryPattern(buf, ret, "VirtualBox", "Intel Corp");
			OverwriteMemoryPattern(buf, ret, "Hyper-V", "Samsung");
			OverwriteMemoryPattern(buf, ret, "QEMU", "ASUS");
			OverwriteMemoryPattern(buf, ret, "Bochs", "Intel");
			OverwriteMemoryPattern(buf, ret, "vbox", "asus");
			OverwriteMemoryPattern(buf, ret, "vmware", "intel ");
			OverwriteMemoryPattern(buf, ret, "qemu", "asus");
			OverwriteMemoryPattern(buf, ret, "bochs", "intel");
		}
	}
	return ret;
}
