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
//#define DEBUG_COMMENTS

#include <stdio.h>
#include "ntapi.h"
#include <psapi.h>
#include "hooking.h"
#include "hooks.h"
#include "log.h"
#include "pipe.h"
#include "misc.h"
#include "hook_sleep.h"
#include "unhook.h"
#include "lookup.h"
#include "CAPE\CAPE.h"
#include "CAPE\Debugger.h"
#include "CAPE\Injection.h"

extern _RtlNtStatusToDosError pRtlNtStatusToDosError;
extern void DebugOutput(_In_ LPCTSTR lpOutputString, ...);
extern void NtContinueHandler(PCONTEXT ThreadContext);
extern void ProcessMessage(DWORD ProcessId, DWORD ThreadId);
extern BOOL BreakpointsSet;
extern BOOL BreakpointCallback(PBREAKPOINTINFO pBreakpointInfo, struct _EXCEPTION_POINTERS* ExceptionInfo);
extern BOOL inside_hook(LPVOID Address);

// With go-hooks enabled the Go runtime's async preemption (runtime.preemptM) suspends, inspects and resumes
// same-process worker threads every few milliseconds. Those operations are not logged: the volume trips api-cap,
// and logging while a same-process thread is suspended can deadlock on a lock that thread holds.
// Without go-hooks every call is logged as before.
static __inline BOOL go_runtime_thread_op(DWORD pid, DWORD tid)
{
	return g_config.go_hooks && pid == GetCurrentProcessId() && tid != GetCurrentThreadId();
}

static lookup_t g_ignored_threads;

#define TNC_MAX_DUMP_CAP 16
static lookup_t g_tnc_dumped_hashes;
static volatile LONG g_tnc_dump_lock;
static volatile LONG g_tnc_dump_count;

static BOOL IsSuspiciousThreadNameBuffer(const BYTE *buf, USHORT byte_len)
{
	USHORT wchar_count, i;

	if (!buf || byte_len <= 0x10)
		return FALSE;

	if ((byte_len & 1) != 0 || byte_len >= 256)
		return TRUE;

	wchar_count = byte_len / sizeof(WCHAR);
	for (i = 0; i < wchar_count; i++) {
		USHORT ch = (USHORT)buf[i * 2] | (USHORT)((USHORT)buf[i * 2 + 1] << 8);

		if (ch == 0)
			return TRUE;
		if (ch < 0x20 && ch != '\t' && ch != '\r' && ch != '\n')
			return TRUE;
		if (ch == 0xFFFE || ch == 0xFFFF)
			return TRUE;
		if (ch >= 0xD800 && ch <= 0xDBFF) {
			USHORT low;
			if (i + 1 >= wchar_count)
				return TRUE;
			low = (USHORT)buf[(i + 1) * 2] | (USHORT)((USHORT)buf[(i + 1) * 2 + 1] << 8);
			if (low < 0xDC00 || low > 0xDFFF)
				return TRUE;
			i++;
		} else if (ch >= 0xDC00 && ch <= 0xDFFF) {
			return TRUE;
		}
	}

	return FALSE;
}

static BOOL IsReadableLocalBuffer(const void *ptr, SIZE_T len)
{
	lasterror_t lasterror;
	int saved_disable;
	ULONG_PTR cur, end;
	BOOL ok = TRUE;

	if (!ptr || !len)
		return FALSE;

	cur = (ULONG_PTR)ptr;
	end = cur + len;
	if (end < cur)
		return FALSE;

	get_lasterrors(&lasterror);
	saved_disable = hook_info()->disable_count;
	hook_disable();

	while (cur < end) {
		MEMORY_BASIC_INFORMATION mbi;
		ULONG_PTR reg_end;

		memset(&mbi, 0, sizeof(mbi));
		if (VirtualQuery((LPCVOID)cur, &mbi, sizeof(mbi)) != sizeof(mbi) ||
			mbi.State != MEM_COMMIT ||
			(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) ||
			!(mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
				PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))) {
			ok = FALSE;
			break;
		}
		reg_end = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
		if (reg_end <= cur) {
			ok = FALSE;
			break;
		}
		cur = reg_end;
	}

	hook_info()->disable_count = saved_disable;
	set_lasterrors(&lasterror);
	return ok;
}

static ULONG_PTR ComputeTncFnv1a(DWORD target_pid, const BYTE *buf, USHORT byte_len)
{
	ULONG_PTR hash = (ULONG_PTR)0x811c9dc5U;
	USHORT i;

	for (i = 0; i < byte_len; i++) {
		hash ^= (ULONG_PTR)buf[i];
		hash *= (ULONG_PTR)0x01000193U;
	}
	hash ^= (ULONG_PTR)(target_pid ? target_pid : 0);
	hash *= (ULONG_PTR)0x01000193U;
	return hash ? hash : 1;
}

static void DumpThreadNameBuffer(DWORD target_pid, const BYTE *buf, USHORT byte_len)
{
	lasterror_t lasterror;
	int saved_disable;
	ULONG_PTR hash;
	BOOL claimed = FALSE;
	BOOL cross_proc;

	if (!buf || byte_len <= 0x10)
		return;

	get_lasterrors(&lasterror);
	saved_disable = hook_info()->disable_count;
	hook_disable();

	if (!ScanForNonZero((PVOID)buf, byte_len))
		goto out;

	cross_proc = (target_pid != 0 && target_pid != GetCurrentProcessId());
	hash = ComputeTncFnv1a(cross_proc ? target_pid : 0, buf, byte_len);

	if (lookup_get(&g_tnc_dumped_hashes, hash, NULL))
		goto out;
	if (InterlockedCompareExchange(&g_tnc_dump_count, 0, 0) >= TNC_MAX_DUMP_CAP)
		goto out;

	while (InterlockedCompareExchange(&g_tnc_dump_lock, 1, 0) != 0)
		YieldProcessor();
	if (!lookup_get(&g_tnc_dumped_hashes, hash, NULL) &&
		InterlockedCompareExchange(&g_tnc_dump_count, 0, 0) < TNC_MAX_DUMP_CAP) {
		if (lookup_add(&g_tnc_dumped_hashes, hash, 0) != NULL) {
			InterlockedIncrement(&g_tnc_dump_count);
			claimed = TRUE;
		}
	}
	InterlockedExchange(&g_tnc_dump_lock, 0);

	if (!claimed)
		goto out;

	if (cross_proc) {
		if (CapeMetaData && !CapeMetaData->TargetProcess) {
			HANDLE hTarget = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, target_pid);
			PCHAR translated = NULL;
			if (hTarget) {
				char DevicePath[MAX_PATH];
				if (GetProcessImageFileName(hTarget, DevicePath, MAX_PATH))
					translated = TranslatePathFromDeviceToLetter(DevicePath);
				CloseHandle(hTarget);
			}
			if (translated)
				CapeMetaData->TargetProcess = translated;
			else {
				CapeMetaData->TargetProcess = (char *)calloc(MAX_PATH, sizeof(BYTE));
				if (CapeMetaData->TargetProcess)
					_snprintf(CapeMetaData->TargetProcess, MAX_PATH, "Unknown");
			}
		}
		if (CapeMetaData) {
			CapeMetaData->DumpType = INJECTION_SHELLCODE;
			CapeMetaData->TargetPid = target_pid;
		}
	} else if (CapeMetaData) {
		CapeMetaData->DumpType = UNPACKED_SHELLCODE;
		CapeMetaData->Address = (PVOID)buf;
	}

	DumpMemory((LPVOID)buf, byte_len);

out:
	hook_info()->disable_count = saved_disable;
	set_lasterrors(&lasterror);
}

DWORD LastInjected;

BOOLEAN is_ignored_thread(DWORD tid)
{
	void *ret;
	lasterror_t lasterror;

	get_lasterrors(&lasterror);
	ret = lookup_get(&g_ignored_threads, (unsigned int)tid, NULL);
	set_lasterrors(&lasterror);

	if (ret)
		return TRUE;

	return FALSE;
}

void remove_ignored_thread(DWORD tid)
{
	lasterror_t lasterror;

	get_lasterrors(&lasterror);
	lookup_del(&g_ignored_threads, tid);
	set_lasterrors(&lasterror);
}

void add_ignored_thread(DWORD tid)
{
	lasterror_t lasterror;

	get_lasterrors(&lasterror);
	DebugOutput("Adding ignored thread %d", tid);
	lookup_add(&g_ignored_threads, tid, 0);
	set_lasterrors(&lasterror);
}

BOOLEAN is_monitor_thread(DWORD tid)
{
	if (tid == g_unhook_detect_thread_id || tid == g_unhook_watcher_thread_id || tid == g_watchdog_thread_id ||
		tid == g_terminate_event_thread_id || tid == g_log_thread_id || tid == g_logwatcher_thread_id ||
		tid == g_procname_watcher_thread_id)
		return TRUE;
	return FALSE;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueueApcThread,
	__in HANDLE ThreadHandle,
	__in PIO_APC_ROUTINE ApcRoutine,
	__in_opt PVOID ApcRoutineContext,
	__in_opt PIO_STATUS_BLOCK ApcStatusBlock,
	__in_opt PVOID ApcReserved
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	char *module_name = NULL, *function_name = NULL;
	unsigned int offset;
	NTSTATUS ret;

	if (pid && pid != GetCurrentProcessId() && !g_config.single_process)
		ProcessMessage(pid, 0);

	ret = Old_NtQueueApcThread(ThreadHandle, ApcRoutine, ApcRoutineContext, ApcStatusBlock, ApcReserved);

	module_name = convert_address_to_dll_name_and_offset((ULONG_PTR)ApcRoutine, &offset);
	function_name = GetExportNameByAddress((PVOID)ApcRoutine);

	if (function_name && module_name)
		LOQ_ntstatus("threading", "iippssppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "Module", module_name, "Name", function_name, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);
	else if (module_name)
		LOQ_ntstatus("threading", "iippsppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "Module", module_name, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);
	else
		LOQ_ntstatus("threading", "iippppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);

	if (module_name)
		free(module_name);

	if (NT_SUCCESS(ret))
		disable_sleep_skip();

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueueApcThreadEx,
	__in HANDLE ThreadHandle,
	__in_opt HANDLE UserApcReserveHandle,
	__in PIO_APC_ROUTINE ApcRoutine,
	__in_opt PVOID ApcRoutineContext,
	__in_opt PIO_STATUS_BLOCK ApcStatusBlock,
	__in_opt PVOID ApcReserved
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	char *module_name = NULL, *function_name = NULL;
	unsigned int offset;
	NTSTATUS ret;

	if (pid && pid != GetCurrentProcessId() && !g_config.single_process)
		ProcessMessage(pid, 0);

	ret = Old_NtQueueApcThreadEx(ThreadHandle, UserApcReserveHandle, ApcRoutine, ApcRoutineContext, ApcStatusBlock, ApcReserved);

	module_name = convert_address_to_dll_name_and_offset((ULONG_PTR)ApcRoutine, &offset);
	function_name = GetExportNameByAddress((PVOID)ApcRoutine);

	if (function_name && module_name)
		LOQ_ntstatus("threading", "iippssppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "Module", module_name, "Name", function_name, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);
	else if (module_name)
		LOQ_ntstatus("threading", "iippsppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "Module", module_name, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);
	else
		LOQ_ntstatus("threading", "iippppp", "ProcessId", pid, "ThreadId", tid, "ThreadHandle", ThreadHandle, "ApcRoutine", ApcRoutine, "ApcArgument1", ApcRoutineContext, "ApcArgument2", ApcStatusBlock, "ApcArgument3", ApcReserved);

	if (module_name)
		free(module_name);

	if (NT_SUCCESS(ret))
		disable_sleep_skip();

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateThread,
	__out	 PHANDLE ThreadHandle,
	__in	  ACCESS_MASK DesiredAccess,
	__in_opt  POBJECT_ATTRIBUTES ObjectAttributes,
	__in	  HANDLE ProcessHandle,
	__out	 PCLIENT_ID ClientId,
	__in	  PCONTEXT ThreadContext,
	__in	  PINITIAL_TEB InitialTeb,
	__in	  BOOLEAN CreateSuspended
	) {
	disable_sleep_skip();
	DWORD pid = pid_from_process_handle(ProcessHandle);
	NTSTATUS ret = Old_NtCreateThread(ThreadHandle, DesiredAccess,
		ObjectAttributes, ProcessHandle, ClientId, ThreadContext,
		InitialTeb, TRUE);

	if (NT_SUCCESS(ret)) {
		DWORD tid = tid_from_thread_handle(*ThreadHandle);
		//if (called_by_hook() && pid == GetCurrentProcessId())
		//	add_ignored_thread(tid);

		if (g_config.debugger && BreakpointsSet) {
#ifdef DEBUG_COMMENTS
			DebugOutput("NtCreateThread: Initialising breakpoints for thread %d.\n", tid);
#endif
			InitNewThreadBreakpoints(tid);
		}

		if (pid != GetCurrentProcessId()) {
			CreateRemoteThreadHandler(pid);
			ProcessMessage(pid, 0);
		}

		if (CreateSuspended == FALSE) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(*ThreadHandle);
			set_lasterrors(&lasterror);
		}

		LOQ_ntstatus("threading", "PpOiii", "ThreadHandle", ThreadHandle, "ProcessHandle", ProcessHandle,
			"ObjectAttributes", ObjectAttributes, "CreateSuspended", CreateSuspended, "ThreadId", tid,
			"ProcessId", pid);
	}
	else
		LOQ_ntstatus("threading", "PpOi", "ThreadHandle", ThreadHandle, "ProcessHandle", ProcessHandle,
			"ObjectAttributes", ObjectAttributes, "CreateSuspended", CreateSuspended);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateThreadEx,
	OUT	PHANDLE hThread,
	IN	ACCESS_MASK DesiredAccess,
	IN	PVOID ObjectAttributes,
	IN	HANDLE ProcessHandle,
	IN	LPTHREAD_START_ROUTINE lpStartAddress,
	IN	PVOID lpParameter,
	IN	ULONG CreateFlags,
	IN	SIZE_T StackZeroBits,
	IN	SIZE_T SizeOfStackCommit,
	IN	SIZE_T SizeOfStackReserve,
	OUT	PVOID lpBytesBuffer
) {
	DWORD pid = pid_from_process_handle(ProcessHandle);
	char *module_name = NULL, *function_name = NULL;
	unsigned int offset;
	disable_sleep_skip();

	NTSTATUS ret = Old_NtCreateThreadEx(hThread, DesiredAccess,
		ObjectAttributes, ProcessHandle, lpStartAddress, lpParameter,
		CreateFlags | 1, StackZeroBits, SizeOfStackCommit, SizeOfStackReserve,
		lpBytesBuffer);

	module_name = convert_address_to_dll_name_and_offset((ULONG_PTR)lpStartAddress, &offset);
	function_name = GetExportNameByAddress((PVOID)lpStartAddress);

	if (NT_SUCCESS(ret)) {
		DWORD tid = tid_from_thread_handle(*hThread);
		//if (called_by_hook() && pid == GetCurrentProcessId())
		//	add_ignored_thread(tid);

		if (pid != GetCurrentProcessId()) {
			CreateRemoteThreadHandler(pid);
			ProcessMessage(pid, 0);
		}
		else if (g_config.debugger) {
#ifdef DEBUG_COMMENTS
			DebugOutput("NtCreateThreadEx: Initialising breakpoints for thread %d.\n", tid);
#endif
			InitNewThreadBreakpoints(tid);
		}

		if (!(CreateFlags & 1)) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(*hThread);
			set_lasterrors(&lasterror);
		}

		if (function_name && module_name)
			LOQ_ntstatus("threading", "Pppphiiss", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags, "ThreadId", tid,
				"ProcessId", pid, "Module", module_name, "Name", function_name);
		else if (module_name)
			LOQ_ntstatus("threading", "Pppphiis", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags, "ThreadId", tid,
				"ProcessId", pid, "Module", module_name);
		else
			LOQ_ntstatus("threading", "Pppphii", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags, "ThreadId", tid,
				"ProcessId", pid);
	}
	else {
		if (function_name && module_name)
			LOQ_ntstatus("threading", "Pppphss", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags, "Module", module_name, "Name", function_name);
		else if (module_name)
			LOQ_ntstatus("threading", "Pppphs", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags, "Module", module_name);
		else
			LOQ_ntstatus("threading", "Pppph", "ThreadHandle", hThread, "ProcessHandle", ProcessHandle,
				"StartAddress", lpStartAddress, "Parameter", lpParameter, "CreateFlags", CreateFlags);
	}

	if (module_name)
		free(module_name);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenThread,
	__out  PHANDLE ThreadHandle,
	__in   ACCESS_MASK DesiredAccess,
	__in   POBJECT_ATTRIBUTES ObjectAttributes,
	__in   PCLIENT_ID ClientId
) {
	NTSTATUS ret = Old_NtOpenThread(ThreadHandle, DesiredAccess, ObjectAttributes, ClientId);

	DWORD pid = 0;
	DWORD tid = 0;
	if (NT_SUCCESS(ret) && ThreadHandle) {
		pid = pid_from_thread_handle(*ThreadHandle);
		tid = tid_from_thread_handle(*ThreadHandle);
	}

	if (ClientId)
		LOQ_ntstatus("threading", "Phii", "ThreadHandle", ThreadHandle, "DesiredAccess", DesiredAccess, "ProcessId", pid, "ThreadId", tid);
	else
		LOQ_ntstatus("threading", "PhOi", "ThreadHandle", ThreadHandle, "DesiredAccess", DesiredAccess, "ObjectAttributes", ObjectAttributes, "ProcessId", pid);

	return ret;
}

// This hook needs to be strictly matched to the NtSetContextThread hook in terms of stack frame size
HOOKDEF(NTSTATUS, WINAPI, NtGetContextThread,
	__in	 HANDLE ThreadHandle,
	__inout  LPCONTEXT Context
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);

	NTSTATUS ret = Old_NtGetContextThread(ThreadHandle, Context);

	if (!go_runtime_thread_op(pid, tid)) {
		if (Context && (Context->ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) == (CONTEXT_CONTROL | CONTEXT_INTEGER))
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Rip,
				"Rax", Context->Rax,
				"Rbx", Context->Rbx,
				"Rcx", Context->Rcx,
				"Rdx", Context->Rdx,
				"Rsp", Context->Rsp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		else if (Context && (Context->ContextFlags & CONTEXT_INTEGER)) {
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Rax", Context->Rax,
				"Rbx", Context->Rbx,
				"Rcx", Context->Rcx,
				"Rdx", Context->Rdx,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		}
		else if (Context && (Context->ContextFlags & CONTEXT_CONTROL)) {
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Rip,
				"Rsp", Context->Rsp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		}
		else
			LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle, "ProcessId", pid, "ThreadId", tid);
	}

	// This needs to be __declspec(noinline) to prevent inlining
	GetThreadContextHandler(ThreadHandle, Context);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtSetContextThread,
	__in  HANDLE ThreadHandle,
	__in  CONTEXT *Context
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);

	SetThreadContextHandler(ThreadHandle, Context);

	NTSTATUS ret = Old_NtSetContextThread(ThreadHandle, Context);

	if (!go_runtime_thread_op(pid, tid)) {
		if (Context && (Context->ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) == (CONTEXT_CONTROL | CONTEXT_INTEGER))
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Rip,
				"Rax", Context->Rax,
				"Rbx", Context->Rbx,
				"Rcx", Context->Rcx,
				"Rdx", Context->Rdx,
				"Rsp", Context->Rsp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		else if (Context && (Context->ContextFlags & CONTEXT_INTEGER)) {
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Rax", Context->Rax,
				"Rbx", Context->Rbx,
				"Rcx", Context->Rcx,
				"Rdx", Context->Rdx,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		}
		else if (Context && (Context->ContextFlags & CONTEXT_CONTROL)) {
#ifdef _WIN64
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Rip,
				"Rsp", Context->Rsp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#else
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
#endif
		}
		else
			LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle, "ProcessId", pid, "ThreadId", tid);
	}

	return ret;
}

#ifdef _WIN64
HOOKDEF(NTSTATUS, WINAPI, RtlWow64GetThreadContext,
	__in	 HANDLE ThreadHandle,
	__inout  PWOW64_CONTEXT Context
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);

	NTSTATUS ret = Old_RtlWow64GetThreadContext(ThreadHandle, Context);

	if (!go_runtime_thread_op(pid, tid)) {
		if (Context && (Context->ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) == (CONTEXT_CONTROL | CONTEXT_INTEGER))
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
		else if (Context && (Context->ContextFlags & CONTEXT_INTEGER)) {
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"ProcessId", pid,
				"ThreadId", tid
			);
		}
		else if (Context && (Context->ContextFlags & CONTEXT_CONTROL)) {
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
		}
		else
			LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle, "ProcessId", pid, "ThreadId", tid);
	}

	Wow64GetThreadContextHandler(ThreadHandle, Context);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, RtlWow64SetThreadContext,
	__in	 HANDLE ThreadHandle,
	__inout  PWOW64_CONTEXT Context
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);

	Wow64SetThreadContextHandler(ThreadHandle, Context);

	NTSTATUS ret = Old_RtlWow64SetThreadContext(ThreadHandle, Context);

	if (!go_runtime_thread_op(pid, tid)) {
		if (Context && (Context->ContextFlags & (CONTEXT_CONTROL | CONTEXT_INTEGER)) == (CONTEXT_CONTROL | CONTEXT_INTEGER))
			LOQ_ntstatus(
				"threading", "pppppppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
		else if (Context && (Context->ContextFlags & CONTEXT_INTEGER)) {
			LOQ_ntstatus(
				"threading", "pppppii",
				"ThreadHandle", ThreadHandle,
				"Eax", Context->Eax,
				"Ebx", Context->Ebx,
				"Ecx", Context->Ecx,
				"Edx", Context->Edx,
				"ProcessId", pid,
				"ThreadId", tid
			);
		}
		else if (Context && (Context->ContextFlags & CONTEXT_CONTROL)) {
			LOQ_ntstatus(
				"threading", "pppii",
				"ThreadHandle", ThreadHandle,
				"InstructionPointer", Context->Eip,
				"Esp", Context->Esp,
				"ProcessId", pid,
				"ThreadId", tid
			);
		}
		else
			LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle, "ProcessId", pid, "ThreadId", tid);
	}

	return ret;
}
#endif

static BOOL is_suspended_thread_in_monitor(HANDLE ThreadHandle, DWORD tid)
{
	DECLSPEC_ALIGN(16) CONTEXT ctx;
	HANDLE hQueryThread = ThreadHandle;
	BOOL opened_handle = FALSE;
	BOOL in_monitor = FALSE;
	ULONG_PTR ip, sp;

	// 1. Check if the suspended thread is currently hooking or owns the PEB Loader Lock
	if (is_thread_hooking(tid))
		return TRUE;

	memset(&ctx, 0, sizeof(ctx));
	ctx.ContextFlags = CONTEXT_CONTROL;

	if (!NT_SUCCESS(Old_NtGetContextThread(hQueryThread, &ctx))) {
		hQueryThread = OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
		if (!hQueryThread)
			return FALSE;
		opened_handle = TRUE;
		ctx.ContextFlags = CONTEXT_CONTROL;
		if (!NT_SUCCESS(Old_NtGetContextThread(hQueryThread, &ctx))) {
			CloseHandle(hQueryThread);
			return FALSE;
		}
	}

#ifdef _WIN64
	ip = (ULONG_PTR)ctx.Rip;
	sp = (ULONG_PTR)ctx.Rsp;
#else
	ip = (ULONG_PTR)ctx.Eip;
	sp = (ULONG_PTR)ctx.Esp;
#endif

	// 2. Direct instruction pointer check (capemon DLL image or hook trampolines)
	if (is_address_in_monitor(ip) || inside_hook((PVOID)ip)) {
		in_monitor = TRUE;
		goto out;
	}

	// 3. Shallow stack scan: catches threads suspended inside ntdll syscalls (VirtualProtect, HeapAlloc, WriteFile) called by capemon
	if (sp && is_valid_address_range(sp, 64 * sizeof(ULONG_PTR))) {
		__try {
			ULONG_PTR *stack = (ULONG_PTR *)sp;
			unsigned int i;
			for (i = 0; i < 64; i++) {
				if (is_address_in_monitor(stack[i])) {
					in_monitor = TRUE;
					break;
				}
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
		}
	}

out:
	if (opened_handle)
		CloseHandle(hQueryThread);
	return in_monitor;
}

HOOKDEF(NTSTATUS, WINAPI, NtSuspendThread,
	__in		HANDLE ThreadHandle,
	__out_opt   ULONG *PreviousSuspendCount
) {
	NTSTATUS ret;
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	ENSURE_ULONG(PreviousSuspendCount);

	if (pid == GetCurrentProcessId() && is_monitor_thread(tid)) {
		ret = 0;
		*PreviousSuspendCount = 0;
		LOQ_ntstatus("threading", "pIsi", "ThreadHandle", ThreadHandle, "SuspendCount", PreviousSuspendCount, "Alert", "Attempted to suspend capemon thread", "ProcessId", pid);
	}
	else {
		BOOL in_monitor = FALSE;

		if (pid != GetCurrentProcessId())
			ProcessMessage(pid, 0);

		ret = Old_NtSuspendThread(ThreadHandle, PreviousSuspendCount);

		if (NT_SUCCESS(ret) && pid == GetCurrentProcessId() && tid && tid != GetCurrentThreadId() && *PreviousSuspendCount == 0) {
			lasterror_t lasterror;
			int retries;

			get_lasterrors(&lasterror);
			hook_disable();

			for (retries = 0; retries < 20 && (in_monitor = is_suspended_thread_in_monitor(ThreadHandle, tid)); retries++) {
				ULONG dummy_count = 0;
#ifdef DEBUG_COMMENTS
				DebugOutput("NtSuspendThread: Thread %d suspended inside capemon/loader lock (attempt %d), resuming briefly.\n", tid, retries + 1);
#endif
				if (!NT_SUCCESS(Old_NtResumeThread(ThreadHandle, &dummy_count)))
					break;
				raw_sleep(10);
				ret = Old_NtSuspendThread(ThreadHandle, PreviousSuspendCount);
				if (!NT_SUCCESS(ret)) {
					in_monitor = FALSE;
					break;
				}
			}
			if (retries == 20 && NT_SUCCESS(ret))
				in_monitor = is_suspended_thread_in_monitor(ThreadHandle, tid);

			hook_enable();
			set_lasterrors(&lasterror);
		}

		// Skip logging if the suspended same-process thread is still inside capemon after retries
		// (it may hold g_mutex, g_writing_log_buffer_mutex, or the heap lock) or if this is Go runtime.preemptM traffic.
		if (!in_monitor && !go_runtime_thread_op(pid, tid)) {
			LOQ_ntstatus("threading", "pIii", "ThreadHandle", ThreadHandle, "SuspendCount", PreviousSuspendCount, "ThreadId", tid,
			"ProcessId", pid);
		}
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtResumeThread,
	__in		HANDLE ThreadHandle,
	__out_opt   ULONG *SuspendCount
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	NTSTATUS ret;
	ENSURE_ULONG(SuspendCount);
	if (pid != GetCurrentProcessId()) {
		if (g_config.injection)
			ResumeThreadHandler(pid);
		if (ShouldNotifyProcess(pid))
			pipe("RESUME:%d,0", pid);
		ret = Old_NtResumeThread(ThreadHandle, SuspendCount);
		LOQ_ntstatus("threading", "pIii", "ThreadHandle", ThreadHandle, "SuspendCount", SuspendCount, "ThreadId", tid, "ProcessId", pid);
	}
	else {
		ret = Old_NtResumeThread(ThreadHandle, SuspendCount);
		if (!go_runtime_thread_op(pid, tid))
			LOQ_ntstatus("threading", "pIii", "ThreadHandle", ThreadHandle, "SuspendCount", SuspendCount, "ThreadId", tid, "ProcessId", pid);
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAlertResumeThread,
	__in		HANDLE ThreadHandle,
	__out_opt   ULONG *SuspendCount
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	NTSTATUS ret;
	ENSURE_ULONG(SuspendCount);
	if (pid != GetCurrentProcessId()) {
		if (g_config.injection)
			ResumeThreadHandler(pid);
		if (ShouldNotifyProcess(pid))
			pipe("RESUME:%d,0", pid);
		ret = Old_NtAlertResumeThread(ThreadHandle, SuspendCount);
		LOQ_ntstatus("threading", "pIii", "ThreadHandle", ThreadHandle, "SuspendCount", SuspendCount, "ThreadId", tid, "ProcessId", pid);
	}
	else {
		ret = Old_NtAlertResumeThread(ThreadHandle, SuspendCount);
		if (!go_runtime_thread_op(pid, tid))
			LOQ_ntstatus("threading", "pIii", "ThreadHandle", ThreadHandle, "SuspendCount", SuspendCount, "ThreadId", tid, "ProcessId", pid);
	}
	return ret;
}

extern void tmphookinfo_release(DWORD tid);

HOOKDEF(NTSTATUS, WINAPI, NtTerminateThread,
	__in  HANDLE ThreadHandle,
	__in  NTSTATUS ExitStatus
) {
	// Thread will terminate. Default logging will not work. Be aware: return value not valid
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	NTSTATUS ret = 0;

	if (tid)
		tmphookinfo_release(tid);

	//remove_ignored_thread(tid);

	if (pid == GetCurrentProcessId() && is_monitor_thread(tid)) {
		ret = 0;
		LOQ_ntstatus("threading", "phsi", "ThreadHandle", ThreadHandle, "ExitStatus", ExitStatus, "Alert", "Attempted to kill capemon thread", "ProcessId", pid);
		return ret;
	}

	LOQ_ntstatus("threading", "phii", "ThreadHandle", ThreadHandle, "ExitStatus", ExitStatus, "ThreadId", tid, "ProcessId", pid);

	ret = Old_NtTerminateThread(ThreadHandle, ExitStatus);

	disable_tail_call_optimization();

	return ret;
}

HOOKDEF(HANDLE, WINAPI, CreateThread,
	__in   LPSECURITY_ATTRIBUTES lpThreadAttributes,
	__in   SIZE_T dwStackSize,
	__in   LPTHREAD_START_ROUTINE lpStartAddress,
	__in   LPVOID lpParameter,
	__in   DWORD dwCreationFlags,
	__out_opt  LPDWORD lpThreadId
) {
	HANDLE ret;
	ENSURE_DWORD(lpThreadId);

	unsigned int DllRVA;
	char *module_name = NULL, *function_name = NULL;

	module_name = convert_address_to_dll_name_and_offset((ULONG_PTR)lpStartAddress, &DllRVA);
	function_name = GetExportNameByAddress((PVOID)*lpStartAddress);
	disable_sleep_skip();

	ret = Old_CreateThread(lpThreadAttributes, dwStackSize, lpStartAddress, lpParameter, dwCreationFlags | CREATE_SUSPENDED, lpThreadId);

	if (ret != NULL) {
		if (g_config.debugger) {
#ifdef DEBUG_COMMENTS
			DebugOutput("CreateThread: Initialising breakpoints for thread %d.\n", *lpThreadId);
#endif
			InitNewThreadBreakpoints(*lpThreadId);
		}

		if (g_config.break_on_thread) {
			int Register;
			GetNextAvailableBreakpoint(*lpThreadId, &Register);
			SetBreakpoint(Register, 0, lpStartAddress, BP_EXEC, 0, BreakpointCallback);
		}

		if (!(dwCreationFlags & CREATE_SUSPENDED)) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(ret);
			set_lasterrors(&lasterror);
		}

		if (function_name && module_name)
			LOQ_nonnull("threading", "pssphI", "StartRoutine", lpStartAddress, "ModuleName", module_name, "Name", function_name, "Parameter", lpParameter, "CreationFlags", dwCreationFlags, "ThreadId", lpThreadId);
		else if (module_name)
			LOQ_nonnull("threading", "psphI", "StartRoutine", lpStartAddress, "ModuleName", module_name, "Parameter", lpParameter, "CreationFlags", dwCreationFlags, "ThreadId", lpThreadId);
		else
			LOQ_nonnull("threading", "pphI", "StartRoutine", lpStartAddress, "Parameter", lpParameter, "CreationFlags", dwCreationFlags, "ThreadId", lpThreadId);
	}
	else
		if (function_name && module_name)
			LOQ_nonnull("threading", "pssph", "StartRoutine", lpStartAddress, "ModuleName", module_name, "Name", function_name, "Parameter", lpParameter, "CreationFlags", dwCreationFlags);
		else if (module_name)
			LOQ_nonnull("threading", "psph", "StartRoutine", lpStartAddress, "ModuleName", module_name, "Parameter", lpParameter, "CreationFlags", dwCreationFlags);
		else
			LOQ_nonnull("threading", "pph", "StartRoutine", lpStartAddress, "Parameter", lpParameter, "CreationFlags", dwCreationFlags);

	if (module_name)
		free(module_name);

	return ret;
}

HOOKDEF(HANDLE, WINAPI, CreateRemoteThread,
	__in   HANDLE hProcess,
	__in   LPSECURITY_ATTRIBUTES lpThreadAttributes,
	__in   SIZE_T dwStackSize,
	__in   LPTHREAD_START_ROUTINE lpStartAddress,
	__in   LPVOID lpParameter,
	__in   DWORD dwCreationFlags,
	__out_opt  LPDWORD lpThreadId
) {
	DWORD pid;
	HANDLE ret;
	ENSURE_DWORD(lpThreadId);

	pid = pid_from_process_handle(hProcess);
	disable_sleep_skip();
	ret = Old_CreateRemoteThread(hProcess, lpThreadAttributes,
		dwStackSize, lpStartAddress, lpParameter, dwCreationFlags | CREATE_SUSPENDED,
		lpThreadId);

	if (ret != NULL) {
		if (pid != GetCurrentProcessId()) {
			CreateRemoteThreadHandler(pid);
			ProcessMessage(pid, 0);
		}
		else if (g_config.debugger) {
#ifdef DEBUG_COMMENTS
			DebugOutput("CreateRemoteThread: Initialising breakpoints for (local) thread %d.\n", *lpThreadId);
#endif
			InitNewThreadBreakpoints(*lpThreadId);
		}

		if (!(dwCreationFlags & CREATE_SUSPENDED)) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(ret);
			set_lasterrors(&lasterror);
		}
	}

	LOQ_nonnull("threading", "ppphIi", "ProcessHandle", hProcess, "StartRoutine", lpStartAddress,
		"Parameter", lpParameter, "CreationFlags", dwCreationFlags,
		"ThreadId", lpThreadId, "ProcessId", pid);

	return ret;
}

HOOKDEF(HANDLE, WINAPI, CreateRemoteThreadEx,
	__in		HANDLE hProcess,
	__in		LPSECURITY_ATTRIBUTES lpThreadAttributes,
	__in		SIZE_T dwStackSize,
	__in		LPTHREAD_START_ROUTINE lpStartAddress,
	__in		LPVOID lpParameter,
	__in		DWORD dwCreationFlags,
	__inout		LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
	__out_opt	LPDWORD lpThreadId
) {
	DWORD pid;
	HANDLE ret;
	ENSURE_DWORD(lpThreadId);

	pid = pid_from_process_handle(hProcess);
	disable_sleep_skip();
	ret = Old_CreateRemoteThreadEx(hProcess, lpThreadAttributes,
		dwStackSize, lpStartAddress, lpParameter, dwCreationFlags | CREATE_SUSPENDED,
		lpAttributeList, lpThreadId);

	if (ret != NULL) {
		if (pid != GetCurrentProcessId()) {
			CreateRemoteThreadHandler(pid);
			ProcessMessage(pid, 0);
		}
		else if (g_config.debugger) {
#ifdef DEBUG_COMMENTS
			DebugOutput("CreateRemoteThreadEx: Initialising breakpoints for (local) thread %d.\n", *lpThreadId);
#endif
			InitNewThreadBreakpoints(*lpThreadId);
		}

		if (!(dwCreationFlags & CREATE_SUSPENDED)) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(ret);
			set_lasterrors(&lasterror);
		}
	}

	LOQ_nonnull("threading", "ppphIi", "ProcessHandle", hProcess, "StartRoutine", lpStartAddress,
		"Parameter", lpParameter, "CreationFlags", dwCreationFlags,
		"ThreadId", lpThreadId, "ProcessId", pid);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, RtlCreateUserThread,
	IN HANDLE ProcessHandle,
	IN PSECURITY_DESCRIPTOR SecurityDescriptor OPTIONAL,
	IN BOOLEAN CreateSuspended,
	IN ULONG StackZeroBits,
	IN OUT PULONG StackReserved,
	IN OUT PULONG StackCommit,
	IN PVOID StartAddress,
	IN PVOID StartParameter OPTIONAL,
	OUT PHANDLE ThreadHandle,
	OUT PCLIENT_ID ClientId
) {
	DWORD pid;
	NTSTATUS ret;
	ENSURE_HANDLE(ThreadHandle);
	ENSURE_CLIENT_ID(ClientId);

	pid = pid_from_process_handle(ProcessHandle);
	disable_sleep_skip();

	ret = Old_RtlCreateUserThread(ProcessHandle, SecurityDescriptor,
		TRUE, StackZeroBits, StackReserved, StackCommit,
		StartAddress, StartParameter, ThreadHandle, ClientId);

	if (NT_SUCCESS(ret) && ClientId && ThreadHandle) {
		DWORD tid = tid_from_thread_handle(ThreadHandle);
		if (pid != GetCurrentProcessId()) {
			CreateRemoteThreadHandler(pid);
			ProcessMessage(pid, 0);
		}
		else if (g_config.debugger) {
#ifdef DEBUG_COMMENTS
			DebugOutput("RtlCreateUserThread: Initialising breakpoints for (local) thread %d.\n", tid);
#endif
			InitNewThreadBreakpoints(tid);
		}
		if (CreateSuspended == FALSE && is_valid_address_range((ULONG_PTR)ThreadHandle, 4)) {
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			ResumeThread(*ThreadHandle);
			set_lasterrors(&lasterror);
		}
	}

	LOQ_ntstatus("threading", "pippPi", "ProcessHandle", ProcessHandle,
		"CreateSuspended", CreateSuspended, "StartAddress", StartAddress,
		"StartParameter", StartParameter, "ThreadHandle", ThreadHandle,
		"ThreadId", ClientId->UniqueThread);

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, RtlUserThreadStart,
	__in   LPTHREAD_START_ROUTINE lpStartAddress,
	__in   LPVOID lpParameter
) {
	NTSTATUS ret = 0;
	LOQ_void("threading", "pp", "StartAddress", lpStartAddress, "Parameter", lpParameter);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtSetInformationThread,
	IN HANDLE ThreadHandle,
	IN THREADINFOCLASS ThreadInformationClass,
	IN PVOID ThreadInformation,
	IN ULONG ThreadInformationLength
) {
	NTSTATUS ret;
	DWORD tid = 0, pid = 0;
	UNICODE_STRING us;
	PBYTE name_copy = NULL;
	BOOL cross_proc = FALSE, suspicious = FALSE;
	lasterror_t lasterror;
	int saved_disable;

	ENSURE_HANDLE(ThreadHandle);
	memset(&us, 0, sizeof(us));

	get_lasterrors(&lasterror);
	saved_disable = hook_info()->disable_count;
	hook_disable();

	pid = pid_from_thread_handle(ThreadHandle);
	tid = tid_from_thread_handle(ThreadHandle);

	if (ThreadInformationClass == ThreadNameInformation) {
		if (ThreadInformation && ThreadInformationLength >= sizeof(UNICODE_STRING) &&
			IsReadableLocalBuffer(ThreadInformation, sizeof(UNICODE_STRING))) {
			us = *(PUNICODE_STRING)ThreadInformation;
			if (us.Length > 0 && IsReadableLocalBuffer(us.Buffer, us.Length)) {
				name_copy = (PBYTE)malloc(us.Length);
				if (name_copy)
					memcpy(name_copy, us.Buffer, us.Length);
			}
		}
		if (pid && pid != GetCurrentProcessId() && !g_config.single_process)
			ProcessMessage(pid, 0);
	}

	hook_info()->disable_count = saved_disable;
	set_lasterrors(&lasterror);

	ret = Old_NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);

	if (ThreadInformationClass == ThreadHideFromDebugger)
		LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle,
			"ThreadInformationClass", ThreadInformationClass,
			"ThreadId", tid);
	else if (ThreadInformationClass == ThreadNameInformation) {
		cross_proc = (pid != 0 && pid != GetCurrentProcessId());
		suspicious = (name_copy != NULL && IsSuspiciousThreadNameBuffer(name_copy, us.Length));
		if (cross_proc || suspicious || g_config.full_logs)
			LOQ_ntstatus("threading", "piiib", "ThreadHandle", ThreadHandle,
				"ThreadInformationClass", ThreadInformationClass,
				"ProcessId", pid,
				"ThreadId", tid,
				"ThreadName", (size_t)(name_copy ? us.Length : 0), name_copy ? (const char *)name_copy : "");
		if (NT_SUCCESS(ret) && name_copy && us.Length > 0x10 && (cross_proc || suspicious) && (g_config.injection || g_config.unpacker)) {
			DumpThreadNameBuffer(pid, name_copy, us.Length);
			disable_sleep_skip();
		}
	}

	if (name_copy) {
		get_lasterrors(&lasterror);
		saved_disable = hook_info()->disable_count;
		hook_disable();
		free(name_copy);
		hook_info()->disable_count = saved_disable;
		set_lasterrors(&lasterror);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryInformationThread,
	IN HANDLE ThreadHandle,
	IN THREADINFOCLASS ThreadInformationClass,
	OUT PVOID ThreadInformation,
	IN ULONG ThreadInformationLength,
	OUT PULONG ReturnLength OPTIONAL
) {
	NTSTATUS ret;
	ENSURE_HANDLE(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);

	ret = Old_NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);

	LOQ_ntstatus("threading", "pibi", "ThreadHandle", ThreadHandle,
		"ThreadInformationClass", ThreadInformationClass,
		"ThreadInformation", ThreadInformationLength, ThreadInformation,
		"ThreadId", tid);

	if (NT_SUCCESS(ret) && ThreadInformationClass == ThreadNameInformation &&
		ThreadInformation && ThreadInformationLength >= sizeof(UNICODE_STRING) &&
		(g_config.unpacker || g_config.injection)) {
		lasterror_t lasterror;
		int saved_disable;

		get_lasterrors(&lasterror);
		saved_disable = hook_info()->disable_count;
		hook_disable();

		if (IsReadableLocalBuffer(ThreadInformation, sizeof(UNICODE_STRING))) {
			UNICODE_STRING us = *(PUNICODE_STRING)ThreadInformation;
			if (us.Length > 0x10 && IsReadableLocalBuffer(us.Buffer, us.Length) &&
				IsSuspiciousThreadNameBuffer((const BYTE *)us.Buffer, us.Length)) {
				DumpThreadNameBuffer(GetCurrentProcessId(), (const BYTE *)us.Buffer, us.Length);
			}
		}

		hook_info()->disable_count = saved_disable;
		set_lasterrors(&lasterror);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtYieldExecution,
	VOID
) {
	NTSTATUS ret = 0;
	LOQ_void("threading", "");
	ret = Old_NtYieldExecution();
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtContinue,
	IN PCONTEXT ThreadContext,
	IN BOOLEAN  RaiseAlert
)
{
	NTSTATUS ret = 0;
	NtContinueHandler(ThreadContext);
	ret = Old_NtContinue(ThreadContext, RaiseAlert);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtContinueEx,
	IN PCONTEXT ThreadContext,
	IN PVOID ContinueArgument
)
{
	NTSTATUS ret = 0;
	NtContinueHandler(ThreadContext);
	ret = Old_NtContinueEx(ThreadContext, ContinueArgument);
	return ret;
}

HOOKDEF(BOOL, WINAPI, SwitchToThread,
	void
) {
	BOOL ret = Old_SwitchToThread();
	//LOQ_zero("threading", "i", "ReturnValue", ret);
	//return ret;
	return TRUE;
}

HOOKDEF(BOOL, WINAPI, DisableThreadLibraryCalls,
	__in HMODULE hLibModule
) {
	BOOL ret = Old_DisableThreadLibraryCalls(hLibModule);
	LOQ_bool("threading", "p", "Module", hLibModule);
	return ret;
}

HOOKDEF(BOOL, WINAPI, NtTestAlert,
	VOID
) {
	NTSTATUS ret = 0;
	LOQ_void("threading", "");
	ret = Old_NtTestAlert();
	return ret;
}

HOOKDEF(BOOL, WINAPI, SetThreadStackGuarantee,
	_Inout_	PULONG	StackSizeInBytes
) {
	ULONG inputSize = 0;
	if (StackSizeInBytes != NULL) {
		__try {
			inputSize = *StackSizeInBytes;
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			;
		}
	}

	BOOL ret = Old_SetThreadStackGuarantee(StackSizeInBytes);
	if (ret) {
		LOQ_bool("threading", "ii", "InputSize", inputSize, "OutputSize", *StackSizeInBytes);
	}
	else {
		LOQ_bool("threading", "i", "InputSize", inputSize);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAlertThread,
	__in		HANDLE ThreadHandle
) {
	DWORD pid = pid_from_thread_handle(ThreadHandle);
	DWORD tid = tid_from_thread_handle(ThreadHandle);
	NTSTATUS ret;

	if (pid && pid != GetCurrentProcessId() && !g_config.single_process)
		ProcessMessage(pid, 0);

	ret = Old_NtAlertThread(ThreadHandle);
	LOQ_ntstatus("threading", "pii", "ThreadHandle", ThreadHandle, "ProcessId", pid, "ThreadId", tid);
	if (NT_SUCCESS(ret))
		disable_sleep_skip();

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, SetThreadDescription,
	_In_	HANDLE	hThread,
	_In_	PCWSTR	lpThreadDescription
) {
	NTSTATUS ret = Old_SetThreadDescription(hThread, lpThreadDescription);
	LOQ_ntstatus("threading", "pu", "ThreadHandle", hThread, "ThreadDescription", lpThreadDescription);
	return ret;
}