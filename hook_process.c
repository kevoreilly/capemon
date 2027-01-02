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
#include <tlhelp32.h>
#include <psapi.h>
#include "hooking.h"
#include "log.h"
#include "pipe.h"
#include "misc.h"
#include "ignore.h"
#include "hook_sleep.h"
#include "unhook.h"
#include "config.h"
#include "CAPE\CAPE.h"
#include "CAPE\Debugger.h"
#include "CAPE\Emulator.h"
#include "CAPE\ExecTrap.h"
#include "CAPE\Injection.h"
#include "CAPE\Unpacker.h"

extern void DebugOutput(_In_ LPCTSTR lpOutputString, ...);
extern void ErrorOutput(_In_ LPCTSTR lpOutputString, ...);
extern struct TrackedRegion *TrackedRegionList;
extern void AllocationHandler(PVOID BaseAddress, SIZE_T RegionSize, ULONG AllocationType, ULONG Protect);
extern void DebuggerAllocationHandler(PVOID BaseAddress, SIZE_T RegionSize, ULONG Protect);
extern void ProtectionHandler(PVOID BaseAddress, ULONG Protect, PULONG OldProtect);
extern void FreeHandler(PVOID BaseAddress), ProcessMessage(DWORD ProcessId, DWORD ThreadId);
extern void ProcessTrackedRegion(), DebuggerShutdown(), DumpStrings();
extern LONG WINAPI mini_handler(__in struct _EXCEPTION_POINTERS *ExceptionInfo);
extern BOOLEAN is_monitor_thread(DWORD tid);
extern BOOL dll_is_hooked(const wchar_t *library);
extern BOOL CAPEExceptionDispatcher(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context);
extern void file_handle_terminate();
extern int DoProcessDump();
extern PVOID GetHookCallerBase();
extern HANDLE g_terminate_event_handle;
extern BOOL ProcessDumped;

static BOOL ntdll_protect_logged;

HOOKDEF(HANDLE, WINAPI, CreateToolhelp32Snapshot,
	__in DWORD dwFlags,
	__in DWORD th32ProcessID
) {
	HANDLE ret = Old_CreateToolhelp32Snapshot(dwFlags, th32ProcessID);

	LOQ_handle("process", "hi", "Flags", dwFlags, "ProcessId", th32ProcessID);

	return ret;
}

HOOKDEF(BOOL, WINAPI, Process32NextW,
	__in HANDLE hSnapshot,
	__out LPPROCESSENTRY32W lppe
	) {
	BOOL ret = Old_Process32NextW(hSnapshot, lppe);

	/* skip returning protected processes */
	while (ret && lppe && is_protected_pid(lppe->th32ProcessID))
		ret = Old_Process32NextW(hSnapshot, lppe);

	if (ret)
		LOQ_bool("process", "ui", "ProcessName", lppe->szExeFile, "ProcessId", lppe->th32ProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, Process32FirstW,
	__in HANDLE hSnapshot,
	__out LPPROCESSENTRY32W lppe
	) {
	BOOL ret = Old_Process32FirstW(hSnapshot, lppe);

	/* skip returning protected processes */
	while (ret && lppe && is_protected_pid(lppe->th32ProcessID))
		ret = Old_Process32NextW(hSnapshot, lppe);

	if (ret)
		LOQ_bool("process", "ui", "ProcessName", lppe->szExeFile, "ProcessId", lppe->th32ProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, Module32FirstW,
	__in HANDLE hSnapshot,
	__out LPMODULEENTRY32W lpme
	) {
	BOOL ret = Old_Module32FirstW(hSnapshot, lpme);

	if (ret)
		LOQ_bool("process", "uii", "ModuleName", lpme->szModule, "ModuleID", lpme->th32ModuleID, "ProcessId", lpme->th32ProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, Module32NextW,
	__in HANDLE hSnapshot,
	__out LPMODULEENTRY32W lpme
	) {
	BOOL ret = Old_Module32NextW(hSnapshot, lpme);

	if (ret)
		LOQ_bool("process", "uii", "ModuleName", lpme->szModule, "ModuleID", lpme->th32ModuleID, "ProcessId", lpme->th32ProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, Thread32Next,
	__in HANDLE hSnapshot,
	__out LPTHREADENTRY32 lpte
) {
	BOOL ret = Old_Thread32Next(hSnapshot, lpte);

	// ignore our own threads
	if (ret && lpte && lpte->th32OwnerProcessID && GetCurrentProcessId() == lpte->th32OwnerProcessID && lpte->th32ThreadID && is_monitor_thread(lpte->th32ThreadID)) {
		do {
			ret = Old_Thread32Next(hSnapshot, lpte);
		} while (ret && lpte && GetCurrentProcessId() == lpte->th32OwnerProcessID && is_monitor_thread(lpte->th32ThreadID));
	}

	if (ret && lpte)
		LOQ_bool("process", "ii", "ThreadID", lpte->th32ThreadID, "ProcessId", lpte->th32OwnerProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, Thread32First,
	__in HANDLE hSnapshot,
	__out LPTHREADENTRY32 lpte
) {
	BOOL ret = Old_Thread32First(hSnapshot, lpte);

	// ignore our own threads
	if (ret && lpte && lpte->th32OwnerProcessID && GetCurrentProcessId() == lpte->th32OwnerProcessID && lpte->th32ThreadID && is_monitor_thread(lpte->th32ThreadID)) {
		do {
			ret = Old_Thread32Next(hSnapshot, lpte);
		} while (ret && lpte && GetCurrentProcessId() == lpte->th32OwnerProcessID && is_monitor_thread(lpte->th32ThreadID));
	}

	if (ret && lpte)
		LOQ_bool("process", "ii", "ThreadID", lpte->th32ThreadID, "ProcessId", lpte->th32OwnerProcessID);
	else
		LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, WTSEnumerateProcessesW,
	_In_	HANDLE				hServer,
	_In_	DWORD				Reserved,
	_In_	DWORD				Version,
	_Out_	PWTS_PROCESS_INFOW* ppProcessInfo,
	_Out_	DWORD*				pCount
) {
	BOOL ret = Old_WTSEnumerateProcessesW(hServer, Reserved, Version, ppProcessInfo, pCount);

	LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, WTSEnumerateProcessesExW,
	_In_	HANDLE	hServer,
	_Inout_	DWORD*	pLevel,
	_In_	DWORD	SessionId,
	_Out_	LPWSTR*	ppProcessInfo,
	_Out_	DWORD*	pCount
) {
	BOOL ret = Old_WTSEnumerateProcessesExW(hServer, pLevel, SessionId, ppProcessInfo, pCount);

	LOQ_bool("process", "");

	return ret;
}

HOOKDEF(BOOL, WINAPI, K32EnumProcesses,
	_Out_writes_bytes_(cb)	DWORD*	lpidProcess,
	_In_					DWORD	cb,
	_Out_					LPDWORD	lpcbNeeded
) {
	BOOL ret = Old_K32EnumProcesses(lpidProcess, cb, lpcbNeeded);

	LOQ_bool("process", "");

	return ret;
}

HOOKDEF(UINT, WINAPI, WinExec,
	__in LPCSTR lpCmdLine,
	__in UINT   uCmdShow
) {
	UINT ret = Old_WinExec(lpCmdLine, uCmdShow);
	LOQ_nonzero("process", "si", "CmdLine", lpCmdLine, "CmdShow", uCmdShow);
	return ret;
}

HOOKDEF(BOOL, WINAPI, CreateProcessA,
	__in_opt	LPCSTR lpApplicationName,
	__inout_opt LPSTR lpCommandLine,
	__in_opt	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	__in_opt	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	__in		BOOL bInheritHandles,
	__in		DWORD dwCreationFlags,
	__in_opt	LPVOID lpEnvironment,
	__in_opt	LPCSTR lpCurrentDirectory,
	__in		LPSTARTUPINFOA lpStartupInfo,
	__out	    LPPROCESS_INFORMATION lpProcessInformation
) {
	BOOL ret;
	ENSURE_STRUCT(lpProcessInformation, PROCESS_INFORMATION);

	ret = Old_CreateProcessA(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
		bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);

	if (dwCreationFlags & EXTENDED_STARTUPINFO_PRESENT && lpStartupInfo->cb == sizeof(STARTUPINFOEXA)) {
		HANDLE ParentHandle = (HANDLE)-1;
		unsigned int i;
		LPSTARTUPINFOEXA lpExtStartupInfo = (LPSTARTUPINFOEXA)lpStartupInfo;
		if (lpExtStartupInfo->lpAttributeList) {
			for (i = 0; i < lpExtStartupInfo->lpAttributeList->Count; i++)
				if (lpExtStartupInfo->lpAttributeList->Entries[i].Attribute == PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)
					ParentHandle = *(HANDLE *)lpExtStartupInfo->lpAttributeList->Entries[i].lpValue;
		}
		LOQ_bool("process", "sshiippps", "ApplicationName", lpApplicationName,
			"CommandLine", lpCommandLine, "CreationFlags", dwCreationFlags,
			"ProcessId", lpProcessInformation->dwProcessId,
			"ThreadId", lpProcessInformation->dwThreadId,
			"ParentHandle", ParentHandle,
			"ProcessHandle", lpProcessInformation->hProcess,
			"ThreadHandle", lpProcessInformation->hThread, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	}
	else {
		LOQ_bool("process", "sshiipps", "ApplicationName", lpApplicationName,
			"CommandLine", lpCommandLine, "CreationFlags", dwCreationFlags,
			"ProcessId", lpProcessInformation->dwProcessId,
			"ThreadId", lpProcessInformation->dwThreadId,
			"ProcessHandle", lpProcessInformation->hProcess,
			"ThreadHandle", lpProcessInformation->hThread, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	}

	return ret;
}

HOOKDEF(BOOL, WINAPI, CreateProcessW,
	__in_opt	LPWSTR lpApplicationName,
	__inout_opt LPWSTR lpCommandLine,
	__in_opt	LPSECURITY_ATTRIBUTES lpProcessAttributes,
	__in_opt	LPSECURITY_ATTRIBUTES lpThreadAttributes,
	__in		BOOL bInheritHandles,
	__in		DWORD dwCreationFlags,
	__in_opt	LPVOID lpEnvironment,
	__in_opt	LPWSTR lpCurrentDirectory,
	__in		LPSTARTUPINFOW lpStartupInfo,
	__out	    LPPROCESS_INFORMATION lpProcessInformation
) {
	BOOL ret;
	ENSURE_STRUCT(lpProcessInformation, PROCESS_INFORMATION);

	ret = Old_CreateProcessW(lpApplicationName, lpCommandLine, lpProcessAttributes, lpThreadAttributes,
		bInheritHandles, dwCreationFlags, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInformation);

	if (dwCreationFlags & EXTENDED_STARTUPINFO_PRESENT && lpStartupInfo->cb == sizeof(STARTUPINFOEXW)) {
		HANDLE ParentHandle = (HANDLE)-1;
		unsigned int i;
		LPSTARTUPINFOEXW lpExtStartupInfo = (LPSTARTUPINFOEXW)lpStartupInfo;
		if (lpExtStartupInfo->lpAttributeList) {
			for (i = 0; i < lpExtStartupInfo->lpAttributeList->Count; i++)
				if (lpExtStartupInfo->lpAttributeList->Entries[i].Attribute == PROC_THREAD_ATTRIBUTE_PARENT_PROCESS)
					ParentHandle = *(HANDLE *)lpExtStartupInfo->lpAttributeList->Entries[i].lpValue;
		}
		LOQ_bool("process", "uuhiippps", "ApplicationName", lpApplicationName,
			"CommandLine", lpCommandLine, "CreationFlags", dwCreationFlags,
			"ProcessId", lpProcessInformation->dwProcessId,
			"ThreadId", lpProcessInformation->dwThreadId,
			"ParentHandle", ParentHandle,
			"ProcessHandle", lpProcessInformation->hProcess,
			"ThreadHandle", lpProcessInformation->hThread, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	}
	else {
		LOQ_bool("process", "uuhiipps", "ApplicationName", lpApplicationName,
			"CommandLine", lpCommandLine, "CreationFlags", dwCreationFlags,
			"ProcessId", lpProcessInformation->dwProcessId,
			"ThreadId", lpProcessInformation->dwThreadId,
			"ProcessHandle", lpProcessInformation->hProcess,
			"ThreadHandle", lpProcessInformation->hThread, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateProcess,
	__out	   PHANDLE ProcessHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in_opt	POBJECT_ATTRIBUTES ObjectAttributes,
	__in		HANDLE ParentProcess,
	__in		BOOLEAN InheritObjectTable,
	__in_opt	HANDLE SectionHandle,
	__in_opt	HANDLE DebugPort,
	__in_opt	HANDLE ExceptionPort
) {
	NTSTATUS ret = Old_NtCreateProcess(ProcessHandle, DesiredAccess,
		ObjectAttributes, ParentProcess, InheritObjectTable, SectionHandle,
		DebugPort, ExceptionPort);
	DWORD pid = pid_from_process_handle(*ProcessHandle);
	LOQ_ntstatus("process", "PphOl", "ProcessHandle", ProcessHandle, "ParentHandle", ParentProcess, "DesiredAccess", DesiredAccess,
		"FileName", ObjectAttributes, "ProcessId", pid);
	if (!g_config.single_process && NT_SUCCESS(ret)) {
		ProcessMessage(pid, 0);
		SetLastNotifiedCreatedPid(pid);
		disable_sleep_skip();
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateProcessEx,
	__out	   PHANDLE ProcessHandle,
	__in		ACCESS_MASK DesiredAccess,
	__in_opt	POBJECT_ATTRIBUTES ObjectAttributes,
	__in		HANDLE ParentProcess,
	__in		ULONG Flags,
	__in_opt	HANDLE SectionHandle,
	__in_opt	HANDLE DebugPort,
	__in_opt	HANDLE ExceptionPort,
	__in		ULONG JobMemberLevel
) {
	NTSTATUS ret = Old_NtCreateProcessEx(ProcessHandle, DesiredAccess,
		ObjectAttributes, ParentProcess, Flags, SectionHandle, DebugPort,
		ExceptionPort, JobMemberLevel);
	DWORD pid = pid_from_process_handle(*ProcessHandle);
	LOQ_ntstatus("process", "PphOhhl", "ProcessHandle", ProcessHandle, "ParentHandle", ParentProcess, "DesiredAccess", DesiredAccess,
		"FileName", ObjectAttributes, "Flags", Flags, "SectionHandle", SectionHandle, "ProcessId", pid);
	if (!g_config.single_process && NT_SUCCESS(ret)) {
		ProcessMessage(pid, 0);
		SetLastNotifiedCreatedPid(pid);
		disable_sleep_skip();
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtCreateUserProcess,
	__out	   PHANDLE ProcessHandle,
	__out	   PHANDLE ThreadHandle,
	__in		ACCESS_MASK ProcessDesiredAccess,
	__in		ACCESS_MASK ThreadDesiredAccess,
	__in_opt	POBJECT_ATTRIBUTES ProcessObjectAttributes,
	__in_opt	POBJECT_ATTRIBUTES ThreadObjectAttributes,
	__in		ULONG ProcessFlags,
	__in		ULONG ThreadFlags,
	__in_opt	PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
	__inout	 PPS_CREATE_INFO CreateInfo,
	__in_opt	PPS_ATTRIBUTE_LIST AttributeList
) {
	RTL_USER_PROCESS_PARAMETERS _ProcessParameters;
	NTSTATUS ret;

	memset(&_ProcessParameters, 0, sizeof(_ProcessParameters));

	if (AttributeList)
	{
		PPS_ATTRIBUTE attributes = &AttributeList->Attributes[0];
		for (unsigned int i = 0; i < (AttributeList->TotalLength - sizeof(unsigned int))/sizeof(PS_ATTRIBUTE); i++)
		{
			if (attributes->Attribute == PsAttributeValue(PsAttributeMitigationOptions, FALSE, TRUE, FALSE))
				*(PULONGLONG)attributes->ValuePtr &= ~PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON;
			attributes++;
		}
	}

	if (ProcessParameters == NULL)
		ProcessParameters = &_ProcessParameters;

	// Anti-ping delay
	if (ProcessParameters && ProcessParameters->CommandLine.Buffer) {
		int n_val;
		PWSTR cmd = ProcessParameters->CommandLine.Buffer;
		if (swscanf(cmd, L"ping 127.0.0.1 -n %d", &n_val) == 1 && n_val > 1)
			wsprintfW(cmd, L"ping 127.0.0.1 -n 1");
	}

	ret = Old_NtCreateUserProcess(ProcessHandle, ThreadHandle,
		ProcessDesiredAccess, ThreadDesiredAccess,
		ProcessObjectAttributes, ThreadObjectAttributes,
		ProcessFlags, ThreadFlags | 1, ProcessParameters,
		CreateInfo, AttributeList);

	DWORD pid = pid_from_process_handle(*ProcessHandle);

	LOQ_ntstatus("process", "PPhhOOoool", "ProcessHandle", ProcessHandle,
		"ThreadHandle", ThreadHandle,
		"ProcessDesiredAccess", ProcessDesiredAccess,
		"ThreadDesiredAccess", ThreadDesiredAccess,
		"ProcessFileName", ProcessObjectAttributes,
		"ThreadName", ThreadObjectAttributes,
		"ImagePathName", &ProcessParameters->ImagePathName,
		"CommandLine", &ProcessParameters->CommandLine,
		"DllPath", &ProcessParameters->DllPath,
		"ProcessId", pid);

	if (NT_SUCCESS(ret)) {
		DWORD tid = tid_from_thread_handle(*ThreadHandle);
		if (!g_config.single_process) {
			PROCESS_INFORMATION ProcessInformation;
			ProcessInformation.dwProcessId = pid;
			ProcessInformation.dwThreadId = tid;
			ProcessInformation.hProcess = (*ProcessHandle);
			ProcessInformation.hThread = (*ThreadHandle);
			CreateProcessHandlerEx(&ProcessParameters->ImagePathName, &ProcessParameters->CommandLine, &ProcessInformation);
			ProcessMessage(pid, tid);
			SetLastNotifiedCreatedPid(pid);
		}
		if (!(ThreadFlags & 1))
			ResumeThread(*ThreadHandle);
		disable_sleep_skip();
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, RtlCreateUserProcess,
	IN	  PUNICODE_STRING ImagePath,
	IN	  ULONG ObjectAttributes,
	IN OUT  PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
	IN	  PSECURITY_DESCRIPTOR ProcessSecurityDescriptor OPTIONAL,
	IN	  PSECURITY_DESCRIPTOR ThreadSecurityDescriptor OPTIONAL,
	IN	  HANDLE ParentProcess,
	IN	  BOOLEAN InheritHandles,
	IN	  HANDLE DebugPort OPTIONAL,
	IN	  HANDLE ExceptionPort OPTIONAL,
	OUT	 PRTL_USER_PROCESS_INFORMATION ProcessInformation
) {
	NTSTATUS ret = Old_RtlCreateUserProcess(ImagePath, ObjectAttributes,
		ProcessParameters, ProcessSecurityDescriptor,
		ThreadSecurityDescriptor, ParentProcess, InheritHandles, DebugPort,
		ExceptionPort, ProcessInformation);

	DWORD pid = pid_from_process_handle(ProcessInformation->ProcessHandle);

	LOQ_ntstatus("process", "ohpoool", "ImagePath", ImagePath,
		"ObjectAttributes", ObjectAttributes,
		"ParentHandle", ParentProcess,
		"ImagePathName", &ProcessParameters->ImagePathName,
		"CommandLine", &ProcessParameters->CommandLine,
		"DllPath", &ProcessParameters->DllPath,
		"ProcessId", pid);

	if (NT_SUCCESS(ret)) {
		DWORD tid = tid_from_thread_handle(ProcessInformation->ThreadHandle);
		if (!g_config.single_process) {
			PROCESS_INFORMATION WinProcessInformation;
			WinProcessInformation.dwProcessId = (DWORD)(DWORD_PTR)ProcessInformation->ClientId.UniqueProcess;
			WinProcessInformation.dwThreadId = (DWORD)(DWORD_PTR)ProcessInformation->ClientId.UniqueThread;
			WinProcessInformation.hProcess = ProcessInformation->ProcessHandle;
			WinProcessInformation.hThread = ProcessInformation->ThreadHandle;
			CreateProcessHandlerEx(
				ProcessParameters ? &ProcessParameters->ImagePathName : NULL,
				ProcessParameters ? &ProcessParameters->CommandLine : NULL,
				&WinProcessInformation);
			ProcessMessage(pid, tid);
			SetLastNotifiedCreatedPid(pid);
		}
		disable_sleep_skip();
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, CreateProcessWithLogonW,
	_In_		LPCWSTR			   lpUsername,
	_In_opt_	LPCWSTR			   lpDomain,
	_In_		LPCWSTR			   lpPassword,
	_In_		DWORD				 dwLogonFlags,
	_In_opt_	LPCWSTR			   lpApplicationName,
	_Inout_opt_ LPWSTR				lpCommandLine,
	_In_		DWORD				 dwCreationFlags,
	_In_opt_	LPVOID				lpEnvironment,
	_In_opt_	LPCWSTR			   lpCurrentDirectory,
	_In_		LPSTARTUPINFOW		lpStartupInfo,
	_Out_	   LPPROCESS_INFORMATION lpProcessInfo
) {
	BOOL ret;
	LPWSTR origcommandline = NULL;
	ENSURE_STRUCT(lpProcessInfo, PROCESS_INFORMATION);

	if (lpCommandLine)
		origcommandline = wcsdup(lpCommandLine);

	ret = Old_CreateProcessWithLogonW(lpUsername, lpDomain, lpPassword, dwLogonFlags, lpApplicationName, lpCommandLine, dwCreationFlags | CREATE_SUSPENDED, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInfo);

	LOQ_bool("process", "uuuhuuhiipp",
		"Username", lpUsername,
		"Domain", lpDomain,
		"Password", lpPassword,
		"LogonFlags", dwLogonFlags,
		"ApplicationName", lpApplicationName,
		"CommandLine", origcommandline,
		"CreationFlags", dwCreationFlags,
		"ProcessId", lpProcessInfo->dwProcessId,
		"ThreadId", lpProcessInfo->dwThreadId,
		"ProcessHandle", lpProcessInfo->hProcess,
		"ThreadHandle", lpProcessInfo->hThread
	);

	if (origcommandline)
		free(origcommandline);

	if (ret) {
		if (!g_config.single_process) {
			CreateProcessHandler((LPWSTR)lpApplicationName, lpCommandLine, lpProcessInfo);
			ProcessMessage(lpProcessInfo->dwProcessId, lpProcessInfo->dwThreadId);
		}
		if (!(dwCreationFlags & CREATE_SUSPENDED) && is_valid_address_range((ULONG_PTR)lpProcessInfo, (DWORD)sizeof(PROCESS_INFORMATION)))
			ResumeThread(lpProcessInfo->hThread);
		disable_sleep_skip();
	}
	return ret;
}

HOOKDEF(BOOL, WINAPI, CreateProcessWithTokenW,
	_In_		HANDLE				hToken,
	_In_		DWORD				 dwLogonFlags,
	_In_opt_	LPCWSTR			   lpApplicationName,
	_Inout_opt_ LPWSTR				lpCommandLine,
	_In_		DWORD				 dwCreationFlags,
	_In_opt_	LPVOID				lpEnvironment,
	_In_opt_	LPCWSTR			   lpCurrentDirectory,
	_In_		LPSTARTUPINFOW		lpStartupInfo,
	_Out_	   LPPROCESS_INFORMATION lpProcessInfo
) {
	BOOL ret;
	LPWSTR origcommandline = NULL;

	if (lpCommandLine)
		origcommandline = wcsdup(lpCommandLine);

	ret = Old_CreateProcessWithTokenW(hToken, dwLogonFlags, lpApplicationName, lpCommandLine, dwCreationFlags | CREATE_SUSPENDED, lpEnvironment, lpCurrentDirectory, lpStartupInfo, lpProcessInfo);

	if (lpProcessInfo) {
		LOQ_bool("process", "huuhiipp",
			"LogonFlags", dwLogonFlags,
			"ApplicationName", lpApplicationName,
			"CommandLine", origcommandline,
			"CreationFlags", dwCreationFlags,
			"ProcessId", lpProcessInfo->dwProcessId,
			"ThreadId", lpProcessInfo->dwThreadId,
			"ProcessHandle", lpProcessInfo->hProcess,
			"ThreadHandle", lpProcessInfo->hThread
		);
	}
	else {
		LOQ_bool("process", "huuhiipp",
			"LogonFlags", dwLogonFlags,
			"ApplicationName", lpApplicationName,
			"CommandLine", origcommandline,
			"CreationFlags", dwCreationFlags,
			"ProcessId", NULL,
			"ThreadId", NULL,
			"ProcessHandle", NULL,
			"ThreadHandle", NULL
		);
	}

	if (origcommandline)
		free(origcommandline);

	if (ret && lpProcessInfo) {
		if (!g_config.single_process) {
			CreateProcessHandler((LPWSTR)lpApplicationName, lpCommandLine, lpProcessInfo);
			ProcessMessage(lpProcessInfo->dwProcessId, lpProcessInfo->dwThreadId);
		}
		if (!(dwCreationFlags & CREATE_SUSPENDED))
			ResumeThread(lpProcessInfo->hThread);
		disable_sleep_skip();
	}
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenProcess,
	__out	 PHANDLE ProcessHandle,
	__in	  ACCESS_MASK DesiredAccess,
	__in	  POBJECT_ATTRIBUTES ObjectAttributes,
	__in_opt  PCLIENT_ID ClientId
) {
	BOOL capped = hook_is_capped();
	int pid = 0;
	NTSTATUS ret;
	char* ProcessName = NULL;

	if (ClientId != NULL) {
		__try {
			pid = (int)(ULONG_PTR)ClientId->UniqueProcess;
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
			;
		}
	}

	if (is_protected_pid(pid)) {
		ret = STATUS_ACCESS_DENIED;
		LOQ_ntstatus("process", "ppl", "ProcessHandle", NULL, "DesiredAccess", DesiredAccess,
			"ProcessIdentifier", pid);
		return ret;
	}

	ret = Old_NtOpenProcess(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);

	if (NT_SUCCESS(ret) && g_config.injection && !capped)
		ProcessName = OpenProcessHandler(*ProcessHandle, pid);

	if (ProcessName)
		LOQ_ntstatus("process", "Phis", "ProcessHandle", ProcessHandle, "DesiredAccess", DesiredAccess, "ProcessIdentifier", pid, "ProcessName", ProcessName);
	else
		LOQ_ntstatus("process", "Phi", "ProcessHandle", ProcessHandle, "DesiredAccess", DesiredAccess, "ProcessIdentifier", pid);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenProcessToken,
	__in HANDLE ProcessHandle,
	__in ACCESS_MASK DesiredAccess,
	__out PHANDLE TokenHandle
) {
	NTSTATUS ret;
	ret = Old_NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle);
	LOQ_ntstatus("process", "phP", "ProcessHandle", ProcessHandle, "DesiredAccess", DesiredAccess, "TokenHandle", TokenHandle);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtQueryInformationToken,
	IN HANDLE TokenHandle,
	IN TOKEN_INFORMATION_CLASS TokenInformationClass,
	OUT PVOID TokenInformation,
	IN ULONG TokenInformationLength,
	OUT PULONG ReturnLength OPTIONAL
) {
	NTSTATUS ret = Old_NtQueryInformationToken(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength);
	LOQ_ntstatus("process", "ib", "TokenInformationClass", TokenInformationClass, "TokenInformation", TokenInformationLength, TokenInformation);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtResumeProcess,
	__in  HANDLE ProcessHandle
) {
	NTSTATUS ret;
	DWORD pid = pid_from_process_handle(ProcessHandle);
	if (g_config.injection)
		ResumeProcessHandler(ProcessHandle, pid);
	if (ShouldNotifyProcess(pid))
		pipe("RESUME:%d,0", pid);
	ret = Old_NtResumeProcess(ProcessHandle);
	LOQ_ntstatus("process", "pl", "ProcessHandle", ProcessHandle, "ProcessId", pid);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAdjustPrivilegesToken,
    IN HANDLE               TokenHandle,
    IN BOOLEAN              DisableAllPrivileges,
    IN PTOKEN_PRIVILEGES    NewState OPTIONAL,
    IN ULONG                BufferLength,
    OUT PTOKEN_PRIVILEGES   PreviousState OPTIONAL,
    OUT PULONG              ReturnLength OPTIONAL
) {
    char privnames[512] = "";
    if (NewState && NewState->PrivilegeCount) {
        for (DWORD i = 0; i < NewState->PrivilegeCount; i++) {
            char name[64] = "";
            DWORD nameLen = sizeof(name);
            if (LookupPrivilegeNameA(NULL, &NewState->Privileges[i].Luid, name, &nameLen)) {
                if (i > 0)
                    strncat(privnames, ",", sizeof(privnames) - strlen(privnames) - 1);
                strncat(privnames, name, sizeof(privnames) - strlen(privnames) - 1);
            }
        }
    }

    NTSTATUS ret = Old_NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, ReturnLength);

    LOQ_ntstatus("process", "hiis", "TokenHandle", TokenHandle, "DisableAllPrivileges", DisableAllPrivileges, "PrivilegeCount", NewState ? NewState->PrivilegeCount : 0, "Privileges", privnames);

    return ret;
}

int process_shutting_down;

HOOKDEF(NTSTATUS, WINAPI, NtTerminateProcess,
	__in_opt  HANDLE ProcessHandle,
	__in	  NTSTATUS ExitStatus
) {
	// Process will terminate. Default logging will not work. Be aware: return value not valid
	lasterror_t lasterror;
	get_lasterrors(&lasterror);
	NTSTATUS ret = 0;
	DWORD Pid = 0;

	if (ProcessHandle == NULL) {
		// we mark this here as this termination type will kill all threads but ours, including
		// the logging thread.  By setting this, we'll switch into a direct logging mode
		// for the subsequent call to NtTerminateProcess against our own process handle
		process_shutting_down = 1;
		LOQ_ntstatus("process", "ph", "ProcessHandle", ProcessHandle, "ExitCode", ExitStatus);
		file_handle_terminate();
	}
	else if (NtCurrentProcess() == ProcessHandle) {
		Pid = GetCurrentProcessId();
		process_shutting_down = 1;
		LOQ_ntstatus("process", "ph", "ProcessHandle", ProcessHandle, "ExitCode", ExitStatus);
		EmulatorLogSummary();
		log_free();
		file_handle_terminate();
	}
	else {
		Pid = pid_from_process_handle(ProcessHandle);
		if (is_protected_pid(Pid)) {
			ret = STATUS_ACCESS_DENIED;
			LOQ_ntstatus("process", "ph", "ProcessHandle", ProcessHandle, "ExitCode", ExitStatus);
			return ret;
		}
		else {
			LOQ_ntstatus("process", "ph", "ProcessHandle", ProcessHandle, "ExitCode", ExitStatus);
		}
	}

	if (Pid)
		pipe("KILL:%d", Pid);

	DumpStrings();

	if (process_shutting_down && g_config.injection)
		TerminateHandler();

	if (process_shutting_down && g_config.debugger)
		DebuggerShutdown();

	if (process_shutting_down && g_config.procdump && !ProcessDumped) {
		DebugOutput("NtTerminateProcess hook: Attempting to dump process %d\n", GetCurrentProcessId());
		DoProcessDump();
	}

	if (CurrentRegion) {
		ProcessTrackedRegion(CurrentRegion);
		CurrentRegion = NULL;
	}

	set_lasterrors(&lasterror);
	ret = Old_NtTerminateProcess(ProcessHandle, ExitStatus);
	return ret;
}

// We typically don't want WER to spawn werfault.exe in the sandbox
#define ALLOW_WER 0

HOOKDEF(NTSTATUS, WINAPI,  RtlReportSilentProcessExit,
	__in_opt  HANDLE ProcessHandle,
	__in	  NTSTATUS ExitStatus
)
{
	NTSTATUS ret = 0;
	DWORD pid = pid_from_process_handle(ProcessHandle);
	if (ALLOW_WER)
		ret = Old_RtlReportSilentProcessExit(ProcessHandle, ExitStatus);
	return ret;
}

extern void file_write(HANDLE file_handle);

HOOKDEF(NTSTATUS, WINAPI, NtCreateSection,
	__out	 PHANDLE SectionHandle,
	__in	  ACCESS_MASK DesiredAccess,
	__in_opt  POBJECT_ATTRIBUTES ObjectAttributes,
	__in_opt  PLARGE_INTEGER MaximumSize,
	__in	  ULONG SectionPageProtection,
	__in	  ULONG AllocationAttributes,
	__in_opt  HANDLE FileHandle
) {
	NTSTATUS ret = Old_NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);

	wchar_t *FileName = calloc(UNICODE_STRING_MAX_BYTES, sizeof(wchar_t));

	path_from_handle(FileHandle, FileName, UNICODE_STRING_MAX_BYTES);

	LOQ_ntstatus("process", "PhopF", "SectionHandle", SectionHandle,  "DesiredAccess", DesiredAccess, "ObjectAttributes", ObjectAttributes ? ObjectAttributes->ObjectName : NULL, "FileHandle", FileHandle, "FileName", FileName);

	if (NT_SUCCESS(ret) && FileHandle && (DesiredAccess & SECTION_MAP_WRITE))
		file_write(FileHandle);

	free(FileName);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtOpenSection,
	__out  PHANDLE SectionHandle,
	__in   ACCESS_MASK DesiredAccess,
	__in   POBJECT_ATTRIBUTES ObjectAttributes
) {
	NTSTATUS ret = Old_NtOpenSection(SectionHandle, DesiredAccess,
		ObjectAttributes);
	LOQ_ntstatus("process", "Ppo", "SectionHandle", SectionHandle, "DesiredAccess", DesiredAccess,
		"ObjectAttributes", ObjectAttributes ? ObjectAttributes->ObjectName : NULL);
	return ret;
}

HOOKDEF(BOOL, WINAPI, ShellExecuteExW,
	__inout  SHELLEXECUTEINFOW *pExecInfo
) {
	BOOL ret = Old_ShellExecuteExW(pExecInfo);
	if (pExecInfo->lpFile && lstrlenW(pExecInfo->lpFile) > 2 &&
		pExecInfo->lpFile[1] == L':' && pExecInfo->lpFile[2] == L'\\') {
		LOQ_bool("process", "Fui", "FilePath", pExecInfo->lpFile,
			"Parameters", pExecInfo->lpParameters, "Show", pExecInfo->nShow);
	} else {
		LOQ_bool("process", "uui", "FilePath", pExecInfo->lpFile,
			"Parameters", pExecInfo->lpParameters, "Show", pExecInfo->nShow);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtMapViewOfSection,
	__in	 HANDLE SectionHandle,
	__in	 HANDLE ProcessHandle,
	__inout  PVOID *BaseAddress,
	__in	 ULONG_PTR ZeroBits,
	__in	 SIZE_T CommitSize,
	__inout  PLARGE_INTEGER SectionOffset,
	__inout  PSIZE_T ViewSize,
	__in	 UINT InheritDisposition,
	__in	 ULONG AllocationType,
	__in	 ULONG Win32Protect
) {
	NTSTATUS ret = Old_NtMapViewOfSection(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);

	DWORD pid = pid_from_process_handle(ProcessHandle);
	UNICODE_STRING *module_name = get_module_name((ULONG_PTR)*BaseAddress);

	if (!module_name)
		LOQ_ntstatus("process", "ppPpPhs", "SectionHandle", SectionHandle,"ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
			"SectionOffset", SectionOffset, "ViewSize", ViewSize, "Win32Protect", Win32Protect, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	else
		LOQ_ntstatus("process", "ppPspPhs", "SectionHandle", SectionHandle,"ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
			"ModuleName", module_name, "SectionOffset", SectionOffset, "ViewSize", ViewSize, "Win32Protect", Win32Protect, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	if (NT_SUCCESS(ret)) {
		if (g_config.injection)
			MapSectionViewHandler(ProcessHandle, SectionHandle, *BaseAddress, *ViewSize);
		if (!g_config.single_process && pid != GetCurrentProcessId()) {
			ProcessMessage(pid, 0);
			disable_sleep_skip();
		}
		else if (g_config.ntdll_remap && ret == STATUS_IMAGE_NOT_AT_BASE &&
			(Win32Protect == PAGE_READONLY || Win32Protect == PAGE_EXECUTE_READ || Win32Protect == PAGE_READWRITE || Win32Protect == PAGE_WRITECOPY || Win32Protect == PAGE_EXECUTE_WRITECOPY))
			prevent_module_reloading(BaseAddress);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtMapViewOfSectionEx,
	__in	 	HANDLE SectionHandle,
	__in	 	HANDLE ProcessHandle,
	__inout  	PVOID *BaseAddress,
	__inout  	PLARGE_INTEGER SectionOffset,
	__inout  	PSIZE_T ViewSize,
	__in	 	ULONG AllocationType,
	__in	 	ULONG Win32Protect,
	__inout_opt	MEM_EXTENDED_PARAMETER *Parameters,
	__in	 	ULONG ParameterCount
) {
	NTSTATUS ret = Old_NtMapViewOfSectionEx(SectionHandle, ProcessHandle, BaseAddress, SectionOffset, ViewSize,
		AllocationType, Win32Protect, Parameters, ParameterCount);
	DWORD pid = pid_from_process_handle(ProcessHandle);

	LOQ_ntstatus("process", "ppPpPhs", "SectionHandle", SectionHandle,"ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
	"SectionOffset", SectionOffset, "ViewSize", ViewSize, "Win32Protect", Win32Protect, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	if (NT_SUCCESS(ret)) {
		if (g_config.injection)
			MapSectionViewHandler(ProcessHandle, SectionHandle, *BaseAddress, *ViewSize);
		if (!g_config.single_process && pid != GetCurrentProcessId()) {
			ProcessMessage(pid, 0);
			disable_sleep_skip();
		}
		else if (g_config.ntdll_remap && ret == STATUS_IMAGE_NOT_AT_BASE &&
			(Win32Protect == PAGE_READONLY || Win32Protect == PAGE_EXECUTE_READ || Win32Protect == PAGE_READWRITE || Win32Protect == PAGE_WRITECOPY || Win32Protect == PAGE_EXECUTE_WRITECOPY)) {
			prevent_module_reloading(BaseAddress);
		}
	}
	return ret;
}

static BOOL is_current_process_handle(HANDLE ProcessHandle)
{
	return ProcessHandle == NtCurrentProcess() ||
		(ProcessHandle && pid_from_process_handle(ProcessHandle) == GetCurrentProcessId());
}

HOOKDEF(NTSTATUS, WINAPI, NtUnmapViewOfSection,
	__in	  HANDLE ProcessHandle,
	__in_opt  PVOID BaseAddress
) {
	SIZE_T map_size = 0; MEMORY_BASIC_INFORMATION mbi;
	DWORD pid = pid_from_process_handle(ProcessHandle);
	NTSTATUS ret;
	PVOID unmap_alloc_base = BaseAddress;

	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQueryEx(ProcessHandle, BaseAddress, &mbi, sizeof(mbi)) == sizeof(mbi)) {
		map_size = mbi.RegionSize;
		if (mbi.AllocationBase)
			unmap_alloc_base = mbi.AllocationBase;
	}

	if (g_config.injection)
		UnmapSectionViewHandler(BaseAddress);

	if (!prevent_module_unloading(BaseAddress))
		ret = STATUS_SUCCESS;
	else {
		ret = Old_NtUnmapViewOfSection(ProcessHandle, BaseAddress);
		if (g_config.exec_trap && NT_SUCCESS(ret) && unmap_alloc_base && is_current_process_handle(ProcessHandle)) {
			lasterror_t lasterrors;
			get_lasterrors(&lasterrors);
			ExecTrapDisarmAllocation(unmap_alloc_base);
			set_lasterrors(&lasterrors);
		}
	}

	LOQ_ntstatus("process", "ppp", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress, "RegionSize", map_size);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtUnmapViewOfSectionEx,
	__in	  HANDLE ProcessHandle,
	__in_opt  PVOID BaseAddress,
	__in	  ULONG Flags
) {
	SIZE_T map_size = 0; MEMORY_BASIC_INFORMATION mbi;
	DWORD pid = pid_from_process_handle(ProcessHandle);
	NTSTATUS ret;
	PVOID unmap_alloc_base = BaseAddress;

	memset(&mbi, 0, sizeof(mbi));
	if (VirtualQueryEx(ProcessHandle, BaseAddress, &mbi, sizeof(mbi)) == sizeof(mbi)) {
		map_size = mbi.RegionSize;
		if (mbi.AllocationBase)
			unmap_alloc_base = mbi.AllocationBase;
	}

	if (g_config.injection)
		UnmapSectionViewHandler(BaseAddress);

	if (!prevent_module_unloading(BaseAddress))
		ret = STATUS_SUCCESS;
	else {
		ret = Old_NtUnmapViewOfSectionEx(ProcessHandle, BaseAddress, Flags);
		if (g_config.exec_trap && NT_SUCCESS(ret) && unmap_alloc_base && is_current_process_handle(ProcessHandle)) {
			lasterror_t lasterrors;
			get_lasterrors(&lasterrors);
			ExecTrapDisarmAllocation(unmap_alloc_base);
			set_lasterrors(&lasterrors);
		}
	}

	LOQ_ntstatus("process", "pppi", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress, "RegionSize", map_size, "Flags", Flags);

	return ret;
}

HOOKDEF(HMODULE, WINAPI, LoadLibraryExW,
	__in	  LPCWSTR lpLibFileName,
	__in	  HANDLE  hFile,
	__in	  DWORD   dwFlags
) {
	HMODULE ret = Old_LoadLibraryExW(lpLibFileName, hFile, dwFlags);
	LOQ_nonnull("system", "uh", "lpLibFileName", lpLibFileName, "dwFlags", dwFlags);
	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAllocateVirtualMemory,
	__in	 HANDLE ProcessHandle,
	__inout  PVOID *BaseAddress,
	__in	 ULONG_PTR ZeroBits,
	__inout  PSIZE_T RegionSize,
	__in	 ULONG AllocationType,
	__in	 ULONG Protect
) {
	NTSTATUS ret;
	exec_trap_call_t exec_trap;
	BOOL from_ntdll = is_address_in_ntdll(hook_info()->return_address);
	BOOL exec_trap_candidate = g_config.exec_trap && !from_ntdll && is_current_process_handle(ProcessHandle) && (AllocationType & MEM_COMMIT) && BaseAddress && RegionSize;

	if (exec_trap_candidate)
		exec_trap_pre(&exec_trap, BaseAddress, &Protect, FALSE);

	ret = Old_NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);

	if (exec_trap_candidate)
		exec_trap_post(&exec_trap, NT_SUCCESS(ret), NT_SUCCESS(ret) ? *BaseAddress : NULL, NT_SUCCESS(ret) ? *RegionSize : 0, &Protect, NULL, FALSE);

	// Ignore heap manager and stack trace database calls
	if (from_ntdll)
		return ret;

	if (NT_SUCCESS(ret) && NtCurrentProcess() == ProcessHandle) {
		if (g_config.unpacker)
			AllocationHandler(*BaseAddress, *RegionSize, AllocationType, Protect);

		if (g_config.base_on_alloc)
			DebuggerAllocationHandler(*BaseAddress, *RegionSize, Protect);
	}

	LOQ_ntstatus("process", "pPPhs", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
		"RegionSize", RegionSize, "Protection", Protect, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtAllocateVirtualMemoryEx,
	__in	 HANDLE ProcessHandle,
	__inout  PVOID *BaseAddress,
	__inout  PSIZE_T RegionSize,
	__in	 ULONG AllocationType,
	__in	 ULONG PageProtection,
	__inout  MEM_EXTENDED_PARAMETER *Parameters,
	__in	 ULONG ParameterCount
) {
	NTSTATUS ret;
	exec_trap_call_t exec_trap;
	BOOL from_ntdll = is_address_in_ntdll(hook_info()->return_address);
	BOOL exec_trap_candidate = g_config.exec_trap && !from_ntdll && is_current_process_handle(ProcessHandle) && (AllocationType & MEM_COMMIT) && BaseAddress && RegionSize;

	if (exec_trap_candidate)
		exec_trap_pre(&exec_trap, BaseAddress, &PageProtection, FALSE);

	ret = Old_NtAllocateVirtualMemoryEx(ProcessHandle, BaseAddress, RegionSize, AllocationType, PageProtection, Parameters, ParameterCount);

	if (exec_trap_candidate)
		exec_trap_post(&exec_trap, NT_SUCCESS(ret), NT_SUCCESS(ret) ? *BaseAddress : NULL, NT_SUCCESS(ret) ? *RegionSize : 0, &PageProtection, NULL, FALSE);

	// Ignore heap manager and stack trace database calls
	if (from_ntdll)
		return ret;

	if (NT_SUCCESS(ret) && NtCurrentProcess() == ProcessHandle) {
		if (g_config.unpacker)
			AllocationHandler(*BaseAddress, *RegionSize, AllocationType, PageProtection);

		if (g_config.base_on_alloc)
			DebuggerAllocationHandler(*BaseAddress, *RegionSize, PageProtection);
	}

	LOQ_ntstatus("process", "pPPhs", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
		"RegionSize", RegionSize, "Protection", PageProtection, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtReadVirtualMemory,
	__in		HANDLE ProcessHandle,
	__in		LPCVOID BaseAddress,
	__out	   LPVOID Buffer,
	__in		SIZE_T NumberOfBytesToRead,
	__out_opt   PSIZE_T NumberOfBytesRead
) {
	NTSTATUS ret;
	ENSURE_SIZET(NumberOfBytesRead);

	ret = Old_NtReadVirtualMemory(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead, NumberOfBytesRead);
	DWORD pid = pid_from_process_handle(ProcessHandle);

	if (pid != GetCurrentProcessId()) {
		LOQ_ntstatus(
			"process", "piphB",
			"ProcessHandle", ProcessHandle,
			"ProcessId", pid,
			"BaseAddress", BaseAddress,
			"Size", NumberOfBytesToRead,
			"Buffer", NumberOfBytesRead, Buffer
		);
	}
	else {
		LOQ_ntstatus(
			"process", "pphB",
			"ProcessHandle", ProcessHandle,
			"BaseAddress", BaseAddress,
			"Size", NumberOfBytesToRead,
			"Buffer", NumberOfBytesRead, Buffer
		);
	}

	return ret;
}

HOOKDEF(BOOL, WINAPI, ReadProcessMemory,
	_In_	HANDLE hProcess,
	_In_	LPCVOID lpBaseAddress,
	_Out_   LPVOID lpBuffer,
	_In_	SIZE_T nSize,
	_Out_   PSIZE_T lpNumberOfBytesRead
) {
	BOOL ret;
	ENSURE_SIZET(lpNumberOfBytesRead);

	ret = Old_ReadProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead);
	DWORD pid = pid_from_process_handle(hProcess);

	if (pid != GetCurrentProcessId()) {
		LOQ_bool(
			"process", "pphB",
			"ProcessHandle", hProcess,
			"BaseAddress", lpBaseAddress,
			"Size", nSize,
			"Buffer", lpNumberOfBytesRead, lpBuffer,
			"ProcessId", pid
		);
	}
	else {
		LOQ_bool(
			"process", "pphB",
			"ProcessHandle", hProcess,
			"BaseAddress", lpBaseAddress,
			"Size", nSize,
			"Buffer", lpNumberOfBytesRead, lpBuffer,
			"ProcessId", pid
		);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtWriteVirtualMemory,
	__in		HANDLE ProcessHandle,
	__in		LPVOID BaseAddress,
	__in		LPCVOID Buffer,
	__in		SIZE_T NumberOfBytesToWrite,
	__out_opt   PSIZE_T NumberOfBytesWritten
) {
	NTSTATUS ret;
	DWORD pid;
	ENSURE_SIZET(NumberOfBytesWritten);

	ret = Old_NtWriteVirtualMemory(ProcessHandle, BaseAddress, Buffer,
		NumberOfBytesToWrite, NumberOfBytesWritten);

	pid = pid_from_process_handle(ProcessHandle);

	if (pid != GetCurrentProcessId()) {
		LOQ_ntstatus(
			"process", "pipBhs",
			"ProcessHandle", ProcessHandle,
			"ProcessId", pid,
			"BaseAddress", BaseAddress,
			"Buffer", NumberOfBytesWritten, Buffer,
			"BufferLength", is_valid_address_range((ULONG_PTR)NumberOfBytesWritten, 4) ? *NumberOfBytesWritten : 0,
			"StackPivoted", is_stack_pivoted() ? "yes" : "no"
		);
	}
	else {
		LOQ_ntstatus(
			"process", "ppBhs",
			"ProcessHandle", ProcessHandle,
			"BaseAddress", BaseAddress,
			"Buffer", NumberOfBytesWritten, Buffer,
			"BufferLength", is_valid_address_range((ULONG_PTR)NumberOfBytesWritten, 4) ? *NumberOfBytesWritten : 0,
			"StackPivoted", is_stack_pivoted() ? "yes" : "no"
		);
	}

	if (pid != GetCurrentProcessId() && NT_SUCCESS(ret)) {
		if (g_config.injection)
			WriteMemoryHandler(ProcessHandle, BaseAddress, Buffer, *NumberOfBytesWritten);
		if (!g_config.single_process)
			ProcessMessage(pid, 0);
		disable_sleep_skip();
	}

	return ret;
}

HOOKDEF(BOOL, WINAPI, WriteProcessMemory,
	_In_	HANDLE hProcess,
	_In_	LPVOID lpBaseAddress,
	_In_	LPCVOID lpBuffer,
	_In_	SIZE_T nSize,
	_Out_   PSIZE_T lpNumberOfBytesWritten
) {
	BOOL ret;
	DWORD pid;
	ENSURE_SIZET(lpNumberOfBytesWritten);

	ret = Old_WriteProcessMemory(hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten);

	pid = pid_from_process_handle(hProcess);

	if (pid != GetCurrentProcessId()) {
		LOQ_bool(
			"process", "pipBhs",
			"ProcessHandle", hProcess,
			"ProcessId", pid,
			"BaseAddress", lpBaseAddress,
			"Buffer", lpNumberOfBytesWritten, lpBuffer,
			"BufferLength", *lpNumberOfBytesWritten,
			"StackPivoted", is_stack_pivoted() ? "yes" : "no"
		);
	}
	else {
		LOQ_bool(
			"process", "ppBhs",
			"ProcessHandle", hProcess,
			"BaseAddress", lpBaseAddress,
			"Buffer", lpNumberOfBytesWritten, lpBuffer,
			"BufferLength", *lpNumberOfBytesWritten,
			"StackPivoted", is_stack_pivoted() ? "yes" : "no"
		);
	}

	if (pid != GetCurrentProcessId() && ret) {
		if (g_config.injection)
			WriteMemoryHandler(hProcess, lpBaseAddress, lpBuffer, *lpNumberOfBytesWritten);
		if (!g_config.single_process)
			ProcessMessage(pid, 0);
		disable_sleep_skip();
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtWow64ReadVirtualMemory64,
	__in HANDLE ProcessHandle,
	__in_opt PVOID64 BaseAddress,
	__out PVOID Buffer,
	__in unsigned __int64 BufferSize,
	__out_opt PLARGE_INTEGER NumberOfBytesRead
) {
	NTSTATUS ret;
	DWORD pid;
	ENSURE_LARGE_INTEGER(NumberOfBytesRead);

	ret = Old_NtWow64ReadVirtualMemory64(ProcessHandle, BaseAddress, Buffer, BufferSize, NumberOfBytesRead);

	pid = pid_from_process_handle(ProcessHandle);

	LOQ_ntstatus("process", "pxb", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
		"Buffer", NumberOfBytesRead->LowPart, Buffer);

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtWow64WriteVirtualMemory64,
	__in HANDLE ProcessHandle,
	__in_opt PVOID64 BaseAddress,
	__in PVOID Buffer,
	__in unsigned __int64 BufferSize,
	__out_opt PLARGE_INTEGER NumberOfBytesWritten
) {
	BOOL ret;
	DWORD pid;
	ENSURE_LARGE_INTEGER(NumberOfBytesWritten);

	ret = Old_NtWow64WriteVirtualMemory64(ProcessHandle, BaseAddress, Buffer, BufferSize, NumberOfBytesWritten);

	pid = pid_from_process_handle(ProcessHandle);

	LOQ_ntstatus("process", "pxbhs", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
		"Buffer", NumberOfBytesWritten->LowPart, Buffer, "BufferLength", NumberOfBytesWritten->LowPart, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	if (pid != GetCurrentProcessId() && NT_SUCCESS(ret)) {
		if (g_config.injection)
			WriteMemoryHandler(ProcessHandle, BaseAddress, Buffer, NumberOfBytesWritten->LowPart);
		if (!g_config.single_process)
			ProcessMessage(pid, 0);
		disable_sleep_skip();
	}

	return ret;
}

/* need to keep in mind we might end up being called in either of the two below functions while some
   critical DLL code is protected RW by some poorly-written malware that doesn't care about reliability with
   concurrent thread execution
 */
HOOKDEF(NTSTATUS, WINAPI, NtProtectVirtualMemory,
	IN	  HANDLE ProcessHandle,
	IN OUT  PVOID *BaseAddress,
	IN OUT  PSIZE_T NumberOfBytesToProtect,
	IN	  ULONG NewAccessProtection,
	OUT	 PULONG OldAccessProtection
) {
	NTSTATUS ret;
	MEMORY_BASIC_INFORMATION meminfo;
	DWORD OriginalNewAccessProtection = 0;
	UNICODE_STRING *module_name = NULL;
	if (BaseAddress)
		module_name = get_module_name((ULONG_PTR)*BaseAddress);

	if (module_name && (g_config.ntdll_protect || g_config.hook_protect)) {
		if ((NewAccessProtection & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
			BaseAddress && NumberOfBytesToProtect &&
			NtCurrentProcess() == ProcessHandle && is_in_dll_range((ULONG_PTR)*BaseAddress)) {
			if ((g_config.ntdll_protect && module_name->Length && !wcsncmp(module_name->Buffer, L"ntdll.dll", module_name->Length)) ||
				(g_config.hook_protect && dll_is_hooked(module_name->Buffer))) {
				// don't allow writes, this will cause memory access violations that are handled in the RtlDispatchException hook
				OriginalNewAccessProtection = NewAccessProtection;
				NewAccessProtection = PAGE_EXECUTE_READ;
				DebugOutput("NtProtectVirtualMemory: Protecting %wZ at 0x%p", module_name, *BaseAddress);
			}
		}
	}

	memset(&meminfo, 0, sizeof(meminfo));
	if (NewAccessProtection == PAGE_EXECUTE_READ && BaseAddress && NumberOfBytesToProtect && NtCurrentProcess() == ProcessHandle && is_in_dll_range((ULONG_PTR)*BaseAddress)) {
		lasterror_t lasterrors;
		get_lasterrors(&lasterrors);
		VirtualQueryEx(ProcessHandle, *BaseAddress, &meminfo, sizeof(meminfo));
		if (meminfo.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
			restore_hooks_on_range((ULONG_PTR)*BaseAddress, (ULONG_PTR)*BaseAddress + *NumberOfBytesToProtect);
			restore_ntdll_protect();
		}
		set_lasterrors(&lasterrors);
	}

	exec_trap_call_t exec_trap;
	BOOL exec_trap_candidate = g_config.exec_trap && is_current_process_handle(ProcessHandle) && BaseAddress && NumberOfBytesToProtect && !OriginalNewAccessProtection;

	if (exec_trap_candidate)
		exec_trap_pre(&exec_trap, BaseAddress, &NewAccessProtection, TRUE);

	ret = Old_NtProtectVirtualMemory(ProcessHandle, BaseAddress, NumberOfBytesToProtect, NewAccessProtection, OldAccessProtection);

	if (exec_trap_candidate)
		exec_trap_post(&exec_trap, NT_SUCCESS(ret), NT_SUCCESS(ret) ? *BaseAddress : NULL, NT_SUCCESS(ret) ? *NumberOfBytesToProtect : 0, &NewAccessProtection, OldAccessProtection, TRUE);

	memset(&meminfo, 0, sizeof(meminfo));
	if (NT_SUCCESS(ret) && BaseAddress && OldAccessProtection && *OldAccessProtection == NewAccessProtection) {
		lasterror_t lasterrors;
		get_lasterrors(&lasterrors);
		VirtualQueryEx(ProcessHandle, *BaseAddress, &meminfo, sizeof(meminfo));
		set_lasterrors(&lasterrors);
	}

	if (OriginalNewAccessProtection)
	{
		if (OldAccessProtection && *OldAccessProtection == NewAccessProtection)
			*OldAccessProtection = OriginalNewAccessProtection;
		NewAccessProtection = OriginalNewAccessProtection;
	}

	if (NT_SUCCESS(ret) && BaseAddress && NtCurrentProcess() == ProcessHandle)
	{
		PTRACKEDREGION tr = (exec_trap_candidate && exec_trap.trap && g_config.unpacker) ? GetTrackedRegion(*BaseAddress) : NULL;
		unsigned int prev_dump_count = tr ? tr->DumpCount : 0;
		PVOID AllocationBase = GetAllocationBase(*BaseAddress);
		if (g_config.unpacker) {
			ProtectionHandler(*BaseAddress, NewAccessProtection, OldAccessProtection);
			if (exec_trap_candidate && exec_trap.trap) {
				tr = GetTrackedRegion(*BaseAddress);
				if (tr && tr->DumpCount > prev_dump_count)
					ExecTrapRecordProtectDump(*BaseAddress, *NumberOfBytesToProtect);
			}
		}
	}

	if (NewAccessProtection == PAGE_EXECUTE_READWRITE &&
		(ULONG_PTR)meminfo.AllocationBase >= get_stack_bottom() && (((ULONG_PTR)meminfo.AllocationBase + meminfo.RegionSize) <= get_stack_top())) {
		LOQ_ntstatus("process", "pPPhhHss", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
			"NumberOfBytesProtected", NumberOfBytesToProtect,
			"MemoryType", meminfo.Type,
			"NewAccessProtection", NewAccessProtection,
			"OldAccessProtection", OldAccessProtection, "StackPivoted", is_stack_pivoted() ? "yes" : "no", "IsStack", "yes");
	}
	else if (module_name)
		LOQ_ntstatus("process", "pPoPhhHs", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress, "ModuleName", module_name,
			"NumberOfBytesProtected", NumberOfBytesToProtect, "MemoryType", meminfo.Type, "NewAccessProtection", NewAccessProtection,
			"OldAccessProtection", OldAccessProtection, "StackPivoted", is_stack_pivoted() ? "yes" : "no");
	else
		LOQ_ntstatus("process", "pPPhhHs", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
			"NumberOfBytesProtected", NumberOfBytesToProtect, "MemoryType", meminfo.Type, "NewAccessProtection", NewAccessProtection,
			"OldAccessProtection", OldAccessProtection, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	return ret;
}

HOOKDEF(BOOL, WINAPI, VirtualProtectEx,
	__in   HANDLE hProcess,
	__in   LPVOID lpAddress,
	__in   SIZE_T dwSize,
	__in   DWORD flNewProtect,
	__out  PDWORD lpflOldProtect
) {
	BOOL ret;
	MEMORY_BASIC_INFORMATION meminfo;
	DWORD OriginalNewProtect = 0;
	UNICODE_STRING *module_name = get_module_name((ULONG_PTR)lpAddress);

	if (module_name && (g_config.ntdll_protect || g_config.hook_protect)) {
		if ((flNewProtect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
			lpAddress && dwSize &&
			GetCurrentProcessId() == our_getprocessid(hProcess) && is_in_dll_range((ULONG_PTR)lpAddress)) {
			if ((g_config.ntdll_protect && module_name->Length && !wcsncmp(module_name->Buffer, L"ntdll.dll", module_name->Length)) ||
				(g_config.hook_protect && dll_is_hooked(module_name->Buffer))) {
				// don't allow writes, this will cause memory access violations that are handled in the RtlDispatchException hook
				OriginalNewProtect = flNewProtect;
				flNewProtect = PAGE_EXECUTE_READ;
				DebugOutput("VirtualProtectEx: Protecting %wZ at 0x%p", module_name, lpAddress);
			}
		}
	}

	memset(&meminfo, 0, sizeof(meminfo));
	if (flNewProtect == PAGE_EXECUTE_READ && lpAddress && dwSize && NtCurrentProcess() == hProcess && is_in_dll_range((ULONG_PTR)lpAddress)) {
		lasterror_t lasterrors;
		get_lasterrors(&lasterrors);
		VirtualQueryEx(hProcess, lpAddress, &meminfo, sizeof(meminfo));
		if (meminfo.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) {
			restore_hooks_on_range((ULONG_PTR)lpAddress, (ULONG_PTR)lpAddress + dwSize);
			restore_ntdll_protect();
		}
		set_lasterrors(&lasterrors);
	}

	exec_trap_call_t exec_trap;
	BOOL exec_trap_candidate = g_config.exec_trap && is_current_process_handle(hProcess) && lpAddress && dwSize && !OriginalNewProtect;

	if (exec_trap_candidate)
		exec_trap_pre(&exec_trap, &lpAddress, &flNewProtect, TRUE);

	ret = Old_VirtualProtectEx(hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect);

	if (exec_trap_candidate)
		exec_trap_post(&exec_trap, ret, lpAddress, dwSize, &flNewProtect, lpflOldProtect, TRUE);

	memset(&meminfo, 0, sizeof(meminfo));
	if (ret && lpflOldProtect && *lpflOldProtect == flNewProtect) {
		lasterror_t lasterrors;
		get_lasterrors(&lasterrors);
		VirtualQueryEx(hProcess, lpAddress, &meminfo, sizeof(meminfo));
		set_lasterrors(&lasterrors);
	}

	if (OriginalNewProtect)
	{
		if (lpflOldProtect && *lpflOldProtect == flNewProtect)
			*lpflOldProtect = OriginalNewProtect;
		flNewProtect = OriginalNewProtect;
	}

	if (NT_SUCCESS(ret) && NtCurrentProcess() == hProcess)
	{
		char ModulePath[MAX_PATH];
		PTRACKEDREGION tr = (ret && exec_trap_candidate && exec_trap.trap && g_config.unpacker) ? GetTrackedRegion(lpAddress) : NULL;
		unsigned int prev_dump_count = tr ? tr->DumpCount : 0;
		PVOID AllocationBase = GetAllocationBase(lpAddress);
		BOOL MappedModule = GetMappedFileName(GetCurrentProcess(), AllocationBase, ModulePath, MAX_PATH);
		if (g_config.unpacker) {
			ProtectionHandler(lpAddress, flNewProtect, lpflOldProtect);
			if (ret && exec_trap_candidate && exec_trap.trap) {
				tr = GetTrackedRegion(lpAddress);
				if (tr && tr->DumpCount > prev_dump_count)
					ExecTrapRecordProtectDump(lpAddress, dwSize);
			}
		}
	}

	if (flNewProtect == PAGE_EXECUTE_READWRITE && NtCurrentProcess() == hProcess &&
		(ULONG_PTR)meminfo.AllocationBase >= get_stack_bottom() && (((ULONG_PTR)meminfo.AllocationBase + meminfo.RegionSize) <= get_stack_top())) {
		LOQ_bool("process", "ppphhHss", "ProcessHandle", hProcess, "Address", lpAddress,
			"Size", dwSize, "MemType", meminfo.Type, "Protection", flNewProtect, "OldProtection", lpflOldProtect, "StackPivoted", is_stack_pivoted() ? "yes" : "no", "IsStack", "yes");
	}
	else if (module_name)
		LOQ_bool("process", "ppophhHs", "ProcessHandle", hProcess, "Address", lpAddress, "ModuleName", module_name, 
			"Size", dwSize, "MemType", meminfo.Type, "Protection", flNewProtect, "OldProtection", lpflOldProtect,
			"StackPivoted", is_stack_pivoted() ? "yes" : "no");
	else
		LOQ_bool("process", "ppphhHs", "ProcessHandle", hProcess, "Address", lpAddress, "Size", dwSize, "MemType", meminfo.Type, 
			"Protection", flNewProtect, "OldProtection", lpflOldProtect, "StackPivoted", is_stack_pivoted() ? "yes" : "no");

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, NtFreeVirtualMemory,
	IN	  HANDLE ProcessHandle,
	IN	  PVOID *BaseAddress,
	IN OUT  PSIZE_T RegionSize,
	IN	  ULONG FreeType
) {
	if (g_config.unpacker && NtCurrentProcess() == ProcessHandle && RegionSize && *RegionSize == 0 && (FreeType & MEM_RELEASE))
		FreeHandler(*BaseAddress);

	BOOL exec_trap_self = g_config.exec_trap && is_current_process_handle(ProcessHandle) && BaseAddress && RegionSize;

	NTSTATUS ret = Old_NtFreeVirtualMemory(ProcessHandle, BaseAddress,
		RegionSize, FreeType);

	if (exec_trap_self && NT_SUCCESS(ret)) {
		PVOID exec_trap_base = NULL;
		SIZE_T exec_trap_size = 0;
		lasterror_t lasterrors;
		get_lasterrors(&lasterrors);
		__try {
			exec_trap_base = *BaseAddress;
			exec_trap_size = *RegionSize;
		}
		__except(EXCEPTION_EXECUTE_HANDLER) {
			exec_trap_base = NULL;
		}
		if (exec_trap_base) {
			if (FreeType & MEM_RELEASE)
				ExecTrapDisarmAllocation(exec_trap_base);
			else if (exec_trap_size)
				ExecTrapDisarmRange(exec_trap_base, exec_trap_size);
		}
		set_lasterrors(&lasterrors);
	}

	LOQ_ntstatus("process", "pPPh", "ProcessHandle", ProcessHandle, "BaseAddress", BaseAddress,
		"RegionSize", RegionSize, "FreeType", FreeType);

	return ret;
}

HOOKDEF(BOOL, WINAPI, VirtualFreeEx,
	__in  HANDLE hProcess,
	__in  LPVOID lpAddress,
	__in  SIZE_T dwSize,
	__in  DWORD dwFreeType
) {
	BOOL ret = Old_VirtualFreeEx(hProcess, lpAddress, dwSize, dwFreeType);
	LOQ_bool("process", "ppph", "ProcessHandle", hProcess, "Address", lpAddress,
		"Size", dwSize, "FreeType", dwFreeType);
	return ret;
}

HOOKDEF(int, CDECL, system,
	const char *command
) {
	int ret = Old_system(command);
	LOQ_nonnegone("process", "s", "Command", command);
	return ret;
}

HOOKDEF(BOOL, WINAPI, WaitForDebugEvent,
	__out LPDEBUG_EVENT lpDebugEvent,
	__in DWORD dwMilliseconds
) {
	BOOL ret = Old_WaitForDebugEvent(lpDebugEvent, dwMilliseconds);

	if (!ret)
		return ret;

	switch (lpDebugEvent->dwDebugEventCode) {
	case CREATE_THREAD_DEBUG_EVENT:
		LOQ_bool("process", "iiip", "EventCode", lpDebugEvent->dwDebugEventCode, "ProcessId", lpDebugEvent->dwProcessId, "ThreadId", lpDebugEvent->dwThreadId, "StartAddress", lpDebugEvent->u.CreateThread.lpStartAddress);
		break;
	case LOAD_DLL_DEBUG_EVENT:
		// we could continue ourselves here and skip notification to the malware of capemon loading
	default:
		LOQ_bool("process", "iii", "EventCode", lpDebugEvent->dwDebugEventCode, "ProcessId", lpDebugEvent->dwProcessId, "ThreadId", lpDebugEvent->dwThreadId);
	}

	return ret;
}

HOOKDEF(NTSTATUS, WINAPI, DbgUiWaitStateChange,
	__out PDBGUI_WAIT_STATE_CHANGE StateChange,
	__in_opt PLARGE_INTEGER Timeout)
{
	NTSTATUS ret = Old_DbgUiWaitStateChange(StateChange, Timeout);

	if (NT_SUCCESS(ret)) {
		switch (StateChange->NewState) {
		case DbgCreateThreadStateChange:
			LOQ_ntstatus("process", "iiip", "NewState", StateChange->NewState, "ProcessId", pid_from_process_handle(StateChange->AppClientId.UniqueProcess), "ThreadId", tid_from_thread_handle(StateChange->AppClientId.UniqueThread), "StartAddress", StateChange->StateInfo.CreateThread.NewThread.StartAddress);
			break;
		case DbgLoadDllStateChange:
			{
				wchar_t *fname = path_scratch_acquire();

				path_from_handle(StateChange->StateInfo.LoadDll.FileHandle, fname, 32768);
				// we could continue ourselves here and skip notification to the malware of capemon loading
				LOQ_ntstatus("process", "iiiF", "NewState", StateChange->NewState, "ProcessId", pid_from_process_handle(StateChange->AppClientId.UniqueProcess), "ThreadId", tid_from_thread_handle(StateChange->AppClientId.UniqueThread), "DllPath", fname);
				path_scratch_release(fname);
			}
			break;
		default:
			LOQ_ntstatus("process", "iii", "NewState", StateChange->NewState, "ProcessId", pid_from_process_handle(StateChange->AppClientId.UniqueProcess), "ThreadId", tid_from_thread_handle(StateChange->AppClientId.UniqueThread));
		}
	}

	return ret;
}

HOOKDEF_NOTAIL(WINAPI, RtlDispatchException,
	__in PEXCEPTION_RECORD ExceptionRecord,
	__in PCONTEXT Context)
{
	if (ExceptionRecord && (ULONG_PTR)ExceptionRecord->ExceptionAddress >= g_our_dll_base && (ULONG_PTR)ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size)) {
		if (!(g_config.debugger && ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP)) {
			char buf[160];
			PTEB Teb = NtCurrentTeb();
			if (Teb) {
				PEXCEPTION_REGISTRATION_RECORD SehRecord = Teb->NtTib.ExceptionList;
				if (SehRecord && SehRecord != EXCEPTION_CHAIN_END) {
					ULONG_PTR HandlerAddress = (ULONG_PTR)SehRecord->Handler;
					if (HandlerAddress < g_our_dll_base || HandlerAddress >= (g_our_dll_base + g_our_dll_size)) {
						_snprintf(buf, sizeof(buf), "Exception 0x%x reported at offset 0x%x in capemon itself while accessing 0x%p from hook %s", ExceptionRecord->ExceptionCode, (DWORD)((ULONG_PTR)ExceptionRecord->ExceptionAddress - g_our_dll_base), (PVOID)ExceptionRecord->ExceptionInformation[1], hook_info()->current_hook ? hook_info()->current_hook->funcname : "unknown");
						log_anomaly("capemon crash", buf);
					}
				}
			}
		}
	}

	// flush logs prior to handling of an exception without having to register a vectored exception handler
	if (!(g_config.cpu_emulate_mask && ExceptionRecord && ExceptionRecord->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION))
		log_flush();

	return TRUE;
}

HOOKDEF_ALT(BOOL, WINAPI, RtlDispatchException,
	__in PEXCEPTION_RECORD ExceptionRecord,
	__in PCONTEXT Context)
{
	struct _EXCEPTION_POINTERS ExceptionInfo;
	ExceptionInfo.ExceptionRecord = ExceptionRecord;
	ExceptionInfo.ContextRecord = Context;

	// First execution of memory whose execute permission we withheld: the region
	// has been dumped and made executable again, so retry the instruction
	if (g_config.exec_trap && ExecTrapExceptionHandler(ExceptionRecord, Context))
		return TRUE;

	if (g_config.log_exceptions > 1 && ExceptionRecord && ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION)
		mini_handler(&ExceptionInfo);

	if (g_config.ntdll_protect || g_config.hook_protect) {
		if (ExceptionRecord && ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && ExceptionRecord->ExceptionFlags == 0 &&
			ExceptionRecord->NumberParameters == 2 && ExceptionRecord->ExceptionInformation[0] == 1) {
			UNICODE_STRING *module_name = get_module_name((ULONG_PTR)ExceptionRecord->ExceptionInformation[1]);
			if ((g_config.ntdll_protect && module_name && module_name->Length && !wcsncmp(module_name->Buffer, L"ntdll.dll", module_name->Length)) ||
				(g_config.hook_protect && module_name && dll_is_hooked(module_name->Buffer))) {
				// if trying to write to protected module, skip the instruction
				if (!ntdll_protect_logged) {
					ntdll_protect_logged = TRUE;
#ifdef _WIN64
					DebugOutput("RtlDispatchException: skipped instruction at 0x%p writing to %wZ (0x%p)\n", Context->Rip, module_name, ExceptionRecord->ExceptionInformation[1]);
				}
				Context->Rip += lde((void*)Context->Rip);
#else
					DebugOutput("RtlDispatchException: skipped instruction at 0x%x writing to %wZ (0x%x)\n", Context->Eip, module_name, ExceptionRecord->ExceptionInformation[1]);
				}
				Context->Eip += lde((void*)Context->Eip);
#endif
				int ret = 0;
				if (g_config.log_exceptions)
					LOQ_void("system", "pppp", "ExceptionCode", ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionRecord->ExceptionFlags, "ExceptionInformation", ExceptionRecord->ExceptionInformation[0]);
				return TRUE;
			}
		}
	}

	if (ExceptionRecord && Context &&
		(ExceptionRecord->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION ||
		 ExceptionRecord->ExceptionCode == STATUS_PRIVILEGED_INSTRUCTION)) {
		DWORD orig_eflags = Context->EFlags;
		BOOL had_tf = (orig_eflags & FL_TF) ? TRUE : FALSE;
#ifdef _WIN64
		ULONG_PTR prev_ip = (ULONG_PTR)Context->Rip;
#else
		ULONG_PTR prev_ip = (ULONG_PTR)Context->Eip;
#endif
		hook_thread_state_t *state = hook_thread_state();
		BOOL softbp = state && state->softbp_stepping == (PVOID)prev_ip;
		BOOL tracing = state && (g_config.branch_trace ? (state->step_ip != NULL) : (state->step_ip == (PVOID)prev_ip));

		// Ensure EmulatorEmulateContext caps batching to 1 instruction while stepping or tracing
		if (softbp || tracing)
			Context->EFlags |= FL_TF;

		if (EmulateInstruction(ExceptionRecord, Context)) {
#ifdef _WIN64
			ULONG_PTR new_ip = (ULONG_PTR)Context->Rip;
#else
			ULONG_PTR new_ip = (ULONG_PTR)Context->Eip;
#endif
			if (!softbp && !tracing && !had_tf)
				return TRUE;

			// In-place patch, or branch tracing a non-branch: nothing has been stepped yet, so re-arm
			if (new_ip == prev_ip || (g_config.branch_trace && !softbp)) {
				if (tracing && SingleStepHandler)
					SetSingleStepMode(Context, SingleStepHandler);
				else
					Context->EFlags |= FL_TF;
				return TRUE;
			}

			EXCEPTION_RECORD StepRecord;
			memset(&StepRecord, 0, sizeof(StepRecord));
			StepRecord.ExceptionCode = EXCEPTION_SINGLE_STEP;
			StepRecord.ExceptionAddress = (PVOID)new_ip;
			Context->EFlags &= ~FL_TF;
			Context->Dr6 = (Context->Dr6 & ~(DWORD_PTR)0xF) | 0x4000;

			if (softbp || tracing) {
				// CAPE's own step: never forward it to the sample's handlers
				state->step_ip = NULL;
				CAPEExceptionDispatcher(&StepRecord, Context);
				return TRUE;
			}

			// The sample set TF itself
			return CAPEExceptionDispatcher(&StepRecord, Context) ? TRUE : Old_RtlDispatchException(&StepRecord, Context);
		}
		Context->EFlags = orig_eflags;
		if (g_config.cpu_emulate_mask && ExceptionRecord->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION)
			log_flush();
	}

	if (g_config.log_exceptions && !((ULONG_PTR)ExceptionRecord->ExceptionAddress >= g_our_dll_base && (ULONG_PTR)ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size)) && !(g_config.debugger && SingleStepHandler && (ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP || ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION || ExceptionRecord->ExceptionCode == STATUS_PRIVILEGED_INSTRUCTION))) {
		int ret = 0;
		char disassembly[256] = {0};
		disassemble(ExceptionRecord->ExceptionAddress, disassembly, sizeof(disassembly));
		if (!ExceptionRecord->NumberParameters && (ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
			LOQ_void("system", "ppps", "ExceptionCode", ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionRecord->ExceptionFlags, "Instruction", disassembly);
		else if (ExceptionRecord->NumberParameters == 1 && (ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
			LOQ_void("system", "pppps", "ExceptionCode", ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionRecord->ExceptionFlags, "ExceptionInformation", ExceptionRecord->ExceptionInformation[0], "Instruction", disassembly);
		else if (ExceptionRecord->NumberParameters > 1 && (ExceptionRecord->ExceptionCode >= 0x80000000 || g_config.log_exceptions > 1))
			LOQ_void("system", "pppppis", "ExceptionCode", ExceptionRecord->ExceptionCode, "ExceptionAddress", ExceptionRecord->ExceptionAddress, "ExceptionFlags", ExceptionRecord->ExceptionFlags, "ExceptionInformation[0]", ExceptionRecord->ExceptionInformation[0], "ExceptionInformation[1]", ExceptionRecord->ExceptionInformation[1], "Parameters", ExceptionRecord->NumberParameters, "Instruction", disassembly);
	}

	return CAPEExceptionDispatcher(ExceptionRecord, Context) ? TRUE : Old_RtlDispatchException(ExceptionRecord, Context);
}

HOOKDEF_NOTAIL(WINAPI, NtRaiseException,
	__in PEXCEPTION_RECORD ExceptionRecord,
	__in PCONTEXT Context,
	__in BOOLEAN SearchFrames
) {
	EXCEPTION_POINTERS exc;

	exc.ContextRecord = Context;
	exc.ExceptionRecord = ExceptionRecord;

	if (g_config.debug)
		capemon_exception_handler(&exc);

	return 0;
}

static BOOL g_writewatch_prior_failure = FALSE;

HOOKDEF(UINT, WINAPI, GetWriteWatch,
	__in		DWORD		dwFlags,
	__in		PVOID		lpBaseAddress,
	__in		SIZE_T		dwRegionSize,
	__out		PVOID*		lpAddresses,
	__inout		ULONG_PTR*	lpdwCount,
	__out		LPDWORD		lpdwGranularity
) {
	UINT ret = Old_GetWriteWatch(dwFlags, lpBaseAddress, dwRegionSize, lpAddresses, lpdwCount, lpdwGranularity);
	LOQ_zero("process", "phiL", "BaseAddress", lpBaseAddress, "RegionSize", dwRegionSize, "Flags", dwFlags, "Count", lpdwCount);

#ifndef _WIN64
	// For Pikabot detonation (x86 only), e.g. 2ebf4db49a8a7875e9c443482f82af1febd9751eee65be155355c3525331ae88
	// ref https://github.com/BaumFX/cpp-anti-debug/blob/d6e84a09b21593a65a5d7545e0d3df876cb0a29a/anti_debug.cpp#L260
	// Conservative stateful approach: only mask count after a prior query failure
	// Preserves write-pattern visibility for legitimate use while defeating Pikabot checks
	if (ret != 0) {
		// Query failed; set flag for potential masking on next success
		g_writewatch_prior_failure = TRUE;
	}
	else if (g_writewatch_prior_failure && lpdwCount && *lpdwCount == 1) {
		// Query succeeded after prior failure with exactly 1 dirty page
		// Indicates capemon's logging inspection; mask to hide hook footprint
		*lpdwCount = 0;
		g_writewatch_prior_failure = FALSE;
	}
#else
	// On x64, parameter passing is register-based; when a single dirty page is reported
	// it is highly likely due to a logging read of a pointer/string. Mask directly.
	if (ret == 0 && lpdwCount && *lpdwCount == 1) {
		// Overwrite the single dirty page write-watch count to 0.
		// This masks the single-page touch made by capemon's own hook-logging inspection.
		*lpdwCount = 0;
	}
#endif

	return ret;
}

HOOKDEF(BOOL, WINAPI, UpdateProcThreadAttribute,
	__inout		LPPROC_THREAD_ATTRIBUTE_LIST lpAttributeList,
	__in		DWORD		dwFlags,
	__in		DWORD_PTR	Attribute,
	__in		PVOID		lpValue,
	__in		SIZE_T		cbSize,
	__out_opt	PVOID		lpPreviousValue,
	__in_opt	PSIZE_T		lpReturnSize
) {
	BOOL ret = 0;
	if (!(Attribute == PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY && lpValue && *(DWORD64*)lpValue == PROCESS_CREATION_MITIGATION_POLICY_BLOCK_NON_MICROSOFT_BINARIES_ALWAYS_ON))
		ret = Old_UpdateProcThreadAttribute(lpAttributeList, dwFlags, Attribute, lpValue, cbSize, lpPreviousValue, lpReturnSize);
	LOQ_zero("process", "lL", "Attribute", Attribute, "Value", lpValue);
	return ret;
}
