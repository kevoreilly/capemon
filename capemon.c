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
#include <stdarg.h>
#include <disasm.h>
#include "ntapi.h"
#include "misc.h"
#include "hooking.h"
#include "hooks.h"
#include "log.h"
#include "pipe.h"
#include "ignore.h"
#include "hook_file.h"
#include "hook_sleep.h"
#include "hook_dotnet_api.h"
#include "config.h"
#include "unhook.h"
#include "bson.h"
#include "Shlwapi.h"

// Keep PEB->NumberOfProcessors coherent with the spoofed CPU count already
// returned by GetSystemInfo, NtQuerySystemInformation and WMI (cpu-count).
// Only ever raises the value. Under WOW64 the 64-bit PEB is updated too.
#define PEB32_NUMBER_OF_PROCESSORS	0x64
#define PEB32_IMAGE_BASE			0x08
#define PEB64_NUMBER_OF_PROCESSORS	0xB8
#define PEB64_IMAGE_BASE			0x10

typedef NTSTATUS (NTAPI *_NtWow64QueryInformationProcess64)(HANDLE, ULONG, PVOID, ULONG, PULONG);

typedef struct _PROCESS_BASIC_INFORMATION_WOW64 {
	NTSTATUS ExitStatus;
	ULONG Pad0;
	ULONGLONG PebBaseAddress;
	ULONGLONG AffinityMask;
	LONG BasePriority;
	ULONG Pad1;
	ULONGLONG UniqueProcessId;
	ULONGLONG InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION_WOW64;

// Allow debug mode to be turned on at compilation time.
#ifdef CUCKOODBG
#undef CUCKOODBG
#define CUCKOODBG 1
#else
#define CUCKOODBG 0
#endif

#define WIDE_STRING_LIMIT 32768

// Size of the heap buffer used to build the exception report in capemon_exception_handler().
#define EXCEPTION_MSG_SIZE WIDE_STRING_LIMIT

// _FULL_STACK_TRACE: stop appending raw stack frames once less than this many bytes
// remain free in the exception report, so one deep stack cannot fill the whole buffer.
#define STACK_TRACE_MIN_FREE 0x200

char *our_process_path;
char *our_process_name;
char *our_dll_path;
wchar_t *our_process_path_w;
wchar_t *our_dll_path_w;
wchar_t *our_commandline;
BOOL is_64bit_os;

extern ULONG_PTR ntdll_base;
extern DWORD ntdll_size;
extern PVOID ImageBase;
extern void CAPE_init();
extern void CAPE_post_init();
extern SIZE_T GetAllocationSize(PVOID Address);
extern void DebugOutput(_In_ LPCTSTR lpOutputString, ...);
extern LONG WINAPI CAPEExceptionFilter(struct _EXCEPTION_POINTERS* ExceptionInfo);
extern ULONG_PTR base_of_dll_of_interest;
extern BOOL BreakpointsHit, SetInitialBreakpoints(PVOID ImageBase);
extern PCHAR GetExportDirectory(PVOID Address);
extern PCHAR ScanForExport(PVOID Address, SIZE_T ScanMax);
extern void YaraScan(PVOID Address, SIZE_T Size);
extern BOOL IsAddressAccessible(PVOID Address);

extern BOOL set_hooks_dll(const wchar_t *library);
extern void set_hooks_by_export_directory(const wchar_t *exportname, HMODULE module);
extern void revalidate_all_hooks(void);
extern void set_hooks();

static void spoof_peb_cpu_count(void)
{
	PBYTE peb = (PBYTE)get_peb();
	// explicit offsets so the PEB64 of WOW64 processes can be handled the same way
#ifdef _WIN64
	PULONG pcount = (PULONG)(peb + PEB64_NUMBER_OF_PROCESSORS);
#else
	PULONG pcount = (PULONG)(peb + PEB32_NUMBER_OF_PROCESSORS);
#endif
	ULONG count = g_config.spoofed_cpu_count, real;

	if (!count)
		return;

	__try {
		real = *pcount;
		if (!real || real >= count)
			return;
		*pcount = count;
	}
	__except (EXCEPTION_EXECUTE_HANDLER) {
		return;
	}
	DebugOutput("PEB NumberOfProcessors %u -> %u", real, count);
#ifndef _WIN64
	{
		BOOL wow64 = FALSE;
		PROCESS_BASIC_INFORMATION_WOW64 pbi;
		_NtWow64QueryInformationProcess64 pNtWow64QueryInformationProcess64;
		if (!IsWow64Process(GetCurrentProcess(), &wow64) || !wow64)
			return;
		pNtWow64QueryInformationProcess64 = (_NtWow64QueryInformationProcess64)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtWow64QueryInformationProcess64");
		if (!pNtWow64QueryInformationProcess64)
			return;
		memset(&pbi, 0, sizeof(pbi));
		if (!NT_SUCCESS(pNtWow64QueryInformationProcess64(GetCurrentProcess(), 0, &pbi, sizeof(pbi), NULL)))
			return;
		if (!pbi.PebBaseAddress || pbi.PebBaseAddress > 0xFFFFF000ULL)
			return;
		__try {
			PBYTE peb64 = (PBYTE)(ULONG_PTR)pbi.PebBaseAddress;
			PULONG pcount64 = (PULONG)(peb64 + PEB64_NUMBER_OF_PROCESSORS);
			if (*(PULONG)(peb64 + PEB64_IMAGE_BASE) == *(PULONG)(peb + PEB32_IMAGE_BASE) && *pcount64 == real) {
				*pcount64 = count;
				DebugOutput("PEB64 NumberOfProcessors %u -> %u", real, count);
			}
		}
		__except (EXCEPTION_EXECUTE_HANDLER) {
		}
	}
#endif
}

// Append printf-style text to the NUL-terminated string in buf (bufsize bytes in total).
static void append_msg(char *buf, size_t bufsize, const char *fmt, ...)
{
	va_list args;
	size_t len = strnlen(buf, bufsize);

	if (len + 1 >= bufsize)	// no room for any character besides the terminator
		return;

	va_start(args, fmt);
	_vsnprintf_s(buf + len, bufsize - len, _TRUNCATE, fmt, args);
	va_end(args);
}

int loader_is_allowed(const char *loader_name)
{
	if (!loader_name)
		return 0;
	if (!_stricmp(loader_name, "rundll32.exe") ||
		!_stricmp(loader_name, "regsvr32.exe"))
		return 1;
	return 0;
}

int path_is_shared(const wchar_t *path1, const wchar_t *path2)
{
	SIZE_T len1, len2, len;
	wchar_t *slash1, *slash2;
	if (!path1 || !path2)
		return 0;
	__try {
		slash1 = wcsrchr(path1, L'\\');
		slash2 = wcsrchr(path2, L'\\');
	}
	__except(EXCEPTION_EXECUTE_HANDLER) {
		return 0;
	}
	if (!slash1 || !slash2)
		return 0;
	len1 = slash1 - path1;
	len2 = slash2 - path2;
	if (len1 < len2)
		len = len1;
	else
		len = len2;
	if (len && !wcsnicmp(path1, path2, len))
		return 1;
	return 0;
}

static BOOL get_export_basename(PVOID base, wchar_t *out, size_t count)
{
	size_t i = 0;
	wchar_t *ext;

	__try {
		PCHAR name = GetExportDirectory(base);
		if (!name)
			return FALSE;
		for (; i < count - 1 && name[i]; i++)
			out[i] = (unsigned char)name[i];
	}
	__except(EXCEPTION_EXECUTE_HANDLER) {
		return FALSE;
	}
	out[i] = L'\0';

	ext = wcsrchr(out, L'.');
	if (ext && !wcsicmp(ext, L".dll"))
		*ext = L'\0';

	return out[0] != L'\0';
}

VOID CALLBACK New_DllLoadNotification(
	_In_	 ULONG					   NotificationReason,
	_In_	 const PLDR_DLL_NOTIFICATION_DATA NotificationData,
	_In_opt_ PVOID					   Context)
{
	PWCHAR dllname, dllpath;
	int ret = 0;
	COPY_UNICODE_STRING(library, NotificationData->Loaded.FullDllName);

	enter_hooking();

	dllname = get_dll_basename(library.Buffer);
	dllpath = wcschr(our_commandline, ' ');
	if (dllpath && wcsstr(dllpath, L"C:"))
		dllpath = wcsstr(dllpath, L"C:");
	else if (dllpath && wcsstr(dllpath, L"c:"))
		dllpath = wcsstr(dllpath, L"c:");
	if (!g_config.tlsdump)
		LOQ_void("system", "sup", "NotificationReason", NotificationReason == 1 ? "load" : "unload", "DllName", library.Buffer, "DllBase", NotificationReason == 1 ? NotificationData->Loaded.DllBase : NotificationData->Unloaded.DllBase);

	if (NotificationReason == 1) {
		MEMORY_BASIC_INFORMATION ModuleInfo;
		BOOL phantom_module = VirtualQuery(NotificationData->Loaded.DllBase, &ModuleInfo, sizeof(ModuleInfo)) && ModuleInfo.Type != MEM_IMAGE;
		BOOL coverage_module = FALSE;
		for (unsigned int i = 0; i < ARRAYSIZE(g_config.coverage_modules); i++) {
			if (!g_config.coverage_modules[i])
				break;
			if (!wcsicmp(dllname, g_config.coverage_modules[i]))
				coverage_module = TRUE;
		}
		if (coverage_module) {
			DebugOutput("The module loaded at 0x%p has been selected for coverage: %ws (0x%x bytes).\n", NotificationData->Loaded.DllBase, library.Buffer, NotificationData->Loaded.SizeOfImage);
			if (g_config.debugger)
				SetInitialBreakpoints((PVOID)NotificationData->Loaded.DllBase);
			if (g_config.yarascan)
				YaraScan((PVOID)base_of_dll_of_interest, NotificationData->Loaded.SizeOfImage);
		}
		else if (phantom_module) {
			// The loader was given a section that is not an image (e.g. a payload passed off as a system dll by
			// tampering with NtOpenSection/NtMapViewOfSection): sample code, so not a known dll range
			DebugOutput("Module loaded at 0x%p is not backed by an image file: %ws (0x%x bytes).\n", NotificationData->Loaded.DllBase, library.Buffer, NotificationData->Loaded.SizeOfImage);
			if (g_config.yarascan)
				YaraScan((PVOID)NotificationData->Loaded.DllBase, NotificationData->Loaded.SizeOfImage);
			if (g_config.debugger)
				SetInitialBreakpoints((PVOID)NotificationData->Loaded.DllBase);
		}
		else if ((g_config.file_of_interest && !wcsicmp(library.Buffer, g_config.file_of_interest)) ||
			(path_is_system(our_process_path_w) && loader_is_allowed(our_process_name) && dllpath && !wcsnicmp(dllpath, library.Buffer, wcslen(library.Buffer)))) {
			if (!base_of_dll_of_interest)
				base_of_dll_of_interest = (ULONG_PTR)NotificationData->Loaded.DllBase;
			//ImageBase = (PVOID)base_of_dll_of_interest;
			if (g_config.file_of_interest == NULL) {
				g_config.file_of_interest = calloc(1, (wcslen(library.Buffer) + 1) * sizeof(wchar_t));
				wcsncpy(g_config.file_of_interest, library.Buffer, wcslen(library.Buffer));
			}
			DebugOutput("Target DLL loaded at 0x%p: %ws (0x%x bytes).\n", NotificationData->Loaded.DllBase, library.Buffer, NotificationData->Loaded.SizeOfImage);
			if (g_config.yarascan)
				YaraScan((PVOID)base_of_dll_of_interest, NotificationData->Loaded.SizeOfImage);
			if (g_config.debugger && !g_config.base_on_apiname[0])
			{
				BreakpointsHit = FALSE;
				SetInitialBreakpoints((PVOID)base_of_dll_of_interest);
			}
		}
		else {
			add_dll_range((ULONG_PTR)NotificationData->Loaded.DllBase, (ULONG_PTR)NotificationData->Loaded.DllBase + GetAllocationSize(NotificationData->Loaded.DllBase));

			if (!set_hooks_dll(dllname)) {
				wchar_t exportname[MAX_PATH];
				if (get_export_basename(NotificationData->Loaded.DllBase, exportname, MAX_PATH) && wcsicmp(dllname, exportname))
					set_hooks_by_export_directory(exportname, (HMODULE)NotificationData->Loaded.DllBase);
			}

			DebugOutput("DLL loaded at 0x%p: %ws (0x%x bytes).\n", NotificationData->Loaded.DllBase, library.Buffer, NotificationData->Loaded.SizeOfImage);
		}
	}
	else {
		// unload
		if (!is_valid_address_range((ULONG_PTR)NotificationData->Unloaded.DllBase, 0x1000)) {
			// if this unload actually caused removal of the DLL instead of a reference counter decrement,
			// then we need to loop through our hooks and unmark the hooks eliminated by this removal
			revalidate_all_hooks();
		}
	}

	leave_hooking();
}

static int parse_stack_trace(void *msg, ULONG_PTR addr)
{
	unsigned int offset;
	char *buf = convert_address_to_dll_name_and_offset(addr, &offset);
	if (buf) {
		PCHAR funcname;
		funcname = ScanForExport((PVOID)addr, 0x50);
		if (funcname)
			append_msg((char *)msg, EXCEPTION_MSG_SIZE, "%s::%s(0x%x)\n", buf, funcname, offset);
		else
			append_msg((char *)msg, EXCEPTION_MSG_SIZE, "%s+0x%x\n", buf, offset);
		free(buf);
	}

	return 0;
}

void Disassemble(PVOID Address)
{
	DISASM_INST DecodedInstruction;

	if (!Address || !IsAddressAccessible(Address))
		return;

#ifdef _WIN64
	if (!disasm_decode_text(0, Address, 0x10, 1, &DecodedInstruction) || !DecodedInstruction.size)
		return;
	DebugOutput("0x%p  %-24s %-6s%-4s%-30s", Address, (char*)_strupr(DecodedInstruction.instructionHex.p), DecodedInstruction.mnemonic.p, DecodedInstruction.operands.length != 0 ? " " : "", DecodedInstruction.operands.p);
#else
	if (!disasm_decode_text(0, Address, 0x10, 0, &DecodedInstruction) || !DecodedInstruction.size)
		return;
	DebugOutput("0x%p  %-24s %-6s%-4s%-30s", (unsigned int)Address, (char*)_strupr(DecodedInstruction.instructionHex.p), DecodedInstruction.mnemonic.p, DecodedInstruction.operands.length != 0 ? " " : "", DecodedInstruction.operands.p);
#endif
}

LONG WINAPI mini_handler(__in struct _EXCEPTION_POINTERS *ExceptionInfo)
{
	char *dllname;
	unsigned int offset;
	ULONG_PTR eip;
	ULONG_PTR ebp_or_rip;
	ULONG_PTR seh = 0;
	PUCHAR eipptr;
	ULONG_PTR *stack;

	if (ExceptionInfo->ExceptionRecord == NULL || ExceptionInfo->ContextRecord == NULL)
		return EXCEPTION_CONTINUE_SEARCH;

	eip = (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress;
	eipptr = (PUCHAR)eip;

#ifdef _WIN64
	stack = (ULONG_PTR *)(ULONG_PTR)(ExceptionInfo->ContextRecord->Rsp);
	ebp_or_rip = eip;
#else
	stack = (ULONG_PTR *)(ULONG_PTR)(ExceptionInfo->ContextRecord->Esp);
	ebp_or_rip = (ULONG_PTR)(ExceptionInfo->ContextRecord->Ebp);
#endif

	dllname = convert_address_to_dll_name_and_offset(eip, &offset);

    DebugOutput("Exception 0x%x: Thread %d address 0x%p (%s::0x%x), flags 0x%x, %d parameters: 0x%p, 0x%p\n", ExceptionInfo->ExceptionRecord->ExceptionCode, GetCurrentThreadId(), ExceptionInfo->ExceptionRecord->ExceptionAddress, dllname, offset, ExceptionInfo->ExceptionRecord->ExceptionFlags, ExceptionInfo->ExceptionRecord->NumberParameters, ExceptionInfo->ExceptionRecord->ExceptionInformation[0], ExceptionInfo->ExceptionRecord->ExceptionInformation[1]);

	Disassemble(ExceptionInfo->ExceptionRecord->ExceptionAddress);

#ifdef _WIN64
	DebugOutput(
		"RAX 0x%I64x RBX 0x%I64x RCX 0x%I64x RDX 0x%I64x RSI 0x%I64x RDI 0x%I64x R8 0x%I64x R9 0x%I64x R10 0x%I64x R11 0x%I64x R12 0x%I64x R13 0x%I64x R14 0x%I64x R15 0x%I64x RSP 0x%I64x RBP 0x%I64x\n",
		ExceptionInfo->ContextRecord->Rax, ExceptionInfo->ContextRecord->Rbx, ExceptionInfo->ContextRecord->Rcx, ExceptionInfo->ContextRecord->Rdx,
		ExceptionInfo->ContextRecord->Rsi, ExceptionInfo->ContextRecord->Rdi, ExceptionInfo->ContextRecord->R8, ExceptionInfo->ContextRecord->R9,
		ExceptionInfo->ContextRecord->R10, ExceptionInfo->ContextRecord->R11, ExceptionInfo->ContextRecord->R12, ExceptionInfo->ContextRecord->R13,
		ExceptionInfo->ContextRecord->R14, ExceptionInfo->ContextRecord->R15, ExceptionInfo->ContextRecord->Rsp, ExceptionInfo->ContextRecord->Rbp
		);
#else
	DebugOutput(
		"EAX 0x%x EBX 0x%x ECX 0x%x EDX 0x%x ESI 0x%x EDI 0x%x ESP 0x%x EBP 0x%x\n",
		ExceptionInfo->ContextRecord->Eax, ExceptionInfo->ContextRecord->Ebx, ExceptionInfo->ContextRecord->Ecx, ExceptionInfo->ContextRecord->Edx,
		ExceptionInfo->ContextRecord->Esi, ExceptionInfo->ContextRecord->Edi, ExceptionInfo->ContextRecord->Esp, ExceptionInfo->ContextRecord->Ebp
		);
#endif

	if (is_valid_address_range((ULONG_PTR)stack, 100 * sizeof(ULONG_PTR)))
	{
		ULONG_PTR frame = ebp_or_rip;
		for (unsigned int i = 0; i < (get_stack_top() - (ULONG_PTR)stack)/sizeof(ULONG_PTR); i++) {
			dllname = NULL;
			if (stack[i]) {
				dllname = convert_address_to_dll_name_and_offset(stack[i], &offset);
				if (&stack[i] == (ULONG_PTR*)(frame + sizeof(ULONG_PTR))) {
					frame = *(ULONG_PTR*)frame;
					if (dllname)
						DebugOutput("0x%p: 0x%p - %s::0x%x********\n", &stack[i], stack[i], dllname, offset);
					else if (IsAddressAccessible((PVOID)stack[i]))
						DebugOutput("0x%p: 0x%p********\n", &stack[i], stack[i]);
				}
				else if (dllname)
					DebugOutput("0x%p: 0x%p - %s::0x%x\n", &stack[i], stack[i], dllname, offset);
				else if (IsAddressAccessible((PVOID)stack[i]))
					DebugOutput("0x%p: 0x%p\n", &stack[i], stack[i]);
			}
        }
	}
	else {
        DebugOutput("Invalid stack!\n");
	}

	return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI capemon_exception_handler(__in struct _EXCEPTION_POINTERS *ExceptionInfo)
{
	char *msg;
	char *dllname;
	char *sehname;
	unsigned int offset;
	ULONG_PTR eip;
	ULONG_PTR ebp_or_rip;
	ULONG_PTR seh = 0;
	PUCHAR eipptr;
	ULONG_PTR *stack;
	lasterror_t lasterror;

	if (ExceptionInfo->ExceptionRecord == NULL || ExceptionInfo->ContextRecord == NULL)
		return EXCEPTION_CONTINUE_SEARCH;

	eip = (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress;
	eipptr = (PUCHAR)eip;

#ifdef _WIN64
	stack = (ULONG_PTR *)(ULONG_PTR)(ExceptionInfo->ContextRecord->Rsp);
	ebp_or_rip = eip;
#else
	stack = (ULONG_PTR *)(ULONG_PTR)(ExceptionInfo->ContextRecord->Esp);
	ebp_or_rip = (ULONG_PTR)(ExceptionInfo->ContextRecord->Ebp);
	{
		PTEB teb = NtCurrentTeb();
		if (teb) {
			PEXCEPTION_REGISTRATION_RECORD sehrecord = teb->NtTib.ExceptionList;
			if (sehrecord && sehrecord != EXCEPTION_CHAIN_END)
				seh = (ULONG_PTR)sehrecord->Handler;
		}
	}
#endif

	if (g_config.debug == 1 && ExceptionInfo->ExceptionRecord->ExceptionCode < 0xc0000000)
		return EXCEPTION_CONTINUE_SEARCH;

	if (ExceptionInfo->ExceptionRecord->ExceptionCode == DBG_PRINTEXCEPTION_C)
		return EXCEPTION_CONTINUE_SEARCH;

	if (ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP)
		return CAPEExceptionFilter(ExceptionInfo);

	if (ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION)
		return CAPEExceptionFilter(ExceptionInfo);

	hook_disable();

	get_lasterrors(&lasterror);

	log_flush();

	msg = malloc(EXCEPTION_MSG_SIZE);
	if (!msg) {
		set_lasterrors(&lasterror);
		hook_enable();
		return EXCEPTION_CONTINUE_SEARCH;
	}

	dllname = convert_address_to_dll_name_and_offset(eip, &offset);

	_snprintf_s(msg, EXCEPTION_MSG_SIZE, _TRUNCATE, "Exception Caught! PID: %u EIP:", GetCurrentProcessId());
	if (dllname) {
		PCHAR FunctionName;
		FunctionName = ScanForExport((PVOID)eip, 0x50);
		if (FunctionName)
			append_msg(msg, EXCEPTION_MSG_SIZE, " %s::%s(0x%x)", dllname, FunctionName, offset);
		else
			append_msg(msg, EXCEPTION_MSG_SIZE, " %s+0x%x", dllname, offset);
	}

	sehname = convert_address_to_dll_name_and_offset(seh, &offset);
	if (sehname)
		append_msg(msg, EXCEPTION_MSG_SIZE, " SEH: %s+0x%x", sehname, offset);

	append_msg(msg, EXCEPTION_MSG_SIZE, " %.08Ix, Fault Address: %.08Ix, Esp: %.08Ix, Exception Code: %08x\n",
		eip, ExceptionInfo->ExceptionRecord->ExceptionInformation[1], (ULONG_PTR)stack, ExceptionInfo->ExceptionRecord->ExceptionCode);

#ifdef _WIN64
	append_msg(msg, EXCEPTION_MSG_SIZE,
		"RAX 0x%I64x RBX 0x%I64x RCX 0x%I64x RDX 0x%I64x RSI 0x%I64x RDI 0x%I64x\nR8 0x%I64x R9 0x%I64x R10 0x%I64x R11 0x%I64x R12 0x%I64x R13 0x%I64x R14 0x%I64x R15 0x%I64x RSP 0x%I64x RBP 0x%I64x\n",
		ExceptionInfo->ContextRecord->Rax, ExceptionInfo->ContextRecord->Rbx, ExceptionInfo->ContextRecord->Rcx, ExceptionInfo->ContextRecord->Rdx,
		ExceptionInfo->ContextRecord->Rsi, ExceptionInfo->ContextRecord->Rdi, ExceptionInfo->ContextRecord->R8, ExceptionInfo->ContextRecord->R9,
		ExceptionInfo->ContextRecord->R10, ExceptionInfo->ContextRecord->R11, ExceptionInfo->ContextRecord->R12, ExceptionInfo->ContextRecord->R13,
		ExceptionInfo->ContextRecord->R14, ExceptionInfo->ContextRecord->R15, ExceptionInfo->ContextRecord->Rsp, ExceptionInfo->ContextRecord->Rbp
		);
#else
	append_msg(msg, EXCEPTION_MSG_SIZE,
		"EAX 0x%x EBX 0x%x ECX 0x%x EDX 0x%x ESI 0x%x EDI 0x%x\n ESP 0x%x EBP 0x%x\n",
		ExceptionInfo->ContextRecord->Eax, ExceptionInfo->ContextRecord->Ebx, ExceptionInfo->ContextRecord->Ecx, ExceptionInfo->ContextRecord->Edx,
		ExceptionInfo->ContextRecord->Esi, ExceptionInfo->ContextRecord->Edi, ExceptionInfo->ContextRecord->Esp, ExceptionInfo->ContextRecord->Ebp
		);
#endif

	operate_on_backtrace((ULONG_PTR)stack, ebp_or_rip, msg, &parse_stack_trace);

#ifdef _FULL_STACK_TRACE
	if (is_valid_address_range((ULONG_PTR)stack, 100 * sizeof(ULONG_PTR)))
	{
		DWORD i;
		// overflows ahoy
		for (i = 0; i < (get_stack_top() - (ULONG_PTR)stack)/sizeof(ULONG_PTR); i++) {
			char *buf = convert_address_to_dll_name_and_offset(stack[i], &offset);
			if (buf) {
				PCHAR funcname = NULL;
				funcname = ScanForExport((PVOID)eip, 0x50);
				if (funcname)
					append_msg(msg, EXCEPTION_MSG_SIZE, " %s::%s(0x%x)\n", buf, funcname, offset);
				else
					append_msg(msg, EXCEPTION_MSG_SIZE, " %s+0x%x\n", buf, offset);
				free(buf);
			}
			if (EXCEPTION_MSG_SIZE - strnlen(msg, EXCEPTION_MSG_SIZE) < STACK_TRACE_MIN_FREE)
				goto next;
		}
		append_msg(msg, EXCEPTION_MSG_SIZE, ", ");
	}
	else {
		append_msg(msg, EXCEPTION_MSG_SIZE, "invalid stack, ");
	}
next:
#endif

	if (is_valid_address_range(eip, 16)) {
		PCHAR FunctionName;
		DISASM_INST DecodedInstruction;
#ifdef _WIN64
		disasm_decode_text(0, (const void*)eip, 0x10, 1, &DecodedInstruction);
#else
		disasm_decode_text(0, (const void*)eip, 0x10, 0, &DecodedInstruction);
#endif

		if (dllname)
		{
			FunctionName = ScanForExport((PVOID)eip, 0x40);
			if (FunctionName)
			{
				DebugOutput("%s::%s (`) %-20s %-6s%-4s%-30s\n", dllname, FunctionName, (DWORD_PTR)eip, (char*)DecodedInstruction.instructionHex.p, (char*)DecodedInstruction.mnemonic.p, DecodedInstruction.operands.length != 0 ? " " : "", (char*)DecodedInstruction.operands.p);
			}

			else
			{
				DebugOutput("%s::0x%p %-20s %-6s%-4s%-30s\n", dllname, (DWORD_PTR)eip, (char*)DecodedInstruction.instructionHex.p, (char*)DecodedInstruction.mnemonic.p, DecodedInstruction.operands.length != 0 ? " " : "", (char*)DecodedInstruction.operands.p);
			}
		}
		else
		{
			DebugOutput("0x%p %-20s %-6s%-4s%-30s\n", (DWORD_PTR)eip, (char*)DecodedInstruction.instructionHex.p, (char*)DecodedInstruction.mnemonic.p, DecodedInstruction.operands.length != 0 ? " " : "", (char*)DecodedInstruction.operands.p);
		}
	}

	DebugOutput("%s", msg);

	if (dllname)
		free(dllname);
	free(msg);

	set_lasterrors(&lasterror);

	hook_enable();

	return EXCEPTION_CONTINUE_SEARCH;
}

void notify_successful_load(void)
{
	FILETIME CreationTime, ExitTime, KernelTime, UserTime;
	ULARGE_INTEGER CreationIdentity;

	// Old analyzers only accept LOADED:<pid>. Preserve that protocol unless
	// the monitor config explicitly advertises tagged-identity support.
	if (!g_config.loaded_process_identity) {
		pipe("LOADED:%d", GetCurrentProcessId());
		return;
	}

	// Bind the acknowledgement to this process instance so the analyzer can
	// reject a delayed message after Windows reuses the numeric PID.
	if (GetProcessTimes(GetCurrentProcess(), &CreationTime, &ExitTime, &KernelTime, &UserTime)) {
		char Identity[21];
		int Length;
		CreationIdentity.LowPart = CreationTime.dwLowDateTime;
		CreationIdentity.HighPart = CreationTime.dwHighDateTime;
		Length = snprintf(Identity, sizeof(Identity), "%llu", (unsigned long long)CreationIdentity.QuadPart);
		if (Length > 0 && (size_t)Length < sizeof(Identity)) {
			// pipe() has a deliberately small custom formatter; %z passes a
			// preformatted NUL-terminated ASCII string through unchanged.
			pipe("LOADED:%d,i:%z", GetCurrentProcessId(), Identity);
		}
		else {
			pipe("LOADED:%d", GetCurrentProcessId());
		}
	}
	else {
		pipe("LOADED:%d", GetCurrentProcessId());
	}
}

void get_our_process_path(void)
{
	wchar_t *tmp = calloc(1, WIDE_STRING_LIMIT * sizeof(wchar_t));
	wchar_t *tmp2 = calloc(1, WIDE_STRING_LIMIT * sizeof(wchar_t));
	our_process_path = (char*)calloc(sizeof(char), MAX_PATH);

	GetModuleFileNameW(NULL, tmp, WIDE_STRING_LIMIT);

	ensure_absolute_unicode_path(tmp2, tmp);

	our_process_path_w = tmp2;

	WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, (LPCWSTR)our_process_path_w, (int)wcslen(our_process_path_w)+1, our_process_path, MAX_PATH, NULL, NULL);

	our_process_name = get_exe_basename(our_process_path);

	free(tmp);
}

void get_our_dll_path(void)
{
	wchar_t *tmp = calloc(1, WIDE_STRING_LIMIT * sizeof(wchar_t));
	wchar_t *tmp2 = calloc(1, WIDE_STRING_LIMIT * sizeof(wchar_t));
	our_dll_path = (char*)calloc(sizeof(char), MAX_PATH);

	GetModuleFileNameW((HMODULE)g_our_dll_base, tmp, WIDE_STRING_LIMIT);

	ensure_absolute_unicode_path(tmp2, tmp);

	our_dll_path_w = tmp2;

	WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, (LPCWSTR)our_dll_path_w, (int)wcslen(our_dll_path_w)+1, our_dll_path, MAX_PATH, NULL, NULL);

	free(tmp);
}

void get_our_commandline(void)
{
	our_commandline = GetCommandLineW();
}

void set_os_bitness(void)
{
	LPFN_ISWOW64PROCESS pIsWow64Process;

	is_64bit_os = FALSE;

	pIsWow64Process = (LPFN_ISWOW64PROCESS)GetProcAddress(GetModuleHandleA("kernel32"), "IsWow64Process");

	if (pIsWow64Process)
		pIsWow64Process(GetCurrentProcess(), &is_64bit_os);
}

HANDLE g_heap;

static void *malloc_func(size_t size)
{
	return malloc(size);
}

static void *realloc_func(void *ptr, size_t size)
{
	return realloc(ptr, size);
}

static void free_func(void *ptr)
{
	free(ptr);
}

void init_private_heap(void)
{
	bson_set_malloc_func(malloc_func);
	bson_set_realloc_func(realloc_func);
	bson_set_free_func(free_func);
#ifdef USE_PRIVATE_HEAP
	g_heap = HeapCreate(0, 4 * 1024 * 1024, 0);
#endif
}

extern CRITICAL_SECTION readfile_critsec, g_mutex, g_writing_log_buffer_mutex, g_interactive_debugger_lock;
BOOLEAN g_dll_main_complete;
OSVERSIONINFOA g_osverinfo;

BOOL APIENTRY DllMain(HANDLE hModule, DWORD dwReason, LPVOID lpReserved)
{
	lasterror_t lasterror;

	get_lasterrors(&lasterror);

	if (dwReason == DLL_PROCESS_ATTACH) {
		unsigned int i;
		DWORD pids[MAX_PROTECTED_PIDS];
		unsigned int length = sizeof(pids);

		// we can sometimes be injected multiple times into a process
		if (already_hooked())
			goto abort;

		g_our_dll_base = (ULONG_PTR)hModule;
		g_our_dll_size = get_image_size(g_our_dll_base);
		init_transparent_hooks_range();
		ntdll_base = (ULONG_PTR)GetModuleHandle("ntdll");
		if (ntdll_base)
			ntdll_size = get_image_size(ntdll_base);

		g_osverinfo.dwOSVersionInfoSize = sizeof(OSVERSIONINFOA);
		GetVersionEx(&g_osverinfo);

		resolve_runtime_apis();

		init_private_heap();

		set_os_bitness();

		// initialize file stuff, needs to be performed prior to any file normalization
		file_init();

		get_our_dll_path();

		get_our_process_path();

		get_our_commandline();

		InitializeCriticalSection(&g_mutex);
		InitializeCriticalSection(&g_writing_log_buffer_mutex);

		// read the config settings
		read_config();

		// initialize dynamic polymorphic WMI spoofing strings
		InitWmiSpoofStrings();

		// The CLR reads its COMPlus_/DOTNET_ knobs from the process environment
		// at EE startup, which is after this DllMain. Disabling the precompiled
		// BCL images (NGEN on Framework, ReadyToRun on Core) routes every method
		// through compileMethod, which is where hook_dotnet_api.c sees names.
		// Inherited by child processes through the default environment block.
		if (g_config.dotnet_api_trace)
			DotNetApiDisablePrecompiledImages();

		if (g_config.standalone) {
			// initialize these because some hooks behave badly when they are empty
			if (!g_config.w_analyzer[0]) {
				for (i = 0; i < ARRAYSIZE(g_config.analyzer); i++)
					g_config.w_analyzer[i] = (wchar_t)(unsigned short)g_config.analyzer[i];
			}
			if (!g_config.w_results[0]) {
				for (i = 0; i < ARRAYSIZE(g_config.results); i++)
					g_config.w_results[i] = (wchar_t)(unsigned short)g_config.results[i];
			}
			DebugOutput("Running in standalone mode.\n");
		}

		if (g_config.debug) {
			AddVectoredExceptionHandler(1, capemon_exception_handler);
			SetUnhandledExceptionFilter(capemon_exception_handler);
			SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOALIGNMENTFAULTEXCEPT | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
			_set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
		}

#if !CUCKOODBG
		hide_module_from_peb(hModule);
#endif

		// obtain all protected pids
		pipe2(pids, &length, "GETPIDS:");
		for (i = 0; i < length / sizeof(pids[0]); i++) {
			add_protected_pid(pids[i]);
		}

#ifdef _WIN64
		if (is_64bit_os || is_wow64_process()) {
			log_init(g_config.debug || g_config.standalone);
			init_sleep_skip(g_config.first_process);
			init_startup_time(g_config.startup_time);
			InitializeCriticalSection(&readfile_critsec);
			add_all_dlls_to_dll_ranges();
			set_hooks();
			g_dll_main_complete = TRUE;
			set_lasterrors(&lasterror);
			return TRUE;
		}
#endif

		hkcu_init();

		// initialize the log file
		if (!g_config.tlsdump)
			log_init(g_config.debug || g_config.standalone);

		// initialize the Sleep() skipping stuff
		init_sleep_skip(g_config.first_process);

		// we skip a random given amount of milliseconds each run
		init_startup_time(g_config.startup_time);

		// initialize our unhook detection
		unhook_init_detection();

		// initialize detection of process name spoofing
		procname_watch_init();

		// initialize terminate notification event
		terminate_event_init();

		// initialize misc critical sections
		InitializeCriticalSection(&readfile_critsec);
		if (g_config.idbg)
			InitializeCriticalSection(&g_interactive_debugger_lock);

		// initialise CAPE
		CAPE_init();

		// adds our own DLL range as well, since the hiding is done later
		add_all_dlls_to_dll_ranges();

		// initialize all hooks
		set_hooks();

		CAPE_post_init();

		// initialize context watchdog
		if (g_config.watchdog)
			init_watchdog();

		if (!g_config.no_stealth)
			spoof_peb_cpu_count();

		if (!g_config.tlsdump && !g_config.interactive)
			notify_successful_load();
	}
	else if(dwReason == DLL_PROCESS_DETACH) {
		// in production, we shouldn't ever get called in this way since we
		// unlink ourselves from the module list in the PEB
		// so don't call log_free(), as it'll have side-effects
		// log_free();
	}

	g_dll_main_complete = TRUE;
	set_lasterrors(&lasterror);
	return TRUE;

abort:
	set_lasterrors(&lasterror);
	return FALSE;
}
