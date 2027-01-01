#pragma once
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

#ifndef __HOOKING_H
#define __HOOKING_H

#include <disasm.h>
#include "ntapi.h"
#include "lookup.h"
#include "config.h"

extern DWORD GetTimeStamp(LPVOID Address);

enum {
	UWOP_PUSH_NONVOL = 0,
	UWOP_ALLOC_LARGE,
	UWOP_ALLOC_SMALL,
	UWOP_SET_FPREG,
	UWOP_SAVE_NONVOL,
	UWOP_SAVE_NONVOL_FAR,
	UWOP_SAVE_XMM,
	UWOP_SAVE_XMM_FAR,
	UWOP_SAVE_XMM128,
	UWOP_SAVE_XMM128_FAR,
	UWOP_PUSH_MACHFRAME
};

#ifndef UNW_FLAG_NHANDLER
#define UNW_FLAG_NHANDLER 0
#endif

typedef union _UNWIND_CODE {
	struct {
		BYTE CodeOffset;
		BYTE UnwindOp : 4;
		BYTE OpInfo : 4;
	};
	USHORT FrameOffset;
} UNWIND_CODE;

typedef struct _UNWIND_INFO {
	BYTE Version : 3;
	BYTE Flags : 5;
	BYTE SizeOfProlog;
	BYTE CountOfCodes;
	BYTE FrameRegister : 4;
	BYTE FrameOffset : 4;
	UNWIND_CODE UnwindCode[20];
} UNWIND_INFO;

#define MAX_PRETRAMP_SIZE 320
#define MAX_TRAMP_SIZE 128

typedef struct _hook_data_t {
	unsigned char tramp[MAX_TRAMP_SIZE];
	unsigned char pre_tramp[MAX_PRETRAMP_SIZE];
	//unsigned char our_handler[128];
	unsigned char hook_data[32];

	UNWIND_INFO unwind_info;
} hook_data_t;

typedef struct _addr_map_t {
	ULONG_PTR map[32][2];
} addr_map_t;

typedef struct _hook_t {
	const wchar_t *library;
	const char *funcname;

	// instead of a library/funcname combination, an address can be given
	// as well (this address has more priority than library/funcname)
	void *addr;

	// where we made our modifications
	void *hook_addr;

	// pointer to the new function
	void *new_func;

	// "function" which jumps over the trampoline and executes the original
	// function call
	void **old_func;

	// pointer to alternate new function used in notail hooks
	void *alt_func;

	// allow hook recursion on this hook?
	// (see comments @ hook_create_pre_trampoline)
	int allow_hook_recursion;

	int fully_emulate;

	unsigned char numargs;

	int notail;

	DWORD timestamp;
	DWORD rva;

	// this hook has been performed
	int is_hooked;

	hook_data_t *hookdata;
	const wchar_t *exportdirectory;
	DWORD hook_timer;
	unsigned int counter;
	unsigned int rate_counter;
	unsigned int hook_disabled;

	// for the hooks that hide something from the caller, the name they log: past the API caps
	// they are still called, without logging
	const char *keep_when_capped;
} hook_t;

typedef struct _hook_info_t {
	int disable_count;
	hook_t *last_hook;
	hook_t *current_hook;
	ULONG_PTR return_address;
	ULONG_PTR stack_pointer;
	ULONG_PTR frame_pointer;
	ULONG_PTR main_caller_retaddr;
	ULONG_PTR parent_caller_retaddr;
} hook_info_t;

// Per-thread state kept outside hook_info_t so hooks that save/restore *hook_info() across Old_* calls
// (and the shared tmphookinfo fallback) cannot clobber or alias it.
typedef struct _hook_thread_state_t {
	// capemon-owned stack for callbacks that must not run on a stack the target controls
	// (goroutine stacks, pivoted/scratch stacks). Lowest address; NULL until first use; never freed
	// (capemon unlinks itself from the PEB module list, so DLL_THREAD_DETACH is not delivered).
	PVOID alt_stack;
	int alt_stack_depth;          // > 0 while this thread executes on alt_stack
	ULONG_PTR alt_stack_orig_sp;  // approximate SP of the hooked thread at switch time (valid while alt_stack_depth > 0)
	PVOID orig_stack_base;        // saved TEB StackBase while alt_stack_depth > 0
	PVOID orig_stack_limit;       // saved TEB StackLimit while alt_stack_depth > 0
	// software breakpoint this thread disarmed and is single-stepping over (NULL = none), see Debugger.c
	PVOID softbp_stepping;
	BOOL softbp_chain_step;       // TF was already set when that breakpoint was hit: hand the step on afterwards
	PVOID step_ip;                // address this thread was last armed to single-step (NULL = none)
} hook_thread_state_t;


typedef struct _lasterror_t {
	DWORD Win32Error;
	DWORD NtstatusError;
	DWORD_PTR Eflags;
} lasterror_t;

int lde(void *addr);

int ide(DISASM_INST* instruction, void *addr);

hook_data_t *alloc_hookdata_near(void *addr);

// Bounding range of every hook_data_t ever allocated, maintained by
// alloc_hookdata_near. Lets inside_hook() reject an address without
// walking the whole hook table.
extern volatile ULONG_PTR g_hookdata_min;
extern volatile ULONG_PTR g_hookdata_max;
void hookdata_range_add(const void *base, size_t size);

int hook_api(hook_t *h, int type);
int hook_api_module(hook_t *h, int type, HMODULE target);

hook_info_t* hook_info();

// Alternate stack: run fn(arg) on a per-thread capemon-owned stack (HOOK_ALT_STACK_SIZE bytes, fully committed,
// no guard page). TEB StackBase/StackLimit are pointed at the alternate stack for the duration so SEH dispatch
// inside fn works; exceptions escaping fn are caught (they must not unwind through the switch thunk).
// Nested calls on a thread already running on its alternate stack are plain calls.
// Returns FALSE (fn not called) if the thunk or the stack could not be allocated.
#define HOOK_ALT_STACK_SIZE (256 * 1024)
typedef void (__cdecl *alt_stack_fn_t)(void *arg);
hook_thread_state_t* hook_thread_state(void);
BOOL hook_call_on_alt_stack(alt_stack_fn_t fn, void *arg);
BOOL hook_on_alt_stack(void);
BOOL hook_get_orig_stack_bounds(ULONG_PTR *bottom, ULONG_PTR *top);
void hook_enable();
BOOL hook_is_capped(void);
void hook_disable();
void enter_hooking(void);
void leave_hooking(void);
BOOL is_thread_hooking(DWORD tid);
int called_by_hook(void);
int already_hooked(void);
void init_transparent_hooks_range(void);
int addr_in_our_dll_range(void *unused, ULONG_PTR addr);
void get_lasterrors(lasterror_t *errors);
void set_lasterrors(lasterror_t *errors);
int WINAPI enter_hook(hook_t *h, ULONG_PTR _ebp, ULONG_PTR retaddr);
void emit_rel(unsigned char *buf, unsigned char *source, unsigned char *target);
int operate_on_backtrace(ULONG_PTR retaddr, ULONG_PTR _ebp, void *extra, int(*func)(void *, ULONG_PTR));
#ifdef _WIN64
BOOL srw_lock_held(void);
void srw_lock_wait(void);
#endif

extern LARGE_INTEGER time_skipped;

#define HOOK_BACKTRACE_DEPTH 80

#define HOOK_ENABLE_FPU 0

#ifndef _WIN64
enum {
	HOOK_JMP_DIRECT,
	HOOK_NOP_JMP_DIRECT,
	HOOK_HOTPATCH_JMP_DIRECT,
	HOOK_PUSH_RETN,
	HOOK_NOP_PUSH_RETN,
	HOOK_JMP_INDIRECT,
	HOOK_MOV_EAX_JMP_EAX,
	HOOK_MOV_EAX_PUSH_RETN,
	HOOK_MOV_EAX_INDIRECT_JMP_EAX,
	HOOK_MOV_EAX_INDIRECT_PUSH_RETN,
#if HOOK_ENABLE_FPU
	HOOK_PUSH_FPU_RETN,
#endif
	HOOK_SPECIAL_JMP,
	HOOK_NATIVE_JMP_INDIRECT,
	HOOK_HOTPATCH_JMP_INDIRECT,
	HOOK_SAFEST,
	HOOK_TECHNIQUE_MAXTYPE,
};
#else
enum {
	HOOK_NATIVE_JMP_INDIRECT,
	HOOK_NATIVE_PUSH_RETN,
	HOOK_JMP_INDIRECT,
	HOOK_PUSH_RETN
};
#endif

static __inline PVOID get_peb(void)
{
#ifndef _WIN64
	return (PVOID)__readfsdword(0x30);
#else
	return (PVOID)__readgsqword(0x60);
#endif
}

// Higher virtual address, not 'top' of stack
static __inline ULONG_PTR get_stack_top(void)
{
#ifndef _WIN64
	return __readfsdword(0x04);
#else
	return __readgsqword(0x08);
#endif
}

// Lower virtual address, not base of stack
static __inline ULONG_PTR get_stack_bottom(void)
{
#ifndef _WIN64
	return __readfsdword(0x08);
#else
	return __readgsqword(0x10);
#endif
}

int hook_is_excluded(hook_t *h);
int add_hook_exclusion(const char *apiname);

#define HOOKDEF(return_value, calling_convention, apiname, ...) \
	return_value (calling_convention *Old_##apiname)(__VA_ARGS__); \
	return_value calling_convention New_##apiname(__VA_ARGS__)

#define HOOKDEF_NOTAIL(calling_convention, apiname, ...) \
	DWORD calling_convention New_##apiname(__VA_ARGS__)

#define HOOKDEF_ALT(return_value, calling_convention, apiname, ...) \
	return_value (calling_convention *Old_##apiname)(__VA_ARGS__); \
	return_value calling_convention Alt_##apiname(__VA_ARGS__)

#ifndef _WIN64
#define FORCE_FRAME_PTR_USE() \
	do { \
		volatile int x; \
		__try { \
			x = 1; \
		} \
		__except(EXCEPTION_EXECUTE_HANDLER) { \
			; \
		} \
	} while (0)
#else
#define FORCE_FRAME_PTR_USE() do { } while (0)
#endif

// each thread has a special 260-wchar counting unicode_string buffer in its
// thread information block, this is likely to be overwritten in certain
// functions, therefore we have this macro which copies it to the stack.
// (so we can use the unicode_string after executing the original function)
#define COPY_UNICODE_STRING(local_name, param_name) \
	UNICODE_STRING local_name = {0}; wchar_t local_name##_buf[260] = {0}; \
	local_name.Buffer = local_name##_buf; \
	if (param_name != NULL && param_name->Length < 520) { \
		local_name.Length = param_name->Length; \
		local_name.MaximumLength = param_name->Length; \
		memcpy(local_name.Buffer, param_name->Buffer, \
			local_name.Length); \
	}

static inline BOOLEAN disable_this_hook(hook_t *h)
{
	const char *required_apis[] = {
		"NtCreateThread",
		"NtCreateThreadEx",
		"NtCreateProcess",
		"NtCreateProcessEx",
		"NtCreateUserProcess",
		"RtlCreateUserProcess",
		"RtlCreateUserThread",
		"CreateRemoteThread",
		"NtQueueApcThread",
		"NtQueueApcThreadEx",
		"NtMapViewOfSection",
		"NtWriteVirtualMemory",
		"WriteProcessMemory",
		"NtSetContextThread",
		"NtResumeThread"
	};
	int i;

	if (g_config.disable_hook_content == 2)
		return TRUE;

	if (g_config.disable_hook_content != 1)
		return FALSE;

	for (i = 0; i < sizeof(required_apis) / sizeof(required_apis[0]); i++) {
		if (!strcmp(h->funcname, required_apis[i]))
			return FALSE;
	}

	return TRUE;
}

void hook_init();

#endif

void set_com_hooks(REFCLSID	rclsid, REFIID riid, PVOID pComObject);

typedef struct _com_hook_t {
	hook_t			hook;
	REFCLSID		rclsid;
	REFIID			riid;
} com_hook_t;
