#pragma once

#include <windows.h>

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

#ifndef PROCESS_DEP_ENABLE
#define PROCESS_DEP_ENABLE							0x00000001
#endif
#ifndef PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION
#define PROCESS_DEP_DISABLE_ATL_THUNK_EMULATION		0x00000002
#endif

typedef struct _exec_trap_call_t {
	BOOL trap;
	ULONG requested;
	BOOL old_valid;
	ULONG old;
} exec_trap_call_t;

#ifdef __cplusplus
extern "C" {
#endif

void ExecTrapInit(void);
BOOL ExecTrapGetVirtualDep(PULONG Flags);
NTSTATUS ExecTrapSetVirtualDep(ULONG Flags, PBOOL Handled);
ULONG ExecTrapStripProtect(ULONG Protect);
BOOL ExecTrapWanted(PVOID Address, ULONG Protect, ULONG_PTR StackPointer, ULONG_PTR FramePointer);
void ExecTrapArm(PVOID Base, SIZE_T Size, ULONG Requested, ULONG Applied);
void ExecTrapRecordProtectDump(PVOID Base, SIZE_T Size);
void ExecTrapDisarmRange(PVOID Base, SIZE_T Size);
void ExecTrapDisarmAllocation(PVOID AllocationBase);
BOOL ExecTrapQuery(PVOID Address, PULONG Protect);
BOOL ExecTrapExceptionHandler(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context);
void exec_trap_pre(exec_trap_call_t *call, PVOID *BaseAddress, PULONG Protect, BOOL query_old);
void exec_trap_post(exec_trap_call_t *call, BOOL success, PVOID Base, SIZE_T Size, PULONG Protect, PULONG OldProtect, BOOL is_protect);

#ifdef __cplusplus
}
#endif
