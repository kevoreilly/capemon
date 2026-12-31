/*
CAPE - Config And Payload Extraction
Copyright(C) 2015 - 2018 Context Information Security. (kevin.oreilly@contextis.com)

This program is free software : you can redistribute it and / or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.If not, see <http://www.gnu.org/licenses/>.
*/
//#define DEBUG_COMMENTS
#include <stdio.h>
#include <tchar.h>
#include <assert.h>
#include "..\hooking.h"
#include "..\hooks.h"
#include "..\alloc.h"
#include "..\config.h"
#include "..\pipe.h"
#include "CAPE.h"
#include "Debugger.h"
#include "Unpacker.h"

#define PIPEBUFSIZE 512

typedef struct _INJECT_STRUCT {
	ULONG_PTR LdrLoadDllAddress;
	UNICODE_STRING DllName;
	HANDLE OutHandle;
} INJECT_STRUCT, *PINJECT_STRUCT;

DWORD LengthMask[MAX_DEBUG_REGISTER_DATA_SIZE + 1] = DEBUG_REGISTER_LENGTH_MASKS;

extern OSVERSIONINFO OSVersion;
extern ULONG_PTR g_our_dll_base;
extern DWORD g_our_dll_size;
extern void add_force_hook_thread_func(const char* function);
extern char *convert_address_to_dll_name_and_offset(ULONG_PTR addr, unsigned int *offset);
extern PCHAR GetNameBySsn(unsigned int Number);
extern void log_direct_syscall(const char *function, PVOID addr);
extern unsigned int address_is_in_stack(DWORD Address);
extern BOOL SetInitialBreakpoints(PVOID ImageBase), Trace(struct _EXCEPTION_POINTERS* ExceptionInfo), SoftwareBreakpointCallback(struct _EXCEPTION_POINTERS* ExceptionInfo);
extern BOOL BreakpointCallback(PBREAKPOINTINFO pBreakpointInfo, struct _EXCEPTION_POINTERS* ExceptionInfo);
extern BOOL GuardPageCallback(struct _EXCEPTION_POINTERS* ExceptionInfo);
extern void DebuggerOutput(_In_ LPCTSTR lpOutputString, ...), DoTraceOutput(PVOID Address);
extern BOOL TraceRunning, BreakpointsSet, BreakpointsHit, StopTrace, SyscallBreakpointSet;
extern PVECTORED_EXCEPTION_HANDLER SampleVectoredHandler;
extern int StepOverRegister;
extern int process_shutting_down;
extern HANDLE DebuggerLog;
extern PVOID GuardedPages;

struct ThreadBreakpoints *MainThreadBreakpointList;
unsigned int TrapIndex, DepthCount;
PVOID KiUserExceptionDispatcher;
BOOL BreakOnNtContinue, SetSingleStepMode(PCONTEXT Context, PVOID Handler), ClearSingleStepMode(PCONTEXT Context);
lookup_t SoftBPs, SyscallBPs;
SOFTBP SyscallBP;

//**************************************************************************************
PTHREADBREAKPOINTS GetThreadBreakpoints(DWORD ThreadId)
//**************************************************************************************
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	while (CurrentThreadBreakpoints)
	{
		if (CurrentThreadBreakpoints->ThreadId == ThreadId)
			return CurrentThreadBreakpoints;
		else
			CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

	return NULL;
}

//**************************************************************************************
HANDLE GetThreadHandle(DWORD ThreadId)
//**************************************************************************************
{
	DWORD CurrentThreadId;

	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	while (CurrentThreadBreakpoints)
	{
		CurrentThreadId = GetThreadId(CurrentThreadBreakpoints->ThreadHandle);

		if (CurrentThreadId == ThreadId)
			return CurrentThreadBreakpoints->ThreadHandle;
		else
			CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

	return NULL;
}

//**************************************************************************************
BOOL PatchBytes(LPVOID Address, const char* HexBytes)
//**************************************************************************************
{
    if (!Address || !HexBytes || !IsAddressAccessible(Address))
	{
        DebugOutput("PatchBytes: Invalid address or hex string");
        return FALSE;
    }

    SIZE_T HexLen = strlen(HexBytes);
    if (HexLen == 0 || HexLen % 2 != 0)
	{
        DebugOutput("PatchBytes: Invalid hex string length %d", HexLen);
        return FALSE;
    }

    SIZE_T ByteCount = HexLen / 2;
    DWORD OldProtect;
    if (!VirtualProtect(Address, ByteCount, PAGE_EXECUTE_READWRITE, &OldProtect))
	{
        DebugOutput("PatchBytes: Failed to change memory protection at 0x%p", Address);
        return FALSE;
    }

    PBYTE Dest = (PBYTE)Address;
    for (SIZE_T i = 0; i < HexLen; i += 2)
	{
        char HexByte[3] = { HexBytes[i], HexBytes[i + 1], '\0' };
        BYTE Byte = (BYTE)strtoul(HexByte, NULL, 16);
        *Dest++ = Byte;
    }

    VirtualProtect(Address, ByteCount, OldProtect, &OldProtect);

    DebugOutput("PatchBytes: Patched %zu bytes at 0x%p: %s", ByteCount, Address, HexBytes);

    return TRUE;
}

//**************************************************************************************
PTHREADBREAKPOINTS CreateThreadBreakpoints(DWORD ThreadId)
//**************************************************************************************
{
	unsigned int Register;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints, PreviousThreadBreakpoint;

	PreviousThreadBreakpoint = NULL;

	if (MainThreadBreakpointList == NULL)
	{
		MainThreadBreakpointList = ((struct ThreadBreakpoints*)calloc(sizeof(struct ThreadBreakpoints), sizeof(BYTE)));

		if (MainThreadBreakpointList == NULL)
		{
			DebugOutput("CreateThreadBreakpoints: failed to allocate memory for initial thread breakpoint list.\n");
			return NULL;
		}

		CurrentThreadBreakpoints = MainThreadBreakpointList;
	}
	else
	{
		CurrentThreadBreakpoints = MainThreadBreakpointList;

		while (CurrentThreadBreakpoints)
		{
			if (CurrentThreadBreakpoints->ThreadId && CurrentThreadBreakpoints->ThreadId == ThreadId)
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("CreateThreadBreakpoints error: found an existing thread breakpoint list for thread %d\n", ThreadId);
#endif
				return NULL;
			}

			PreviousThreadBreakpoint = CurrentThreadBreakpoints;
			CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
		}

		if (!CurrentThreadBreakpoints && PreviousThreadBreakpoint)
		{
			// We haven't found it in the linked list, so create a new one
			CurrentThreadBreakpoints = PreviousThreadBreakpoint;

			PTHREADBREAKPOINTS NewThreadBreakpoints = ((struct ThreadBreakpoints*)calloc(sizeof(struct ThreadBreakpoints), sizeof(BYTE)));

			if (NewThreadBreakpoints == NULL)
			{
				DebugOutput("CreateThreadBreakpoints: Failed to allocate new thread breakpoints.\n");
				return NULL;
			}

			CurrentThreadBreakpoints->NextThreadBreakpoints = NewThreadBreakpoints;

			CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
		}
	}

	if (!CurrentThreadBreakpoints)
		return NULL;

	if (ThreadId == GetCurrentThreadId())
	{
		if (DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &CurrentThreadBreakpoints->ThreadHandle, 0, FALSE, DUPLICATE_SAME_ACCESS) == 0)
		{
			DebugOutput("CreateThreadBreakpoints: Failed to duplicate thread handle.\n");
			return NULL;
		}
	}
	else
	{
		CurrentThreadBreakpoints->ThreadHandle = OpenThread(THREAD_ALL_ACCESS, FALSE, ThreadId);

		if (CurrentThreadBreakpoints->ThreadHandle == NULL)
		{
			DebugOutput("CreateThreadBreakpoints: Failed to open thread and get a handle.\n");
			return NULL;
		}
	}

	CurrentThreadBreakpoints->ThreadId = ThreadId;

	for (Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		CurrentThreadBreakpoints->BreakpointInfo[Register].Register = Register;
		CurrentThreadBreakpoints->BreakpointInfo[Register].ThreadHandle = CurrentThreadBreakpoints->ThreadHandle;
	}

	g_config.debugger = 1;

	return CurrentThreadBreakpoints;
}

//**************************************************************************************
BOOL InitNewThreadBreakpoints(DWORD ThreadId)
//**************************************************************************************
{
	PTHREADBREAKPOINTS NewThreadBreakpoints = NULL;
	BOOL ThreadBreakpointsSet = FALSE;

	if (!DebuggerInitialised)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("InitNewThreadBreakpoints: Debugger not initialised - ignoring thread %d.\n", ThreadId);
#endif
		return FALSE;
	}

	if (MainThreadBreakpointList == NULL)
	{
		DebugOutput("InitNewThreadBreakpoints: Failed to create thread breakpoints struct.\n");
		return FALSE;
	}

	if (GetThreadBreakpoints(ThreadId))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("InitNewThreadBreakpoints: Thread breakpoints already exists for thread %d.\n", ThreadId);
#endif
		return FALSE;
	}

	NewThreadBreakpoints = CreateThreadBreakpoints(ThreadId);

	if (NewThreadBreakpoints == NULL)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("InitNewThreadBreakpoints: Cannot create new thread breakpoints.\n");
#endif
		return FALSE;
	}

	if (NewThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("InitNewThreadBreakpoints error: handle not set for thread %d.\n", ThreadId);
		return FALSE;
	}

	for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		if (!MainThreadBreakpointList->BreakpointInfo[Register].Address)
			continue;

		if (!SetThreadBreakpoint(ThreadId, Register, MainThreadBreakpointList->BreakpointInfo[Register].Size, MainThreadBreakpointList->BreakpointInfo[Register].Address, MainThreadBreakpointList->BreakpointInfo[Register].Type, MainThreadBreakpointList->BreakpointInfo[Register].HitCount, MainThreadBreakpointList->BreakpointInfo[Register].Callback))
		{
			DebugOutput("InitNewThreadBreakpoints error: failed to set breakpoint %d for new thread %d.\n", Register, ThreadId);
			return FALSE;
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("InitNewThreadBreakpoints: Breakpoint %d set at 0x%p for thread %d.\n", Register, MainThreadBreakpointList->BreakpointInfo[Register].Address, ThreadId);
#endif

		if (!NewThreadBreakpoints->BreakpointInfo[Register].Address)
			DebugOutput("InitNewThreadBreakpoints error: problem detected setting breakpoint %d for new thread %d.\n", Register, ThreadId);
		else
			ThreadBreakpointsSet = TRUE;

	}

	if (ThreadBreakpointsSet)
		DebugOutput("InitNewThreadBreakpoints: Breakpoints set for thread %d (handle 0x%x).\n", ThreadId, NewThreadBreakpoints->ThreadHandle);
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("InitNewThreadBreakpoints: No breakpoints set for thread %d (handle 0x%x).\n", ThreadId, NewThreadBreakpoints->ThreadHandle);
#endif

	return TRUE;
}

//**************************************************************************************
void OutputThreadBreakpoints(DWORD ThreadId)
//**************************************************************************************
{
	PTHREADBREAKPOINTS ThreadBreakpoints = GetThreadBreakpoints(ThreadId);

	if (!ThreadBreakpoints)
	{
		DebugOutput("OutputThreadBreakpoints: No breakpoints for thread %d.\n", ThreadId);
		return;
	}

	DebugOutput("Breakpoints for thread %d: 0x%p, 0x%p, 0x%p, 0x%p.\n", ThreadId, ThreadBreakpoints->BreakpointInfo[0].Address, ThreadBreakpoints->BreakpointInfo[1].Address, ThreadBreakpoints->BreakpointInfo[2].Address, ThreadBreakpoints->BreakpointInfo[3].Address);

	return;
}

//**************************************************************************************
BOOL GetNextAvailableBreakpoint(DWORD ThreadId, int* Register)
//**************************************************************************************
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("GetNextAvailableBreakpoint: MainThreadBreakpointList NULL.\n");
		return FALSE;
	}

	while (CurrentThreadBreakpoints)
	{
		if (CurrentThreadBreakpoints->ThreadId && CurrentThreadBreakpoints->ThreadId == ThreadId)
		{
			for (unsigned int i=0; i < NUMBER_OF_DEBUG_REGISTERS; i++)
			{
				if (CurrentThreadBreakpoints->BreakpointInfo[i].Address == NULL)
				{
					*Register = i;
					return TRUE;
				}
			}
		}

		CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

	return FALSE;
}

//**************************************************************************************
BOOL ContextGetNextAvailableBreakpoint(PCONTEXT Context, int* Register)
//**************************************************************************************
{
	unsigned int i;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextGetNextAvailableBreakpoint: Creating new thread breakpoints for thread %d.\n", GetCurrentThreadId());
		CurrentThreadBreakpoints = CreateThreadBreakpoints(GetCurrentThreadId());
	}

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextGetNextAvailableBreakpoint: Cannot create new thread breakpoints.\n");
		return FALSE;
	}

	for (i=0; i < NUMBER_OF_DEBUG_REGISTERS; i++)
	{
		if (CurrentThreadBreakpoints->BreakpointInfo[i].Address == NULL)
		{
			*Register = i;
			return TRUE;
		}
	}

	return FALSE;
}

//**************************************************************************************
void DebugOutputThreadBreakpoints()
//**************************************************************************************
{
	unsigned int Register;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
	PBREAKPOINTINFO pBreakpointInfo;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	for (Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		pBreakpointInfo = &(CurrentThreadBreakpoints->BreakpointInfo[Register]);

		if (pBreakpointInfo == NULL)
		{
			DebugOutput("DebugOutputThreadBreakpoints: Can't get BreakpointInfo.\n");
		}

		DebugOutput("Callback = 0x%x, Address = 0x%x, Size = 0x%x, Register = %i, ThreadHandle = 0x%x, Type = 0x%x\n",
			pBreakpointInfo->Callback,
			pBreakpointInfo->Address,
			pBreakpointInfo->Size,
			pBreakpointInfo->Register,
			pBreakpointInfo->ThreadHandle,
			pBreakpointInfo->Type);
	}
}

//**************************************************************************************
void ShowStack(DWORD_PTR StackPointer, unsigned int NumberOfRecords)
//**************************************************************************************
{
	unsigned int i;

	for (i=0; i<NumberOfRecords; i++)
		DebuggerOutput("0x%x ([esp+0x%x]): 0x%x\n", StackPointer+4*i, (4*i), *(DWORD*)((BYTE*)StackPointer+4*i));
}

//**************************************************************************************
BOOL SoftBPPendingForThread(void)
//**************************************************************************************
{
	// TRUE if the current thread disarmed a software breakpoint and is single-stepping over it
	hook_thread_state_t *state = hook_thread_state();
	return state != NULL && state->softbp_stepping != NULL;
}

//**************************************************************************************
BOOL RestoreSoftwareBreakpoint(struct _EXCEPTION_POINTERS* ExceptionInfo)
//**************************************************************************************
{
	hook_thread_state_t *state = hook_thread_state();
	PBYTE Address = state ? (PBYTE)state->softbp_stepping : NULL;
	BOOL ChainStep = state ? state->softbp_chain_step : FALSE;
	BOOL Restored = FALSE;

	if (state) {
		state->softbp_stepping = NULL;
		state->softbp_chain_step = FALSE;
	}

	if (!Address)
		return FALSE;

	// Only re-arm once the last thread stepping over this breakpoint is done; the record may have been removed
	// by the callback (one-shot) or ClearAllBreakpoints in the meantime
	PSOFTBP SoftBP = lookup_get(&SoftBPs, (ULONG_PTR)Address, 0);
	if (SoftBP)
	{
		LONG remaining = InterlockedDecrement(&SoftBP->StepCount);
		if (remaining < 0)
		{
			InterlockedExchange(&SoftBP->StepCount, 0);
			remaining = 0;
		}

		if (remaining == 0 && IsAddressAccessible(Address) && SoftBP->InstructionByte == *Address)
		{
			DWORD OldProtect;
			lasterror_t lasterror;
			get_lasterrors(&lasterror);
			lasterror.Eflags = 0;
			hook_disable();
			if (VirtualProtect(Address, 1, PAGE_EXECUTE_READWRITE, &OldProtect))
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("RestoreSoftwareBreakpoint: Restoring software breakpoint at 0x%p\n", Address);
#endif
				*(PBYTE)Address = 0xCC;
				FlushInstructionCache(GetCurrentProcess(), Address, 1);
				VirtualProtect(Address, 1, OldProtect, &OldProtect);
				Restored = TRUE;
			}
			else
				DebugOutput("RestoreSoftwareBreakpoint: Unable to change memory protection at 0x%p\n", Address);
			hook_enable();
			set_lasterrors(&lasterror);
		}
		else if (remaining > 0)
			Restored = TRUE;
	}

	// If this thread was already single-stepping (e.g. Trace started by the breakpoint callback), hand over;
	// otherwise clear TF for this thread only and leave the global SingleStepHandler untouched
	if (ChainStep && SingleStepHandler)
		SingleStepHandler(ExceptionInfo);
	else
		ExceptionInfo->ContextRecord->EFlags &= ~FL_TF;

	return Restored;
}

//**************************************************************************************
BOOL SoftwareBreakpointHandler(struct _EXCEPTION_POINTERS* ExceptionInfo)
//**************************************************************************************
{
	DWORD OldProtect;
	PVOID Address = ExceptionInfo->ExceptionRecord->ExceptionAddress;

	if (!Address)
		return FALSE;

	PSOFTBP SoftBP = lookup_get(&SoftBPs, (ULONG_PTR)Address, 0);

	if (!SoftBP || !SoftBP->InstructionByte)
	{
		DebugOutput("SoftwareBreakpointHandler: Unable to retrieve instruction byte for 0x%p", Address);
		return FALSE;
	}

	BYTE InsByte = *(PBYTE)Address;
	if (InsByte != 0xCC && InsByte != SoftBP->InstructionByte)
		return FALSE;

#ifdef DEBUG_COMMENTS
	DebugOutput("SoftwareBreakpointHandler: Instruction byte at 0x%p: 0x%x", Address, SoftBP->InstructionByte);
#endif
	if (InsByte == 0xCC)
	{
		lasterror_t lasterror;
		get_lasterrors(&lasterror);
		lasterror.Eflags = 0;
		hook_disable();
		if (!VirtualProtect(Address, 1, PAGE_EXECUTE_READWRITE, &OldProtect))
		{
			hook_enable();
			set_lasterrors(&lasterror);
			DebugOutput("SoftwareBreakpointHandler: Unable to change memory protection at 0x%p", Address);
			return FALSE;
		}

		*(PBYTE)Address = SoftBP->InstructionByte;
		FlushInstructionCache(GetCurrentProcess(), Address, 1);

		VirtualProtect(Address, 1, OldProtect, &OldProtect);
		hook_enable();
		set_lasterrors(&lasterror);
	}

#ifdef _WIN64
	ExceptionInfo->ContextRecord->Rip = (DWORD64)Address;
#else
	ExceptionInfo->ContextRecord->Eip = (DWORD)Address;
#endif

	// The callback may remove the breakpoint from BPs; re-check membership before re-arming
	if (SoftBP->Callback)
		((SOFTWARE_BREAKPOINT_HANDLER)SoftBP->Callback)(ExceptionInfo);

	if ((SoftBP->Persistent || g_config.softbpmode) && lookup_get(&SoftBPs, (ULONG_PTR)Address, 0) == SoftBP)
	{
		// Step this thread over the original instruction, then re-arm in RestoreSoftwareBreakpoint.
		// TF already set here means the callback (or an active trace) owns stepping for this thread.
		hook_thread_state_t *state = hook_thread_state();
		if (state) {
			state->softbp_chain_step = (ExceptionInfo->ContextRecord->EFlags & FL_TF) ? TRUE : FALSE;
			state->softbp_stepping = Address;
			InterlockedIncrement(&SoftBP->StepCount);
			ExceptionInfo->ContextRecord->EFlags |= FL_TF;
		}
	}
	else
		lookup_del(&SoftBPs, (ULONG_PTR)Address);	// one-shot: disarmed, drop the record so the address can be re-used

	return TRUE;
}

#ifdef _WIN64
#define SYSCALL_WRAPPER_PROLOGUE	0x14
#define SYSCALL_WRAPPER_ARGS_MAX	32

//**************************************************************************************
static BOOL IsSyscallWrapper(PCONTEXT Context)
//**************************************************************************************
{
	// Variadic syscall wrapper: do_syscall(ssn, count, arg1, arg2, ...), as in rust_syscalls. It saves rsi and rdi below
	// the stack pointer, where dispatching an exception would overwrite them, so the breakpoint goes on its first
	// instruction instead of on the syscall.
	static const BYTE Core[] = {
		0x4D, 0x89, 0xC2,				// mov r10, r8
		0x4C, 0x89, 0xCA,				// mov rdx, r9
		0x4C, 0x8B, 0x44, 0x24, 0x28,	// mov r8, [rsp+28h]
		0x4C, 0x8B, 0x4C, 0x24, 0x30,	// mov r9, [rsp+30h]
		0x48, 0x83, 0xE9, 0x04			// sub rcx, 4
	};

	if (Context->Rdx > SYSCALL_WRAPPER_ARGS_MAX || !IsAddressAccessible((PBYTE)Context->Rip + SYSCALL_WRAPPER_PROLOGUE + sizeof(Core)))
		return FALSE;

	for (unsigned int Offset = 1; Offset <= SYSCALL_WRAPPER_PROLOGUE; Offset++)
		if (!memcmp((PBYTE)Context->Rip + Offset, Core, sizeof(Core)))
			return TRUE;

	return FALSE;
}

//**************************************************************************************
static void SyscallWrapperToCall(PCONTEXT Context)
//**************************************************************************************
{
	// Turn the call to the wrapper into a call to the function, returning to the same address
	PDWORD64 Stack = (PDWORD64)Context->Rsp;
	unsigned int Count = (unsigned int)Context->Rdx;

	Context->Rcx = Context->R8;
	Context->Rdx = Context->R9;
	Context->R8 = Stack[5];
	Context->R9 = Stack[6];
	for (unsigned int i = 4; i < Count; i++)
		Stack[i + 1] = Stack[i + 3];
}
#endif

//**************************************************************************************
BOOL SyscallBreakpointHandler(struct _EXCEPTION_POINTERS* ExceptionInfo)
//**************************************************************************************
{
	BOOL Wrapper = FALSE;
#ifdef _WIN64
	Wrapper = IsSyscallWrapper(ExceptionInfo->ContextRecord);
	unsigned int SSN = (unsigned int)(DWORD_PTR)(Wrapper ? ExceptionInfo->ContextRecord->Rcx : ExceptionInfo->ContextRecord->Rax);
	PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Rip;
#else
	unsigned int SSN = (unsigned int)(DWORD_PTR)ExceptionInfo->ContextRecord->Eax;
	PVOID CIP = (PVOID)ExceptionInfo->ContextRecord->Eip;
#endif

	PCHAR FunctionName = GetNameBySsn(SSN);
	PVOID Function = GetProcAddress(GetModuleHandle("ntdll"), FunctionName);

	if (!FunctionName || !Function)
	{
		DebugOutput("SyscallBreakpointHandler: Unable to find function for SSN 0x%x, removing breakpoint\n", SSN);
		ClearSoftwareBreakpoint(&SyscallBPs, ExceptionInfo->ExceptionRecord->ExceptionAddress);
		return TRUE;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("SyscallBreakpointHandler: Syscall at 0x%p, SSN 0x%x -> 0x%p: %s\n", ExceptionInfo->ExceptionRecord->ExceptionAddress, SSN, Function, FunctionName);
#endif

	log_direct_syscall(FunctionName, (PVOID)CIP);

#ifdef _WIN64
	if (Wrapper)
		SyscallWrapperToCall(ExceptionInfo->ContextRecord);
#endif

	if (g_config.sysbpmode == 1 && !Wrapper)
	{
		PSOFTBP SyscallBP = lookup_get(&SyscallBPs, (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress, 0);

		if (!SyscallBP)
		{
			DebugOutput("SyscallBreakpointHandler: Unable to retrieve syscall breakpoint info for address 0x%p", ExceptionInfo->ExceptionRecord->ExceptionAddress);
			ClearSoftwareBreakpoint(&SyscallBPs, ExceptionInfo->ExceptionRecord->ExceptionAddress);
			return TRUE;
		}

		if (!SyscallBP->Length)
		{
			DebugOutput("SyscallBreakpointHandler: Unable to retrieve instruction length for 0x%p", ExceptionInfo->ExceptionRecord->ExceptionAddress);
			ClearSoftwareBreakpoint(&SyscallBPs, ExceptionInfo->ExceptionRecord->ExceptionAddress);
			return TRUE;
		}

#ifdef _WIN64
		ExceptionInfo->ContextRecord->Rsp -= sizeof(QWORD);
		*(PVOID*)(ExceptionInfo->ContextRecord->Rsp) = (PVOID)((PBYTE)ExceptionInfo->ExceptionRecord->ExceptionAddress + SyscallBP->Length);
	}
	ExceptionInfo->ContextRecord->Rip = (DWORD_PTR)Function;
#else
		ExceptionInfo->ContextRecord->Esp -= sizeof(DWORD);
		*(PVOID*)(ExceptionInfo->ContextRecord->Esp) = (PVOID)((PBYTE)ExceptionInfo->ExceptionRecord->ExceptionAddress + SyscallBP->Length);
	}
	ExceptionInfo->ContextRecord->Eip = (DWORD_PTR)Function;
#endif

	add_force_hook_thread_func(FunctionName);

	return TRUE;
}

#define DR6_BREAKPOINT_MASK	0xF
#define DR6_SINGLE_STEP		0x4000

//**************************************************************************************
static PDWORD_PTR ContextDebugRegister(PCONTEXT Context, unsigned int Register)
//**************************************************************************************
{
	switch (Register)
	{
		case 0: return (PDWORD_PTR)&Context->Dr0;
		case 1: return (PDWORD_PTR)&Context->Dr1;
		case 2: return (PDWORD_PTR)&Context->Dr2;
		default: return (PDWORD_PTR)&Context->Dr3;
	}
}

//**************************************************************************************
static BOOL OwnsDebugRegister(PTHREADBREAKPOINTS ThreadBreakpoints, PCONTEXT Context, unsigned int Register)
//**************************************************************************************
{
	return ThreadBreakpoints && ThreadBreakpoints->BreakpointInfo[Register].Address &&
		(DWORD_PTR)ThreadBreakpoints->BreakpointInfo[Register].Address == *ContextDebugRegister(Context, Register);
}

//**************************************************************************************
void ContextProtectThreadBreakpoints(PCONTEXT Context, PTHREADBREAKPOINTS ThreadBreakpoints)
//**************************************************************************************
{
	// Put back our own breakpoints in a context the sample is about to load, leaving
	// the debug registers we do not use as the sample set them
	if (!ThreadBreakpoints || (Context->ContextFlags & CONTEXT_DEBUG_REGISTERS) != CONTEXT_DEBUG_REGISTERS)
		return;

	for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		PBREAKPOINTINFO Info = &ThreadBreakpoints->BreakpointInfo[Register];
		if (Info->Address && !OwnsDebugRegister(ThreadBreakpoints, Context, Register))
			ContextSetThreadBreakpointEx(Context, Register, Info->Size, Info->Address, Info->Type, Info->HitCount, Info->Callback, TRUE);
	}
}

//**************************************************************************************
BOOL CAPEExceptionDispatcher(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context)
//**************************************************************************************
{
	EXCEPTION_POINTERS ExceptionInfo;
	ExceptionInfo.ExceptionRecord = ExceptionRecord;
	ExceptionInfo.ContextRecord = Context;
	return (CAPEExceptionFilter(&ExceptionInfo) == EXCEPTION_CONTINUE_EXECUTION);
}

//**************************************************************************************
LONG WINAPI CAPEExceptionFilter(struct _EXCEPTION_POINTERS* ExceptionInfo)
//**************************************************************************************
{
	unsigned int bp;
	DWORD CurrentThreadId = GetCurrentThreadId();

	// Hardware breakpoints generate EXCEPTION_SINGLE_STEP rather than EXCEPTION_BREAKPOINT
	if (g_config.debugger && ExceptionInfo->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP)
	{
		// Save thread's LastErrorValue
		PTEB teb = (PTEB)NtCurrentTeb();
		DWORD saved_error = teb->LastErrorValue;

		// Dr6 is sticky and the sample may use the debug registers too: a breakpoint is only ours
		// if this thread has one registered at the address the register holds
		PTHREADBREAKPOINTS RegisteredBreakpoints = GetThreadBreakpoints(CurrentThreadId);
		for (bp = 0; bp < NUMBER_OF_DEBUG_REGISTERS; bp++)
			if ((ExceptionInfo->ContextRecord->Dr6 & (DWORD_PTR)(1 << bp)) && OwnsDebugRegister(RegisteredBreakpoints, ExceptionInfo->ContextRecord, bp))
				break;

		if (bp == NUMBER_OF_DEBUG_REGISTERS && (ExceptionInfo->ContextRecord->Dr6 & DR6_BREAKPOINT_MASK) && !(ExceptionInfo->ContextRecord->Dr6 & DR6_SINGLE_STEP))
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("CAPEExceptionFilter: hardware breakpoint not internal, ignoring: 0x%p\n", ExceptionInfo->ExceptionRecord->ExceptionAddress);
#endif
			teb->LastErrorValue = saved_error;
			return EXCEPTION_CONTINUE_SEARCH;
		}

		// If not it's a single-step
		if (bp == NUMBER_OF_DEBUG_REGISTERS)
		{
			hook_thread_state_t *state = hook_thread_state();
			if (state)
				state->step_ip = NULL;

			// Step-over of a disarmed software breakpoint is tracked per thread and needs no THREADBREAKPOINTS
			if (SoftBPPendingForThread())
				RestoreSoftwareBreakpoint(ExceptionInfo);
			else
			{
				// Any other single-step belongs to this thread's debugger state; a thread with no registered
				// breakpoints (e.g. a sample thread setting TF itself) must not be routed to another thread's trace
				if (GetThreadBreakpoints(CurrentThreadId) == NULL)
				{
					DebugOutput("CAPEExceptionFilter: Single-step on thread %d with no registered breakpoints (address 0x%p)\n", CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionAddress);
					return EXCEPTION_CONTINUE_SEARCH;
				}

				if (SingleStepHandler)
					SingleStepHandler(ExceptionInfo);
				else
				{
					// Unhandled single-step exception, pass it on
					if (BreakpointsSet)
						ContextClearDebugRegisters(ExceptionInfo->ContextRecord);
					return EXCEPTION_CONTINUE_SEARCH;
				}
			}

			teb->LastErrorValue = saved_error;

			return EXCEPTION_CONTINUE_EXECUTION;
		}

		PTHREADBREAKPOINTS CurrentThreadBreakpoints = GetThreadBreakpoints(CurrentThreadId);

		if (CurrentThreadBreakpoints == NULL)
		{
			DebugOutput("CAPEExceptionFilter: Breakpoint %d not registered (address 0x%p thread %d)\n", bp, ExceptionInfo->ExceptionRecord->ExceptionAddress, CurrentThreadId);
			return EXCEPTION_CONTINUE_SEARCH;
		}

		if (TrapIndex)
			DebugOutput("CAPEExceptionFilter: Anomaly detected: Trap index set on non-single-step: %d\n", TrapIndex);

#ifndef DEBUG_COMMENTS
		if (!TraceRunning && !g_config.no_logs)
#endif
			DebugOutput("CAPEExceptionFilter: breakpoint %d hit by instruction at 0x%p (thread %d)\n", bp, ExceptionInfo->ExceptionRecord->ExceptionAddress, CurrentThreadId);

		PBREAKPOINTINFO pBreakpointInfo = &(CurrentThreadBreakpoints->BreakpointInfo[bp]);

		if (pBreakpointInfo == NULL)
		{
			DebugOutput("CAPEExceptionFilter: Can't get BreakpointInfo for thread %d\n", CurrentThreadId);
			teb->LastErrorValue = saved_error;
			return EXCEPTION_CONTINUE_EXECUTION;
		}

		if (pBreakpointInfo->HitCount)
		{
			pBreakpointInfo->HitCount--;
			if (!pBreakpointInfo->HitCount)
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("CAPEExceptionFilter: Clearing breakpoint %d due to hit count.\n", pBreakpointInfo->Register);
#endif
				ContextClearBreakpoint(ExceptionInfo->ContextRecord, pBreakpointInfo->Register);
			}
		}

		if (pBreakpointInfo->Callback == NULL)
		{
			DebugOutput("CAPEExceptionFilter: Can't find callback, passing exception (thread %d)\n", CurrentThreadId);
			if (BreakpointsSet)
				ContextClearDebugRegisters(ExceptionInfo->ContextRecord);
			return EXCEPTION_CONTINUE_SEARCH;
		}
		else
		{
			// Invoke the handler
			if (pBreakpointInfo->Callback && !pBreakpointInfo->HandlerActive)
			{
				pBreakpointInfo->HandlerActive = TRUE;
#ifdef DEBUG_COMMENTS
				DebugOutput("CAPEExceptionFilter: About to call breakpoint handler at: 0x%p\n", pBreakpointInfo->Callback);
#endif
				((BREAKPOINT_HANDLER)pBreakpointInfo->Callback)(pBreakpointInfo, ExceptionInfo);
				pBreakpointInfo->HandlerActive = FALSE;
				ResumeFromBreakpoint(ExceptionInfo->ContextRecord);
				ContextSetThreadBreakpointsEx(ExceptionInfo->ContextRecord, CurrentThreadBreakpoints, TRUE);
			}
		}

		teb->LastErrorValue = saved_error;

		return EXCEPTION_CONTINUE_EXECUTION;
	}
	else if (g_config.debugger && ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT &&
		(*(PBYTE)ExceptionInfo->ExceptionRecord->ExceptionAddress == 0xCC ||
		 lookup_get(&SoftBPs, (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress, 0)))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("CAPEExceptionFilter: Software breakpoint at 0x%p\n", ExceptionInfo->ExceptionRecord->ExceptionAddress);
#endif
		BYTE InsByte = *(PBYTE)ExceptionInfo->ExceptionRecord->ExceptionAddress;

		// Check to see if it's ours
		if (lookup_get(&SoftBPs, (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress, 0))
		{
			if (SoftwareBreakpointHandler(ExceptionInfo))
				return EXCEPTION_CONTINUE_EXECUTION;
		}

		// Is it a 'syscall' breakpoint
		if (lookup_get(&SyscallBPs, (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress, 0) || (SyscallBreakpointSet && !g_config.sysbpmode))
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("CAPEExceptionFilter: 'syscall' breakpoint at 0x%p\n", ExceptionInfo->ExceptionRecord->ExceptionAddress);
#endif
			if (SyscallBreakpointHandler(ExceptionInfo))
				return EXCEPTION_CONTINUE_EXECUTION;
		}

		TrackExecution((PVOID)ExceptionInfo->ExceptionRecord->ExceptionAddress);

		// Has the instruction been changed (via yara)?
		if (*(PBYTE)ExceptionInfo->ExceptionRecord->ExceptionAddress != InsByte)
		{
			if (SoftwareBreakpointCallback(ExceptionInfo))
				return EXCEPTION_CONTINUE_EXECUTION;
		}

		if (TraceRunning)
			BreakOnNtContinue = TRUE;
	}
#ifdef DEBUG_COMMENTS
	else if (ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_PRIVILEGED_INSTRUCTION || ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_ILLEGAL_INSTRUCTION)
	{
		DISASM_INST instruction;
#ifdef _WIN64
		if (ide(&instruction, (void*)ExceptionInfo->ContextRecord->Rip))
			DebugOutput("RtlDispatchException: Unhandled privileged %s instruction at 0x%p\n", instruction.mnemonic.p, ExceptionInfo->ContextRecord->Rip);
		else
			DebugOutput("RtlDispatchException: Unhandled privileged instruction at 0x%p\n", ExceptionInfo->ContextRecord->Rip);
#else
		if (ide(&instruction, (void*)ExceptionInfo->ContextRecord->Eip))
			DebugOutput("RtlDispatchException: Unhandled privileged %s instruction at 0x%p\n", instruction.mnemonic.p, ExceptionInfo->ContextRecord->Eip);
		else
			DebugOutput("RtlDispatchException: Unhandled privileged instruction at 0x%p\n", ExceptionInfo->ContextRecord->Eip);
#endif
	}
#endif
	else if (ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("CAPEExceptionFilter: Guard page violation at 0x%p\n", ExceptionInfo->ExceptionRecord->ExceptionAddress);
#endif
		if (GetAllocationBase(ExceptionInfo->ExceptionRecord->ExceptionAddress) == GuardedPages && GuardPageCallback(ExceptionInfo))
			return EXCEPTION_CONTINUE_EXECUTION;
	}

	// Exceptions in capemon
	if ((ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress >= g_our_dll_base && (ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size))
		// Filter STATUS_GUARD_PAGE_VIOLATION upon process termination as it occurs routinely in process dump full memory scan
		if (!(process_shutting_down && ExceptionInfo->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION))
			DebugOutput("CAPEExceptionFilter: Exception 0x%x accessing 0x%x caught at RVA 0x%x in capemon (expected in memory scans), passing to next handler.\n", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionInformation[1], (BYTE*)ExceptionInfo->ExceptionRecord->ExceptionAddress - g_our_dll_base);

	if (TraceRunning)
	{
		unsigned int RVA;
		char *ModuleName = convert_address_to_dll_name_and_offset((ULONG_PTR)ExceptionInfo->ExceptionRecord->ExceptionAddress, &RVA);
		if (ModuleName)
		{
			if (!ExceptionInfo->ExceptionRecord->NumberParameters)
				DebuggerOutput("\nException 0x%x at 0x%p in %s (RVA 0x%x, thread %d), flags 0x%x ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, ModuleName, RVA, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags);
			else if (ExceptionInfo->ExceptionRecord->NumberParameters == 1)
				DebuggerOutput("\nException 0x%x at 0x%p in %s (RVA 0x%x, thread %d), flags 0x%x, exception information 0x%p ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, ModuleName, RVA, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags, ExceptionInfo->ExceptionRecord->ExceptionInformation[0]);
			else
				DebuggerOutput("\nException 0x%x at 0x%p in %s (RVA 0x%x, thread %d), flags 0x%x, exception information[0] 0x%p, exception information[1] 0x%p (%d parameters) ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, ModuleName, RVA, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags, ExceptionInfo->ExceptionRecord->ExceptionInformation[0], ExceptionInfo->ExceptionRecord->ExceptionInformation[1], ExceptionInfo->ExceptionRecord->NumberParameters);
		}
		else
		{
			if (!ExceptionInfo->ExceptionRecord->NumberParameters)
				DebuggerOutput("\nException 0x%x at 0x%p, thread %d, flags 0x%x ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags);
			else if (ExceptionInfo->ExceptionRecord->NumberParameters == 1)
				DebuggerOutput("\nException 0x%x at 0x%p, thread %d, flags 0x%x, exception information 0x%p ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags, ExceptionInfo->ExceptionRecord->ExceptionInformation[0]);
			else
				DebuggerOutput("\nException 0x%x at 0x%p, thread %d, flags 0x%x, exception information[0] 0x%p, exception information[1] 0x%p (%d parameters) ", ExceptionInfo->ExceptionRecord->ExceptionCode, ExceptionInfo->ExceptionRecord->ExceptionAddress, CurrentThreadId, ExceptionInfo->ExceptionRecord->ExceptionFlags, ExceptionInfo->ExceptionRecord->ExceptionInformation[0], ExceptionInfo->ExceptionRecord->ExceptionInformation[1], ExceptionInfo->ExceptionRecord->NumberParameters);
		}
#ifdef _WIN64
		DebuggerOutput(
			"RAX 0x%I64x RBX 0x%I64x RCX 0x%I64x RDX 0x%I64x RSI 0x%I64x RDI 0x%I64x R8 0x%I64x R9 0x%I64x R10 0x%I64x R11 0x%I64x R12 0x%I64x R13 0x%I64x R14 0x%I64x R15 0x%I64x RSP 0x%I64x RBP 0x%I64x\n",
			ExceptionInfo->ContextRecord->Rax, ExceptionInfo->ContextRecord->Rbx, ExceptionInfo->ContextRecord->Rcx, ExceptionInfo->ContextRecord->Rdx,
			ExceptionInfo->ContextRecord->Rsi, ExceptionInfo->ContextRecord->Rdi, ExceptionInfo->ContextRecord->R8, ExceptionInfo->ContextRecord->R9,
			ExceptionInfo->ContextRecord->R10, ExceptionInfo->ContextRecord->R11, ExceptionInfo->ContextRecord->R12, ExceptionInfo->ContextRecord->R13,
			ExceptionInfo->ContextRecord->R14, ExceptionInfo->ContextRecord->R15, ExceptionInfo->ContextRecord->Rsp, ExceptionInfo->ContextRecord->Rbp
			);
#else
		DebuggerOutput(
			"EAX 0x%x EBX 0x%x ECX 0x%x EDX 0x%x ESI 0x%x EDI 0x%x ESP 0x%x EBP 0x%x\n",
			ExceptionInfo->ContextRecord->Eax, ExceptionInfo->ContextRecord->Ebx, ExceptionInfo->ContextRecord->Ecx, ExceptionInfo->ContextRecord->Edx,
			ExceptionInfo->ContextRecord->Esi, ExceptionInfo->ContextRecord->Edi, ExceptionInfo->ContextRecord->Esp, ExceptionInfo->ContextRecord->Ebp
			);
#endif
		DoTraceOutput((PVOID)ExceptionInfo->ExceptionRecord->ExceptionAddress);
	}

	if (BreakpointsSet)
		ContextClearDebugRegisters(ExceptionInfo->ContextRecord);

	// Some other exception occurred. Pass it to next handler.
	return EXCEPTION_CONTINUE_SEARCH;
}

//**************************************************************************************
BOOL ContextSetDebugRegisterEx
//**************************************************************************************
(
	PCONTEXT	Context,
	int			Register,
	int			Size,
	LPVOID		Address,
	DWORD		Type,
	BOOL		NoSetThreadContext
)
{
	DWORD Length;
#ifdef _WIN64
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
#endif

	PDWORD_PTR Dr0 = &(Context->Dr0);
	PDWORD_PTR Dr1 = &(Context->Dr1);
	PDWORD_PTR Dr2 = &(Context->Dr2);
	PDWORD_PTR Dr3 = &(Context->Dr3);
	PDR7 Dr7 = (PDR7)&(Context->Dr7);

	if ((unsigned int)Type > 3)
	{
		DebugOutput("ContextSetDebugRegister: %d is an invalid breakpoint type, must be 0-3.\n", Type);
		return FALSE;
	}

	if (Type == 2)
	{
		DebugOutput("ContextSetDebugRegister: The value 2 is a 'reserved' breakpoint type, ultimately invalid.\n");
		return FALSE;
	}

	if (Register < 0 || Register > 3)
	{
		DebugOutput("ContextSetDebugRegister: %d is an invalid register, must be 0-3.\n", Register);
		return FALSE;
	}

	if (Size < 0 || Size > 8)
	{
		DebugOutput("ContextSetDebugRegister: %d is an invalid Size, must be 1, 2, 4 or 8.\n", Size);
		return FALSE;
	}

	Length	= LengthMask[Size];

	// intel spec requires 0 for bp on execution
	if (Type == BP_EXEC)
		Length = 0;

	if (Register == 0)
	{
		*Dr0 = (DWORD_PTR)Address;
		Dr7->LEN0 = Length;
		Dr7->RWE0 = Type;
		Dr7->L0 = 1;
	}
	else if (Register == 1)
	{
		*Dr1 = (DWORD_PTR)Address;
		Dr7->LEN1 = Length;
		Dr7->RWE1 = Type;
		Dr7->L1 = 1;
	}
	else if (Register == 2)
	{
		*Dr2 = (DWORD_PTR)Address;
		Dr7->LEN2 = Length;
		Dr7->RWE2 = Type;
		Dr7->L2 = 1;
	}
	else if (Register == 3)
	{
		*Dr3 = (DWORD_PTR)Address;
		Dr7->LEN3 = Length;
		Dr7->RWE3 = Type;
		Dr7->L3 = 1;
	}

#ifdef _WIN64
	if (NoSetThreadContext)
		return TRUE;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextSetDebugRegister: No breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	if (CurrentThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("ContextSetDebugRegister: No thread handle found in breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	Context->ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(CurrentThreadBreakpoints->ThreadHandle, Context))
	{
		ErrorOutput("ContextSetDebugRegister: SetThreadContext failed");
		return FALSE;
	}
#endif

#ifdef DEBUG_COMMENTS
	DebugOutput("ContextSetDebugRegisterEx completed successfully: Register %d size %d Address 0x%p Type %d", Register, Size, Address, Type);
#endif

	return TRUE;
}

//**************************************************************************************
BOOL ContextSetDebugRegister
//**************************************************************************************
(
	PCONTEXT	Context,
	int			Register,
	int			Size,
	LPVOID		Address,
	DWORD		Type
)
{
	return ContextSetDebugRegisterEx(Context, Register, Size, Address, Type, FALSE);
}

//**************************************************************************************
BOOL SetDebugRegister
//**************************************************************************************
(
	HANDLE	hThread,
	int		Register,
	int		Size,
	LPVOID	Address,
	DWORD	Type
)
{
	DWORD Length;
	CONTEXT Context;

	PDWORD_PTR Dr0 = &Context.Dr0;
	PDWORD_PTR Dr1 = &Context.Dr1;
	PDWORD_PTR Dr2 = &Context.Dr2;
	PDWORD_PTR Dr3 = &Context.Dr3;
	PDR7 Dr7 = (PDR7)&(Context.Dr7);

	if ((unsigned int)Type > 3)
	{
		DebugOutput("SetDebugRegister: %d is an invalid breakpoint type, must be 0-3.\n", Type);
		return FALSE;
	}

	if (Type == 2)
	{
		DebugOutput("SetDebugRegister: The value 2 is a 'reserved' breakpoint type, ultimately invalid.\n");
		return FALSE;
	}

	if (Register < 0 || Register > 3)
	{
		DebugOutput("SetDebugRegister: %d is an invalid register, must be 0-3.\n", Register);
		return FALSE;
	}

	if (Size < 0 || Size > 8)
	{
		DebugOutput("SetDebugRegister: %d is an invalid Size, must be 1, 2, 4 or 8.\n", Size);
		return FALSE;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("SetDebugRegister: Setting breakpoint %i hThread=0x%x, Size=0x%x, Address=0x%p and Type=0x%x.\n", Register, hThread, Size, Address, Type);
#endif

	Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!GetThreadContext(hThread, &Context))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("SetDebugRegister: GetThreadContext failed (thread handle 0x%x)", hThread);
#endif
		return FALSE;
	}

	Length	= LengthMask[Size];

	// intel spec requires 0 for bp on execution
	if (Type == BP_EXEC)
		Length = 0;

	if (Register == 0)
	{
		*Dr0 = (DWORD_PTR)Address;
		Dr7->LEN0 = Length;
		Dr7->RWE0 = Type;
		Dr7->L0 = 1;
	}
	else if (Register == 1)
	{
		*Dr1 = (DWORD_PTR)Address;
		Dr7->LEN1 = Length;
		Dr7->RWE1 = Type;
		Dr7->L1 = 1;
	}
	else if (Register == 2)
	{
		*Dr2 = (DWORD_PTR)Address;
		Dr7->LEN2 = Length;
		Dr7->RWE2 = Type;
		Dr7->L2 = 1;
	}
	else if (Register == 3)
	{
		*Dr3 = (DWORD_PTR)Address;
		Dr7->LEN3 = Length;
		Dr7->RWE3 = Type;
		Dr7->L3 = 1;
	}

	Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(hThread, &Context))
	{
		ErrorOutput("SetDebugRegister: SetThreadContext failed");
		return FALSE;
	}

	return TRUE;
}

//**************************************************************************************
BOOL ContextClearDebugRegisters(PCONTEXT Context)
//**************************************************************************************
{
	if (!Context)
	{
		DebugOutput("ContextClearDebugRegisters - no context supplied.\n");
		return FALSE;
	}

	Context->Dr0 = 0;
	Context->Dr1 = 0;
	Context->Dr2 = 0;
	Context->Dr3 = 0;
	Context->Dr6 = 0;
	Context->Dr7 = 0;

	return TRUE;
}

//**************************************************************************************
BOOL ContextCheckDebugRegisters(PCONTEXT Context)
//**************************************************************************************
{
	PDR7 Dr7;

	if (!Context)
	{
		DebugOutput("CheckDebugRegisters - no context supplied.\n");
		return FALSE;
	}

	Dr7 = (PDR7)&(Context->Dr7);

	DebugOutput("Checking breakpoints\n");
	DebugOutput("Dr0 0x%p, Dr7->LEN0 %i, Dr7->RWE0 %i, Dr7->L0 %i\n", Context->Dr0, Dr7->LEN0, Dr7->RWE0, Dr7->L0);
	DebugOutput("Dr1 0x%p, Dr7->LEN1 %i, Dr7->RWE1 %i, Dr7->L1 %i\n", Context->Dr1, Dr7->LEN1, Dr7->RWE1, Dr7->L1);
	DebugOutput("Dr2 0x%p, Dr7->LEN2 %i, Dr7->RWE2 %i, Dr7->L2 %i\n", Context->Dr2, Dr7->LEN2, Dr7->RWE2, Dr7->L2);
	DebugOutput("Dr3 0x%p, Dr7->LEN3 %i, Dr7->RWE3 %i, Dr7->L3 %i\n", Context->Dr3, Dr7->LEN3, Dr7->RWE3, Dr7->L3);
	DebugOutput("Dr6 0x%p\n", Context->Dr6);

	return TRUE;
}

//**************************************************************************************
BOOL CheckDebugRegisters(HANDLE hThread, PCONTEXT pContext)
//**************************************************************************************
{
	CONTEXT	Context;
	PDWORD_PTR Dr0 = &Context.Dr0;
	PDWORD_PTR Dr1 = &Context.Dr1;
	PDWORD_PTR Dr2 = &Context.Dr2;
	PDWORD_PTR Dr3 = &Context.Dr3;
	PDR7 Dr7 = (PDR7)&(Context.Dr7);

	if (!hThread && !pContext)
	{
		DebugOutput("CheckDebugRegisters - required arguments missing.\n");
		return FALSE;
	}

	if (!hThread)
	{
		Context = *pContext;
	}
	else if (!pContext)
	{
		Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
		if (!GetThreadContext(hThread, &Context))
		{
			DebugOutput("CheckDebugRegisters - failed to get thread context.\n");
			return FALSE;
		}
	}

	DebugOutput("Checking breakpoints\n");
	DebugOutput("*Dr0 0x%x, Dr7->LEN0 %i, Dr7->RWE0 %i, Dr7->L0 %i\n", *Dr0, Dr7->LEN0, Dr7->RWE0, Dr7->L0);
	DebugOutput("*Dr1 0x%x, Dr7->LEN1 %i, Dr7->RWE1 %i, Dr7->L1 %i\n", *Dr1, Dr7->LEN1, Dr7->RWE1, Dr7->L1);
	DebugOutput("*Dr2 0x%x, Dr7->LEN2 %i, Dr7->RWE2 %i, Dr7->L2 %i\n", *Dr2, Dr7->LEN2, Dr7->RWE2, Dr7->L2);
	DebugOutput("*Dr3 0x%x, Dr7->LEN3 %i, Dr7->RWE3 %i, Dr7->L3 %i\n", *Dr3, Dr7->LEN3, Dr7->RWE3, Dr7->L3);
	DebugOutput("Dr6 0x%x, thread handle 0x%x\n", Context.Dr6, hThread);

	return TRUE;
}

//**************************************************************************************
BOOL ContextClearAllBreakpointsEx(PCONTEXT Context, BOOL NoSetThreadContext)
//**************************************************************************************
{
	unsigned int i;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextClearAllBreakpoints: No breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	for (i=0; i < NUMBER_OF_DEBUG_REGISTERS; i++)
	{
		CurrentThreadBreakpoints->BreakpointInfo[i].Size = 0;
		CurrentThreadBreakpoints->BreakpointInfo[i].Address = NULL;
		CurrentThreadBreakpoints->BreakpointInfo[i].Type = 0;
		CurrentThreadBreakpoints->BreakpointInfo[i].HitCount = 0;
		CurrentThreadBreakpoints->BreakpointInfo[i].Callback = NULL;
	}

	Context->Dr0 = 0;
	Context->Dr1 = 0;
	Context->Dr2 = 0;
	Context->Dr3 = 0;
	Context->Dr6 = 0;
	Context->Dr7 = 0;

#ifdef _WIN64
	if (NoSetThreadContext)
		return TRUE;

	if (CurrentThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("ContextClearAllBreakpoints: No thread handle found in breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	Context->ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(CurrentThreadBreakpoints->ThreadHandle, Context))
	{
		ErrorOutput("ContextClearAllBreakpoints: SetThreadContext failed");
		return FALSE;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("ContextClearAllBreakpoints: SetThreadContext success.\n");
#endif
#endif

	return TRUE;
}

BOOL ContextClearAllBreakpoints(PCONTEXT Context)
{
	BOOL NoSetThreadContext = FALSE;

	if ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6)
		NoSetThreadContext = TRUE;

	return ContextClearAllBreakpointsEx(Context, NoSetThreadContext);
}

//**************************************************************************************
BOOL ClearAllBreakpoints()
//**************************************************************************************
{
	for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
		ClearBreakpoint(Register);

	ClearSoftwareBreakpoints();

	return TRUE;
}

//**************************************************************************************
BOOL ContextClearBreakpointEx(PCONTEXT Context, PBREAKPOINTINFO pBreakpointInfo, BOOL NoSetThreadContext)
//**************************************************************************************
{
	PDWORD_PTR Dr0, Dr1, Dr2, Dr3;
	PDR7 Dr7;

	if (Context == NULL)
		return FALSE;

	Dr0 = &(Context->Dr0);
	Dr1 = &(Context->Dr1);
	Dr2 = &(Context->Dr2);
	Dr3 = &(Context->Dr3);
	Dr7 = (PDR7)&(Context->Dr7);

#ifdef DEBUG_COMMENTS
	DebugOutput("ContextClearBreakpointEx: Clearing breakpoint %i\n", pBreakpointInfo->Register);
#endif

	if (pBreakpointInfo->Register == 0)
	{
		*Dr0 = 0;
		Dr7->LEN0 = 0;
		Dr7->RWE0 = 0;
		Dr7->L0 = 0;
	}
	else if (pBreakpointInfo->Register == 1)
	{
		*Dr1 = 0;
		Dr7->LEN1 = 0;
		Dr7->RWE1 = 0;
		Dr7->L1 = 0;
	}
	else if (pBreakpointInfo->Register == 2)
	{
		*Dr2 = 0;
		Dr7->LEN2 = 0;
		Dr7->RWE2 = 0;
		Dr7->L2 = 0;
	}
	else if (pBreakpointInfo->Register == 3)
	{
		*Dr3 = 0;
		Dr7->LEN3 = 0;
		Dr7->RWE3 = 0;
		Dr7->L3 = 0;
	}

	pBreakpointInfo->Address = 0;
	pBreakpointInfo->Size = 0;
	pBreakpointInfo->Type = 0;
	pBreakpointInfo->HitCount = 0;
	//pBreakpointInfo->Callback = 0;

#ifdef _WIN64
	if (NoSetThreadContext)
		return TRUE;

	if (pBreakpointInfo->ThreadHandle == NULL)
	{
		DebugOutput("ContextClearBreakpointEx: No thread handle found in breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	Context->ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(pBreakpointInfo->ThreadHandle, Context))
	{
		ErrorOutput("ContextClearBreakpointEx: SetThreadContext failed");
		return FALSE;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("ContextClearBreakpointEx: SetThreadContext success.\n");
#endif
#endif

	return TRUE;
}

BOOL ContextClearBreakpoint(PCONTEXT Context, int Register)
{
	BOOL NoSetThreadContext = FALSE;

	if ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6)
		NoSetThreadContext = TRUE;

	PTHREADBREAKPOINTS CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextClearBreakpoint: Error - Failed to acquire thread breakpoints.\n");
		return FALSE;
	}

	for (unsigned int i = 0; i < NUMBER_OF_DEBUG_REGISTERS; i++)
	{
		if (CurrentThreadBreakpoints->BreakpointInfo[i].Register == Register)
			return ContextClearBreakpointEx(Context, &CurrentThreadBreakpoints->BreakpointInfo[i], NoSetThreadContext);
	}

	return FALSE;
}

//**************************************************************************************
BOOL ContextClearBreakpointsInRangeEx(PCONTEXT Context, PVOID BaseAddress, SIZE_T Size, BOOL NoSetThreadContext)
//**************************************************************************************
{
	unsigned int Register;

	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	if (BaseAddress == NULL)
	{
		DebugOutput("ContextClearBreakpointsInRange: No address supplied (may have already been cleared).\n");
		return FALSE;
	}

	if (Size == 0)
	{
		DebugOutput("ContextClearBreakpointsInRange: Size supplied is zero.\n");
		return FALSE;
	}

	DebugOutput("ContextClearBreakpointsInRange: Clearing breakpoints in range 0x%x - 0x%x.\n", BaseAddress, (BYTE*)BaseAddress + Size);

	while (CurrentThreadBreakpoints)
	{
		for (Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
		{
			if ((DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address >= (DWORD_PTR)BaseAddress
				&& (DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address < (DWORD_PTR)((BYTE*)BaseAddress + Size))
			{
				PDR7 Dr7 = (PDR7)&(Context->Dr7);

				DebugOutput("ContextClearBreakpointsInRange: Clearing breakpoint %d address 0x%p.\n", Register, CurrentThreadBreakpoints->BreakpointInfo[Register].Address);

				if (Register == 0)
				{
					Context->Dr0 = 0;
					Dr7->LEN0 = 0;
					Dr7->RWE0 = 0;
					Dr7->L0 = 0;
				}
				else if (Register == 1)
				{
					Context->Dr1 = 0;
					Dr7->LEN1 = 0;
					Dr7->RWE1 = 0;
					Dr7->L1 = 0;
				}
				else if (Register == 2)
				{
					Context->Dr2 = 0;
					Dr7->LEN2 = 0;
					Dr7->RWE2 = 0;
					Dr7->L2 = 0;
				}
				else if (Register == 3)
				{
					Context->Dr3 = 0;
					Dr7->LEN3 = 0;
					Dr7->RWE3 = 0;
					Dr7->L3 = 0;
				}

				CurrentThreadBreakpoints->BreakpointInfo[Register].Size = 0;
				CurrentThreadBreakpoints->BreakpointInfo[Register].Address = NULL;
				CurrentThreadBreakpoints->BreakpointInfo[Register].Type = 0;
				CurrentThreadBreakpoints->BreakpointInfo[Register].HitCount = 0;
				CurrentThreadBreakpoints->BreakpointInfo[Register].Callback = NULL;
			}
		}

		CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

#ifdef _WIN64
	if (NoSetThreadContext)
		return TRUE;

	if (CurrentThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("ContextClearBreakpointsInRange: No thread handle found in breakpoints found for current thread %d.\n", GetCurrentThreadId());
		return FALSE;
	}

	Context->ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(CurrentThreadBreakpoints->ThreadHandle, Context))
	{
		ErrorOutput("ContextClearBreakpointsInRange: SetThreadContext failed");
		return FALSE;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("ContextClearBreakpointsInRange: SetThreadContext success.\n");
#endif
#endif

	return TRUE;
}

BOOL ContextClearBreakpointsInRange(PCONTEXT Context, PVOID BaseAddress, SIZE_T Size)
{
	BOOL NoSetThreadContext = FALSE;

	if ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6)
		NoSetThreadContext = TRUE;

	return ContextClearBreakpointsInRangeEx(Context, BaseAddress, Size, NoSetThreadContext);
}

//**************************************************************************************
BOOL ClearBreakpointsInRange(PVOID BaseAddress, SIZE_T Size)
//**************************************************************************************
{
	unsigned int Register;

	if (BaseAddress == NULL)
	{
		DebugOutput("ClearBreakpointsInRange: No address supplied (may have already been cleared).\n");
		return FALSE;
	}

	if (Size == 0)
	{
		DebugOutput("ClearBreakpointsInRange: Size supplied is zero.\n");
		return FALSE;
	}

	DebugOutput("ClearBreakpointsInRange: Clearing breakpoints in range 0x%x - 0x%x.\n", BaseAddress, (BYTE*)BaseAddress + Size);

	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	while (CurrentThreadBreakpoints)
	{
		for (Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
		{
			if ((DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address >= (DWORD_PTR)BaseAddress
				&& (DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address < (DWORD_PTR)((BYTE*)BaseAddress + Size))
			{
				DebugOutput("ClearBreakpointsInRange: Clearing breakpoint %d address 0x%p.\n", Register, CurrentThreadBreakpoints->BreakpointInfo[Register].Address);
				ClearBreakpoint(Register);
			}
		}

		CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

	return TRUE;
}

//**************************************************************************************
BOOL ClearBreakpointsInRegion(PVOID BaseAddress)
//**************************************************************************************
{
	unsigned int Register;

	PTHREADBREAKPOINTS CurrentThreadBreakpoints = MainThreadBreakpointList;

	if (BaseAddress == NULL)
	{
		DebugOutput("ClearBreakpointsInRegion: No address supplied (may have already been cleared).\n");
		return FALSE;
	}

	SIZE_T Size = GetAllocationSize(BaseAddress);

	DebugOutput("ClearBreakpointsInRegion: Clearing breakpoints in range 0x%x - 0x%x.\n", BaseAddress, (BYTE*)BaseAddress + Size);

	while (CurrentThreadBreakpoints)
	{
		for (Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
		{
			if ((DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address >= (DWORD_PTR)BaseAddress
				&& (DWORD_PTR)CurrentThreadBreakpoints->BreakpointInfo[Register].Address < (DWORD_PTR)((BYTE*)BaseAddress + Size))
			{
				DebugOutput("ClearBreakpointsInRegion: Clearing breakpoint %d address 0x%p (thread %d).\n", Register, CurrentThreadBreakpoints->BreakpointInfo[Register].Address, CurrentThreadBreakpoints->ThreadId);
				ClearThreadBreakpoint(CurrentThreadBreakpoints->ThreadId, Register);
			}
		}

		CurrentThreadBreakpoints = CurrentThreadBreakpoints->NextThreadBreakpoints;
	}

	return TRUE;
}

//**************************************************************************************
BOOL SetResumeFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags |= FL_RF;

	return TRUE;
}

//**************************************************************************************
BOOL SetZeroFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags |= FL_ZF;

	return TRUE;
}

//**************************************************************************************
BOOL ClearZeroFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags &= ~FL_ZF;

	return TRUE;
}

//**************************************************************************************
BOOL FlipZeroFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags ^= FL_ZF;

	return TRUE;
}

//**************************************************************************************
BOOL SetSignFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags |= FL_SF;

	return TRUE;
}

//**************************************************************************************
BOOL ClearSignFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags &= ~FL_SF;

	return TRUE;
}

//**************************************************************************************
BOOL FlipSignFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags ^= FL_SF;

	return TRUE;
}

//**************************************************************************************
BOOL SetCarryFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags |= FL_CF;

	return TRUE;
}

//**************************************************************************************
BOOL ClearCarryFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags &= ~FL_CF;

	return TRUE;
}

//**************************************************************************************
BOOL FlipCarryFlag(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	Context->EFlags ^= FL_CF;

	return TRUE;
}

//**************************************************************************************
BOOL SetSingleStepMode(PCONTEXT Context, PVOID Handler)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	// set the trap flag
	Context->EFlags |= FL_TF;

	if (g_config.branch_trace)
	{
		PDR7 Dr7 = (PDR7)&(Context->Dr7);
		Dr7->LE = 1;	// LBR
		Dr7->GE = 1;	// BTF
	}

#ifdef DEBUG_COMMENTS
	//DebugOutput("SetSingleStepMode: Setting single-step mode with handler at 0x%p\n", Handler);
#endif
	SingleStepHandler = (SINGLE_STEP_HANDLER)Handler;

	hook_thread_state_t *state = hook_thread_state();
	if (state)
#ifdef _WIN64
		state->step_ip = (PVOID)Context->Rip;
#else
		state->step_ip = (PVOID)Context->Eip;
#endif

	return TRUE;
}

//**************************************************************************************
BOOL ClearSingleStepMode(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	// Clear the trap flag & index
	Context->EFlags &= ~FL_TF;

	SingleStepHandler = NULL;

	hook_thread_state_t *state = hook_thread_state();
	if (state)
		state->step_ip = NULL;

	return TRUE;
}

//**************************************************************************************
BOOL ResumeFromBreakpoint(PCONTEXT Context)
//**************************************************************************************
{
	if (Context == NULL)
		return FALSE;

	// set the resume flag
	Context->EFlags |= FL_RF;

	return TRUE;
}

//**************************************************************************************
BOOL ClearDebugRegister
//**************************************************************************************
(
	HANDLE	hThread,
	int		Register,
	int		Size,
	LPVOID	Address,
	DWORD	Type
){
	CONTEXT	Context;
	BOOL DoCloseHandle = FALSE;
	PDWORD_PTR Dr0 = &Context.Dr0;
	PDWORD_PTR Dr1 = &Context.Dr1;
	PDWORD_PTR Dr2 = &Context.Dr2;
	PDWORD_PTR Dr3 = &Context.Dr3;
	PDR7 Dr7 = (PDR7)&(Context.Dr7);

	if ((unsigned int)Type > 3)
	{
		DebugOutput("ClearDebugRegister: %d is an invalid breakpoint type, must be 0-3.\n", Type);
		return FALSE;
	}

	if (Register < 0 || Register > 3)
	{
		DebugOutput("ClearDebugRegister: %d is an invalid register, must be 0-3.\n", Register);
		return FALSE;
	}

	if (Size < 0 || Size > 8)
	{
		DebugOutput("ClearDebugRegister: %d is an invalid Size, must be 1, 2, 4 or 8.\n", Size);
		return FALSE;
	}

	Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!GetThreadContext(hThread, &Context))
	{
		ErrorOutput("ClearDebugRegister: Initial GetThreadContext failed for handle 0x%p", hThread);
		return FALSE;
	}

	if (Register == 0)
	{
		*Dr0 = 0;
		Dr7->LEN0 = 0;
		Dr7->RWE0 = 0;
		Dr7->L0 = 0;
	}
	else if (Register == 1)
	{
		*Dr1 = 0;
		Dr7->LEN1 = 0;
		Dr7->RWE1 = 0;
		Dr7->L1 = 0;
	}
	else if (Register == 2)
	{
		*Dr2 = 0;
		Dr7->LEN2 = 0;
		Dr7->RWE2 = 0;
		Dr7->L2 = 0;
	}
	else if (Register == 3)
	{
		*Dr3 = 0;
		Dr7->LEN3 = 0;
		Dr7->RWE3 = 0;
		Dr7->L3 = 0;
	}

	Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!SetThreadContext(hThread, &Context))
	{
		ErrorOutput("ClearDebugRegister: SetThreadContext failed for handle 0x%p", hThread);
		return FALSE;
	}

	if (DoCloseHandle == TRUE)
		CloseHandle(hThread);

	return TRUE;
}

//**************************************************************************************
int ContextCheckDebugRegister(CONTEXT Context, int Register)
//**************************************************************************************
{
	PDR7 Dr7;

	if (Register < 0 || Register > 3)
	{
		DebugOutput("ContextCheckDebugRegister: %d is an invalid register, must be 0-3.\n", Register);
		return FALSE;
	}

	Dr7 = (PDR7)&(Context.Dr7);

	if (Register == 0)
		return Dr7->L0;
	else if (Register == 1)
		return Dr7->L1;
	else if (Register == 2)
		return Dr7->L2;
	else if (Register == 3)
		return Dr7->L3;

	return -1;
}

//**************************************************************************************
int CheckDebugRegister(HANDLE hThread, int Register)
//**************************************************************************************
{
	CONTEXT	Context;
	PDR7 Dr7;

	if (Register < 0 || Register > 3)
	{
		DebugOutput("CheckDebugRegister: %d is an invalid register, must be 0-3.\n", Register);
		return FALSE;
	}

	Dr7 = (PDR7)&(Context.Dr7);

	Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

	if (!GetThreadContext(hThread, &Context))
	{
		ErrorOutput("CheckDebugRegister: GetThreadContext failed.\n");
		return FALSE;
	}

	if (Register == 0)
		return Dr7->L0;
	else if (Register == 1)
		return Dr7->L1;
	else if (Register == 2)
		return Dr7->L2;
	else if (Register == 3)
		return Dr7->L3;

	return -1;
}

//**************************************************************************************
BOOL ContextSetThreadBreakpointEx
//**************************************************************************************
(
	PCONTEXT		Context,
	int				Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback,
	BOOL			NoSetThreadContext
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;

	if (Register > 3 || Register < 0)
	{
		DebugOutput("ContextSetThreadBreakpointEx: Error - register value %d, can only have value 0-3.\n", Register);
		return FALSE;
	}

	if (!ContextSetDebugRegisterEx(Context, Register, Size, Address, Type, NoSetThreadContext))
	{
		DebugOutput("ContextSetThreadBreakpointEx: Call to ContextSetDebugRegister failed.\n");
	}
	else
	{
		CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

		if (CurrentThreadBreakpoints == NULL)
		{
			DebugOutput("ContextSetThreadBreakpointEx: Error - Failed to acquire thread breakpoints.\n");
			return FALSE;
		}

		CurrentThreadBreakpoints->BreakpointInfo[Register].ThreadHandle	= CurrentThreadBreakpoints->ThreadHandle;
		CurrentThreadBreakpoints->BreakpointInfo[Register].Register		= Register;
		CurrentThreadBreakpoints->BreakpointInfo[Register].Size			= Size;
		CurrentThreadBreakpoints->BreakpointInfo[Register].Address		= Address;
		CurrentThreadBreakpoints->BreakpointInfo[Register].HitCount		= HitCount;
		CurrentThreadBreakpoints->BreakpointInfo[Register].Type			= Type;
		CurrentThreadBreakpoints->BreakpointInfo[Register].Callback		= Callback;
	}

	return TRUE;
}

//**************************************************************************************
BOOL ContextSetThreadBreakpoint
//**************************************************************************************
(
	PCONTEXT		Context,
	int				Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	BOOL NoSetThreadContext = FALSE;

	if ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6)
		NoSetThreadContext = TRUE;

	return ContextSetThreadBreakpointEx(Context, Register, Size, Address, Type, HitCount, Callback, NoSetThreadContext);
}

//**************************************************************************************
BOOL ContextSetNextAvailableBreakpoint
//**************************************************************************************
(
	PCONTEXT		Context,
	int*			Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;

	if (!Address)
	{
		DebugOutput("ContextSetNextAvailableBreakpoint: Error - breakpoint address is zero!\n");
		return FALSE;
	}

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextSetNextAvailableBreakpoint: Error - Failed to acquire thread breakpoints.\n");
		return FALSE;
	}

	// Check whether an identical breakpoint already exists
	for (unsigned int i = 0; i < NUMBER_OF_DEBUG_REGISTERS; i++)
	{
		if
		(
			CurrentThreadBreakpoints->BreakpointInfo[i].Size == Size &&
			CurrentThreadBreakpoints->BreakpointInfo[i].Address == Address &&
			CurrentThreadBreakpoints->BreakpointInfo[i].Type == Type &&
			CurrentThreadBreakpoints->BreakpointInfo[i].HitCount == HitCount
		)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("ContextSetNextAvailableBreakpoint: An identical breakpoint (%d) at 0x%p already exists for thread %d (process %d), skipping.\n", i, Address, CurrentThreadBreakpoints->ThreadId, GetCurrentProcessId());
#endif
			return TRUE;
		}
	}

	if (Register)
	{
		if (!ContextGetNextAvailableBreakpoint(Context, Register))
		{
			DebugOutput("ContextSetNextAvailableBreakpoint: No available breakpoints!\n");
			OutputThreadBreakpoints(GetCurrentThreadId());
			return FALSE;
		}
#ifdef DEBUG_COMMENTS
		DebugOutput("ContextSetNextAvailableBreakpoint: Calling ContextSetThreadBreakpoint with register %d", *Register);
#endif
		return ContextSetThreadBreakpoint(Context, *Register, Size, Address, Type, HitCount, Callback);
	}
	else
	{
		unsigned int TempRegister;

		if (!ContextGetNextAvailableBreakpoint(Context, &TempRegister))
		{
			DebugOutput("ContextSetNextAvailableBreakpoint: No available breakpoints!\n");
			OutputThreadBreakpoints(GetCurrentThreadId());
			return FALSE;
		}

		return ContextSetThreadBreakpoint(Context, TempRegister, Size, Address, Type, HitCount, Callback);
	}
}

//**************************************************************************************
BOOL ContextUpdateCurrentBreakpoint
//**************************************************************************************
(
	PCONTEXT		Context,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
	PBREAKPOINTINFO pBreakpointInfo;
	unsigned int bp;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextUpdateCurrentBreakpoint: Error - Failed to acquire thread breakpoints.\n");
		return FALSE;
	}

	for (bp = 0; bp < NUMBER_OF_DEBUG_REGISTERS; bp++)
	{
		pBreakpointInfo = &(CurrentThreadBreakpoints->BreakpointInfo[bp]);

		if (pBreakpointInfo == NULL)
		{
			DebugOutput("ContextUpdateCurrentBreakpoint: Can't get BreakpointInfo.\n");
			return FALSE;
		}

		if (pBreakpointInfo->Register == bp)
		{
			if (bp == 0 && ((DWORD_PTR)pBreakpointInfo->Address == Context->Dr0) && ((DWORD)pBreakpointInfo->Type == ((PDR7)&(Context->Dr7))->RWE0))
			{
				return ContextSetThreadBreakpoint(Context, 0, Size, Address, Type, HitCount, Callback);
			}

			if (bp == 1 && ((DWORD_PTR)pBreakpointInfo->Address == Context->Dr1) && ((DWORD)pBreakpointInfo->Type == ((PDR7)&(Context->Dr7))->RWE1))
			{
				return ContextSetThreadBreakpoint(Context, 1, Size, Address, Type, HitCount, Callback);
			}

			if (bp == 2 && ((DWORD_PTR)pBreakpointInfo->Address == Context->Dr2) && ((DWORD)pBreakpointInfo->Type == ((PDR7)&(Context->Dr7))->RWE2))
			{
				return ContextSetThreadBreakpoint(Context, 2, Size, Address, Type, HitCount, Callback);
			}

			if (bp == 3 && ((DWORD_PTR)pBreakpointInfo->Address == Context->Dr3) && ((DWORD)pBreakpointInfo->Type == ((PDR7)&(Context->Dr7))->RWE3))
			{
				return ContextSetThreadBreakpoint(Context, 3, Size, Address, Type, HitCount, Callback);
			}
		}
	}

	return FALSE;
}

//**************************************************************************************
BOOL ContextClearCurrentBreakpoint
//**************************************************************************************
(
	PCONTEXT		Context
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
	PBREAKPOINTINFO pBreakpointInfo;
	unsigned int bp;

	CurrentThreadBreakpoints = GetThreadBreakpoints(GetCurrentThreadId());

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextClearCurrentBreakpoint: Error - Failed to acquire thread breakpoints.\n");
		return FALSE;
	}

	for (bp = 0; bp < NUMBER_OF_DEBUG_REGISTERS; bp++)
	{
		if (Context->Dr6 & (DWORD_PTR)(1 << bp))
		{
			pBreakpointInfo = &(CurrentThreadBreakpoints->BreakpointInfo[bp]);

			if (pBreakpointInfo == NULL)
			{
				DebugOutput("ContextClearCurrentBreakpoint: Can't get BreakpointInfo.\n");
				return FALSE;
			}

			if (pBreakpointInfo->Register == bp)
				return ContextClearBreakpoint(Context, bp);
		}
	}

	return FALSE;
}

//**************************************************************************************
BOOL ContextSetThreadBreakpointsEx(PCONTEXT ThreadContext, PTHREADBREAKPOINTS ThreadBreakpoints, BOOL NoSetThreadContext)
//**************************************************************************************
{
	BOOL RetVal;
	if (!ThreadContext)
	{
		DebugOutput("ContextSetThreadBreakpointsEx: Error - no thread context.\n");
		return FALSE;
	}

	for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		RetVal = ContextSetThreadBreakpointEx
		(
			ThreadContext,
			ThreadBreakpoints->BreakpointInfo[Register].Register,
			ThreadBreakpoints->BreakpointInfo[Register].Size,
			ThreadBreakpoints->BreakpointInfo[Register].Address,
			ThreadBreakpoints->BreakpointInfo[Register].Type,
			ThreadBreakpoints->BreakpointInfo[Register].HitCount,
			ThreadBreakpoints->BreakpointInfo[Register].Callback,
			NoSetThreadContext
		);
	}

	return RetVal;
}

//**************************************************************************************
BOOL ContextSetThreadBreakpoints(PCONTEXT ThreadContext, PTHREADBREAKPOINTS ThreadBreakpoints)
//**************************************************************************************
{
	return ContextSetThreadBreakpointsEx(ThreadContext, ThreadBreakpoints, FALSE);
}

//**************************************************************************************
BOOL SetSoftwareBreakpoint(lookup_t *BPs, LPVOID Address)
//**************************************************************************************
{
	return SetSoftwareBreakpointEx(BPs, Address, SoftwareBreakpointCallback, FALSE);
}

//**************************************************************************************
BOOL SetSoftwareBreakpointEx(lookup_t *BPs, LPVOID Address, PVOID Callback, BOOL Persistent)
//**************************************************************************************
{
	DWORD OldProtect;
	lasterror_t lasterror;

	if (!Address)
		return FALSE;

	get_lasterrors(&lasterror);
	lasterror.Eflags = 0;
	hook_disable();

	if (GetAllocationBase(Address) == GetModuleHandle("ntdll"))
	{
		hook_enable();
		set_lasterrors(&lasterror);
		return FALSE;
	}

	if (lookup_get(BPs, (ULONG_PTR)Address, 0))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("SetSoftwareBreakpoint: Address 0x%p already in software breakpoint list", Address);
#endif
		hook_enable();
		set_lasterrors(&lasterror);
		return FALSE;
	}

	BYTE InsByte = *(PBYTE)Address;
	if (InsByte == 0xCC)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("SetSoftwareBreakpoint: Address 0x%p already contains 0xCC byte", Address);
#endif
		hook_enable();
		set_lasterrors(&lasterror);
		return FALSE;
	}

	PSOFTBP SoftBP = lookup_add(BPs, (ULONG_PTR)Address, sizeof(SOFTBP));

	if (!SoftBP)
	{
		hook_enable();
		set_lasterrors(&lasterror);
		DebugOutput("SetSoftwareBreakpoint: Unable to store software breakpoint info for address 0x%p", Address);
		return FALSE;
	}

	SoftBP->InstructionByte = InsByte;
	SoftBP->Length = lde(Address);
	SoftBP->Callback = Callback;
	SoftBP->Persistent = Persistent;
	SoftBP->StepCount = 0;

#ifdef DEBUG_COMMENTS
	DebugOutput("SetSoftwareBreakpoint: Instruction byte at 0x%p: 0x%x", Address, SoftBP->InstructionByte);
#endif

	if (!VirtualProtect(Address, 1, PAGE_EXECUTE_READWRITE, &OldProtect))
	{
		lookup_del(BPs, (ULONG_PTR)Address);
		hook_enable();
		set_lasterrors(&lasterror);
		DebugOutput("SetSoftwareBreakpoint: Unable to change memory protection at 0x%p", Address);
		return FALSE;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("SetSoftwareBreakpoint: Changed memory protection at 0x%p", Address);
#endif

	*(PBYTE)Address = 0xCC;
	FlushInstructionCache(GetCurrentProcess(), Address, 1);

#ifdef DEBUG_COMMENTS
	DebugOutput("SetSoftwareBreakpoint: New instruction byte at 0x%p: 0x%x", Address, *(PBYTE)Address);
#endif
	VirtualProtect(Address, 1, OldProtect, &OldProtect);
	hook_enable();
	set_lasterrors(&lasterror);

	return TRUE;
}

//**************************************************************************************
BOOL ClearSoftwareBreakpoint(lookup_t *BPs, LPVOID Address)
//**************************************************************************************
{
	DWORD OldProtect;

	if (!Address || !IsAddressAccessible(Address))
		return FALSE;

	if (GetAllocationBase(Address) == GetModuleHandle("ntdll"))
		return FALSE;

	PSOFTBP SoftBP = lookup_get(BPs, (ULONG_PTR)Address, 0);

	if (!SoftBP)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("ClearSoftwareBreakpoint: Address 0x%p not in breakpoint list", Address);
#endif
		return FALSE;
	}

	if (*(PBYTE)Address != 0xCC)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("ClearSoftwareBreakpoint: Address 0x%p does not contain 0xCC byte", Address);
#endif
		return FALSE;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("ClearSoftwareBreakpoint: Instruction length at 0x%p: %d", Address, SoftBP->Length);
#endif

	lasterror_t lasterror;
	get_lasterrors(&lasterror);
	lasterror.Eflags = 0;
	hook_disable();

	if (!VirtualProtect(Address, 1, PAGE_EXECUTE_READWRITE, &OldProtect))
	{
		hook_enable();
		set_lasterrors(&lasterror);
		DebugOutput("ClearSoftwareBreakpoint: Unable to change memory protection at 0x%p", Address);
		return FALSE;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("ClearSoftwareBreakpoint: Changed memory protection at 0x%p", Address);
#endif

	*(PBYTE)Address = SoftBP->InstructionByte;
	FlushInstructionCache(GetCurrentProcess(), Address, 1);

	VirtualProtect(Address, 1, OldProtect, &OldProtect);
	hook_enable();
	set_lasterrors(&lasterror);

#ifdef DEBUG_COMMENTS
	DebugOutput("ClearSoftwareBreakpoint: Restored instruction byte at 0x%p: 0x%x", Address, *(PBYTE)Address);
#endif

	lookup_del(BPs, (ULONG_PTR)Address);

	return TRUE;
}

//**************************************************************************************
void ClearSoftwareBreakpointsInRange(LPVOID Base, SIZE_T Size)
//**************************************************************************************
{
	entry_t *Entry = SoftBPs.root;
	entry_t *Next = NULL;
	PBYTE Address = NULL;

	while (Entry != NULL)
	{
		Next = Entry->next;
		Address = (PBYTE)Entry->id;
		if (Address >= (PBYTE)Base && Address < (PBYTE)Base + Size)
			ClearSoftwareBreakpoint(&SoftBPs, Address);
		Entry = Next;
	}
	SoftBPs.root = NULL;

	Entry = SyscallBPs.root;
	while (Entry != NULL)
	{
		Next = Entry->next;
		Address = (PBYTE)Entry->id;
		if (Address >= (PBYTE)Base && Address < (PBYTE)Base + Size)
			ClearSoftwareBreakpoint(&SyscallBPs, Address);
		ClearSoftwareBreakpoint(&SyscallBPs, (LPVOID)Entry->id);
		Entry = Next;
	}
	SyscallBPs.root = NULL;
}

//**************************************************************************************
void ClearSoftwareBreakpoints()
//**************************************************************************************
{
	entry_t *Entry = SoftBPs.root;
	entry_t *Next = NULL;

	while (Entry != NULL)
	{
		Next = Entry->next;
		ClearSoftwareBreakpoint(&SoftBPs, (LPVOID)Entry->id);
		Entry = Next;
	}
	SoftBPs.root = NULL;

	Entry = SyscallBPs.root;
	while (Entry != NULL)
	{
		Next = Entry->next;
		ClearSoftwareBreakpoint(&SyscallBPs, (LPVOID)Entry->id);
		Entry = Next;
	}
	SyscallBPs.root = NULL;
}

//**************************************************************************************
BOOL SetThreadBreakpoint
//**************************************************************************************
(
	DWORD			ThreadId,
	int				Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	BOOL RetVal;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
	PBREAKPOINTINFO pBreakpointInfo = NULL;

	if (Register > 3 || Register < 0)
	{
		DebugOutput("SetThreadBreakpoint: Error - register value %d, can only have value 0-3.\n", Register);
		return FALSE;
	}

	CurrentThreadBreakpoints = GetThreadBreakpoints(ThreadId);

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetThreadBreakpoint: Creating new thread breakpoints for thread %d.\n", ThreadId);
		CurrentThreadBreakpoints = CreateThreadBreakpoints(ThreadId);
	}

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetThreadBreakpoint: Cannot create new thread breakpoints.\n");
		return FALSE;
	}

	__try
	{
		pBreakpointInfo = &CurrentThreadBreakpoints->BreakpointInfo[Register];
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		ErrorOutput("SetThreadBreakpoint: Exception getting pBreakpointInfo");
		return FALSE;
	}

	if (CurrentThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("SetThreadBreakpoint: There is no thread handle in the thread breakpoint - Error.\n");
		return FALSE;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("SetThreadBreakpoint: About to call SetDebugRegister with thread handle 0x%x, register %d, size 0x%x, address 0x%p type %d.\n", CurrentThreadBreakpoints->ThreadHandle, Register, Size, Address, Type);
#endif

	pBreakpointInfo->ThreadHandle	= CurrentThreadBreakpoints->ThreadHandle;
	pBreakpointInfo->Register		= Register;
	pBreakpointInfo->Size			= Size;
	pBreakpointInfo->Address		= Address;
	pBreakpointInfo->Type			= Type;
	pBreakpointInfo->HitCount		= HitCount;
	pBreakpointInfo->Callback		= Callback;

	__try
	{
		RetVal = SetDebugRegister(pBreakpointInfo->ThreadHandle, Register, Size, Address, Type);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		ErrorOutput("SetThreadBreakpoint: Exception calling SetDebugRegister");
		return FALSE;
	}

#ifdef DEBUG_COMMENTS
	if (RetVal)
		DebugOutput("SetThreadBreakpoint: bp set at 0x%p with register %d, hit count %d, thread %d\n", Address, Register, HitCount, ThreadId);
	else
		DebugOutput("SetThreadBreakpoint: Failed to set bp at 0x%p with register %d, hit count %d, thread %d\n", Address, Register, HitCount, ThreadId);
#endif

	return RetVal;
}

//**************************************************************************************
BOOL SetBreakpoint
//**************************************************************************************
(
	int				Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints, ThreadBreakpoints;

	if (MainThreadBreakpointList == NULL)
	{
		DebugOutput("SetBreakpoint: MainThreadBreakpointList NULL.\n");
		return FALSE;
	}

	DWORD CurrentThreadId = GetCurrentThreadId();
	CurrentThreadBreakpoints = GetThreadBreakpoints(CurrentThreadId);

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetBreakpoint: Creating new thread breakpoints for thread %d.\n", CurrentThreadId);
		CurrentThreadBreakpoints = CreateThreadBreakpoints(CurrentThreadId);
	}

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetBreakpoint: Cannot create new thread breakpoints.\n");
		return FALSE;
	}

	ThreadBreakpoints = MainThreadBreakpointList;

	while (ThreadBreakpoints)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("SetBreakpoint: About to call SetThreadBreakpoint for thread %d.\n", ThreadBreakpoints->ThreadId);
#endif

		SetThreadBreakpoint(ThreadBreakpoints->ThreadId, Register, Size, Address, Type, HitCount, Callback);

		ThreadBreakpoints = ThreadBreakpoints->NextThreadBreakpoints;
	}

	return TRUE;
}

//**************************************************************************************
BOOL ContextSetBreakpoint
//**************************************************************************************
(
	PCONTEXT		Context,
	int				Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;
	PBREAKPOINTINFO pBreakpointInfo;

	DWORD CurrentThreadId = GetCurrentThreadId();
	CurrentThreadBreakpoints = GetThreadBreakpoints(CurrentThreadId);

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ContextSetBreakpoint: Error - Failed to acquire current thread breakpoints.\n");
		return FALSE;
	}

	pBreakpointInfo = &(CurrentThreadBreakpoints->BreakpointInfo[Register]);

	if (pBreakpointInfo == NULL)
	{
		DebugOutput("ContextSetBreakpoint: Can't get BreakpointInfo.\n");
		return FALSE;
	}

	ContextSetThreadBreakpoint(Context, Register, Size, Address, Type, HitCount, Callback);

	PTHREADBREAKPOINTS ThreadBreakpoints = MainThreadBreakpointList;

	if (ThreadBreakpoints == NULL)
	{
		DebugOutput("ContextSetBreakpoint: MainThreadBreakpointList NULL.\n");
		return FALSE;
	}

	while (ThreadBreakpoints)
	{
		if (ThreadBreakpoints->ThreadId && ThreadBreakpoints->ThreadId != CurrentThreadId)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("ContextSetBreakpoint: About to call SetThreadBreakpoint for thread %d.\n", ThreadBreakpoints->ThreadId);
#endif
			SetThreadBreakpoint(ThreadBreakpoints->ThreadId, Register, Size, Address, Type, HitCount, Callback);
			ThreadBreakpoints = ThreadBreakpoints->NextThreadBreakpoints;
		}
	}

	return TRUE;
}

//**************************************************************************************
BOOL SetThreadBreakpoints(PTHREADBREAKPOINTS ThreadBreakpoints)
//**************************************************************************************
{
	if (!ThreadBreakpoints->ThreadId)
	{
		ErrorOutput("SetThreadBreakpoints: Error - Thread ID missing from ThreadBreakpoints.\n");
		return FALSE;
	}

	for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++)
	{
		if (!SetThreadBreakpoint
		(
			ThreadBreakpoints->ThreadId,
			ThreadBreakpoints->BreakpointInfo[Register].Register,
			ThreadBreakpoints->BreakpointInfo[Register].Size,
			ThreadBreakpoints->BreakpointInfo[Register].Address,
			ThreadBreakpoints->BreakpointInfo[Register].Type,
			ThreadBreakpoints->BreakpointInfo[Register].HitCount,
			ThreadBreakpoints->BreakpointInfo[Register].Callback
		))
			return FALSE;
	}

	return TRUE;
}

//**************************************************************************************
BOOL ClearThreadBreakpoint(DWORD ThreadId, int Register)
//**************************************************************************************
{
	PBREAKPOINTINFO pBreakpointInfo;
	PTHREADBREAKPOINTS CurrentThreadBreakpoints;

	if (Register > 3 || Register < 0)
	{
		DebugOutput("ClearThreadBreakpoint: Error - register value %d, can only have value 0-3.\n", Register);
		return FALSE;
	}

	CurrentThreadBreakpoints = GetThreadBreakpoints(ThreadId);

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("ClearThreadBreakpoint: No thread breakpoints for thread %d\n", ThreadId);
		return FALSE;
	}

	pBreakpointInfo = &CurrentThreadBreakpoints->BreakpointInfo[Register];

	if (CurrentThreadBreakpoints->ThreadHandle == NULL)
	{
		DebugOutput("ClearThreadBreakpoint: There is no thread handle in the thread breakpoint - Error.\n");
		return FALSE;
	}

	if (!ClearDebugRegister(pBreakpointInfo->ThreadHandle, pBreakpointInfo->Register, pBreakpointInfo->Size, pBreakpointInfo->Address, pBreakpointInfo->Type))
	{
		DebugOutput("ClearThreadBreakpoint: Call to ClearDebugRegister failed for thread %d, register %d\n", ThreadId, Register);
		return FALSE;
	}

	pBreakpointInfo->Size		= 0;
	pBreakpointInfo->Address	= 0;
	pBreakpointInfo->Type		= 0;
	pBreakpointInfo->HitCount	= 0;
	pBreakpointInfo->Callback	= NULL;

#ifdef DEBUG_COMMENTS
	DebugOutput("ClearThreadBreakpoint: Clearing thread %d, register %d\n", ThreadId, Register);
#endif

	return TRUE;
}

//**************************************************************************************
BOOL ClearBreakpoint(int Register)
//**************************************************************************************
{
	if (MainThreadBreakpointList == NULL)
	{
		DebugOutput("ClearBreakpoint: MainThreadBreakpointList NULL.\n");
		return FALSE;
	}

	PTHREADBREAKPOINTS ThreadBreakpoints = MainThreadBreakpointList;

	while (ThreadBreakpoints)
	{
		if (ThreadBreakpoints->BreakpointInfo[Register].Address)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("ClearBreakpoint: About to call ClearThreadBreakpoint for thread %d.\n", ThreadBreakpoints->ThreadId);
#endif
			ClearThreadBreakpoint(ThreadBreakpoints->ThreadId, Register);
		}

		ThreadBreakpoints->BreakpointInfo[Register].Size		= 0;
		ThreadBreakpoints->BreakpointInfo[Register].Address		= NULL;
		ThreadBreakpoints->BreakpointInfo[Register].Type		= 0;
		ThreadBreakpoints->BreakpointInfo[Register].HitCount	= 0;
		ThreadBreakpoints->BreakpointInfo[Register].Callback	= NULL;

		if (ThreadBreakpoints->ThreadHandle)
			ThreadBreakpoints->BreakpointInfo[Register].ThreadHandle = ThreadBreakpoints->ThreadHandle;

		ThreadBreakpoints = ThreadBreakpoints->NextThreadBreakpoints;
	}

	return TRUE;
}

//**************************************************************************************
BOOL SetNextAvailableBreakpoint
//**************************************************************************************
(
	DWORD			ThreadId,
	int*			Register,
	int				Size,
	LPVOID			Address,
	DWORD			Type,
	unsigned int	HitCount,
	PVOID			Callback
)
{
	PTHREADBREAKPOINTS CurrentThreadBreakpoints = GetThreadBreakpoints(ThreadId);

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetNextAvailableBreakpoint: Creating new thread breakpoints for thread %d.\n", ThreadId);
		CurrentThreadBreakpoints = CreateThreadBreakpoints(ThreadId);
	}

	if (CurrentThreadBreakpoints == NULL)
	{
		DebugOutput("SetNextAvailableBreakpoint: Cannot create new thread breakpoints.\n");
		return FALSE;
	}

	if (!GetNextAvailableBreakpoint(ThreadId, Register))
	{
		DebugOutput("SetNextAvailableBreakpoint: GetNextAvailableBreakpoint failed for thread %d (breakpoints possibly full).\n", ThreadId);
		return FALSE;
	}

	return SetThreadBreakpoint(ThreadId, *Register, Size, Address, Type, HitCount, Callback);
}

//**************************************************************************************
BOOL InitialiseDebugger(void)
//**************************************************************************************
{
	if (DebuggerInitialised)
		return TRUE;

	MainThreadBreakpointList = CreateThreadBreakpoints(GetCurrentThreadId());

	if (MainThreadBreakpointList == NULL)
	{
		DebugOutput("InitialiseDebugger: Failed to create thread breakpoints struct.\n");
		return FALSE;
	}

	if (MainThreadBreakpointList->ThreadHandle == NULL)
	{
		DebugOutput("InitialiseDebugger error: main thread handle not set.\n");
		return FALSE;
	}

	// Store address of KiUserExceptionDispatcher
	HMODULE ntdll = GetModuleHandle("ntdll");
	KiUserExceptionDispatcher = GetProcAddress(ntdll, "KiUserExceptionDispatcher");

	if (KiUserExceptionDispatcher == NULL)
	{
		DebugOutput("InitialiseDebugger error: could not resolve ntdll::KiUserExceptionDispatcher.\n");
		return FALSE;
	}
#ifdef DEBUG_COMMENTS
	else DebugOutput("InitialiseDebugger: ntdll::KiUserExceptionDispatcher = 0x%p\n", KiUserExceptionDispatcher);
#endif

	// Initialise global variables
	ChildProcessId = 0;
	SingleStepHandler = NULL;

	g_config.debugger = 1;
	DebuggerInitialised = TRUE;

	return DebuggerInitialised;
}

//**************************************************************************************
DWORD_PTR GetNestedStackPointer(void)
//**************************************************************************************
{
	CONTEXT context;

	RtlCaptureContext(&context);

#ifdef _WIN64
	return (DWORD_PTR)context.Rsp;
#else
	return (DWORD_PTR)context.Esp;
#endif
}

void DebuggerShutdown()
{
	StopTrace = TRUE;
	if (DebuggerLog) {
		if (TraceRunning)
			DebuggerOutput("\nDebuggerShutdown for process %d", GetCurrentProcessId());
		CloseHandle(DebuggerLog);
		DebuggerLog = NULL;
	}
	if (BreakpointsSet)
		ClearAllBreakpoints();
	g_config.debugger = 0;
}

void NtContinueHandler(PCONTEXT ThreadContext)
{
#ifdef _WIN64
	PVOID CIP = (PVOID)ThreadContext->Rip;
#else
	PVOID CIP = (PVOID)ThreadContext->Eip;
#endif

	TrackExecution(CIP);

	if (g_config.debugger)
	{
		DWORD ThreadId = GetCurrentThreadId();
		PTHREADBREAKPOINTS ThreadBreakpoints = GetThreadBreakpoints(ThreadId);

		ContextProtectThreadBreakpoints(ThreadContext, ThreadBreakpoints);

		if (BreakOnNtContinue && ThreadBreakpoints) {
			BreakOnNtContinue = FALSE;
			for (unsigned int Register = 0; Register < NUMBER_OF_DEBUG_REGISTERS; Register++) {
				if (!ThreadBreakpoints->BreakpointInfo[Register].Address) {
					if (SampleVectoredHandler)
					{
						ContextSetThreadBreakpointEx(ThreadContext, Register, 0, (PBYTE)SampleVectoredHandler, BP_EXEC, 0, BreakpointCallback, TRUE);
						StepOverRegister = Register;
					}
#ifndef _WIN64
					else
					{
						PEXCEPTION_REGISTRATION_RECORD SEH = (PEXCEPTION_REGISTRATION_RECORD)__readfsdword(0);
						ContextSetThreadBreakpointEx(ThreadContext, Register, 0, (PBYTE)SEH->Handler, BP_EXEC, 0, BreakpointCallback, TRUE);
						StepOverRegister = Register;
					}
#endif
					break;
				}
			}
		}
	}
}

void DebuggerAllocationHandler(PVOID BaseAddress, SIZE_T RegionSize, ULONG Protect)
{
	if (!BaseAddress || !RegionSize)
	{
		DebugOutput("DebuggerAllocationHandler: Error, BaseAddress or RegionSize zero: 0x%p, 0x%p.\n", BaseAddress, RegionSize);
		return;
	}
#ifdef DEBUG_COMMENTS
	else
		DebugOutput("DebuggerAllocationHandler: BaseAddress 0x%p, RegionSize 0x%p.\n", BaseAddress, RegionSize);
#endif

	if (!(Protect & EXECUTABLE_FLAGS))
		return;

	if (BreakpointsHit)
		return;

	if (SetInitialBreakpoints(BaseAddress))
		DebugOutput("DebuggerAllocationHandler: Breakpoints set on new executable region at: 0x%p size 0x%p.\n", BaseAddress, RegionSize);
	else
		DebugOutput("DebuggerAllocationHandler: Error, failed to set breakpoints on new executable region at: 0x%p size 0x%p.\n", BaseAddress, RegionSize);
}
