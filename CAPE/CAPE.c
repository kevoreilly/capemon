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

#define _CRT_RAND_S
#define MD5LEN			  16
#define SHA256LEN		  32

#define MAX_PRETRAMP_SIZE 320
#define MAX_TRAMP_SIZE 128
#define MAX_UNICODE_PATH 32768

#define BUFSIZE				 1024	// For hashing
#define CAPE_OUTPUT_FILE "CapeOutput.bin"
//#define SUSPENDED_THREAD_MAX	4096

#include <stdlib.h>
#include <stdio.h>
#include <stddef.h>
#include <tchar.h>
#include <windows.h>
#include <Wincrypt.h>
#include <WinNT.h>
#include <Shlwapi.h>
#include <stdint.h>
#include <psapi.h>
#include <string.h>
#include <strsafe.h>
#include <tlhelp32.h>

#include "CAPE.h"
#include "Debugger.h"
#include "Unpacker.h"
#include "YaraHarness.h"
#include "..\alloc.h"
#include "..\pipe.h"
#include "..\config.h"
#include "..\lookup.h"

#ifndef _WIN64
#include "HeavensGate.h"
#endif


#pragma comment(lib, "Shlwapi.lib")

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

typedef struct _hook_data_t {
	unsigned char tramp[MAX_TRAMP_SIZE];
	unsigned char pre_tramp[MAX_PRETRAMP_SIZE];
	//unsigned char our_handler[128];
	unsigned char hook_data[32];

	UNWIND_INFO unwind_info;
} hook_data_t;

typedef struct _hook_t {
	const wchar_t *library;
	const char *funcname;
	void *addr;
	void *hook_addr;
	void *new_func;
	void **old_func;
	void *alt_func;
	int allow_hook_recursion;
	int fully_emulate;
	unsigned char numargs;
	int notail;
	int is_hooked;
	hook_data_t *hookdata;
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

typedef SIZE_T (WINAPI *_RtlCompareMemory)(
	_In_ const VOID* Source1,
	_In_ const VOID* Source2,
	_In_ SIZE_T Length
);

extern _RtlCompareMemory pRtlCompareMemory;
extern BOOLEAN is_image_base_remapped(HMODULE BaseAddress);
extern uint32_t path_from_handle(HANDLE handle, wchar_t *path, uint32_t path_buffer_len);
extern wchar_t *ensure_absolute_unicode_path(wchar_t *out, const wchar_t *in);
extern void hook_enable();
extern void hook_disable();
extern int called_by_hook(void);
extern DWORD parent_process_id();
extern int operate_on_backtrace(ULONG_PTR _esp, ULONG_PTR _ebp, void *extra, int(*func)(void *, ULONG_PTR));
extern unsigned int address_is_in_stack(PVOID Address);
extern int loader_is_allowed(const char *loader_name);
extern int path_is_system(const wchar_t *path_w);
extern BOOL is_in_dll_range(ULONG_PTR addr);
extern BOOL inside_hook(LPVOID Address);
extern hook_info_t *hook_info();
extern BOOL hook_get_orig_stack_bounds(ULONG_PTR *bottom, ULONG_PTR *top);
extern ULONG_PTR base_of_dll_of_interest;
extern wchar_t *our_process_path_w;
extern wchar_t *our_commandline;
extern char *our_process_name;
extern char *our_dll_path;
extern const char g_capemon_version[];
extern HANDLE g_terminate_event_handle;
extern ULONG_PTR g_our_dll_base;
extern DWORD g_our_dll_size;

extern void NirvanaInit();
extern void AmsiDumperInit(HMODULE module);
extern void DoOutputFile(_In_ LPCTSTR lpOutputFile);
extern void DebugOutput(_In_ LPCTSTR lpOutputString, ...);
extern void ErrorOutput(_In_ LPCTSTR lpOutputString, ...);
extern void CapeOutputFile(LPCTSTR lpOutputFile);
extern int IsPeImageRaw(PVOID Buffer);
extern int ScyllaDumpProcess(HANDLE hProcess, DWORD_PTR ModuleBase, DWORD_PTR NewOEP, BOOL FixImports);
extern int ScyllaDumpPE(DWORD_PTR Buffer);
extern SIZE_T GetPESize(PVOID Buffer);
extern PVOID GetReturnAddress(hook_info_t *hookinfo);
extern PVOID CallingModule;
extern void UnpackerInit();
extern BOOL SetInitialBreakpoints(PVOID ImageBase);
extern BOOL BreakpointsSet, TraceRunning;
extern lookup_t g_dotnet_jit;
extern char* StringsFile;
extern HANDLE Strings;

OSVERSIONINFO OSVersion;
BOOL ProcessDumped, ImageBaseRemapped;
PVOID ImageBase;

static __inline ULONG_PTR get_stack_top(void)
{
#ifndef _WIN64
	return __readfsdword(0x04);
#else
	return __readgsqword(0x08);
#endif
}

static __inline ULONG_PTR get_stack_bottom(void)
{
#ifndef _WIN64
	return __readfsdword(0x08);
#else
	return __readgsqword(0x10);
#endif
}

//**************************************************************************************
BOOL InsideMonitor(PVOID* ReturnAddress, PVOID Address)
//**************************************************************************************
{
	if ((ULONG_PTR)Address >= g_our_dll_base && (ULONG_PTR)Address < (g_our_dll_base + g_our_dll_size))
	{
		if (ReturnAddress)
			*ReturnAddress = Address;
		return TRUE;
	}

	return FALSE;
}

//**************************************************************************************
int GetCurrentFrame(PVOID ReturnAddress, ULONG_PTR Address)
//**************************************************************************************
{
	ReturnAddress = (PVOID)Address;
	return 1;
}

//**************************************************************************************
PVOID GetReturnAddress(hook_info_t *hookinfo)
//**************************************************************************************
{
	PVOID ReturnAddress = NULL;

	__try
	{
		operate_on_backtrace(hookinfo->stack_pointer, hookinfo->frame_pointer, &ReturnAddress, GetCurrentFrame);
		return ReturnAddress;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
#ifdef _WIN64
		DebugOutput("GetReturnAddress: Exception trying to get return address with Rip 0x%p.\n", hookinfo->frame_pointer);
#else
		DebugOutput("GetReturnAddress: Exception trying to get return address with base pointer 0x%x.\n", hookinfo->frame_pointer);
#endif
		return NULL;
	}
}

//**************************************************************************************
PVOID GetHookCallerBase()
//**************************************************************************************
{
	PVOID ReturnAddress = NULL, AllocationBase;
	hook_info_t *hookinfo = hook_info();

	if (hookinfo->main_caller_retaddr)
		ReturnAddress = (PVOID)hookinfo->main_caller_retaddr;
	else if (hookinfo->parent_caller_retaddr)
		ReturnAddress = (PVOID)hookinfo->parent_caller_retaddr;
	//else
	//	ReturnAddress = GetReturnAddress(hookinfo);

	if (ReturnAddress)
	{
		DWORD ThreadId = GetCurrentThreadId();

		AllocationBase = GetAllocationBase(ReturnAddress);

		if (AllocationBase)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("GetHookCallerBase: thread %d, return address 0x%p, allocation base 0x%p.\n", ThreadId, ReturnAddress, AllocationBase);
#endif
			return AllocationBase;
			// Base-dependent breakpoints can be activated now
		}
	}
	else
		DebugOutput("GetHookCallerBase: failed to get return address.\n");

	return NULL;
}

//**************************************************************************************
void SanitiseString(char *Dst, const char *Src, size_t Size)
//**************************************************************************************
{
	size_t Length = strlen(Src);
	size_t NewLength = 0;

	for (size_t i = 0; i < Length && NewLength < Size - 1; ++i)
		if (Src[i] == '%')
			NewLength += 2;
		else
			NewLength++;

	if (NewLength >= Size)
		NewLength = Size - 1;

	Dst[NewLength] = '\0';

	for (int i = (int)Length - 1, j = (int)NewLength - 1; i >= 0 && j >= 0; --i)
		if (Src[i] == '%')
		{
			if (j >= 1)
			{
				Dst[j--] = '%';
				Dst[j--] = '%';
			}
		}
		else if ((unsigned char)Src[i] < 0x0a || (unsigned char)Src[i] > 0x7E)
			Dst[j--] = '?';
		else
			Dst[j--] = Src[i];
}

//**************************************************************************************
void PrintHexBytes(__in char* TextBuffer, __in BYTE* HexBuffer, __in unsigned int Count)
//**************************************************************************************
{
	unsigned int i;

	if (HexBuffer == NULL)
		return;

	for (i=0; i<Count; i++)
	{
		sprintf_s((TextBuffer+2*i), Count, "%2.2x", (unsigned int)*(HexBuffer+i));
	}

	return;
}

//*********************************************************************************************************************************
PCHAR TranslatePathFromDeviceToLetter(PCHAR DeviceFilePath)
//*********************************************************************************************************************************
{
	char DriveStrings[BUFSIZE];
	DriveStrings[0] = '\0';

	PCHAR DriveLetterFilePath = (PCHAR)calloc(MAX_PATH, sizeof(BYTE));

	if (!DriveLetterFilePath)
	{
		DebugOutput("TranslatePathFromDeviceToLetter: Unable to allocate buffer for DriveLetterFilePath");
		return NULL;
	}

	if (GetLogicalDriveStrings(BUFSIZE-1, DriveStrings))
	{
		char DeviceName[MAX_PATH];
		char szDrive[3] = " :";
		BOOL FoundDevice = FALSE;
		PCHAR p = DriveStrings;

		do
		{
			*szDrive = *p;

			if (QueryDosDevice(szDrive, DeviceName, MAX_PATH))
			{
				size_t DeviceNameLength = strlen(DeviceName);

				if (DeviceNameLength < MAX_PATH)
				{
					FoundDevice = _strnicmp(DeviceFilePath, DeviceName, DeviceNameLength) == 0;

					if (FoundDevice && *(DeviceFilePath + DeviceNameLength) == ('\\'))
					{
						// Construct DriveLetterFilePath replacing device path with DOS path
						char NewPath[MAX_PATH];
						StringCchPrintf(NewPath, MAX_PATH, TEXT("%s%s"), szDrive, DeviceFilePath+DeviceNameLength);
						StringCchCopyN(DriveLetterFilePath, MAX_PATH, NewPath, strlen(NewPath));
					}
				}
			}

			// Go to the next NULL character.
			while (*p++);
		}
		while (!FoundDevice && *p); // end of string
	}
	else
	{
		ErrorOutput("TranslatePathFromDeviceToLetter: GetLogicalDriveStrings failed");
		return NULL;
	}

	return DriveLetterFilePath;
}

//*********************************************************************************************************************************
PWCHAR TranslatePathFromDeviceToLetterW(PWCHAR DeviceFilePath)
//*********************************************************************************************************************************
{
	wchar_t DriveStrings[BUFSIZE];
	DriveStrings[0] = L'\0';

	PWCHAR DriveLetterFilePath = (PWCHAR)calloc(MAX_PATH, sizeof(BYTE));

	if (!DriveLetterFilePath)
	{
		DebugOutput("TranslatePathFromDeviceToLetter: Unable to allocate buffer for DriveLetterFilePath");
		return NULL;
	}

	if (GetLogicalDriveStringsW(BUFSIZE-1, DriveStrings))
	{
		wchar_t DeviceName[MAX_PATH];
		wchar_t szDrive[3] = L" :";
		BOOL FoundDevice = FALSE;
		PWCHAR p = DriveStrings;

		do
		{
			*szDrive = *p;

			if (QueryDosDeviceW(szDrive, DeviceName, MAX_PATH))
			{
				size_t DeviceNameLength = wcslen(DeviceName);

				if (DeviceNameLength < MAX_PATH)
				{
					FoundDevice = _wcsnicmp(DeviceFilePath, DeviceName, DeviceNameLength) == 0;

					if (FoundDevice && *(DeviceFilePath + DeviceNameLength) == (L'\\'))
					{
						// Construct DriveLetterFilePath replacing device path with DOS path
						wchar_t NewPath[MAX_PATH];
						StringCchPrintfW(NewPath, MAX_PATH, TEXT(L"%s%s"), szDrive, DeviceFilePath+DeviceNameLength);
						StringCchCopyNW(DriveLetterFilePath, MAX_PATH, NewPath, wcslen(NewPath));
					}
				}
			}

			// Go to the next NULL character.
			while (*p++);
		}
		while (!FoundDevice && *p); // end of string
	}
	else
	{
		ErrorOutput("TranslatePathFromDeviceToLetter: GetLogicalDriveStrings failed");
		return NULL;
	}

	return DriveLetterFilePath;
}

//**************************************************************************************
PVOID GetAllocationBase(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address)
		return NULL;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		//ErrorOutput("GetAllocationBase: unable to query memory address 0x%p", Address);
		return 0;
	}

#ifdef DEBUG_COMMENTS
//	ErrorOutput("GetAllocationBase: Address 0x%p allocation base: 0x%p", Address, MemInfo.AllocationBase);
#endif
	return MemInfo.AllocationBase;
}

//**************************************************************************************
PVOID GetBaseAddress(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address)
		return NULL;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		//ErrorOutput("GetBaseAddress: unable to query memory address 0x%p", Address);
		return 0;
	}

#ifdef DEBUG_COMMENTS
//	ErrorOutput("GetBaseAddress: Address 0x%p base address: 0x%p", Address, MemInfo.BaseAddress);
#endif
	return MemInfo.BaseAddress;
}

//**************************************************************************************
SIZE_T GetRegionSize(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address)
		return 0;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		ErrorOutput("GetRegionSize: unable to query memory address 0x%p", Address);
		return 0;
	}

	return MemInfo.RegionSize;

}

//**************************************************************************************
SIZE_T GetAllocationSize(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;
	PVOID OriginalAllocationBase, AddressOfPage;

	if (!Address)
		return 0;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		ErrorOutput("GetAllocationSize: unable to query memory address 0x%p", Address);
		return 0;
	}

	OriginalAllocationBase = MemInfo.AllocationBase;
	AddressOfPage = OriginalAllocationBase;

	while (MemInfo.AllocationBase == OriginalAllocationBase)
	{
		(PUCHAR)AddressOfPage += MemInfo.RegionSize;

		if (!VirtualQuery(AddressOfPage, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
		{
			ErrorOutput("GetAllocationSize: unable to query memory page 0x%p", AddressOfPage);
			return 0;
		}
	}

	return (SIZE_T)((DWORD_PTR)AddressOfPage - (DWORD_PTR)OriginalAllocationBase);
}

//**************************************************************************************
void GetMemoryInfo(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address)
		return;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		ErrorOutput("GetMemoryInfo: unable to query memory address 0x%p", Address);
		return;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("GetMemoryInfo: Address 0x%p BaseAddress 0x%p AllocationBase 0x%p AllocationProtect 0x%x RegionSize 0x%x State 0x%x Protect 0x%x Type 0x%x", Address, MemInfo.BaseAddress, MemInfo.AllocationBase, MemInfo.AllocationProtect, MemInfo.RegionSize, MemInfo.State, MemInfo.Protect, MemInfo.Type);
#endif

	return;
}

BOOL IsRegionReadable(PMEMORY_BASIC_INFORMATION pMemInfo)
{
    if (pMemInfo->State != MEM_COMMIT)
        return FALSE;

    if (pMemInfo->Protect & (PAGE_GUARD | PAGE_NOACCESS))
        return FALSE;

    DWORD ReadableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

    return (pMemInfo->Protect & ReadableMask) != 0;
}

SIZE_T GetAccessibleSize(PVOID Address)
{
    MEMORY_BASIC_INFORMATION MemInfo;
    PUCHAR CurrentAddress = (PUCHAR)Address;
    SIZE_T TotalSize = 0;

    if (!Address || (DWORD_PTR)Address > 0x7fffffffffff)
        return 0;

    while (VirtualQuery(CurrentAddress, &MemInfo, sizeof(MemInfo)))
    {
        if (!IsRegionReadable(&MemInfo))
            break;

        SIZE_T RegionEnd = (SIZE_T)MemInfo.BaseAddress + MemInfo.RegionSize;
        SIZE_T BytesAvailable = RegionEnd - (SIZE_T)CurrentAddress;

        TotalSize += BytesAvailable;
        CurrentAddress = (PUCHAR)RegionEnd;

        if ((DWORD_PTR)CurrentAddress >= 0x7fffffffffff)
            break;
    }

    return TotalSize;
}

//**************************************************************************************
PVOID GetCLRAddress(HMODULE ModuleBase, PCHAR FunctionName)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER DosHeader;
	PIMAGE_NT_HEADERS NtHeader;

	if (!ModuleBase || !FunctionName)
		return NULL;

	if (!IsAddressAccessible(ModuleBase))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetCLRAddress: 0x%p inaccessible\n", ModuleBase);
#endif
		return NULL;
	}

	if (*(WORD*)ModuleBase != IMAGE_DOS_SIGNATURE)
		return NULL;

	DosHeader = (PIMAGE_DOS_HEADER)ModuleBase;
	NtHeader = (PIMAGE_NT_HEADERS)((PBYTE)DosHeader + DosHeader->e_lfanew);

	if (!IsAddressAccessible(NtHeader))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetCLRAddress: NT headers at 0x%p inaccessible\n", NtHeader);
#endif
		return NULL;
	}

	if (*(DWORD*)NtHeader != IMAGE_NT_SIGNATURE)
		return NULL;

	PIMAGE_SECTION_HEADER CodeSectionHeader = (PIMAGE_SECTION_HEADER)((PBYTE)ModuleBase + DosHeader->e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) + NtHeader->FileHeader.SizeOfOptionalHeader);
	PVOID CodeSection = (PBYTE)ModuleBase + CodeSectionHeader->VirtualAddress;
	PDWORD Pointer = (PDWORD)CodeSection;

	while ((PBYTE)Pointer < (PBYTE)CodeSection + CodeSectionHeader->Misc.VirtualSize)
	{
		DWORD Marker = *Pointer;
		if ((Marker & 0xFFFFFFFF) == 0xFFFF0000 || (Marker & 0xFFFFFFFF) == 0xFFFF0008)
		{
			PCHAR Name = (PCHAR)(DWORD_PTR)*(Pointer + 2);
			if (Name && !strcmp(FunctionName, Name))
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("GetCLRAddress: Matched %s: 0x%p", FunctionName, *(Pointer + 1));
#endif
				return (PVOID)(DWORD_PTR)*(Pointer + 1);
			}
		}
		Pointer++;
	}

	return NULL;
}

#ifdef _WIN64
//**************************************************************************************
PVOID GetNonExportedFunctionAddress(HMODULE ModuleBase, PCHAR ExportName, int Offset)
//**************************************************************************************
{
	if (!ModuleBase || !ExportName)
		return NULL;

	DWORD ExportRVA = (DWORD)((ULONG_PTR)GetProcAddress(ModuleBase, ExportName) - (ULONG_PTR)ModuleBase);
	if (!ExportRVA)
		return NULL;

	PIMAGE_NT_HEADERS pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)ModuleBase + (ULONG)((PIMAGE_DOS_HEADER)ModuleBase)->e_lfanew);
	PIMAGE_RUNTIME_FUNCTION_ENTRY Table = (PIMAGE_RUNTIME_FUNCTION_ENTRY)((PUCHAR)ModuleBase + pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress);

	for (unsigned int i = 0; Table[i].BeginAddress; i++)
		if (Table[i].BeginAddress == ExportRVA)
			return (PVOID)((PBYTE)ModuleBase + Table[Offset + i].BeginAddress);

	return NULL;
}
#endif

//**************************************************************************************
PVOID GetFunctionByName(HMODULE ModuleBase, PCHAR FunctionName)
//**************************************************************************************
{
#ifdef _WIN64
	typedef struct
	{
		PCHAR FunctionName;
		PCHAR ExportName;
		int Offset;
	} RuntimeTableMapping;

	RuntimeTableMapping RuntimeTable[] =
	{
		// Function name, Exported neighbour, offset in RUNTIME_FUNCTION table
		{"LdrpCallInitRoutine", "RtlActivateActivationContextUnsafeFast", 1},
	};

	if ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || (OSVersion.dwMajorVersion > 6 && OSVersion.dwBuildNumber < 26000))
	{
		for (int i = 0; i < sizeof(RuntimeTable) / sizeof(RuntimeTableMapping); i++)
			if (strcmp(RuntimeTable[i].FunctionName, FunctionName) == 0)
				return GetNonExportedFunctionAddress(ModuleBase, RuntimeTable[i].ExportName, RuntimeTable[i].Offset);
	}
#endif
	char *YaraFunctions[] =
	{
		"LdrpCallInitRoutine",
		"WMI_ExecQuery",
		"WMI_ExecMethod",
		"WMI_ExecQueryAsync",
		"WMI_ExecMethodAsync",
		"WMI_GetObject",
		"WMI_GetObjectAsync",
		"vDbgPrintExWithPrefixInternal",
		NULL
	};

	BOOL InYaraFunctions = FALSE;
	for (SIZE_T i = 0; YaraFunctions[i]; i++)
	{
		if (!strcmp(YaraFunctions[i], FunctionName))
		{
			InYaraFunctions = TRUE;
			break;
		}
	}

	if (!InYaraFunctions)
		return NULL;

	SIZE_T FoundCount = 0, FuncCount = sizeof(YaraFunctions) / sizeof(YaraFunctions[0]);
	NameByAddress* results = GetAddressesByYara(ModuleBase, YaraFunctions, FuncCount, &FoundCount);

	if (!results || FoundCount == 0)
	{
		if (results)
			free(results);
		return NULL;
	}

	PVOID Address = NULL;
	for (SIZE_T j = 0; j < FoundCount; j++)
		if (results[j].FunctionName && results[j].Address && !strcmp(results[j].FunctionName, FunctionName))
		{
			Address = results[j].Address;
			break;
		}

	free(results);

	return Address;
}

//**************************************************************************************
PVOID GetFunctionAddress(HMODULE ModuleBase, PCHAR FunctionName)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER DosHeader;
	PIMAGE_NT_HEADERS NtHeader;
	PIMAGE_EXPORT_DIRECTORY ExportDirectory;
	unsigned int ExportDirectorySize = 0;
	DWORD ExportDirectoryRVA = 0;
	PVOID FunctionAddress = NULL;

	if (!ModuleBase || !FunctionName)
		return NULL;

	if (!IsAddressAccessible(ModuleBase))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetFunctionAddress: 0x%p inaccessible\n", ModuleBase);
#endif
		return NULL;
	}

	if (*(WORD*)ModuleBase != IMAGE_DOS_SIGNATURE)
		return NULL;

	DosHeader = (PIMAGE_DOS_HEADER)ModuleBase;
	NtHeader = (PIMAGE_NT_HEADERS)((PBYTE)DosHeader + DosHeader->e_lfanew);

	if (!IsAddressAccessible(NtHeader))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetFunctionAddress: NT headers at 0x%p inaccessible\n", NtHeader);
#endif
		return NULL;
	}

	if (*(DWORD*)NtHeader != IMAGE_NT_SIGNATURE)
		return NULL;

	if (!NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress)
		return NULL;

	ExportDirectoryRVA = (DWORD_PTR)NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
	ExportDirectorySize = NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
	ExportDirectory = (PIMAGE_EXPORT_DIRECTORY)((PBYTE)ModuleBase + ExportDirectoryRVA);

	if (!ExportDirectory->AddressOfNames)
		return NULL;

	if (ExportDirectory->AddressOfNames > NtHeader->OptionalHeader.SizeOfImage)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetFunctionAddress: AddressOfNames 0x%x SizeOfImage 0x%x", ExportDirectory->AddressOfNames, NtHeader->OptionalHeader.SizeOfImage);
#endif
		return NULL;
	}

	unsigned int *NameRVA = (unsigned int*)((PBYTE)ModuleBase + ExportDirectory->AddressOfNames);

	__try
	{
		for (unsigned int i = 0; i < ExportDirectory->NumberOfNames; i++)
		{
			if (NameRVA[i])
			{
				if (!strcmp((PCHAR)((PBYTE)ModuleBase + NameRVA[i]), FunctionName))
				{
					DWORD RVA = ((DWORD*)((PBYTE)ModuleBase + ExportDirectory->AddressOfFunctions))[((unsigned short*)((PBYTE)ModuleBase + ExportDirectory->AddressOfNameOrdinals))[i]];
					// Forwarded export RVAs point to export directory
					if ((RVA >= ExportDirectoryRVA) && (RVA < ExportDirectoryRVA + ExportDirectorySize))
					{
#ifdef DEBUG_COMMENTS
						DebugOutput("GetFunctionAddress: %s is forwarded!\n", FunctionName);
#endif
						return NULL;
					}
					FunctionAddress = (PVOID)((PBYTE)ModuleBase + RVA);
				}
			}
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("GetFunctionAddress: Exception occurred around 0x%p\n", NameRVA);
		return NULL;
	}


	if (!FunctionAddress && ModuleBase == GetModuleHandle("clr"))
		return GetCLRAddress(ModuleBase, FunctionName);

	if (!FunctionAddress && ModuleBase == GetModuleHandle("clrjit"))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetFunctionAddress: Looking up %s\n", FunctionName);
#endif
		_getJit pgetJit;
		*(FARPROC *)&pgetJit = GetFunctionAddress(ModuleBase, "getJit");
		if (!pgetJit) {
			DebugOutput("GetFunctionAddress: failed to resolve getJit\n");
			return NULL;
		}
		PVOID** CILJitBuff = (PVOID**)pgetJit();
		if (CILJitBuff)
			FunctionAddress = (unsigned char *)**CILJitBuff;
	}

	if (!FunctionAddress)
		FunctionAddress = GetFunctionByName(ModuleBase, FunctionName);

	return FunctionAddress;
}

//**************************************************************************************
BOOL IsAddressAccessible(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address || Address > (PVOID)0x7fffffffffff)
		return FALSE;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("IsAddressAccessible: unable to query memory address 0x%p", Address);
#endif
		return FALSE;
	}

	if (!(MemInfo.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
		return FALSE;

	if (MemInfo.Protect & (PAGE_GUARD | PAGE_NOACCESS))
		return FALSE;

	if (!MemInfo.Protect)
		return FALSE;

	return TRUE;
}

//**************************************************************************************
BOOL IsAddressExecutable(PVOID Address)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address || Address > (PVOID)0x7fffffffffff)
		return FALSE;

	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("IsAddressAccessible: unable to query memory address 0x%p", Address);
#endif
		return FALSE;
	}

	if (!(MemInfo.Protect & EXECUTABLE_FLAGS))
		return FALSE;

	if (!MemInfo.Protect)
		return FALSE;

	return TRUE;
}

//**************************************************************************************
static void AcquireShadowLock(volatile LONG *Lock)
//**************************************************************************************
{
	while (InterlockedCompareExchange(Lock, 1, 0) != 0)
		YieldProcessor();
}

//**************************************************************************************
static void ReleaseShadowLock(volatile LONG *Lock)
//**************************************************************************************
{
	InterlockedExchange(Lock, 0);
}

//**************************************************************************************
static PIMAGE_NT_HEADERS GetPagedPENtHeader(PVOID Buffer)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)Buffer;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	if (!Buffer || !IsAddressAccessible(Buffer))
		return NULL;

	__try
	{
		if (pDosHeader->e_lfanew > 0 && (ULONG)pDosHeader->e_lfanew <= PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
		{
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);
			if (TestPERequirements(pNtHeader))
				return pNtHeader;
		}
		else if (!pDosHeader->e_lfanew)
		{
			WORD *MachineProbe = (WORD *)pDosHeader;
			while ((PUCHAR)MachineProbe < (PUCHAR)pDosHeader + (PE_HEADER_LIMIT - offsetof(IMAGE_DOS_HEADER, e_lfanew)))
			{
				if ((*MachineProbe == IMAGE_FILE_MACHINE_I386 || *MachineProbe == IMAGE_FILE_MACHINE_AMD64) &&
					(PUCHAR)MachineProbe >= (PUCHAR)pDosHeader + sizeof(DWORD))
				{
					PIMAGE_NT_HEADERS Candidate = (PIMAGE_NT_HEADERS)((PUCHAR)MachineProbe - sizeof(DWORD));
					if (TestPERequirements(Candidate))
						return Candidate;
				}
				MachineProbe++;
			}
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return NULL;
	}

	return NULL;
}

//**************************************************************************************
BOOL IsPagedPERegion(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	return TrackedRegion ? TrackedRegion->PagedPE : FALSE;
}

//**************************************************************************************
void FreeTrackedRegionShadow(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	PBYTE ShadowToFree, BitmapToFree;

	if (!TrackedRegion)
		return;

	AcquireShadowLock(&TrackedRegion->ShadowLock);
	ShadowToFree = TrackedRegion->ShadowImage;
	BitmapToFree = TrackedRegion->ShadowPageBitmap;
	TrackedRegion->ShadowImage = NULL;
	TrackedRegion->ShadowPageBitmap = NULL;
	TrackedRegion->ShadowImageSize = 0;
	TrackedRegion->ShadowPagesCount = 0;
	TrackedRegion->FirstExecAddr = NULL;
	TrackedRegion->PagedPE = FALSE;
	TrackedRegion->HeaderlessPagedPE = FALSE;
	TrackedRegion->PagedPEDumped = FALSE;
	ReleaseShadowLock(&TrackedRegion->ShadowLock);

	if (ShadowToFree)
		free(ShadowToFree);
	if (BitmapToFree)
		free(BitmapToFree);
}

//**************************************************************************************
static BOOL DetectPagedPEImage(PVOID AllocationBase, ULONG OldProtect, PSIZE_T OutAlignedImageSize, PBOOL OutHeaderless)
//**************************************************************************************
{
	MEMORY_BASIC_INFORMATION BaseMemInfo, MemInfo;
	PIMAGE_NT_HEADERS pNtHeader;
	SIZE_T PageSize, AlignedImageSize, CommittedSpan = 0, TotalSpan = 0;
	ULONG_PTR ImageStart, ImageEnd, Current, ExecEnd = 0;
	BOOL HasInaccessible = ((OldProtect & (PAGE_NOACCESS | PAGE_GUARD)) != 0);
	BOOL HasExecAtPage1 = FALSE;
	BOOL HasDataAfterCode = FALSE;
	BOOL HasNonZeroDataAfterCode = FALSE;

	if (!AllocationBase || !OutAlignedImageSize || !OutHeaderless)
		return FALSE;

	if (AllocationBase == ImageBase || AllocationBase == GetModuleHandle(NULL) || AllocationBase == (PVOID)base_of_dll_of_interest)
		return FALSE;

	if (is_in_dll_range((ULONG_PTR)AllocationBase) || lookup_get(&g_dotnet_jit, (ULONG_PTR)AllocationBase, 0))
		return FALSE;

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);
	PageSize = SystemInfo.dwPageSize ? (SIZE_T)SystemInfo.dwPageSize : 0x1000;

	if (!VirtualQuery(AllocationBase, &BaseMemInfo, sizeof(BaseMemInfo)) || BaseMemInfo.AllocationBase != AllocationBase || !BaseMemInfo.RegionSize)
		return FALSE;

	ImageStart = (ULONG_PTR)AllocationBase;
	pNtHeader = GetPagedPENtHeader(AllocationBase);

	if (pNtHeader && pNtHeader->OptionalHeader.SizeOfImage >= PE_MIN_SIZE && pNtHeader->OptionalHeader.SizeOfImage <= SHADOW_IMAGE_MAX_SIZE)
	{
		AlignedImageSize = ((SIZE_T)pNtHeader->OptionalHeader.SizeOfImage + PageSize - 1) & ~(PageSize - 1);
		ImageEnd = ImageStart + AlignedImageSize;
		Current = ImageStart;

		while (Current < ImageEnd && VirtualQuery((LPCVOID)Current, &MemInfo, sizeof(MemInfo)) &&
			MemInfo.AllocationBase == AllocationBase && MemInfo.State != MEM_FREE && MemInfo.RegionSize)
		{
			ULONG_PTR RegionEnd = (ULONG_PTR)MemInfo.BaseAddress + MemInfo.RegionSize;
			if (RegionEnd <= Current)
				break;
			if (MemInfo.State == MEM_COMMIT)
			{
				CommittedSpan += (RegionEnd < ImageEnd ? RegionEnd : ImageEnd) - Current;
				if ((MemInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 || !(MemInfo.Protect & 0xFF))
					HasInaccessible = TRUE;
			}
			Current = RegionEnd;
		}

		if (CommittedSpan >= 2 * PageSize && HasInaccessible)
		{
			*OutAlignedImageSize = AlignedImageSize;
			*OutHeaderless = FALSE;
			return TRUE;
		}
		return FALSE;
	}

	if (BaseMemInfo.Type != MEM_PRIVATE)
		return FALSE;

	if (BaseMemInfo.State == MEM_COMMIT)
	{
		if ((BaseMemInfo.Protect & EXECUTABLE_FLAGS) || !IsAddressAccessible(AllocationBase) || ScanForNonZero(AllocationBase, PageSize))
			return FALSE;
	}
	else if (!(BaseMemInfo.State == MEM_RESERVE && BaseMemInfo.RegionSize == PageSize))
		return FALSE;

	Current = ImageStart;
	while (Current - ImageStart <= SHADOW_IMAGE_MAX_SIZE && VirtualQuery((LPCVOID)Current, &MemInfo, sizeof(MemInfo)) &&
		MemInfo.AllocationBase == AllocationBase && MemInfo.State != MEM_FREE && MemInfo.RegionSize)
	{
		ULONG_PTR RegionEnd = (ULONG_PTR)MemInfo.BaseAddress + MemInfo.RegionSize;
		if (RegionEnd <= Current || RegionEnd - ImageStart > SHADOW_IMAGE_MAX_SIZE)
		{
			TotalSpan = SHADOW_IMAGE_MAX_SIZE + PageSize;
			break;
		}

		TotalSpan = RegionEnd - ImageStart;
		if (MemInfo.State == MEM_COMMIT)
		{
			CommittedSpan += RegionEnd - Current;
			if (RegionEnd > ImageStart + PageSize && ((MemInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0 || !(MemInfo.Protect & 0xFF)))
				HasInaccessible = TRUE;
			if (Current >= ImageStart + PageSize && (MemInfo.Protect & EXECUTABLE_FLAGS) && !(MemInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
			{
				if (Current == ImageStart + PageSize && ScanForNonZero((PVOID)Current, RegionEnd - Current))
				{
					HasExecAtPage1 = TRUE;
					ExecEnd = RegionEnd;
				}
				else if (HasExecAtPage1 && Current == ExecEnd)
				{
					ExecEnd = RegionEnd;
				}
			}
			if (RegionEnd > ImageStart + 2 * PageSize && !(MemInfo.Protect & (EXECUTABLE_FLAGS | PAGE_NOACCESS | PAGE_GUARD)) &&
				(MemInfo.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY)))
			{
				HasDataAfterCode = TRUE;
				if (HasExecAtPage1 && Current >= ExecEnd && !HasNonZeroDataAfterCode &&
					ScanForNonZero((PVOID)Current, RegionEnd - Current))
					HasNonZeroDataAfterCode = TRUE;
			}
		}
		Current = RegionEnd;
	}

	// Match either paged (PAGE_NOACCESS/PAGE_GUARD) headerless PEs or non-VEH headerless
	// manual-mapped PEs: zeroed/reserved page 0, non-zero executable code starting at page 1
	// (RVA 0x1000), followed by non-zero read-only/read-write data sections.
	if (TotalSpan >= 4 * PageSize && TotalSpan <= SHADOW_IMAGE_MAX_SIZE && CommittedSpan >= 4 * PageSize &&
		((HasInaccessible && HasDataAfterCode) || (HasExecAtPage1 && HasNonZeroDataAfterCode)))
	{
		*OutAlignedImageSize = (TotalSpan + PageSize - 1) & ~(PageSize - 1);
		*OutHeaderless = TRUE;
		return TRUE;
	}

	return FALSE;
}

//**************************************************************************************
BOOL HarvestPagedPEPages(PTRACKEDREGION TrackedRegion, PVOID Address, SIZE_T Size, ULONG Protect, ULONG OldProtect)
//**************************************************************************************
{
	SIZE_T PageSize, AlignedSize = 0, NumPages, p;
	ULONG_PTR ImageStart, ImageEnd, RangeStart, RangeEnd, PageAddr;
	BYTE PageCopy[0x1000];

	if (!TrackedRegion || !TrackedRegion->AllocationBase || !Address || !(Protect & EXECUTABLE_FLAGS))
		return FALSE;

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);
	PageSize = SystemInfo.dwPageSize ? (SIZE_T)SystemInfo.dwPageSize : 0x1000;
	if (PageSize != sizeof(PageCopy))
		return FALSE;

	if (!TrackedRegion->PagedPE)
	{
		BOOL IsHeaderless = FALSE;
		PBYTE ShadowBuf, BitmapBuf;

		if (!DetectPagedPEImage(TrackedRegion->AllocationBase, OldProtect, &AlignedSize, &IsHeaderless))
			return FALSE;

		NumPages = AlignedSize / PageSize;
		ShadowBuf = (PBYTE)calloc(AlignedSize, 1);
		BitmapBuf = (PBYTE)calloc(NumPages, 1);
		if (!ShadowBuf || !BitmapBuf)
		{
			if (ShadowBuf) free(ShadowBuf);
			if (BitmapBuf) free(BitmapBuf);
			return FALSE;
		}

		if (!IsHeaderless && IsAddressAccessible(TrackedRegion->AllocationBase))
		{
			__try
			{
				SIZE_T HeaderSize = PageSize;
				PIMAGE_NT_HEADERS pNt = GetPagedPENtHeader(TrackedRegion->AllocationBase);
				if (pNt && pNt->OptionalHeader.SizeOfHeaders > PageSize)
					HeaderSize = ((SIZE_T)pNt->OptionalHeader.SizeOfHeaders + PageSize - 1) & ~(PageSize - 1);
				if (HeaderSize > 0x4000)
					HeaderSize = 0x4000;
				if (HeaderSize > AlignedSize)
					HeaderSize = AlignedSize;

				for (p = 0; p * PageSize < HeaderSize; p++)
				{
					PVOID HdrPage = (PUCHAR)TrackedRegion->AllocationBase + (p * PageSize);
					if (!IsAddressAccessible(HdrPage))
						break;
					memcpy(ShadowBuf + (p * PageSize), HdrPage, PageSize);
					BitmapBuf[p] |= SHADOW_PAGE_HEADER;
				}
			}
			__except(EXCEPTION_EXECUTE_HANDLER)
			{
			}
		}

		AcquireShadowLock(&TrackedRegion->ShadowLock);
		if (!TrackedRegion->PagedPE)
		{
			TrackedRegion->ShadowImage = ShadowBuf;
			TrackedRegion->ShadowPageBitmap = BitmapBuf;
			TrackedRegion->ShadowImageSize = AlignedSize;
			TrackedRegion->ShadowPagesCount = 0;
			TrackedRegion->HeaderlessPagedPE = IsHeaderless;
			TrackedRegion->PagedPE = TRUE;
			TrackedRegion->PagedPEDumped = FALSE;
			TrackedRegion->Committed = TRUE;
			TrackedRegion->CanDump = TRUE;
			ShadowBuf = NULL;
			BitmapBuf = NULL;
		}
		ReleaseShadowLock(&TrackedRegion->ShadowLock);

		if (ShadowBuf) free(ShadowBuf);
		if (BitmapBuf) free(BitmapBuf);
	}

	if (!TrackedRegion->ShadowImageSize || !TrackedRegion->ShadowImage || !TrackedRegion->ShadowPageBitmap)
		return FALSE;

	ImageStart = (ULONG_PTR)TrackedRegion->AllocationBase;
	ImageEnd = ImageStart + TrackedRegion->ShadowImageSize;
	RangeStart = (ULONG_PTR)Address & ~(PageSize - 1);
	RangeEnd = Size ? (((ULONG_PTR)Address + Size + PageSize - 1) & ~(PageSize - 1)) : (RangeStart + PageSize);
	if (RangeStart < ImageStart) RangeStart = ImageStart;
	if (RangeEnd > ImageEnd) RangeEnd = ImageEnd;

	for (PageAddr = RangeStart; PageAddr < RangeEnd; PageAddr += PageSize)
	{
		SIZE_T PageIdx = (PageAddr - ImageStart) / PageSize;
		BOOL ReadOk = FALSE;

		if (!IsAddressAccessible((PVOID)PageAddr))
			continue;

		__try
		{
			memcpy(PageCopy, (PVOID)PageAddr, PageSize);
			ReadOk = TRUE;
		}
		__except(EXCEPTION_EXECUTE_HANDLER)
		{
		}

		if (!ReadOk)
			continue;

		AcquireShadowLock(&TrackedRegion->ShadowLock);
		if (TrackedRegion->PagedPE && TrackedRegion->ShadowImage && TrackedRegion->ShadowPageBitmap &&
			PageIdx < TrackedRegion->ShadowImageSize / PageSize)
		{
			memcpy(TrackedRegion->ShadowImage + (PageIdx * PageSize), PageCopy, PageSize);
			if (!(TrackedRegion->ShadowPageBitmap[PageIdx] & SHADOW_PAGE_EXEC))
			{
				TrackedRegion->ShadowPageBitmap[PageIdx] |= SHADOW_PAGE_EXEC;
				TrackedRegion->ShadowPagesCount++;
			}
			TrackedRegion->PagedPEDumped = FALSE;
		}
		ReleaseShadowLock(&TrackedRegion->ShadowLock);
	}

	return TRUE;
}

//**************************************************************************************
static void SynthesizeHeaderlessPagedPE(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	SIZE_T PageSize, NumPages, p;
	PIMAGE_DOS_HEADER pDos;
	PIMAGE_NT_HEADERS pNt;
	PIMAGE_SECTION_HEADER pSecs;
	WORD SecCount = 0;
	DWORD EntryPointRva = 0;

	if (!TrackedRegion || !TrackedRegion->PagedPE || !TrackedRegion->AllocationBase ||
		!TrackedRegion->ShadowImage || !TrackedRegion->ShadowPageBitmap)
		return;

	PageSize = SystemInfo.dwPageSize ? (SIZE_T)SystemInfo.dwPageSize : 0x1000;
	NumPages = TrackedRegion->ShadowImageSize / PageSize;
	if (NumPages < 2)
		return;

	AcquireShadowLock(&TrackedRegion->ShadowLock);
	memset(TrackedRegion->ShadowImage, 0, PageSize);
	pDos = (PIMAGE_DOS_HEADER)TrackedRegion->ShadowImage;
	pDos->e_magic = IMAGE_DOS_SIGNATURE;
	pDos->e_lfanew = 0x40;
	pNt = (PIMAGE_NT_HEADERS)(TrackedRegion->ShadowImage + pDos->e_lfanew);
	pNt->Signature = IMAGE_NT_SIGNATURE;
#ifdef _WIN64
	pNt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
	pNt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
	pNt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
#else
	pNt->FileHeader.Machine = IMAGE_FILE_MACHINE_I386;
	pNt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_32BIT_MACHINE;
	pNt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
#endif
	pNt->FileHeader.SizeOfOptionalHeader = sizeof(pNt->OptionalHeader);
	pSecs = IMAGE_FIRST_SECTION(pNt);

	for (p = 1; p < NumPages; p++)
	{
		MEMORY_BASIC_INFORMATION MemInfo;
		DWORD Chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;

		if (!(TrackedRegion->ShadowPageBitmap[p] & SHADOW_PAGE_EXEC))
		{
			if (VirtualQuery((PUCHAR)TrackedRegion->AllocationBase + (p * PageSize), &MemInfo, sizeof(MemInfo)) &&
				MemInfo.State == MEM_COMMIT)
			{
				if (MemInfo.Protect & EXECUTABLE_FLAGS)
					Chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
				else if (!(MemInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
				{
					if (MemInfo.Protect & PAGE_READONLY)
						Chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
					else if (MemInfo.Protect & (PAGE_READWRITE | PAGE_WRITECOPY))
						Chars = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
				}
				else if (SecCount > 0)
					Chars = pSecs[SecCount - 1].Characteristics;
			}
			else if (SecCount > 0)
			{
				Chars = pSecs[SecCount - 1].Characteristics;
			}
		}

		if (SecCount > 0 && (pSecs[SecCount - 1].Characteristics == Chars || SecCount >= 16))
		{
			pSecs[SecCount - 1].Misc.VirtualSize += (DWORD)PageSize;
			pSecs[SecCount - 1].SizeOfRawData = pSecs[SecCount - 1].Misc.VirtualSize;
			pSecs[SecCount - 1].Characteristics |= Chars;
		}
		else
		{
			PIMAGE_SECTION_HEADER Sec = &pSecs[SecCount++];
			const char *Name = (Chars & IMAGE_SCN_MEM_EXECUTE) ? ".text" : ((Chars & IMAGE_SCN_MEM_WRITE) ? ".data" : ".rdata");
			memcpy(Sec->Name, Name, strlen(Name));
			Sec->VirtualAddress = (DWORD)(p * PageSize);
			Sec->Misc.VirtualSize = (DWORD)PageSize;
			Sec->PointerToRawData = Sec->VirtualAddress;
			Sec->SizeOfRawData = (DWORD)PageSize;
			Sec->Characteristics = Chars;
		}

		if (!EntryPointRva && (TrackedRegion->ShadowPageBitmap[p] & SHADOW_PAGE_EXEC))
			EntryPointRva = (DWORD)(p * PageSize);
	}

	{
		PVOID ExecAddr = TrackedRegion->FirstExecAddr ? TrackedRegion->FirstExecAddr : TrackedRegion->Caller;
		if (ExecAddr &&
			(ULONG_PTR)ExecAddr >= (ULONG_PTR)TrackedRegion->AllocationBase + PageSize &&
			(ULONG_PTR)ExecAddr < (ULONG_PTR)TrackedRegion->AllocationBase + TrackedRegion->ShadowImageSize)
		{
			EntryPointRva = (DWORD)((ULONG_PTR)ExecAddr - (ULONG_PTR)TrackedRegion->AllocationBase);
		}
	}

	pNt->FileHeader.NumberOfSections = SecCount;
	pNt->OptionalHeader.AddressOfEntryPoint = EntryPointRva;
	pNt->OptionalHeader.ImageBase = (ULONG_PTR)TrackedRegion->AllocationBase;
	pNt->OptionalHeader.SectionAlignment = (DWORD)PageSize;
	pNt->OptionalHeader.FileAlignment = 0x200;
	pNt->OptionalHeader.MajorOperatingSystemVersion = 6;
	pNt->OptionalHeader.MajorSubsystemVersion = 6;
	pNt->OptionalHeader.SizeOfImage = (DWORD)TrackedRegion->ShadowImageSize;
	pNt->OptionalHeader.SizeOfHeaders = (DWORD)PageSize;
	pNt->OptionalHeader.Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI;
	pNt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;

	TrackedRegion->ShadowPageBitmap[0] |= SHADOW_PAGE_HEADER;
	ReleaseShadowLock(&TrackedRegion->ShadowLock);
}

//**************************************************************************************
BOOL ApplyShadowPagesToRange(PVOID Address, SIZE_T Size, PBYTE Buffer)
//**************************************************************************************
{
	PTRACKEDREGION Region;
	SIZE_T PageSize;
	ULONG_PTR ReqStart, ReqEnd;
	BOOL Applied = FALSE;

	if (!Address || !Buffer || !Size)
		return FALSE;

	PageSize = SystemInfo.dwPageSize ? (SIZE_T)SystemInfo.dwPageSize : 0x1000;
	ReqStart = (ULONG_PTR)Address;
	ReqEnd = ReqStart + Size;
	if (ReqEnd < ReqStart)
		return FALSE;

	for (Region = TrackedRegionList; Region; Region = Region->NextTrackedRegion)
	{
		ULONG_PTR RegStart, RegEnd, OverlapStart, OverlapEnd;
		SIZE_T FirstPage, LastPage, p;

		if (!Region->PagedPE || !Region->AllocationBase || !Region->ShadowImage || !Region->ShadowPageBitmap)
			continue;

		RegStart = (ULONG_PTR)Region->AllocationBase;
		RegEnd = RegStart + Region->ShadowImageSize;
		if (ReqEnd <= RegStart || ReqStart >= RegEnd)
			continue;

		AcquireShadowLock(&Region->ShadowLock);
		if (Region->PagedPE && Region->ShadowImage && Region->ShadowPageBitmap)
		{
			OverlapStart = (ReqStart > RegStart) ? ReqStart : RegStart;
			OverlapEnd = (ReqEnd < RegEnd) ? ReqEnd : RegEnd;
			FirstPage = (OverlapStart - RegStart) / PageSize;
			LastPage = (OverlapEnd - RegStart + PageSize - 1) / PageSize;

			for (p = FirstPage; p < LastPage; p++)
			{
				if (Region->ShadowPageBitmap[p])
				{
					ULONG_PTR PageStart = RegStart + (p * PageSize);
					ULONG_PTR PageEnd = PageStart + PageSize;
					ULONG_PTR CopyStart = (PageStart > OverlapStart) ? PageStart : OverlapStart;
					ULONG_PTR CopyEnd = (PageEnd < OverlapEnd) ? PageEnd : OverlapEnd;

					if (CopyEnd > CopyStart)
					{
						memcpy(Buffer + (CopyStart - ReqStart), Region->ShadowImage + (CopyStart - RegStart), CopyEnd - CopyStart);
						Applied = TRUE;
					}
				}
			}
		}
		ReleaseShadowLock(&Region->ShadowLock);
	}

	return Applied;
}

//**************************************************************************************
BOOL DumpPagedPERegion(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	SIZE_T PageSize, NumPages, p;
	PVOID NewEP = NULL;
	BOOL Dumped = FALSE;
	unsigned int PagesAtStart, FaultCount = 0;

	if (!TrackedRegion || !TrackedRegion->PagedPE || TrackedRegion->PagedPEDumped ||
		!TrackedRegion->ShadowPagesCount || !TrackedRegion->AllocationBase)
		return FALSE;

	PageSize = SystemInfo.dwPageSize ? (SIZE_T)SystemInfo.dwPageSize : 0x1000;
	NumPages = TrackedRegion->ShadowImageSize / PageSize;
	TrackedRegion->PagedPEDumped = TRUE;

	for (p = 1; p < NumPages; p++)
	{
		PVOID PageAddr = (PUCHAR)TrackedRegion->AllocationBase + (p * PageSize);
		MEMORY_BASIC_INFORMATION MemInfo;
		BYTE PageCopy[0x1000];
		BOOL Copied = FALSE;

		if (TrackedRegion->ShadowPageBitmap[p] & SHADOW_PAGE_EXEC)
		{
			if (IsAddressExecutable(PageAddr) && IsAddressAccessible(PageAddr))
			{
				__try
				{
					memcpy(PageCopy, PageAddr, PageSize);
					Copied = TRUE;
				}
				__except(EXCEPTION_EXECUTE_HANDLER)
				{
				}
				if (Copied)
				{
					AcquireShadowLock(&TrackedRegion->ShadowLock);
					if (TrackedRegion->ShadowImage)
						memcpy(TrackedRegion->ShadowImage + (p * PageSize), PageCopy, PageSize);
					ReleaseShadowLock(&TrackedRegion->ShadowLock);
				}
			}
			continue;
		}

		if (FaultCount >= 4 || !VirtualQuery(PageAddr, &MemInfo, sizeof(MemInfo)) ||
			MemInfo.State != MEM_COMMIT || !(MemInfo.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
			continue;

		// Probe unharvested PAGE_NOACCESS / PAGE_GUARD pages so active guest VEH crypters decrypt them in-place.
		__try
		{
			volatile BYTE Probe = *(volatile BYTE *)PageAddr;
			(void)Probe;
			if (IsAddressAccessible(PageAddr))
			{
				memcpy(PageCopy, PageAddr, PageSize);
				Copied = TRUE;
			}
		}
		__except(EXCEPTION_EXECUTE_HANDLER)
		{
			FaultCount++;
		}

		if (Copied)
		{
			AcquireShadowLock(&TrackedRegion->ShadowLock);
			if (TrackedRegion->ShadowImage && TrackedRegion->ShadowPageBitmap)
			{
				memcpy(TrackedRegion->ShadowImage + (p * PageSize), PageCopy, PageSize);
				if (!(TrackedRegion->ShadowPageBitmap[p] & SHADOW_PAGE_EXEC))
				{
					TrackedRegion->ShadowPageBitmap[p] |= SHADOW_PAGE_EXEC;
					TrackedRegion->ShadowPagesCount++;
				}
			}
			ReleaseShadowLock(&TrackedRegion->ShadowLock);
		}
	}

	PagesAtStart = TrackedRegion->ShadowPagesCount;

	if (TrackedRegion->HeaderlessPagedPE)
		SynthesizeHeaderlessPagedPE(TrackedRegion);
	else if (TrackedRegion->FirstExecAddr && TrackedRegion->ShadowImage && !GetEntryPoint(TrackedRegion->ShadowImage))
		NewEP = TrackedRegion->FirstExecAddr;

	SetCapeMetaData(UNPACKED_PE, 0, NULL, TrackedRegion->AllocationBase);
	Dumped = (DumpProcess(GetCurrentProcess(), TrackedRegion->AllocationBase, NewEP, FALSE) != 0);

	if (Dumped)
	{
		TrackedRegion->PagesDumped = TRUE;
		if (TrackedRegion->ShadowPagesCount > PagesAtStart)
			TrackedRegion->PagedPEDumped = FALSE;
		DebugOutput("DumpPagedPERegion: Dumped paged PE image at 0x%p (%u harvested pages).\n", TrackedRegion->AllocationBase, TrackedRegion->ShadowPagesCount);
	}
	else
	{
		TrackedRegion->PagedPEDumped = FALSE;
	}

	return Dumped;
}

//**************************************************************************************
void DumpPendingPagedPERegions(void)
//**************************************************************************************
{
	PTRACKEDREGION Region;

	hook_disable();
	for (Region = TrackedRegionList; Region; Region = Region->NextTrackedRegion)
	{
		if (Region->PagedPE && !Region->PagedPEDumped && Region->ShadowPagesCount > 0)
			DumpPagedPERegion(Region);
	}
	hook_enable();
}

//**************************************************************************************
BOOL IsInTrackedRegion(PTRACKEDREGION TrackedRegion, PVOID Address)
//**************************************************************************************
{
	if (Address == NULL)
	{
		DebugOutput("IsInTrackedRegion: NULL passed as address argument - error.\n");
		return FALSE;
	}

	if (TrackedRegion == NULL)
	{
		DebugOutput("IsInTrackedRegion: NULL passed as tracked region argument - error.\n");
		return FALSE;
	}

	if ((DWORD_PTR)Address >= (DWORD_PTR)TrackedRegion->AllocationBase && (DWORD_PTR)Address < ((DWORD_PTR)TrackedRegion->AllocationBase + (DWORD_PTR)GetAccessibleSize(TrackedRegion->AllocationBase)))
		return TRUE;

	return FALSE;
}

//**************************************************************************************
BOOL IsInTrackedRegions(PVOID Address)
//**************************************************************************************
{
	PTRACKEDREGION CurrentTrackedRegion = TrackedRegionList;

	if (Address == NULL)
	{
		DebugOutput("IsInTrackedRegions: NULL passed as argument - error.\n");
		return FALSE;
	}

	if (TrackedRegionList == NULL)
		return FALSE;

	while (CurrentTrackedRegion)
	{
		if ((DWORD_PTR)Address >= (DWORD_PTR)CurrentTrackedRegion->AllocationBase && (DWORD_PTR)Address < ((DWORD_PTR)CurrentTrackedRegion->AllocationBase + (DWORD_PTR)GetAccessibleSize(CurrentTrackedRegion->AllocationBase)))
			return TRUE;

		CurrentTrackedRegion = CurrentTrackedRegion->NextTrackedRegion;
	}

	return FALSE;
}

//**************************************************************************************
PTRACKEDREGION GetTrackedRegion(PVOID Address)
//**************************************************************************************
{
	PTRACKEDREGION CurrentTrackedRegion;

	if (Address == NULL)
		return NULL;

	if (TrackedRegionList == NULL)
		return NULL;

	CurrentTrackedRegion = TrackedRegionList;

	while (CurrentTrackedRegion)
	{
		if (CurrentTrackedRegion->AllocationBase && GetAllocationBase(Address) == CurrentTrackedRegion->AllocationBase)
			return CurrentTrackedRegion;

		CurrentTrackedRegion = CurrentTrackedRegion->NextTrackedRegion;
	}

	return NULL;
}

//**************************************************************************************
PTRACKEDREGION CreateTrackedRegion()
//**************************************************************************************
{
	if (TrackedRegionList)
		return TrackedRegionList;

	PTRACKEDREGION FirstTrackedRegion = ((struct TrackedRegion*)calloc(sizeof(struct TrackedRegion), sizeof(BYTE)));

	if (FirstTrackedRegion == NULL)
	{
		DebugOutput("CreateTrackedRegion: failed to allocate memory for initial tracked region list.\n");
		return NULL;
	}

	TrackedRegionList = FirstTrackedRegion;

	//DebugOutput("CreateTrackedRegion: Tracked region list created at 0x%p.\n", TrackedRegionList);

	return TrackedRegionList;
}

//**************************************************************************************
PTRACKEDREGION AddTrackedRegion(PVOID Address, ULONG Protect)
//**************************************************************************************
{
	BOOL PageAlreadyTracked = FALSE;
	unsigned int NumberOfTrackedRegions = 0;
	PTRACKEDREGION TrackedRegion, PreviousTrackedRegion = NULL;
	MEMORY_BASIC_INFORMATION MemInfo;

	if (!Address)
		return NULL;

	if (TrackedRegionList == NULL)
		CreateTrackedRegion();

	TrackedRegion = TrackedRegionList;

	while (TrackedRegion)
	{
		NumberOfTrackedRegions++;
		PreviousTrackedRegion = TrackedRegion;
		TrackedRegion = TrackedRegion->NextTrackedRegion;
	}

	if (NumberOfTrackedRegions > 100)
		DebugOutput("AddTrackedRegion: DEBUG Warning - number of tracked regions %d.\n", NumberOfTrackedRegions);

	if (GetPageAddress(Address) == GetPageAddress(TrackedRegionList))
	{
		DebugOutput("AddTrackedRegion: Warning - attempting to track the page (0x%p) containing the tracked region list at 0x%p.\n", Address, TrackedRegionList);
		return NULL;
	}

	// Query before touching the list so a failure doesn't leave an empty node linked in
	if (!VirtualQuery(Address, &MemInfo, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		ErrorOutput("AddTrackedRegion: unable to query memory region 0x%p", Address);
		return NULL;
	}

	TrackedRegion = GetTrackedRegion(Address);

	if (!TrackedRegion && PreviousTrackedRegion)
	{
		// We haven't found it in the linked list, so create a new one
		TrackedRegion = PreviousTrackedRegion;

		TrackedRegion->NextTrackedRegion = ((struct TrackedRegion*)calloc(sizeof(struct TrackedRegion), sizeof(BYTE)));

		if (TrackedRegion->NextTrackedRegion == NULL)
		{
			DebugOutput("AddTrackedRegion: Failed to allocate new tracked region struct.\n");
			return NULL;
		}

		TrackedRegion = TrackedRegion->NextTrackedRegion;
#ifdef DEBUG_COMMENTS
		DebugOutput("AddTrackedRegion: Created new tracked region for address 0x%p.\n", Address);
#endif
	}
	else
	{
		PageAlreadyTracked = TRUE;
#ifdef DEBUG_COMMENTS
		DebugOutput("AddTrackedRegion: Region at 0x%p already in tracked region 0x%p - updating.\n", Address, TrackedRegion->AllocationBase);
#endif
	}

	TrackedRegion->MemInfo = MemInfo;

	TrackedRegion->AllocationBase = TrackedRegion->MemInfo.AllocationBase;

	if (Address != TrackedRegion->AllocationBase)
		TrackedRegion->Address = Address;

	if (Protect)
		TrackedRegion->MemInfo.Protect = Protect;

	if (!PageAlreadyTracked)
	{
		TrackedRegion->Entropy = GetEntropy((PUCHAR)TrackedRegion->AllocationBase);

		// If the region is a PE image
		TrackedRegion->EntryPoint = GetEntryPoint(TrackedRegion->AllocationBase);
		if (TrackedRegion->EntryPoint)
		{
			TrackedRegion->MinPESize = GetMinPESize(TrackedRegion->AllocationBase);
#ifdef DEBUG_COMMENTS
			DebugOutput("AddTrackedRegion: New region at 0x%p added to tracked regions: EntryPoint 0x%x, Entropy %e\n", TrackedRegion->AllocationBase, TrackedRegion->EntryPoint, TrackedRegion->Entropy);
#endif
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("AddTrackedRegion: New region at 0x%p added to tracked regions.\n", TrackedRegion->AllocationBase);
#endif
	}

	if (lookup_get(&g_dotnet_jit, (ULONG_PTR)GetAllocationBase(Address), 0))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("AddTrackedRegion: Ignoring the region containing 0x%p as it is the .NET JIT cache.\n", Address);
#endif
		TrackedRegion->PagesDumped = TRUE;
	}

	return TrackedRegion;
}

//**************************************************************************************
BOOL DropTrackedRegion(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	PTRACKEDREGION CurrentTrackedRegion, PreviousTrackedRegion;

	if (TrackedRegion == NULL)
	{
		DebugOutput("DropTrackedRegion: NULL passed as argument - error.\n");
		return FALSE;
	}

	PreviousTrackedRegion = NULL;

	if (TrackedRegionList == NULL)
	{
		DebugOutput("DropTrackedRegion: failed to obtain initial tracked region list.\n");
		return FALSE;
	}

	CurrentTrackedRegion = TrackedRegionList;

	while (CurrentTrackedRegion)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("DropTrackedRegion: CurrentTrackedRegion 0x%x, AllocationBase 0x%x.\n", CurrentTrackedRegion, CurrentTrackedRegion->AllocationBase);
#endif

		if (CurrentTrackedRegion == TrackedRegion)
		{
			// Clear any breakpoints in this region
			//if (g_config.unpacker > 1)
			//	ClearBreakpointsInRegion(TrackedRegion->AllocationBase);

			// Unlink this from the list and free the memory
			if (PreviousTrackedRegion && CurrentTrackedRegion->NextTrackedRegion)
			{
				DebugOutput("DropTrackedRegion: removed region at 0x%p from tracked region list.\n", TrackedRegion->AllocationBase);
				PreviousTrackedRegion->NextTrackedRegion = CurrentTrackedRegion->NextTrackedRegion;
			}
			else if (PreviousTrackedRegion && CurrentTrackedRegion->NextTrackedRegion == NULL)
			{
				DebugOutput("DropTrackedRegion: removed region at 0x%p from the end of the tracked region list.\n", TrackedRegion->AllocationBase);
				PreviousTrackedRegion->NextTrackedRegion = NULL;
			}
			else if (!PreviousTrackedRegion)
			{
				DebugOutput("DropTrackedRegion: removed region at 0x%p from the head of the tracked region list.\n", TrackedRegion->AllocationBase);
				TrackedRegionList = NULL;
			}

			FreeTrackedRegionShadow(CurrentTrackedRegion);
			free(CurrentTrackedRegion);

			return TRUE;
		}

		PreviousTrackedRegion = CurrentTrackedRegion;
		CurrentTrackedRegion = CurrentTrackedRegion->NextTrackedRegion;
	}

	DebugOutput("DropTrackedRegion: failed to find tracked region in list.\n");

	return FALSE;
}

//**************************************************************************************
void ClearTrackedRegion(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	if (!TrackedRegion->AllocationBase)
		DebugOutput("ClearTrackedRegion: Error, AllocationBase zero.\n");

	if (g_config.unpacker > 1 && TrackedRegion->BreakpointsSet && ClearBreakpointsInRegion(TrackedRegion->AllocationBase))
		TrackedRegion->BreakpointsSet = FALSE;

	CapeMetaData->Address = NULL;

	return;
}

//**************************************************************************************
BOOL ContextClearTrackedRegion(PCONTEXT Context, PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	ClearTrackedRegion(TrackedRegion);

	if (!ContextClearAllBreakpoints(Context))
	{
		DebugOutput("ContextClearTrackedRegion: Failed to clear breakpoints.\n");
		return FALSE;
	}

	if (g_config.unpacker > 1)
		ClearAllBreakpoints();

	return TRUE;
}

//**************************************************************************************
void ProcessImageBase(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	DWORD EntryPoint;
	SIZE_T MinPESize;
	double Entropy;

	if (!TrackedRegion)
		return;

	if (TrackedRegion->AllocationBase != GetModuleHandle(NULL) && TrackedRegion->AllocationBase != ImageBase)
		return;

	SIZE_T AccessibleSize = GetAccessibleSize(TrackedRegion->AllocationBase);

	if (g_config.yarascan)
		YaraScan(TrackedRegion->AllocationBase, AccessibleSize);

	EntryPoint = GetEntryPoint(TrackedRegion->AllocationBase);
	MinPESize = GetMinPESize(TrackedRegion->AllocationBase);
	Entropy = GetEntropy(TrackedRegion->AllocationBase);
	double EntropyChange = fabs(TrackedRegion->Entropy - Entropy);

#ifdef DEBUG_COMMENTS
	DebugOutput("ProcessImageBase: EP 0x%p image base 0x%p size 0x%x entropy %e.\n", EntryPoint, TrackedRegion->AllocationBase, MinPESize, Entropy);
#endif
	if (TrackedRegion->EntryPoint && (TrackedRegion->EntryPoint != EntryPoint))
		DebugOutput("ProcessImageBase: Modified entry point (0x%p) detected at image base 0x%p - dumping.\n", EntryPoint, TrackedRegion->AllocationBase);
	else if (TrackedRegion->MinPESize && TrackedRegion->MinPESize != MinPESize)
		DebugOutput("ProcessImageBase: Modified PE size detected at image base 0x%p - new size 0x%x.\n", TrackedRegion->AllocationBase, MinPESize);
	else if (TrackedRegion->Entropy && EntropyChange > (double)ENTROPY_DELTA)
		DebugOutput("ProcessImageBase: Modified image detected at image base 0x%p - new entropy %e (change %e).\n", TrackedRegion->AllocationBase, Entropy, EntropyChange);
	else if (!TrackedRegion->PagesDumped && TrackedRegion->AllocationBase == ImageBase && VerifyHeaders(TrackedRegion->AllocationBase, our_process_path_w) == 0)
		DebugOutput("ProcessImageBase: Modified PE headers detected at image base 0x%p - dumping.\n", TrackedRegion->AllocationBase);
	else
	{
		DebugOutput("ProcessImageBase: Main module image at 0x%p unmodified (entropy change %e)\n", TrackedRegion->AllocationBase, EntropyChange);
		return;
	}

	TrackedRegion->EntryPoint = EntryPoint;
	TrackedRegion->MinPESize = MinPESize;
	TrackedRegion->Entropy = Entropy;

	SetCapeMetaData(UNPACKED_PE, 0, NULL, TrackedRegion->AllocationBase);

	BOOL Dumped = FALSE;
	if (g_config.import_reconstruction)
		Dumped = DumpImageInCurrentProcessFixImports(TrackedRegion->AllocationBase, 0);
	else
		Dumped = DumpImageInCurrentProcess(TrackedRegion->AllocationBase);

	if (Dumped || DumpMemory(TrackedRegion->AllocationBase, AccessibleSize))
		TrackedRegion->PagesDumped = TRUE;
}

//**************************************************************************************
void ProcessTrackedRegion(PTRACKEDREGION TrackedRegion)
//**************************************************************************************
{
	if (!TrackedRegion || !TrackedRegion->AllocationBase)
		return;

	if (TrackedRegion->AllocationBase == ImageBase || TrackedRegion->AllocationBase == (PVOID)base_of_dll_of_interest)
	{
		ProcessImageBase(TrackedRegion);
		return;
	}

	if (IsPagedPERegion(TrackedRegion))
		return;

	if (g_config.unpacker && !TrackedRegion->PagesDumped && TrackedRegion->Caller &&
		IsAddressExecutable(TrackedRegion->Caller) &&
		HarvestPagedPEPages(TrackedRegion, TrackedRegion->Caller, 0, PAGE_EXECUTE_READ, 0))
		return;

	if (!TrackedRegion->CanDump && !TrackedRegion->Caller && g_terminate_event_handle)
		return;

	PVOID Address = TrackedRegion->AllocationBase;
	SIZE_T Size = (SIZE_T)ReverseScanForNonZero(Address, GetAccessibleSize(Address));

	if (!Size)
	{
		Address = GetPageAddress(TrackedRegion->Caller);
		Size = GetAccessibleSize(Address);
		if (!Size)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("ProcessTrackedRegion: Region at 0x%p is empty\n", Address);
#endif
			return;
		}
#ifdef DEBUG_COMMENTS
		DebugOutput("ProcessTrackedRegion: Inaccessible outer range, inner range at 0x%p Size 0x%x\n", Address, Size);
#endif
	}

	if (TrackedRegion->Caller && lookup_get(&g_dotnet_jit, (ULONG_PTR)TrackedRegion->AllocationBase, 0))
	{
		DebugOutput("ProcessTrackedRegion: .NET cache region at 0x%p skipped", TrackedRegion->AllocationBase);
		TrackedRegion->PagesDumped = TRUE;
		return;
	}

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	if (TrackedRegion->PagesDumped && TrackedRegion->DumpCount >= REGION_DUMP_LIMIT)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("ProcessTrackedRegion: Region at 0x%p reached per-region dump limit (%d), skipping\n", Address, REGION_DUMP_LIMIT);
#endif
		return;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("ProcessTrackedRegion: Address 0x%p Base 0x%p Size %d sub-allocation %d dump count %d\n", TrackedRegion->Caller, Address, Size, TrackedRegion->SubAllocation, DumpCount);
#endif

	// Allow a big enough change in entropy to trigger another dump
	double Entropy = GetEntropy(Address);
	double Delta = 0;
	if (Entropy)
	{
		if (TrackedRegion->PagesDumped && Entropy == TrackedRegion->Entropy)
			return;

		Delta = fabs(TrackedRegion->Entropy - Entropy);
		if (TrackedRegion->PagesDumped && (Delta < (double)ENTROPY_DELTA))
			return;

		if (Entropy != TrackedRegion->Entropy)
		{
			if (TrackedRegion->Entropy)
				DebugOutput("ProcessTrackedRegion: Updated entropy for tracked region at 0x%p: %e (from %e)", Address, Entropy, TrackedRegion->Entropy);
			else
				DebugOutput("ProcessTrackedRegion: Entropy for tracked region at 0x%p: %e", Address, Entropy);
			TrackedRegion->Entropy = Entropy;
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("ProcessTrackedRegion: No change in entropy for tracked region at 0x%p: %e", Address, Entropy);
	}
	else
		DebugOutput("ProcessTrackedRegion: Unable to obtain entropy for tracked region at 0x%p", Address);
#else
	}
#endif

	// Suppress exceptions from scans/dumps in debugger log
	BOOL TraceIsRunning = TraceRunning;
	TraceRunning = FALSE;

	wchar_t ModulePath[MAX_PATH];
	BOOL MappedModule = GetMappedFileNameW(GetCurrentProcess(), Address, ModulePath, MAX_PATH);

	if (MappedModule)
	{
		if (is_in_dll_range((ULONG_PTR)Address))
		{
			DebugOutput("ProcessTrackedRegion: Region at 0x%p mapped as %ws is in known range, skipping", Address, ModulePath);
			return;
		}
		else if (Entropy && Delta < (double)ENTROPY_DELTA && VerifyHeaders((PVOID)Address, TranslatePathFromDeviceToLetterW(ModulePath)) == 1)
		{
			if (!path_is_system(ModulePath))
				DebugOutput("ProcessTrackedRegion: Region at 0x%p mapped as %ws appears unmodified, skipping", Address, ModulePath);
			return;
		}
		else
			DebugOutput("ProcessTrackedRegion: Interesting region at 0x%p mapped as %ws, dumping", Address, ModulePath);
	}

	if (!CapeMetaData->DumpType)
		CapeMetaData->DumpType = UNPACKED_SHELLCODE;

	if (!CapeMetaData->Address)
		CapeMetaData->Address = Address;

	TrackedRegion->PagesDumped = DumpRegion(Address);

	if (TrackedRegion->PagesDumped)
	{
		TrackedRegion->DumpCount++;
		if (TraceIsRunning)
			DebuggerOutput("ProcessTrackedRegion: Dumped region at 0x%p ", Address);
		else
			DebugOutput("ProcessTrackedRegion: Dumped region at 0x%p.\n", Address);
		ClearTrackedRegion(TrackedRegion);
	}
	else
	{
		if (TraceIsRunning)
			DebuggerOutput("ProcessTrackedRegion: Failed to dump region at 0x%p ", Address);
		else
			DebugOutput("ProcessTrackedRegion: Failed to dump region at 0x%p.\n", Address);
	}

	if (g_config.yarascan)
		YaraScan(Address, Size);
}

//**************************************************************************************
BOOL TrackExecution(PVOID CIP)
//**************************************************************************************
{
	PVOID AllocationBase = NULL;
	if (is_in_dll_range((ULONG_PTR)CIP) || inside_hook(CIP))
		return FALSE;

	hook_disable();

	AllocationBase = GetAllocationBase(CIP);
	if (!AllocationBase)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("TrackExecution: Failed to add address region for 0x%p to tracked regions list (thread %d).\n", CIP, GetCurrentThreadId());
#endif
		hook_enable();
		return FALSE;
	}

	PTRACKEDREGION TrackedRegion = GetTrackedRegion((PVOID)AllocationBase);
	if (!TrackedRegion)
	{
		TrackedRegion = AddTrackedRegion((PVOID)AllocationBase, 0);
		if (!TrackedRegion)
		{
			DebugOutput("TrackExecution: Failed to add region at 0x%p to tracked regions list (address 0x%p, thread %d).\n", AllocationBase, CIP, GetCurrentThreadId());
			hook_enable();
			return FALSE;
		}
		DebugOutput("TrackExecution: Added region at 0x%p to tracked regions list (address 0x%p, thread %d).\n", AllocationBase, CIP, GetCurrentThreadId());
	}

	if (!TrackedRegion->FirstExecAddr)
		TrackedRegion->FirstExecAddr = CIP;

	if (!TrackedRegion->Caller && !TrackedRegion->PagesDumped)
	{
		TrackedRegion->Caller = CIP;
		if (g_config.unpacker && HarvestPagedPEPages(TrackedRegion, CIP, 0, PAGE_EXECUTE_READ, 0))
		{
			hook_enable();
			return TRUE;
		}
		ProcessTrackedRegion(TrackedRegion);
	}
	else if (g_config.unpacker && TrackedRegion->PagedPE)
	{
		HarvestPagedPEPages(TrackedRegion, CIP, 0, PAGE_EXECUTE_READ, 0);
	}
	hook_enable();
	return TRUE;
}

//**************************************************************************************
BOOL SetCapeMetaData(DWORD DumpType, DWORD TargetPid, HANDLE hTargetProcess, PVOID Address)
//**************************************************************************************
{
	if (DumpType == 0)
	{
		DebugOutput("SetCapeMetaData: DumpType NULL.\n");
		return FALSE;
	}

	CapeMetaData->DumpType = DumpType;

	if (DumpType == INJECTION_PE || DumpType == INJECTION_SHELLCODE)
	{
		if (!TargetPid)
		{
			DebugOutput("SetCapeMetaData: Injection type with no PID - error.\n");
			return FALSE;
		}

		if (!hTargetProcess)
		{
			DebugOutput("SetCapeMetaData: Injection type with no process handle - error.\n");
			return FALSE;
		}

		CapeMetaData->TargetPid = TargetPid;

		if (CapeMetaData->TargetProcess == NULL)
		{
			DebugOutput("SetCapeMetaData: failed to allocate memory for target process string.\n");
			return FALSE;
		}

		if (CapeMetaData->TargetProcess == NULL && !GetModuleFileNameEx(hTargetProcess, NULL, CapeMetaData->TargetProcess, MAX_PATH))
		{
			CapeMetaData->TargetProcess = (char*)calloc(MAX_PATH, sizeof(BYTE));
			ErrorOutput("SetCapeMetaData: GetModuleFileNameEx failed on target process, handle 0x%x", hTargetProcess);
			return FALSE;
		}
	}
	else if (DumpType == UNPACKED_PE || DumpType == UNPACKED_SHELLCODE)
	{
		if (!Address)
		{
			DebugOutput("SetCapeMetaData: CAPE type with missing PID - error.\n");
			return FALSE;
		}

		CapeMetaData->Address = Address;
	}

	return TRUE;
}

unsigned int FileOffsetFromRVA(PVOID ImageBase, DWORD RVA)
{
	if (!ImageBase)
	{
		DebugOutput("FileOffsetFromRVA: Error - no address supplied.\n");
		return 0;
	}

	if (IsDisguisedPEHeader(ImageBase) <= 0)
		return 0;

	PIMAGE_DOS_HEADER pDosHeader = (PIMAGE_DOS_HEADER)ImageBase;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	__try
	{
		if (pDosHeader->e_lfanew && (ULONG)pDosHeader->e_lfanew < PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("FileOffsetFromRVA: Exception occurred attempting to follow e_lfanew 0x%x\n", pDosHeader->e_lfanew);
		return 0;
	}

	if (!pNtHeader || !TestPERequirements(pNtHeader))
		return 0;

	PIMAGE_SECTION_HEADER pSectionTable = IMAGE_FIRST_SECTION(pNtHeader);
	SIZE_T AllocationSize = GetAllocationSize(ImageBase);

	if (RVA < pSectionTable[0].VirtualAddress)
		return (unsigned int)RVA;

	for (int i = 0; i < pNtHeader->FileHeader.NumberOfSections; i++)
	{
		if (RVA >= pSectionTable[i].VirtualAddress && RVA < (pSectionTable[i].VirtualAddress + max(pSectionTable[i].SizeOfRawData, pSectionTable[i].Misc.VirtualSize)))
		{
			unsigned int FileOffset = RVA - pSectionTable[i].VirtualAddress + pSectionTable[i].PointerToRawData;
			if (FileOffset < AllocationSize)
				return FileOffset;
		}
	}

	return 0;
}

//**************************************************************************************
BOOL MapFile(HANDLE hFile, unsigned char **Buffer, DWORD* FileSize)
//**************************************************************************************
{
	LARGE_INTEGER LargeFileSize;
	DWORD dwBytesRead;

	if (!GetFileSizeEx(hFile, &LargeFileSize))
	{
		ErrorOutput("MapFile: Cannot get file size");
		return FALSE;
	}

	if (LargeFileSize.HighPart || LargeFileSize.LowPart > SIZE_OF_LARGEST_IMAGE)
	{
		DebugOutput("MapFile: File too big");
		return FALSE;
	}

	if (LargeFileSize.LowPart == 0)
	{
		DebugOutput("MapFile: File is zero in size.");
		return FALSE;
	}

	*FileSize = LargeFileSize.LowPart;

	DebugOutput("File size: 0x%x", *FileSize);

	*Buffer = calloc(*FileSize, sizeof(BYTE));

	if (SetFilePointer(hFile, 0, 0, FILE_BEGIN))
	{
		ErrorOutput("MapFile: Failed to set file pointer");
		return FALSE;
	}

	if (*Buffer == NULL)
	{
		ErrorOutput("MapFile: Memory allocation error in MapFile");
		return FALSE;
	}

	if (FALSE == ReadFile(hFile, (PVOID)*Buffer, *FileSize, &dwBytesRead, NULL))
	{
		ErrorOutput("ReadFile error");
		free(Buffer);
		return FALSE;
	}

	if (dwBytesRead > 0 && dwBytesRead < *FileSize)
	{
		ErrorOutput("MapFile: Unexpected size read in");
		free(Buffer);
		return FALSE;
	}

	else if (dwBytesRead == 0)
	{
		ErrorOutput("MapFile: No data read from file");
		free(Buffer);
		return FALSE;
	}

	return TRUE;
}

//**************************************************************************************
char* GetResultsPath(char* FolderName)
//**************************************************************************************
{
	char *FullPath;
	DWORD RetVal;

	FullPath = (char*)calloc(MAX_PATH, sizeof(BYTE));

	if (FullPath == NULL)
	{
		ErrorOutput("GetResultsPath: Error allocating memory for full path string");
		return 0;
	}

	strncpy_s(FullPath, MAX_PATH, g_config.results, strlen(g_config.results)+1);

	if (FolderName)
	{
		if (strlen(FullPath) + 1 + strlen(FolderName) >= MAX_PATH)
		{
			DebugOutput("GetResultsPath: Error, destination path too long.\n");
			free(FullPath);
			return 0;
		}

		PathAppend(FullPath, FolderName);

		RetVal = CreateDirectory(FullPath, NULL);

		if (RetVal == 0 && GetLastError() != ERROR_ALREADY_EXISTS)
		{
			ErrorOutput("GetResultsPath: Error creating output directory %s", FullPath);
			free(FullPath);
			return 0;
		}
	}

	return FullPath;
}

//**************************************************************************************
char* GetName()
//**************************************************************************************
{
	char *FullPathName,*OutputFilename;
	SYSTEMTIME Time;
	unsigned int random;

	FullPathName = GetResultsPath("CAPE");

	OutputFilename = (char*)calloc(MAX_PATH, sizeof(char));

	if (OutputFilename == NULL)
	{
		ErrorOutput("GetName: failed to allocate memory for file name string");
		return 0;
	}

	hook_disable();

	GetSystemTime(&Time);

	hook_enable();

	random = rand();
	if (!random)
	{
		ErrorOutput("GetName: failed to obtain a random number");
		return 0;
	}

	sprintf_s(OutputFilename, MAX_PATH*sizeof(char), "%u_%d%u%u%u%u%u%u%u", GetCurrentProcessId(), abs(random * Time.wMilliseconds), Time.wSecond, Time.wMinute, Time.wHour, Time.wDay, Time.wDayOfWeek, Time.wMonth, Time.wYear);

	PathAppend(FullPathName, OutputFilename);

	free(OutputFilename);

	return FullPathName;
}

//**************************************************************************************
char* GetTempName()
//**************************************************************************************
{
	char *FullPathName = GetResultsPath("CAPE");
	PathAppend(FullPathName, "CapeOutput.bin");
	return FullPathName;
}

//**************************************************************************************
BOOL GetMD5(unsigned char* Buffer, unsigned int Size, char* OutputBuffer)
//**************************************************************************************
{
	DWORD dwStatus = 0;
	HCRYPTPROV hProv = 0;
	HCRYPTHASH hHash = 0;
	DWORD cbHash = 0;
	BYTE MD5Hash[MD5LEN];

	// Get handle to the crypto provider
	if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT))
	{
		ErrorOutput("CryptAcquireContext failed");
		return 0;
	}

	if (!CryptCreateHash(hProv, CALG_MD5, 0, 0, &hHash))
	{
		ErrorOutput("CryptCreateHash failed");
		CryptReleaseContext(hProv, 0);
		return 0;
	}

	if (!CryptHashData(hHash, Buffer, Size, 0))
	{
		ErrorOutput("CryptHashData failed");
		CryptReleaseContext(hProv, 0);
		CryptDestroyHash(hHash);
		return 0;
	}

	cbHash = MD5LEN;
	if (!CryptGetHashParam(hHash, HP_HASHVAL, MD5Hash, &cbHash, 0))
	{
		ErrorOutput("CryptGetHashParam failed");
		CryptDestroyHash(hHash);
		CryptReleaseContext(hProv, 0);
		return 0;
	}

	CryptDestroyHash(hHash);
	CryptReleaseContext(hProv, 0);

	PrintHexBytes(OutputBuffer, MD5Hash, MD5LEN);

	return 1;
}

//**************************************************************************************
BOOL GetSHA256(unsigned char* Buffer, unsigned int Size, char* OutputBuffer)
//**************************************************************************************
{
	DWORD i;
	HCRYPTPROV hProv = 0;
	HCRYPTHASH hHash = 0;
	DWORD cbHash = SHA256LEN;
	BYTE Hash[SHA256LEN];

	if (!CryptAcquireContext(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
	{
		ErrorOutput("CryptAcquireContext failed");
		return 0;
	}

	if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash))
	{
		ErrorOutput("CryptCreateHash failed");
		CryptReleaseContext(hProv, 0);
		return 0;
	}

	if (!CryptHashData(hHash, Buffer, Size, 0))
	{
		ErrorOutput("CryptHashData failed");
		CryptReleaseContext(hProv, 0);
		CryptDestroyHash(hHash);
		return 0;
	}

	if (!CryptGetHashParam(hHash, HP_HASHVAL, Hash, &cbHash, 0))
	{
		ErrorOutput("CryptGetHashParam failed");
		CryptDestroyHash(hHash);
		CryptReleaseContext(hProv, 0);
		return 0;
	}

	CryptDestroyHash(hHash);
	CryptReleaseContext(hProv, 0);

	for (i = 0; i < cbHash; i++)
	{
		sprintf(OutputBuffer + (i * 2), "%02x", Hash[i]);
	}
	OutputBuffer[cbHash * 2] = '\0';

	return 1;
}

BOOL GetSelfHash(char* OutputBuffer)
{
    HANDLE Handle = CreateFile(our_dll_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD Size;
    unsigned char* Buffer;
    DWORD Read;
    BOOL Result;

    if (Handle == INVALID_HANDLE_VALUE)
		return 0;

    Size = GetFileSize(Handle, NULL);
    if (Size == INVALID_FILE_SIZE || Size == 0)
    {
        CloseHandle(Handle);
        return 0;
    }

    Buffer = (unsigned char*)malloc(Size);

    if (!Buffer)
	{
		CloseHandle(Handle);
		return 0;
	}

    Result = ReadFile(Handle, Buffer, Size, &Read, NULL) && Read == Size && GetSHA256(Buffer, Size, OutputBuffer);

    free(Buffer);

	CloseHandle(Handle);

    return Result;
}
//**************************************************************************************
double GetEntropy(PUCHAR Buffer)
//**************************************************************************************
{
	unsigned long TotalCounts[256];
	double p, lp, Entropy = 0;
	double log_2 = log((double)2);
	unsigned int i;

	if (!Buffer)
	{
		DebugOutput("GetEntropy: Error - no address supplied.\n");
		return 0;
	}

	SIZE_T AccessibleSize = GetAccessibleSize(Buffer);

	if (!AccessibleSize)
	{
		DebugOutput("GetEntropy: Error - Supplied address inaccessible: 0x%p\n", Buffer);
		return 0;
	}

	if (!ScanForNonZero(Buffer, AccessibleSize))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("GetEntropy: Supplied address range at 0x%p is empty\n", Buffer);
#endif
		return 0;
	}

	__try
	{
		memset(TotalCounts, 0, sizeof(TotalCounts));

		for (i = 0; i < AccessibleSize; i++)
			TotalCounts[Buffer[i]]++;

		for (i = 0; i < 256; i++)
		{
			if (TotalCounts[i] == 0) continue;

			p = 1.0 * TotalCounts[i] / AccessibleSize;

			lp = log(p)/log_2;

			Entropy -= p * lp;
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("GetEntropy: Exception occurred attempting to get PE entropy at 0x%p\n", (PUCHAR)Buffer+i);
		return 0;
	}

	return Entropy;
}

void DumpStrings()
{
	if (Strings && StringsFile) {
		CloseHandle(Strings);
		Strings = NULL;
		CapeMetaData->DumpType = 0;
		if (g_config.typestring)
			CapeMetaData->TypeString = g_config.typestring;
		DebugOutput("DumpStrings: Uploading captured strings at %s\n", StringsFile);
		CapeOutputFile(StringsFile);
	}
}

//**************************************************************************************
int ScanPageForNonZero(PVOID Address)
//**************************************************************************************
{
	unsigned int p;
	DWORD_PTR AddressOfPage;

	if (!Address)
	{
		DebugOutput("ScanPageForNonZero: Error - Supplied address zero.\n");
		return 0;
	}

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	if (!SystemInfo.dwPageSize)
	{
		ErrorOutput("ScanPageForNonZero: Failed to obtain system page size.\n");
		return 0;
	}

	AddressOfPage = ((DWORD_PTR)Address/SystemInfo.dwPageSize)*SystemInfo.dwPageSize;

	__try
	{
		for (p=0; p<SystemInfo.dwPageSize-1; p++)
			if (*((char*)AddressOfPage+p) != 0)
				return 1;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("ScanPageForNonZero: Exception occurred reading memory address 0x%p\n", (char*)AddressOfPage+p);
		return 0;
	}

	return 0;
}

//**************************************************************************************
SIZE_T ScanForAccess(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	SIZE_T p, AccessibleSize;
	char c = 0;

	if (!Buffer)
	{
		DebugOutput("ScanForAccess: Error - Supplied address zero.\n");
		return 0;
	}

	AccessibleSize = GetAccessibleSize(Buffer);
	if (AccessibleSize < Size)
		Size = AccessibleSize;

	__try
	{
		for (p=0; p<Size; p++)
			c = *((char*)Buffer+p);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		if (p)
		{
			DebugOutput("ScanForAccess: Exception occurred reading memory address 0x%p, accessible size 0x%x\n", (char*)Buffer+p, p);
			return p;
		}
		else
		{
			DebugOutput("ScanForAccess: Exception occurred reading memory address 0x%p, memory inaccessible\n", (char*)Buffer+p);
			return 0;
		}
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("ScanForAccess: Read memory address 0x%p, byte 0x%x\n", (char*)Buffer+p, c);
#endif

	return p;
}

//**************************************************************************************
int ScanForNonZero(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	SIZE_T p;

	if (!Buffer)
	{
		DebugOutput("ScanForNonZero: Error - Supplied address zero.\n");
		return 0;
	}

	if (!Size)
	{
		DebugOutput("ScanForNonZero: Error - Supplied size zero.\n");
		return 0;
	}

	if (!IsAddressAccessible(Buffer))
		return 0;

	__try
	{
		for (p=0; p <= Size-1; p++)
			if (*((char*)Buffer+p) != 0)
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("ScanForNonZero: Non-zero found at 0x%p (0x%x)\n", (char*)Buffer+p, *((char*)Buffer+p));
#endif
				if (p)
					return (int)p;
				else
					return 1;
			}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("ScanForNonZero: Exception occurred reading memory address 0x%p (buffer at 0x%p, size 0x%x)\n", (char*)Buffer+p, Buffer, Size);
		return 0;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("ScanForNonZero: No data found at 0x%p (size %d bytes)\n", Buffer, Size);
#endif
	return 0;
}

//**************************************************************************************
int ReverseScanForNonZero(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	SIZE_T p, AccessibleSize;

	if (!Buffer)
	{
		DebugOutput("ReverseScanForNonZero: Error - Supplied address zero.\n");
		return 0;
	}

	if (!Size)
	{
		DebugOutput("ReverseScanForNonZero: Error - Supplied size zero.\n");
		return 0;
	}

	if (!IsAddressAccessible((PUCHAR)Buffer+Size-1))
	{
		AccessibleSize = GetAccessibleSize(Buffer);
		if (AccessibleSize && AccessibleSize < Size)
			Size = AccessibleSize;

		if (!Size || !IsAddressAccessible((PUCHAR)Buffer+Size-1))
		{
			DebugOutput("ReverseScanForNonZero: Error - Supplied address inaccessible: 0x%p\n", (PUCHAR)Buffer+Size-1);
			return 0;
		}
	}

	__try
	{
		for (p = Size; p > 0; p--)
			if (*((char*)Buffer + p - 1) != 0)
				return (int)p;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("ReverseScanForNonZero: Exception occurred reading memory address 0x%p (buffer at 0x%p, size 0x%x)\n", (char*)Buffer + (p ? p - 1 : 0), Buffer, Size);
		GetMemoryInfo((char*)Buffer + (p ? p - 1 : 0));
		return 0;
	}

	return 0;
}

//**************************************************************************************
PVOID GetPageAddress(PVOID Address)
//**************************************************************************************
{
	if (!Address)
	{
		DebugOutput("GetPageAddress: Error - Supplied address zero.\n");
		return NULL;
	}

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	if (!SystemInfo.dwPageSize)
	{
		ErrorOutput("GetPageAddress: Failed to obtain system page size.\n");
		return NULL;
	}

	return (PVOID)(((DWORD_PTR)Address/SystemInfo.dwPageSize)*SystemInfo.dwPageSize);

}

//**************************************************************************************
int ScanForPE(PVOID Buffer, SIZE_T Size, PVOID* Offset)
//**************************************************************************************
{
	SIZE_T p;
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader;

	if (!Buffer || !Size)
	{
		DebugOutput("ScanForPE: Error, Buffer or Size zero: 0x%x, 0x%x\n", Buffer, Size);
		return 0;
	}

	for (p=0; p<Size-1; p++)
	{
		__try
		{
			if (*((char*)Buffer+p) == 'M' && *((char*)Buffer+p+1) == 'Z')
			{
				pDosHeader = (PIMAGE_DOS_HEADER)((char*)Buffer+p);

				if ((ULONG)pDosHeader->e_lfanew == 0)
					// e_lfanew is zero
					continue;

				if ((ULONG)pDosHeader->e_lfanew > Size-p)
					// e_lfanew points beyond end of region
					continue;

				pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);

				if (pNtHeader->Signature != IMAGE_NT_SIGNATURE)
					// No 'PE' header
					continue;

				if ((pNtHeader->FileHeader.Machine == 0) || (pNtHeader->FileHeader.SizeOfOptionalHeader == 0 || pNtHeader->OptionalHeader.SizeOfHeaders == 0))
				{
					// Basic requirements
					DebugOutput("ScanForPE: Basic requirements failure.\n");
					continue;
				}

				if (Offset)
					*Offset = (PVOID)((char*)Buffer+p);

				//DebugOutput("ScanForPE: PE image located at: 0x%x\n", (DWORD_PTR)((char*)Buffer+p));

				return 1;
			}
		}
		__except(EXCEPTION_EXECUTE_HANDLER)
		{
			DebugOutput("ScanForPE: Exception occurred reading memory address 0x%p\n", (DWORD_PTR)((char*)Buffer+p));
			return 0;
		}
	}

	DebugOutput("ScanForPE: No PE image located at 0x%x.\n", Buffer);
	return 0;
}

//**************************************************************************************
PCHAR ScanForExport(PVOID Address, SIZE_T ScanMax)
//**************************************************************************************
{
	if (!Address)
		return NULL;

	__try
	{
		PVOID Base = GetAllocationBase(Address);
		if (!Base || !IsAddressAccessible(Base))
			return NULL;

		PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)Base;
		if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
			return NULL;

		PIMAGE_NT_HEADERS NtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)Base + DosHeader->e_lfanew);
		if (NtHeader->Signature != IMAGE_NT_SIGNATURE)
			return NULL;

		IMAGE_DATA_DIRECTORY ExportDirEntry = NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
		if (ExportDirEntry.VirtualAddress == 0 || ExportDirEntry.Size == 0)
			return NULL;

		PIMAGE_EXPORT_DIRECTORY ExportDir = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)Base + ExportDirEntry.VirtualAddress);
		if (!IsAddressAccessible(ExportDir))
			return NULL;

		if (ExportDir->NumberOfFunctions > 0x100000)
			return NULL;

		PDWORD AddressOfFunctions = (PDWORD)((PUCHAR)Base + ExportDir->AddressOfFunctions);
		if (!IsAddressAccessible(AddressOfFunctions))
			return NULL;

		PDWORD AddressOfNames = (PDWORD)((PUCHAR)Base + ExportDir->AddressOfNames);
		PWORD AddressOfNameOrdinals = (PWORD)((PUCHAR)Base + ExportDir->AddressOfNameOrdinals);

		for (DWORD i = 0; i < ExportDir->NumberOfNames; i++)
		{
			if (!IsAddressAccessible(&AddressOfNameOrdinals[i]) || !IsAddressAccessible(&AddressOfNames[i]))
				continue;

			WORD Ordinal = AddressOfNameOrdinals[i];
			if (Ordinal >= ExportDir->NumberOfFunctions)
				continue;

			DWORD FunctionRva = AddressOfFunctions[Ordinal];
			if (FunctionRva == 0)
				continue;

			if ((ULONG_PTR)Address - (ULONG_PTR)Base >= FunctionRva && (ULONG_PTR)Address - (ULONG_PTR)Base - FunctionRva <= ScanMax)
			{
				PCHAR Name = (PCHAR)((PUCHAR)Base + AddressOfNames[i]);
				if (IsAddressAccessible(Name))
					return Name;
			}
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return NULL;
	}

	return NULL;
}

//**************************************************************************************
PCHAR GetExportDirectory(PVOID Address)
//**************************************************************************************
{
	if (!Address)
		return NULL;

	__try
	{
		PVOID Base = GetAllocationBase(Address);
		if (!Base || !IsAddressAccessible(Base))
			return NULL;

		PIMAGE_DOS_HEADER DosHeader = (PIMAGE_DOS_HEADER)Base;
		if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE)
			return NULL;

		PIMAGE_NT_HEADERS NtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)Base + DosHeader->e_lfanew);
		if (NtHeader->Signature != IMAGE_NT_SIGNATURE)
			return NULL;

		IMAGE_DATA_DIRECTORY ExportDirEntry = NtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
		if (ExportDirEntry.VirtualAddress == 0 || ExportDirEntry.Size == 0)
			return NULL;

		PIMAGE_EXPORT_DIRECTORY ExportDir = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)Base + ExportDirEntry.VirtualAddress);
		if (!IsAddressAccessible(ExportDir))
			return NULL;

		if (ExportDir && ExportDir->Name)
			return ((PCHAR)Base + ExportDir->Name);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return NULL;
	}

	return NULL;
}

//**************************************************************************************
PCHAR GetExportNameByAddress(PVOID Address)
//**************************************************************************************
{
	return ScanForExport(Address, 0);
}

//**************************************************************************************
BOOL TestPERequirements(PIMAGE_NT_HEADERS pNtHeader)
//**************************************************************************************
{
	__try
	{
		PIMAGE_SECTION_HEADER NtSection;

		if ((pNtHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) && (pNtHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC))
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("TestPERequirements: Bad magic 0x%x", pNtHeader->OptionalHeader.Magic);
#endif
			return FALSE;
		}

		// Basic requirements
		if (!pNtHeader->FileHeader.NumberOfSections || pNtHeader->FileHeader.NumberOfSections > PE_MAX_SECTIONS)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("TestPERequirements: Bad number of sections %d", pNtHeader->FileHeader.NumberOfSections);
#endif
			return FALSE;
		}

		if (!pNtHeader->OptionalHeader.SizeOfImage || pNtHeader->OptionalHeader.SizeOfImage > PE_MAX_SIZE)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("TestPERequirements: Bad SizeOfImage 0x%x", pNtHeader->OptionalHeader.SizeOfImage);
#endif
			return FALSE;
		}

		NtSection = IMAGE_FIRST_SECTION(pNtHeader);

		if (!NtSection)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("TestPERequirements: Bad first section entry");
#endif
			return FALSE;
		}

		for (unsigned int i=0; i<pNtHeader->FileHeader.NumberOfSections; i++)
		{
			if ((NtSection->PointerToRawData > PE_MAX_SIZE) || (NtSection->SizeOfRawData) > PE_MAX_SIZE)
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("TestPERequirements: Section %d bad PointerToRawData 0x%x or SizeOfRawData 0x%x", i+1, NtSection->PointerToRawData, NtSection->SizeOfRawData);
#endif
				return FALSE;
			}

			if ((NtSection->VirtualAddress > PE_MAX_SIZE) || (NtSection->Misc.VirtualSize) > PE_MAX_SIZE)
			{
#ifdef DEBUG_COMMENTS
				DebugOutput("TestPERequirements: Section %d bad VirtualAddress 0x%x or VirtualSize 0x%x", i+1, NtSection->VirtualAddress, NtSection->Misc.VirtualSize);
#endif
				return FALSE;
			}

			++NtSection;
		}

		// To pass the above tests it should now be safe to dump as a PE image
		return TRUE;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("TestPERequirements: Exception occurred reading region at 0x%x\n", (DWORD_PTR)(pNtHeader));
		return FALSE;
	}
}

//**************************************************************************************
SIZE_T GetMinPESize(PIMAGE_DOS_HEADER pDosHeader)
//**************************************************************************************
{
	SIZE_T MinSize = 0;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	__try
	{
		if (!IsAddressAccessible(pDosHeader))
			return 0;

		if (pDosHeader->e_lfanew && (ULONG)pDosHeader->e_lfanew < PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);

		if (!pNtHeader || !TestPERequirements(pNtHeader))
			return 0;

		PIMAGE_SECTION_HEADER NtSection;

		if ((pNtHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) && (pNtHeader->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC))
			return 0;

		// Basic requirements
		if (!pNtHeader->FileHeader.NumberOfSections || pNtHeader->FileHeader.NumberOfSections > PE_MAX_SECTIONS)
			return 0;

		if (!pNtHeader->OptionalHeader.SizeOfImage || pNtHeader->OptionalHeader.SizeOfImage > PE_MAX_SIZE)
			return 0;

		NtSection = IMAGE_FIRST_SECTION(pNtHeader);

		for (unsigned int i=1; i<pNtHeader->FileHeader.NumberOfSections; i++)
			++NtSection;

		if (!NtSection->PointerToRawData && !NtSection->VirtualAddress)
			return 0;

		if (NtSection->PointerToRawData)
			MinSize = NtSection->PointerToRawData + NtSection->SizeOfRawData;
		else if (NtSection->VirtualAddress)
			MinSize = NtSection->VirtualAddress + NtSection->SizeOfRawData;

		if (!MinSize || MinSize > (ULONG)pNtHeader->OptionalHeader.SizeOfImage)
		{
			DebugOutput("GetMinPESize: Possible PE image rejected due to min size %d bytes (SizeOfImage 0x%x).\n", MinSize, pNtHeader->OptionalHeader.SizeOfImage);
			return 0;
		}

		return MinSize;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("GetMinPESize: Exception occurred reading region at 0x%x\n", (DWORD_PTR)(pNtHeader));
		return 0;
	}
}

//**************************************************************************************
int IsDotNetImage(PVOID Buffer)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	if (!IsAddressAccessible(Buffer) || IsDisguisedPEHeader(Buffer) <= 0)
		return 0;

	pDosHeader = (PIMAGE_DOS_HEADER)Buffer;

	__try
	{
		if (pDosHeader->e_lfanew && (ULONG)pDosHeader->e_lfanew < PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);

		if (!pNtHeader || !TestPERequirements(pNtHeader))
			return 0;

#ifndef _WIN64
		if (pNtHeader->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC)
			return 0;
#endif

		if (pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress || pNtHeader->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size)
			return 1;

	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}

	return 0;
}

//**************************************************************************************
int IsDisguisedPEHeader(PVOID Buffer)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	pDosHeader = (PIMAGE_DOS_HEADER)Buffer;

	__try
	{
		if (!pDosHeader->e_lfanew || (ULONG)pDosHeader->e_lfanew > PE_HEADER_LIMIT)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("IsDisguisedPEHeader: Bad e_lfanew value 0x%x", pDosHeader->e_lfanew);
#endif
			return 0;
		}

		if (((ULONG)pDosHeader->e_lfanew & 3) != 0)
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("IsDisguisedPEHeader: Bad e_lfanew alignment 0x%x", pDosHeader->e_lfanew);
#endif
			return 0;
		}

		pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);

		if (pNtHeader && TestPERequirements(pNtHeader))
			return 1;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("IsDisguisedPEHeader: Exception checking PE header!");
#endif
		return -1;
	}

	return 0;
}

//**************************************************************************************
int ScanForDisguisedPE(PVOID Buffer, SIZE_T Size, PVOID* Offset)
//**************************************************************************************
{
	SIZE_T p, AccessibleSize;
	BOOL PEDetected;
	int RetVal;

	if (Size == 0)
	{
		DebugOutput("ScanForDisguisedPE: Error, zero size given\n");
		return 0;
	}

	if (Size <= PE_MIN_SIZE)
	{
		DebugOutput("ScanForDisguisedPE: Size too small: 0x%x bytes\n", Size);
		return 0;
	}

	PEDetected = FALSE;

	AccessibleSize = ScanForAccess(Buffer, Size);
	if (Size > AccessibleSize)
		Size = AccessibleSize;

	// we want to stop short of the minimum PE size we are interested in capturing
	for (p=0; p <= Size - PE_MIN_SIZE; p++)
	{
		RetVal = IsDisguisedPEHeader((PVOID)((BYTE*)Buffer+p));

		if (!RetVal)
			continue;
		else if (RetVal == -1)
		{
			DebugOutput("ScanForDisguisedPE: Exception occurred scanning buffer at 0x%x\n", (BYTE*)Buffer+p);
			GetMemoryInfo((BYTE*)Buffer+p);
			return 0;
		}

		if (Offset)
			*Offset = (PVOID)((BYTE*)Buffer+p);

		DebugOutput("ScanForDisguisedPE: PE image located at: 0x%p\n", (BYTE*)Buffer+p);

		return 1;
	}

	DebugOutput("ScanForDisguisedPE: No PE image located in range 0x%p-0x%p.\n", Buffer, (DWORD_PTR)Buffer + Size);

	return 0;
}

//**************************************************************************************
DWORD GetEntryPoint(PVOID Address)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	if (!Address)
	{
		DebugOutput("GetEntryPoint: Error - no address supplied.\n");
		return 0;
	}

	if (!IsAddressAccessible(Address) || IsDisguisedPEHeader(Address) <= 0)
		return 0;

	pDosHeader = (PIMAGE_DOS_HEADER)Address;

	__try
	{
		if (pDosHeader->e_lfanew && (ULONG)pDosHeader->e_lfanew < PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("GetEntryPoint: Exception occurred attempting to follow e_lfanew 0x%x\n", pDosHeader->e_lfanew);
		return 0;
	}

	if (pNtHeader && TestPERequirements(pNtHeader))
		return pNtHeader->OptionalHeader.AddressOfEntryPoint;

	return 0;
}

//**************************************************************************************
DWORD GetTimeStamp(PVOID Address)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader = NULL;

	if (!Address)
	{
		DebugOutput("GetTimeStamp: Error - no address supplied.\n");
		return 0;
	}

	if (IsDisguisedPEHeader(Address) <= 0)
		return 0;

	pDosHeader = (PIMAGE_DOS_HEADER)Address;

	__try
	{
		if (pDosHeader->e_lfanew && (ULONG)pDosHeader->e_lfanew < PE_HEADER_LIMIT && ((ULONG)pDosHeader->e_lfanew & 3) == 0)
			pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)pDosHeader + (ULONG)pDosHeader->e_lfanew);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("GetTimeStamp: Exception occurred attempting to follow e_lfanew 0x%x\n", pDosHeader->e_lfanew);
		return 0;
	}

	if (pNtHeader && TestPERequirements(pNtHeader))
		return pNtHeader->FileHeader.TimeDateStamp;

	return 0;
}

//**************************************************************************************
int VerifyHeaders(PVOID ImageBase, LPCWSTR Path)
//**************************************************************************************
{
	IMAGE_DOS_HEADER DosHeader;
	IMAGE_NT_HEADERS NtHeaders;
	PIMAGE_DOS_HEADER pDosHeader = NULL;
	PIMAGE_NT_HEADERS pNtHeader = NULL;
	PIMAGE_SECTION_HEADER SectionHeaders = NULL;
	PBYTE EntryPointBytes = NULL;
	DWORD bytesRead;

	int RetVal = -1;

	if (!ImageBase)
	{
		DebugOutput("VerifyHeaders: Error - no address supplied.\n");
		return RetVal;
	}

	if (IsDisguisedPEHeader(ImageBase) <= 0)
		return RetVal;

	pDosHeader = (PIMAGE_DOS_HEADER)ImageBase;

	if (!IsAddressAccessible(ImageBase))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: 0x%p inaccessible\n", ImageBase);
#endif
		return RetVal;
	}

	if (*(WORD*)ImageBase != IMAGE_DOS_SIGNATURE)
		return RetVal;

	pNtHeader = (PIMAGE_NT_HEADERS)((PBYTE)pDosHeader + pDosHeader->e_lfanew);

	if (!IsAddressAccessible(pNtHeader))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: NT headers at 0x%p inaccessible\n", pNtHeader);
#endif
		return RetVal;
	}

	if (*(DWORD*)pNtHeader != IMAGE_NT_SIGNATURE)
		return RetVal;

	DWORD SizeOfHeaders = pDosHeader->e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) + pNtHeader->FileHeader.SizeOfOptionalHeader;
	PIMAGE_SECTION_HEADER pSectionHeaders = (PIMAGE_SECTION_HEADER)((PBYTE)ImageBase + SizeOfHeaders);
	PBYTE pEntryPointBytes = (PBYTE)ImageBase + pNtHeader->OptionalHeader.AddressOfEntryPoint;

	HANDLE hFile = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hFile == INVALID_HANDLE_VALUE)
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("VerifyHeaders: Error opening file %ws", Path);
#endif
		return RetVal;
	}

	if (!ReadFile(hFile, &DosHeader, sizeof(IMAGE_DOS_HEADER), &bytesRead, NULL))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("VerifyHeaders: Error reading file %ws", Path);
#endif
		goto end;
	}

	if (DosHeader.e_magic != IMAGE_DOS_SIGNATURE)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: IMAGE_DOS_SIGNATURE");
#endif
		goto end;
	}

	SetFilePointer(hFile, DosHeader.e_lfanew, 0, FILE_BEGIN);

	if (!ReadFile(hFile, &NtHeaders, sizeof(IMAGE_NT_HEADERS), &bytesRead, NULL))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: Error reading header of %ws", Path);
#endif
		goto end;
	}

	if (NtHeaders.FileHeader.NumberOfSections != pNtHeader->FileHeader.NumberOfSections)
	{
		DebugOutput("VerifyHeaders: Number of sections mismatch: %d vs %d", NtHeaders.FileHeader.NumberOfSections, pNtHeader->FileHeader.NumberOfSections);
		goto end;
	}

	if (!NtHeaders.FileHeader.NumberOfSections)
	{
		DebugOutput("VerifyHeaders: Number of sections zero");
		goto end;
	}

	SetFilePointer(hFile, SizeOfHeaders, 0, FILE_BEGIN);

	SectionHeaders = calloc(NtHeaders.FileHeader.NumberOfSections, sizeof(IMAGE_SECTION_HEADER));
	if (SectionHeaders == NULL)
	{
		DebugOutput("VerifyHeaders: Error allocating memory for %d section headers", NtHeaders.FileHeader.NumberOfSections);
		goto end;
	}

	SIZE_T SizeOfSectionHeaders = sizeof(IMAGE_SECTION_HEADER) * NtHeaders.FileHeader.NumberOfSections;

	if (!ReadFile(hFile, SectionHeaders, (DWORD)SizeOfSectionHeaders, &bytesRead, NULL))
	{
		DebugOutput("VerifyHeaders: Error reading section headers of %ws", Path);
		goto end;
	}

	SIZE_T Matching = pRtlCompareMemory((PVOID)SectionHeaders, pSectionHeaders, SizeOfSectionHeaders);

	if (Matching == SizeOfSectionHeaders)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: PE header matches.\n");
#endif
		RetVal = 1;
	}
	else
	{
		DebugOutput("VerifyHeaders: PE header does not match, 0x%x of 0x%x matching\n", Matching, SizeOfSectionHeaders);
		RetVal = 0;
		goto end;
	}

	SetFilePointer(hFile, FileOffsetFromRVA(ImageBase, NtHeaders.OptionalHeader.AddressOfEntryPoint), 0, FILE_BEGIN);

	unsigned int ChunkSize = 0x10;
	EntryPointBytes = calloc(ChunkSize, sizeof(BYTE));
	if (EntryPointBytes == NULL)
	{
		DebugOutput("VerifyHeaders: Error allocating memory for entry point check");
		goto end;
	}

	if (!ReadFile(hFile, EntryPointBytes, (DWORD)ChunkSize, &bytesRead, NULL))
	{
		DebugOutput("VerifyHeaders: Error reading section headers of %ws", Path);
		goto end;
	}

	Matching = pRtlCompareMemory((PVOID)EntryPointBytes, pEntryPointBytes, ChunkSize);

	if (Matching == ChunkSize)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyHeaders: Entry point matches.\n");
#endif
		RetVal = 1;
	}
	else
	{
		DebugOutput("VerifyHeaders: Entry point does not match, 0x%x of 0x%x matching\n", Matching, ChunkSize);
		RetVal = 0;
	}

end:
	if (SectionHeaders)
		free(SectionHeaders);
	if (EntryPointBytes)
		free(EntryPointBytes);
	CloseHandle(hFile);

	return RetVal;
}

//**************************************************************************************
int VerifyCodeSection(PVOID ImageBase, LPCWSTR Path)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader = NULL;
	PIMAGE_NT_HEADERS pNtHeader = NULL;
	PBYTE CodeSectionBuffer = NULL;
	IMAGE_DOS_HEADER DosHeader;
	IMAGE_NT_HEADERS NtHeaders;
	DWORD bytesRead;
	PIMAGE_BASE_RELOCATION Relocations;
	ULONG RelocationSize = 0, Size = 0;
	DWORD_PTR Delta;

	int RetVal = -1;

	if (!ImageBase)
	{
		DebugOutput("VerifyCodeSection: Error - no address supplied.\n");
		return RetVal;
	}

	if (IsDisguisedPEHeader(ImageBase) <= 0)
		return RetVal;

	pDosHeader = (PIMAGE_DOS_HEADER)ImageBase;

	if (!IsAddressAccessible(ImageBase))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: 0x%p inaccessible\n", ImageBase);
#endif
		return RetVal;
	}

	if (*(WORD*)ImageBase != IMAGE_DOS_SIGNATURE)
		return RetVal;

	pNtHeader = (PIMAGE_NT_HEADERS)((PBYTE)pDosHeader + pDosHeader->e_lfanew);

	if (!IsAddressAccessible(pNtHeader))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: NT headers at 0x%p inaccessible\n", pNtHeader);
#endif
		return RetVal;
	}

	if (*(DWORD*)pNtHeader != IMAGE_NT_SIGNATURE)
		return RetVal;

	DWORD SizeOfHeaders = pDosHeader->e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) + pNtHeader->FileHeader.SizeOfOptionalHeader;
	PIMAGE_SECTION_HEADER pFirstSectionHeader = (PIMAGE_SECTION_HEADER)((PBYTE)ImageBase + SizeOfHeaders);

	HANDLE hFile = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hFile == INVALID_HANDLE_VALUE)
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("VerifyCodeSection: Error opening file %ws", Path);
#endif
		return RetVal;
	}

	if (!ReadFile(hFile, &DosHeader, sizeof(IMAGE_DOS_HEADER), &bytesRead, NULL))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("VerifyCodeSection: Error reading file %ws", Path);
#endif
		goto end;
	}

	if (DosHeader.e_magic != IMAGE_DOS_SIGNATURE)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: IMAGE_DOS_SIGNATURE");
#endif
		goto end;
	}

	SetFilePointer(hFile, DosHeader.e_lfanew, 0, FILE_BEGIN);

	if (!ReadFile(hFile, &NtHeaders, sizeof(IMAGE_NT_HEADERS), &bytesRead, NULL))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: Error reading header of %ws", Path);
#endif
		goto end;
	}

	SetFilePointer(hFile, SizeOfHeaders, 0, FILE_BEGIN);

	IMAGE_SECTION_HEADER FirstSectionHeader;
	if (!ReadFile(hFile, &FirstSectionHeader, sizeof(IMAGE_SECTION_HEADER), &bytesRead, NULL))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: Error reading first section of %ws", Path);
#endif
		goto end;
	}

	if (!FirstSectionHeader.SizeOfRawData)
	{
		DebugOutput("VerifyCodeSection: SizeOfRawData zero.\n");
		goto end;
	}

	CodeSectionBuffer = (PBYTE)calloc(FirstSectionHeader.SizeOfRawData, sizeof(BYTE));
	if (CodeSectionBuffer == NULL)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: Error allocating memory");
#endif
		return RetVal;
	}

	SetFilePointer(hFile, FirstSectionHeader.PointerToRawData, 0, FILE_BEGIN);

	DWORD BytesReadInSection;
	if (!ReadFile(hFile, CodeSectionBuffer, FirstSectionHeader.SizeOfRawData, &BytesReadInSection, NULL))
	{
#ifdef DEBUG_COMMENTS
		ErrorOutput("VerifyCodeSection: Error reading code section of %ws", Path);
#endif
		return RetVal;
	}

	Relocations = (PIMAGE_BASE_RELOCATION)((PBYTE)ImageBase + NtHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
	RelocationSize = NtHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
	Delta = (DWORD_PTR)((PBYTE)ImageBase - NtHeaders.OptionalHeader.ImageBase);
#ifdef DEBUG_COMMENTS
	DebugOutput("VerifyCodeSection: Relocations set to 0x%p, size 0x%x, Delta 0x%p, ImageBase 0x%p\n", Relocations, RelocationSize, Delta, NtHeaders.OptionalHeader.ImageBase);
#endif

	__try
	{
		while (RelocationSize > Size && Relocations->SizeOfBlock)
		{
			ULONG NumOfRelocs = (Relocations->SizeOfBlock - 8) / 2;
			PUSHORT Reloc = (PUSHORT)((PUCHAR)Relocations + 8);

#ifdef DEBUG_COMMENTS
			DebugOutput("VerifyCodeSection: VirtualAddress: 0x%.8x; Number of Relocs: %d; Size: %d\n", Relocations->VirtualAddress, NumOfRelocs, Relocations->SizeOfBlock);
#endif
			for (ULONG i = 0; i < NumOfRelocs; i++)
			{
				if (Reloc[i] > 0)
				{
					PUCHAR *RVA = (PUCHAR*)((PBYTE)(DWORD_PTR)Relocations->VirtualAddress + (Reloc[i] & 0x0FFF));
					DWORD_PTR Offset = (DWORD_PTR)((PBYTE)RVA - pFirstSectionHeader->VirtualAddress);
					if (Offset < FirstSectionHeader.SizeOfRawData)
#ifndef _WIN64
						(PUCHAR)*((PULONG)((PBYTE)CodeSectionBuffer + Offset)) += (ULONG)((ULONGLONG)Delta);
#else
						(PULONGLONG)*((PULONGLONG)(CodeSectionBuffer + Offset)) += (ULONGLONG)Delta;
#endif
				}
			}

			Relocations = (PIMAGE_BASE_RELOCATION)((PUCHAR)Relocations + Relocations->SizeOfBlock);
			Size += Relocations->SizeOfBlock;
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("VerifyCodeSection: Exception rebasing image from 0x%p to 0x%p.\n", ImageBase, NtHeaders.OptionalHeader.ImageBase);
	}

	PVOID pFirstSection = (PVOID)((PBYTE)ImageBase + pFirstSectionHeader->VirtualAddress);

	SIZE_T SizeOfSection = (SIZE_T)ReverseScanForNonZero((PVOID)((PBYTE)ImageBase + pFirstSectionHeader->VirtualAddress), FirstSectionHeader.SizeOfRawData);

	SIZE_T ThunksSize = 0;
	DWORD pFirstThunk = 0;
	if (NtHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress)
	{
		__try
		{
			PIMAGE_IMPORT_DESCRIPTOR pImageImport = (PIMAGE_IMPORT_DESCRIPTOR)((PBYTE)ImageBase + NtHeaders.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
			pFirstThunk = pImageImport->FirstThunk;
			while (pImageImport && pImageImport->FirstThunk)
			{
				PDWORD Thunks = (PDWORD)((PBYTE)ImageBase + pImageImport->FirstThunk);
				while (Thunks && *Thunks)
				{
					ThunksSize += sizeof(DWORD);
					++Thunks;
				};
				ThunksSize += sizeof(DWORD);
				++pImageImport;
			};
		}
		__except(EXCEPTION_EXECUTE_HANDLER)
		{
			DebugOutput("VerifyCodeSection: Exception counting import thunks");
			pFirstThunk = 0;
		}
	}

	if (pFirstThunk && pFirstThunk >= pFirstSectionHeader->VirtualAddress && pFirstThunk < (pFirstSectionHeader->VirtualAddress + SizeOfSection))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: Restoring original thunks - size 0x%x", ThunksSize);
#endif
		memcpy(CodeSectionBuffer + pFirstThunk - pFirstSectionHeader->VirtualAddress, (PVOID)((PBYTE)ImageBase + pFirstThunk), ThunksSize);
	}

	SIZE_T Matching = pRtlCompareMemory((PVOID)CodeSectionBuffer, pFirstSection, SizeOfSection);

	if (Matching == SizeOfSection)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("VerifyCodeSection: Executable code matches.\n");
#endif
		RetVal = 1;
	}
	else
	{
		DebugOutput("VerifyCodeSection: Executable code does not match, 0x%x of 0x%x matching\n", Matching, SizeOfSection);
		RetVal = 0;
	}

end:
	if (CodeSectionBuffer)
		free(CodeSectionBuffer);
	CloseHandle(hFile);

	return RetVal;
}

//**************************************************************************************
BOOL DumpStackRegion(void)
//**************************************************************************************
{
	ULONG_PTR bottom = get_stack_bottom();
	ULONG_PTR top = get_stack_top();
	hook_get_orig_stack_bounds(&bottom, &top);
	SIZE_T StackSize = (SIZE_T)(top - bottom);
	CapeMetaData->DumpType = STACK_REGION;
	CapeMetaData->Address = (PVOID)bottom;
	return DumpMemory((PVOID)bottom, StackSize);
}

//**************************************************************************************
BOOL DumpPEsInRange(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpPEsInRange: Dump at 0x%p skipped due to dump limit %d", Buffer, g_config.dump_limit);
		return TRUE;
	}

	BOOL RetVal = FALSE;
	PVOID PEPointer = Buffer;
	SIZE_T Count = 0;

	if (!Size)
		return 0;

	SIZE_T AccessibleSize = GetAccessibleSize(Buffer);

	if (!AccessibleSize)
		return 0;

	if (AccessibleSize < Size)
		Size = AccessibleSize;

	Size = (SIZE_T)ReverseScanForNonZero(Buffer, Size);

	if (!Size)
	{
		DebugOutput("DumpPEsInRange: Nothing to dump at 0x%p!\n", Buffer);
		return 0;
	}

	DebugOutput("DumpPEsInRange: Scanning range 0x%p - 0x%p.\n", Buffer, (BYTE*)Buffer + Size);

	__try
	{
		while ((DWORD_PTR)PEPointer < (DWORD_PTR)Buffer + Size &&
		       ScanForDisguisedPE(PEPointer, Size - ((DWORD_PTR)PEPointer - (DWORD_PTR)Buffer), &PEPointer))
		{
			RetVal = DumpImageInCurrentProcess(PEPointer);
			if (RetVal)
			{
				Count++;
				SIZE_T MinSize = GetMinPESize((PIMAGE_DOS_HEADER)PEPointer);
				(BYTE*)PEPointer += (MinSize > 0x1000) ? MinSize : 0x1000;
			}
			else
			{
				(BYTE*)PEPointer += sizeof(DWORD);
			}

			if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
				break;
		}
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return FALSE;
	}

	if (Count)
		return TRUE;

	return FALSE;
}

//**************************************************************************************
int DumpMemoryRaw(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	DWORD dwBytesWritten;
	HANDLE hOutputFile = NULL;
	PVOID BufferCopy = NULL;
	char *FullPathName = NULL;
	int ret = 0;

	BufferCopy = (PVOID)((BYTE*)calloc(Size, sizeof(BYTE)));

	if (BufferCopy == NULL)
	{
		DebugOutput("DumpMemory: Failed to allocate 0x%x bytes for buffer copy.\n", Size);
		goto end;
	}

	__try
	{
		memcpy(BufferCopy, Buffer, Size);
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		DebugOutput("DumpMemory: Exception occurred reading memory address 0x%p\n", Buffer);
		goto end;
	}

	FullPathName = GetName();

	hOutputFile = CreateFile(FullPathName, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);

	if (hOutputFile == INVALID_HANDLE_VALUE)
	{
		if (GetLastError() == ERROR_FILE_EXISTS)
			DebugOutput("DumpMemory: Payload name exists already: %s", FullPathName);
		else
			ErrorOutput("DumpMemory: Could not create Payload");
		goto end;
	}

	dwBytesWritten = 0;

	if (FALSE == WriteFile(hOutputFile, BufferCopy, (DWORD)Size, &dwBytesWritten, NULL))
	{
		ErrorOutput("DumpMemory: WriteFile error on Payload");
		goto end;
	}

	ret = 1;

end:
	if (BufferCopy)
		free(BufferCopy);
	if (hOutputFile && hOutputFile != INVALID_HANDLE_VALUE)
		CloseHandle(hOutputFile);

	if (ret)
	{
		CapeMetaData->Address = Buffer;
		CapeMetaData->Size = Size;
		CapeOutputFile(FullPathName);
		DebugOutput("DumpMemory: Payload successfully created: %s (size %d bytes)", FullPathName, Size);
	}

	if (FullPathName)
		free(FullPathName);

	return ret;
}

//**************************************************************************************
int DumpMemory(PVOID Buffer, SIZE_T Size)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpMemory: Dump at 0x%p skipped due to dump limit %d", Buffer, g_config.dump_limit);
		return 1;
	}

	if (!Size)
		return 0;

	SIZE_T AccessibleSize = GetAccessibleSize(Buffer);

	if (!AccessibleSize)
		return 0;

	if (AccessibleSize < Size)
		Size = AccessibleSize;

	Size = (SIZE_T)ReverseScanForNonZero(Buffer, Size);

	if (!Size)
	{
		DebugOutput("DumpMemory: Nothing to dump at 0x%p!\n", Buffer);
		return 0;
	}

	if (!DumpMemoryRaw(Buffer, Size))
		return 0;

	DumpCount++;

	return 1;
}

//**************************************************************************************
BOOL DumpRegion(PVOID Address)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpRegion: Dump at 0x%p skipped due to dump limit %d", Address, g_config.dump_limit);
		return TRUE;
	}

	PVOID AllocationBase = GetAllocationBase(Address);
	SIZE_T AccessibleSize = GetAccessibleSize(Address);

	PVOID BaseAddress = GetBaseAddress(Address);
	SIZE_T RegionSize = GetRegionSize(Address);

	SIZE_T Offset = (SIZE_T)((PUCHAR)BaseAddress - (DWORD_PTR)AllocationBase);

#ifdef DEBUG_COMMENTS
	DebugOutput("DumpRegion: Address 0x%p AllocationBase 0x%p AccessibleSize %d, BaseAddress 0x%p, RegionSize %d\n", Address, AllocationBase, AccessibleSize, BaseAddress, RegionSize);
#endif

	CapeMetaData->Address = AllocationBase;

	if (!(CapeMetaData->TypeString && strlen(CapeMetaData->TypeString)) && (!CapeMetaData->DumpType || CapeMetaData->DumpType == UNPACKED_SHELLCODE))
		CapeMetaData->DumpType = UNPACKED_PE;

	// If PEs in range but not at AllocationBase dump as shellcode
	if (DumpPEsInRange(AllocationBase, AccessibleSize) && (IsDisguisedPEHeader(AllocationBase)) > 0)
	{
		DebugOutput("DumpRegion: Dumped PE image(s) from base address 0x%p, size %d bytes.\n", AllocationBase, AccessibleSize);
		return TRUE;
	}

	if (CapeMetaData->DumpType == UNPACKED_PE)
		CapeMetaData->DumpType = UNPACKED_SHELLCODE;

	if ((SIZE_T)((PUCHAR)Address - (PUCHAR)AllocationBase) < AccessibleSize && DumpMemory(AllocationBase, AccessibleSize))
	{
		if (address_is_in_stack(AllocationBase))
			DebugOutput("DumpRegion: Dumped stack region from 0x%p, size %d bytes.\n", AllocationBase, AccessibleSize);
		else
			DebugOutput("DumpRegion: Dumped entire allocation from 0x%p, size %d bytes.\n", AllocationBase, AccessibleSize);
		return TRUE;
	}
	else
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("DumpRegion: Failed to dump entire allocation from 0x%p size %d bytes.\n", AllocationBase, AccessibleSize);
#endif

		CapeMetaData->Address = BaseAddress;

		if (DumpMemory(BaseAddress, RegionSize))
		{
			if (address_is_in_stack(BaseAddress))
				DebugOutput("DumpRegion: Dumped stack region from 0x%p, size %d bytes.\n", BaseAddress, RegionSize);
			else
				DebugOutput("DumpRegion: Dumped region at 0x%p, size %d bytes.\n", BaseAddress, RegionSize);
			return TRUE;
		}
		else
		{
			DebugOutput("DumpRegion: Failed to dump region at 0x%p size %d bytes.\n", BaseAddress, RegionSize);
			return FALSE;
		}
	}
}

//**************************************************************************************
int DumpProcess(HANDLE hProcess, PVOID BaseAddress, PVOID NewEP, BOOL FixImports)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpProcess: Dump at 0x%p skipped due to dump limit %d", BaseAddress, g_config.dump_limit);
		return 1;
	}

	__try
	{
		if (!ScyllaDumpProcess(hProcess, (DWORD_PTR)BaseAddress, (DWORD_PTR)NewEP, FixImports))
			return 0;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}

	DumpCount++;
	return 1;
}

//**************************************************************************************
BOOL DumpRange(PVOID Address, SIZE_T Size)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpRange: Dump at 0x%p skipped due to dump limit %d", Address, g_config.dump_limit);
		return TRUE;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("DumpRange: Address 0x%p\n", Address);
#endif

	CapeMetaData->Address = Address;

	if (!(CapeMetaData->TypeString && strlen(CapeMetaData->TypeString)) && (!CapeMetaData->DumpType || CapeMetaData->DumpType == UNPACKED_SHELLCODE))
		CapeMetaData->DumpType = UNPACKED_PE;

	if (DumpPEsInRange(Address, Size))
	{
		DebugOutput("DumpRange: Dumped PE image(s) from address 0x%p, size %d bytes.\n", Address, Size);
		return TRUE;
	}

	if (CapeMetaData->DumpType == UNPACKED_PE)
		CapeMetaData->DumpType = UNPACKED_SHELLCODE;

	if (DumpMemory(Address, Size))
	{
		DebugOutput("DumpRange: Dumped 0x%p, size %d bytes.\n", Address, Size);
		return TRUE;
	}
	else
	{
		DebugOutput("DumpRange: Failed to dump from 0x%p size %d bytes.\n", Address, Size);
		return FALSE;
	}
}

//**************************************************************************************
int DumpPE(PVOID Buffer)
//**************************************************************************************
{
	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpPE: Dump at 0x%p skipped due to dump limit %d", Buffer, g_config.dump_limit);
		return 1;
	}

	__try
	{
		if (!ScyllaDumpPE((DWORD_PTR)Buffer))
			return 0;
	}
	__except(EXCEPTION_EXECUTE_HANDLER)
	{
		return 0;
	}

	DumpCount++;
	return 1;
}

//**************************************************************************************
int DumpImageInCurrentProcess(PVOID Address)
//**************************************************************************************
{
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeader = NULL;
	PVOID RegionCopy = NULL;
	DWORD dwProtect = 0;
	int RetVal = 0;

	pDosHeader = (PIMAGE_DOS_HEADER)Address;

	if (g_config.dump_limit && DumpCount >= g_config.dump_limit)
	{
		DebugOutput("DumpImageInCurrentProcess: Dump at 0x%p skipped due to dump limit %d", Address, g_config.dump_limit);
		return 1;
	}

	if (pDosHeader->e_magic != IMAGE_DOS_SIGNATURE || (*(DWORD*)((BYTE*)pDosHeader + pDosHeader->e_lfanew) != IMAGE_NT_SIGNATURE))
	{
		// We want to fix the PE header in the dump (for e.g. disassembly etc)
		SIZE_T RegionSize = GetAccessibleSize(Address);

		RegionCopy = calloc(RegionSize, sizeof(BYTE));

		if (!RegionCopy)
		{
			ErrorOutput("DumpImageInCurrentProcess: Failed to allocate memory page for PE header.\n");
			return 0;
		}

		__try
		{
			memcpy(RegionCopy, Address, RegionSize);
		}
		__except(EXCEPTION_EXECUTE_HANDLER)
		{
			DebugOutput("DumpImageInCurrentProcess: Exception occured copying PE header at 0x%p\n", Address);
			free(RegionCopy);
			return 0;
		}

		pDosHeader = (PIMAGE_DOS_HEADER)RegionCopy;

		DebugOutput("DumpImageInCurrentProcess: Disguised PE image (bad MZ and/or PE headers) at 0x%p\n", Address);

		if (!pDosHeader->e_lfanew)
		{
			// In case the header until and including 'PE' has been zeroed
			WORD* MachineProbe = (WORD*)&pDosHeader->e_lfanew;
			while ((PUCHAR)MachineProbe < (PUCHAR)pDosHeader + (PE_HEADER_LIMIT - offsetof(IMAGE_DOS_HEADER, e_lfanew)))
			{
				if (*MachineProbe == IMAGE_FILE_MACHINE_I386 || *MachineProbe == IMAGE_FILE_MACHINE_AMD64)
				{
					if ((PUCHAR)MachineProbe > (PUCHAR)pDosHeader + 3)
						pNtHeader = (PIMAGE_NT_HEADERS)((PUCHAR)MachineProbe - 4);
				}
				MachineProbe++;
			}

			if (pNtHeader)
				pDosHeader->e_lfanew = (LONG)((PUCHAR)pNtHeader - (PUCHAR)pDosHeader);
		}

		if (!pDosHeader->e_lfanew || pDosHeader->e_lfanew > PE_MAX_SIZE)
		{
			DebugOutput("DumpImageInCurrentProcess: Bad e_lfanew 0x%x\n", pDosHeader->e_lfanew);
			goto end;
		}

		*(WORD*)pDosHeader = IMAGE_DOS_SIGNATURE;
		*(DWORD*)((PUCHAR)pDosHeader + pDosHeader->e_lfanew) = IMAGE_NT_SIGNATURE;
	}


	if (IsPeImageRaw(RegionCopy ? RegionCopy : Address))
	{
		DebugOutput("DumpImageInCurrentProcess: Attempting to dump 'raw' PE image (process %d)\n", GetCurrentProcessId());

		CapeMetaData->Address = Address;

		if (!DumpPE(RegionCopy ? RegionCopy : Address))
			DebugOutput("DumpImageInCurrentProcess: Failed to dump 'raw' PE image from 0x%p, dumping memory region.\n", Address);
		else
			RetVal = 1;
	}
	else
	{
		DebugOutput("DumpImageInCurrentProcess: Attempting to dump virtual PE image.\n");

		CapeMetaData->Address = Address;

		if (!DumpProcess(GetCurrentProcess(), Address, 0, FALSE))
			DebugOutput("DumpImageInCurrentProcess: Failed to dump virtual PE image from 0x%p, dumping memory region.\n", Address);
		else
			RetVal = 1;
	}

end:
	if (RegionCopy)
		free(RegionCopy);

	return RetVal;
}

//**************************************************************************************
int DumpImageInCurrentProcessFixImports(PVOID BaseAddress, PVOID NewEP)
//**************************************************************************************
{
	return DumpProcess(NULL, BaseAddress, NewEP, TRUE);
}

//**************************************************************************************
int DumpCurrentProcessFixImports(PVOID NewEP)
//**************************************************************************************
{
	return DumpProcess(NULL, GetModuleHandle(NULL), NewEP, TRUE);
}

//**************************************************************************************
int DumpCurrentProcessNewEP(PVOID NewEP)
//**************************************************************************************
{
	return DumpProcess(NULL, GetModuleHandle(NULL), NewEP, FALSE);
}

//**************************************************************************************
int DumpCurrentProcess()
//**************************************************************************************
{
	return DumpProcess(NULL, GetModuleHandle(NULL), NULL, FALSE);
}

//**************************************************************************************
BOOL ReserveDotNetCacheDump(void)
//**************************************************************************************
{
	LONG Count;

	do {
		Count = (LONG)DotNetCacheDumpCount;
		if ((unsigned int)Count >= g_config.jit_dumps)
			return FALSE;
	} while (InterlockedCompareExchange((volatile LONG *)&DotNetCacheDumpCount, Count + 1, Count) != Count);

	return TRUE;
}

//**************************************************************************************
void ReleaseDotNetCacheDump(void)
//**************************************************************************************
{
	InterlockedDecrement((volatile LONG *)&DotNetCacheDumpCount);
}

//**************************************************************************************
void DumpInterestingRegions(MEMORY_BASIC_INFORMATION MemInfo)
//**************************************************************************************
{
	if (!MemInfo.BaseAddress)
		return;

	if (MemInfo.BaseAddress == (PVOID)g_our_dll_base)
		return;

	if (!IsAddressAccessible(MemInfo.BaseAddress))
		return;

	char ModulePath[MAX_PATH];
	BOOL MappedModule = GetMappedFileName(GetCurrentProcess(), MemInfo.AllocationBase, ModulePath, MAX_PATH);

	if (IsDotNetImage(MemInfo.BaseAddress) && !MappedModule && MemInfo.Protect == PAGE_READWRITE && MemInfo.Type == MEM_MAPPED && MemInfo.State == MEM_COMMIT)
	{
		DebugOutput("DumpInterestingRegions: Dumping .NET image at 0x%p.\n", MemInfo.BaseAddress);

		CapeMetaData->ModulePath = NULL;
		CapeMetaData->DumpType = UNPACKED_PE;
		CapeMetaData->Address = MemInfo.BaseAddress;

		DumpImageInCurrentProcess(MemInfo.BaseAddress);
	}

	// g_dotnet_jit is a lock-free set (lookup.c): lookup_get is safe against the
	// compileMethod hook adding to it concurrently. The jit_dumps budget is
	// shared with that hook and claimed atomically via ReserveDotNetCacheDump().
	if (lookup_get(&g_dotnet_jit, (ULONG_PTR)MemInfo.BaseAddress, 0))
	{
		CapeMetaData->ModulePath = NULL;
		CapeMetaData->DumpType = 0;
#ifdef _WIN64
		CapeMetaData->TypeString = ".NET JIT native cache (64-bit)";
#else
		CapeMetaData->TypeString = ".NET JIT native cache (32-bit)";
#endif
		CapeMetaData->Address = MemInfo.BaseAddress;

		if (!g_config.jit_dumps)
			DebugOutput("DumpInterestingRegions: Skipping .NET JIT native cache at 0x%p (jit-dumps=0)\n", MemInfo.BaseAddress);
		else if (!ReserveDotNetCacheDump())
			DebugOutput("DumpInterestingRegions: .NET JIT native cache dump limit hit: %d", g_config.jit_dumps);
		else if (DumpMemory(MemInfo.BaseAddress, GetAccessibleSize(MemInfo.BaseAddress)))
			DebugOutput("DumpInterestingRegions: Dumped .NET JIT native cache at 0x%p.\n", MemInfo.BaseAddress);
		else
			ReleaseDotNetCacheDump();
	}
}

//**************************************************************************************
int DoProcessDump()
//**************************************************************************************
{
	PUCHAR Address;
	MEMORY_BASIC_INFORMATION MemInfo;
	HANDLE FileHandle = NULL;
	char *FullDumpPath = NULL, *OutputFilename = NULL;
	wchar_t *ImagePath = NULL;
	PVOID NewImageBase = NULL;

	DWORD ThreadId = GetCurrentThreadId();

	if (!SystemInfo.dwPageSize)
		GetSystemInfo(&SystemInfo);

	if (!SystemInfo.dwPageSize)
	{
		ErrorOutput("DoProcessDump: Failed to obtain system page size.\n");
		return 0;
	}

	if (ProcessDumped)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("DoProcessDump: This process has already been dumped.\n");
#endif
		return 0;
	}

	// DumpCount limit no longer wanted at this stage
	DumpCount = 0;

	if (g_config.unpacker)
		DumpPendingPagedPERegions();

	if (g_config.procdump)
	{
		if (base_of_dll_of_interest)
		{
			ImageBase = (PVOID)base_of_dll_of_interest;
			ImagePath = g_config.file_of_interest;
		}
		else
		{
			NewImageBase = GetModuleHandle(NULL);
			if (ImageBase && ImageBase == NewImageBase)
				NewImageBase = NULL;
			ImagePath = our_process_path_w;
		}

		if (IsAddressAccessible(ImageBase))
		{
			if (g_config.procdump > 1 || VerifyCodeSection(ImageBase, ImagePath) < 1)
			{
				if (g_config.procdump < 2)
					DebugOutput("DoProcessDump: Code modification detected, dumping Imagebase at 0x%p.\n", ImageBase);
				else
					DebugOutput("DoProcessDump: Dumping Imagebase at 0x%p.\n", ImageBase);
				CapeMetaData->DumpType = PROCDUMP;
				__try
				{
					if (g_config.import_reconstruction)
						ProcessDumped = DumpImageInCurrentProcessFixImports(ImageBase, 0);
					else
						ProcessDumped = DumpImageInCurrentProcess(ImageBase);
				}
				__except(EXCEPTION_EXECUTE_HANDLER)
				{
					DebugOutput("DoProcessDump: Failed to dump main process image at 0x%p.\n", ImageBase);
					goto out;
				}
			}
			else
			{
				DebugOutput("DoProcessDump: Skipping process dump as code is identical on disk.\n");
				ProcessDumped = TRUE;
			}
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("DoProcessDump: Imagebase at 0x%p inaccessible.\n", ImageBase);
#endif
		if (NewImageBase && IsAddressAccessible(NewImageBase))
		{
			DebugOutput("DoProcessDump: Dumping 'new' Imagebase at 0x%p.\n", NewImageBase);
			CapeMetaData->DumpType = PROCDUMP;
			__try
			{
				if (g_config.import_reconstruction)
					ProcessDumped = DumpImageInCurrentProcessFixImports(NewImageBase, 0);
				else
					ProcessDumped = DumpImageInCurrentProcess(NewImageBase);
			}
			__except(EXCEPTION_EXECUTE_HANDLER)
			{
				DebugOutput("DoProcessDump: Failed to dump 'new' process image base at 0x%p.\n", NewImageBase);
				goto out;
			}
		}
#ifdef DEBUG_COMMENTS
		else if (NewImageBase)
			DebugOutput("DoProcessDump: Imagebase at 0x%p inaccessible.\n", NewImageBase);
#endif

		if (!ProcessDumped)
		{
			DebugOutput("DoProcessDump: Attempting raw dump of Imagebase at 0x%p.\n", ImageBase);
			ProcessDumped = DumpMemory(ImageBase, GetAccessibleSize(ImageBase));
		}
	}

	// For full-memory dumps, create the output file
	if (g_config.procmemdump)
	{
		FullDumpPath = GetResultsPath("memory");

		if (!FullDumpPath)
		{
			DebugOutput("DoProcessDump: Unable to get path to dump file directory.\n");
			goto out;
		}

		OutputFilename = (char*)calloc(MAX_PATH, sizeof(BYTE));

		sprintf_s(OutputFilename, MAX_PATH, "%u.dmp", CapeMetaData->Pid);

		PathAppend(FullDumpPath, OutputFilename);

		FileHandle = CreateFile(FullDumpPath, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);

		if (FileHandle == INVALID_HANDLE_VALUE)
		{
			DebugOutput("DoProcessDump: Unable to create dump file for full process memory dump.\n");
			goto out;
		}
#ifdef DEBUG_COMMENTS
		else
			DebugOutput("DoProcessDump: Saving full process memory dump to %s.\n", FullDumpPath);
#endif
	}

	if (!g_config.procdump && !g_config.procmemdump)
		return ProcessDumped;

	// Scan entire user-mode space for both full dump and 'interesting' regions
	for (Address = (PUCHAR)SystemInfo.lpMinimumApplicationAddress; Address < (PUCHAR)SystemInfo.lpMaximumApplicationAddress;)
	{
		if (!VirtualQuery(Address, &MemInfo, sizeof(MemInfo)))
		{
			Address += SystemInfo.dwPageSize;
			continue;
		}

		if (!(MemInfo.State & MEM_COMMIT) || !(MemInfo.Type & (MEM_IMAGE | MEM_MAPPED | MEM_PRIVATE)))
		{
			Address += MemInfo.RegionSize;
			continue;
		}

		if (g_config.procdump && MemInfo.BaseAddress != ImageBase && MemInfo.BaseAddress != NewImageBase && !is_in_dll_range((ULONG_PTR)Address))
			DumpInterestingRegions(MemInfo);

		if (g_config.procmemdump && !is_in_dll_range((ULONG_PTR)Address) && IsAddressAccessible((PVOID)Address) && !ScanForRulesCanary(MemInfo.BaseAddress, MemInfo.RegionSize))
		{
			LARGE_INTEGER BufferAddress;
			DWORD BytesWritten;
			PVOID TempBuffer;

			BufferAddress.QuadPart = (ULONGLONG)Address;
			TempBuffer = calloc(MemInfo.RegionSize, sizeof(BYTE));
			if (!TempBuffer)
			{
				DebugOutput("DoProcessDump: Error allocating memory for copy of region at 0x%p, size 0x%x.\n", MemInfo.BaseAddress, MemInfo.RegionSize);
				goto out;
			}

			__try
			{
				if (MemInfo.BaseAddress)
					memcpy(TempBuffer, MemInfo.BaseAddress, MemInfo.RegionSize);
				WriteFile(FileHandle, &BufferAddress, sizeof(BufferAddress), &BytesWritten, NULL);
				WriteFile(FileHandle, &(DWORD)MemInfo.RegionSize, sizeof(DWORD), &BytesWritten, NULL);
				WriteFile(FileHandle, &MemInfo.State, sizeof(MemInfo.State), &BytesWritten, NULL);
				WriteFile(FileHandle, &MemInfo.Type, sizeof(MemInfo.Type), &BytesWritten, NULL);
				WriteFile(FileHandle, &MemInfo.Protect, sizeof(MemInfo.Protect), &BytesWritten, NULL);
				WriteFile(FileHandle, TempBuffer, (DWORD)MemInfo.RegionSize, &BytesWritten, NULL);
				free(TempBuffer);
#ifdef DEBUG_COMMENTS
				if (BytesWritten != MemInfo.RegionSize)
					DebugOutput("DoProcessDump: Anomaly detected, wrote only 0x%x of 0x%x bytes to memory dump from region 0x%p.\n", BytesWritten, MemInfo.RegionSize, MemInfo.BaseAddress);
				//else
				//	DebugOutput("DoProcessDump: Added 0x%x byte region at 0x%p to memory dump (protect 0x%x).\n", MemInfo.RegionSize, MemInfo.BaseAddress, MemInfo.Protect);
#endif
			}
			__except(EXCEPTION_EXECUTE_HANDLER)
			{
				free(TempBuffer);
#ifdef DEBUG_COMMENTS
				DebugOutput("DoProcessDump: Exception attempting to dump region at 0x%p, size 0x%x.\n", MemInfo.BaseAddress, MemInfo.RegionSize);
#endif
			}
		}

		Address += MemInfo.RegionSize;
	}

out:
	if (g_config.procmemdump)
	{
		if (FileHandle)
		{
			CloseHandle(FileHandle);
			if (FullDumpPath)
				DoOutputFile(FullDumpPath);
			DebugOutput("DoProcessDump: Full process memory dump saved to file: %s.\n", FullDumpPath);
		}
		else
			DebugOutput("DoProcessDump: There was a problem saving full process memory dump to: %s.\n", FullDumpPath);
		if (OutputFilename)
			free(OutputFilename);
		if (FullDumpPath)
			free(FullDumpPath);
	}

	return ProcessDumped;
}

void RestoreHeaders()
{
	DWORD ImportsRVA, ImportsSize, SizeOfHeaders, dwProtect;
	PVOID BaseAddress, ImportsVA;
	PIMAGE_DOS_HEADER pDosHeader;
	PIMAGE_NT_HEADERS pNtHeaders;

	BaseAddress = GetModuleHandle(NULL);
	SizeOfHeaders = sizeof(IMAGE_NT_HEADERS);
	pDosHeader = (PIMAGE_DOS_HEADER)BaseAddress;
	pNtHeaders = (PIMAGE_NT_HEADERS)((PBYTE)BaseAddress + pDosHeader->e_lfanew);
	ImportsRVA = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
	ImportsSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
	ImportsVA = (PBYTE)BaseAddress + ImportsRVA;

	// Check if we have a PE header after import table
	if (!ImportsRVA || !ImportsSize || !IsAddressAccessible((PBYTE)ImportsVA + ImportsSize) || *(DWORD*)((PBYTE)ImportsVA + ImportsSize) != IMAGE_NT_SIGNATURE)
		return;

	hook_disable();

	// Set page permissions to allow writing of original headers
	if (!VirtualProtect((PBYTE)BaseAddress, SizeOfHeaders, PAGE_EXECUTE_READWRITE, &dwProtect))
	{
		ErrorOutput("RestoreHeaders: Failed to modify memory page protection of NtHeaders");
		hook_enable();
		return;
	}

	memcpy((PBYTE)BaseAddress + pDosHeader->e_lfanew, (PBYTE)ImportsVA + ImportsSize, SizeOfHeaders);

	// Restore original protection
	if (!VirtualProtect((PBYTE)BaseAddress, SizeOfHeaders, dwProtect, &dwProtect))
	{
		ErrorOutput("RestoreHeaders: Failed to restore previous memory page protection");
		hook_enable();
		return;
	}

	// Free memory
	if (!VirtualFree(ImportsVA, 0, MEM_RELEASE))
	{
		ErrorOutput("RestoreHeaders: Failed to free memory for patched IAT");
		hook_enable();
		return;
	}

	hook_enable();

	DebugOutput("RestoreHeaders: Restored original import table.\n");
}

static void EnableLoaderSnaps()
{
#ifdef _WIN64
	PBYTE _fltused = (PBYTE)GetProcAddress(GetModuleHandle("ntdll"), "_fltused");
	if (_fltused == NULL)
		return;
	DWORD* LdrpDebugFlags = (DWORD*)(_fltused - 0x10);
	if (!*LdrpDebugFlags)
		*LdrpDebugFlags = 1;
#else
	PBYTE LdrGetDllHandleEx = (PBYTE)GetProcAddress(GetModuleHandle("ntdll"), "LdrGetDllHandleEx");
	if (LdrGetDllHandleEx == NULL)
		return;
	DWORD* ShowSnaps = NULL;
	for (PBYTE p = LdrGetDllHandleEx; p < LdrGetDllHandleEx + 50; p++)
	{
		if (p[0] == 0xf6 && p[1] == 0x05 && p[6] == 0x09)
			ShowSnaps = *(DWORD**)(p+2);
	}
	if (!ShowSnaps)
		return;
	if (!*ShowSnaps)
		*ShowSnaps = 1;
#endif
}

void LoadWowMonitor()
{
	char capemon_x64Path[MAX_PATH] = "", capemon_x64Name[] = "capemon_x64.dll";

#ifdef STANDALONE

#ifndef _WIN64
    memset(capemon_x64Path, 0, MAX_PATH);

    strncpy_s(capemon_x64Path, MAX_PATH, capemon_x64Name, strlen(capemon_x64Name)+1);

	uint64_t capemon_x64 = LoadLibrary64(capemon_x64Path);
	if (capemon_x64)
		DebugOutput("LoadWowMonitor: Successfully loaded capemon_x64: 0x%p\n", capemon_x64);
    else
		DebugOutput("LoadWowMonitor: Failed to load capemon_x64.\n");
#else
#endif

#else

#ifndef _WIN64
    // Get path to 64-bit monitor
	memset(capemon_x64Path, 0, MAX_PATH);
    strncpy_s(capemon_x64Path, MAX_PATH, g_config.analyzer, strlen(g_config.analyzer)+1);

	if (strlen(capemon_x64Path) + strlen("\\dll\\") + strlen(capemon_x64Name) >= MAX_PATH)
	{
		DebugOutput("LoadWowMonitor: Error, monitor directory path too long.\n");
		return;
	}

    PathAppend(capemon_x64Path, "\\dll\\");
    PathAppend(capemon_x64Path, capemon_x64Name);

	uint64_t capemon_x64 = LoadLibrary64(capemon_x64Path);

	if (capemon_x64)
		DebugOutput("LoadWowMonitor: Successfully loaded capemon_x64: 0x%p\n", capemon_x64);
    else
		DebugOutput("LoadWowMonitor: Failed to load capemon_x64.\n");
#endif

#endif
}

void CAPE_post_init()
{
	if (g_config.syscall && ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6))
		NirvanaInit();

	if (g_config.debugger && InitialiseDebugger())
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("Post-init: Debugger initialised.\n");
#endif
		if (!g_config.base_on_apiname[0] && !loader_is_allowed(our_process_name)) {
			SetInitialBreakpoints(GetModuleHandle(NULL));
			
			// Go modules found by the init-time YARA scan (internal 'golang' rule) are instrumented now that the
			// debugger is up; later (e.g. unpacked) modules are handled directly from YaraCallback
			if (g_config.go_hooks) {
				extern void GoProcessPending(void);
				GoProcessPending();
			}
		}
	}
#ifdef DEBUG_COMMENTS
	else if (g_config.debugger)
		DebugOutput("Post-init: Failed to initialise debugger.\n");
#endif

	// Restore headers in case of IAT patching
	RestoreHeaders();

	if (g_config.unpacker)
		UnpackerInit();

#ifndef _WIN64
	if (g_config.wowmon)
		LoadWowMonitor();
#endif

	DebugOutput("%s-bit monitor loaded in process %d at 0x%p, thread %d, image base 0x%p, stack from 0x%p-0x%p\n", sizeof(void*) == 8 ? "64" : "32", CapeMetaData->Pid, g_our_dll_base, GetCurrentThreadId(), ImageBase, get_stack_bottom(), get_stack_top());

	char hash[65] = {0};
	GetSelfHash(hash);
	DebugOutput("Monitor version: \"%s\" (%s-bit) SHA-256: %s\n", g_capemon_version, sizeof(void*) == 8 ? "64" : "32", hash);

	char CommandLine[MAX_UNICODE_PATH];
	SanitiseString(CommandLine, GetCommandLineA(), sizeof(CommandLine));
	DebugOutput("Commandline: %s\n", CommandLine);
}

void CAPE_init()
{
	CapeMetaData = (PCAPEMETADATA)calloc(sizeof(CAPEMETADATA), sizeof(BYTE));
	CapeMetaData->Pid = GetCurrentProcessId();
	CapeMetaData->PPid = parent_process_id();

	CapeMetaData->ProcessPath = (char*)calloc(MAX_PATH, sizeof(BYTE));
	if (CapeMetaData->ProcessPath)
	{
		SanitiseString(CapeMetaData->ProcessPath, CapeMetaData->ProcessPath, MAX_PATH);
		WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, (LPCWSTR)our_process_path_w, (int)wcslen(our_process_path_w)+1, CapeMetaData->ProcessPath, MAX_PATH, NULL, NULL);
	}

	if (g_config.typestring)
		CapeMetaData->TypeString = g_config.typestring;

	ProcessDumped = FALSE;
	DumpCount = 0;

	if (g_config.snaps)
		EnableLoaderSnaps();

	YaraInit();

	ImageBase = GetModuleHandle(NULL);

	if (g_config.yarascan)
		YaraScan(ImageBase, GetAccessibleSize(ImageBase));

	if (g_config.yarascan && ImageBaseRemapped)
	{
		HANDLE FileHandle = CreateFileW(our_process_path_w, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
		if (FileHandle == INVALID_HANDLE_VALUE)
		{
			ErrorOutput("CAPE_init: Unable to open main executable image");
			goto Finish;
		}

		DWORD FileSize = GetFileSize(FileHandle, NULL);
		if (FileSize == INVALID_FILE_SIZE)
		{
			ErrorOutput("CAPE_init: Unable to get size of main executable image");
			goto Finish;
		}

		HANDLE MappingHandle = CreateFileMapping(FileHandle, NULL, PAGE_READONLY, 0, 0, NULL);
		if (MappingHandle == NULL)
		{
			ErrorOutput("CAPE_init: Unable to create file mapping of main executable image");
			goto Finish;
		}

		LPVOID Mapped = MapViewOfFile(MappingHandle, FILE_MAP_READ, 0, 0, FileSize);
		if (Mapped == NULL)
		{
			ErrorOutput("CAPE_init: Unable to map main executable image");
			goto Finish;
		}

		DebugOutput("CAPE_init: Main executable image temporarily remapped for scanning at 0x%p", Mapped);

		YaraScan(Mapped, GetAccessibleSize(ImageBase));

Finish:
		if (Mapped) UnmapViewOfFile(Mapped);
		if (MappingHandle) CloseHandle(MappingHandle);
		if (FileHandle && FileHandle != INVALID_HANDLE_VALUE) CloseHandle(FileHandle);
	}

	OSVersion.dwOSVersionInfoSize = sizeof(OSVERSIONINFO);

#pragma warning(suppress : 4996)
	if (!GetVersionEx(&OSVersion))
	{
		ErrorOutput("CAPE_init: Failed to get OS version");
		return;
	}

	if (g_config.amsidump && ((OSVersion.dwMajorVersion == 6 && OSVersion.dwMinorVersion > 1) || OSVersion.dwMajorVersion > 6))
		AmsiDumperInit((HMODULE)g_our_dll_base);

	return;
}
