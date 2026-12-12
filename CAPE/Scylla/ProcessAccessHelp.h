#pragma once

#include <windows.h>
#include <tlhelp32.h>
#include <vector>

/************************************************************************/
/* Zydis                                                                */
/************************************************************************/
#include <disasm.h>

struct ScyllaInsn {
	DWORD_PTR addr;
	const BYTE * bytes;
	ZydisDecodedInstruction insn;
	ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
	bool valid;
};

// The number of the array of instructions the decoder function will use to return the disassembled instructions.
// Play with this value for performance...
#define MAX_INSTRUCTIONS (200)

/************************************************************************/

class ApiInfo;

class ModuleInfo
{
public:

	CHAR fullPath[MAX_PATH];
	DWORD_PTR modBaseAddr;
	DWORD modBaseSize;
	CHAR DirectoryName[MAX_PATH];

	bool isAlreadyParsed;
	bool parsing;

	/*
	  for iat rebuilding with duplicate entries:

	  ntdll = low priority
	  kernelbase = low priority
	  SHLWAPI = low priority

	  kernel32 = high priority
	  
	  priority = 1 -> normal/high priority
	  priority = 0 -> low priority
	*/
	int priority;

	std::vector<ApiInfo *> apiList;

	ModuleInfo()
	{
		modBaseAddr = 0;
		modBaseSize = 0;
		priority = 1;
		isAlreadyParsed = false;
		parsing = false;
	}

	const CHAR * getFilename() const
	{
		const CHAR* slash = strrchr(fullPath, L'\\');
		if(slash)
		{
			return slash+1;
		}
		return fullPath;
	}
};

class ApiInfo
{
public:

	char name[MAX_PATH];
	WORD hint;
	DWORD_PTR va;
	DWORD_PTR rva;
	WORD ordinal;
	bool isForwarded;
	ModuleInfo * module;
};

class ProcessAccessHelp
{
public:

	static HANDLE hProcess; //OpenProcess handle to target process

	static DWORD_PTR targetImageBase;
	static DWORD_PTR targetSizeOfImage;
	static DWORD_PTR maxValidAddress;

	static ModuleInfo * selectedModule;

	static std::vector<ModuleInfo> moduleList; //target process module list
	static std::vector<ModuleInfo> ownModuleList; //own module list

	static const size_t PE_HEADER_BYTES_COUNT = 2000;

	static BYTE fileHeaderFromDisk[PE_HEADER_BYTES_COUNT];


	//for decomposer
	static ScyllaInsn decomposerResult[MAX_INSTRUCTIONS];
	static unsigned int decomposerInstructionsCount;

	//Zydis :: Decoded instruction information.
	static DISASM_INST decodedInstructions[MAX_INSTRUCTIONS];
	static unsigned int decodedInstructionsCount;
#ifdef _WIN64
	static const int is64 = 1;
#else
	static const int is64 = 0;
#endif

	/*
	 * Open a new process handle
	 */
	static bool openProcessHandle(DWORD dwPID);

	static HANDLE NativeOpenProcess(DWORD dwDesiredAccess, DWORD dwProcessId);

	static void closeProcessHandle();

	/*
	 * Get all modules from a process
	 */
	static bool getProcessModules(HANDLE hProcess, std::vector<ModuleInfo> &moduleList);


	/*
	 * file mapping view with different access level
	 */
	static LPVOID createFileMappingViewRead(const CHAR * filePath);
	static LPVOID createFileMappingViewFull(const CHAR * filePath);

	/*
	 * Create a file mapping view of a file 
	 */
	static LPVOID createFileMappingView(const CHAR * filePath, DWORD accessFile, DWORD flProtect, DWORD accessMap);

	/*
	 * Read memory from target process
	 */
	static bool readMemoryFromProcess(DWORD_PTR address, SIZE_T size, LPVOID dataBuffer);
	static bool writeMemoryToProcess(DWORD_PTR address, SIZE_T size, LPVOID dataBuffer);

	/*
	 * Read memory from target process and ignore no data pages
	 */
	static bool readMemoryPartlyFromProcess(DWORD_PTR address, SIZE_T size, LPVOID dataBuffer);

	/*
	 * Read memory from file
	 */
	static bool readMemoryFromFile(HANDLE hFile, LONG offset, DWORD size, LPVOID dataBuffer);

	/*
	 * Write memory to file
	 */
	static bool writeMemoryToFile(HANDLE hFile, LONG offset, DWORD size, LPCVOID dataBuffer);


	/*
	 * Write memory to new file
	 */
	static bool writeMemoryToNewFile(const CHAR * file,DWORD size, LPCVOID dataBuffer);

	/*
	 * Write memory to file end
	 */
	static bool writeMemoryToFileEnd(HANDLE hFile, DWORD size, LPCVOID dataBuffer);

	/*
	 * Disassemble Memory
	 */
	static bool disassembleMemory(BYTE * dataBuffer, SIZE_T bufferSize, DWORD_PTR startOffset);

	static bool decomposeMemory(BYTE * dataBuffer, SIZE_T bufferSize, DWORD_PTR startAddress, SIZE_T * bytesConsumed = NULL);

	/*
	 * Search for pattern
	 */
	static DWORD_PTR findPattern(DWORD_PTR startOffset, DWORD size, BYTE * pattern, const char * mask);

	/*
	 * Get process ID by process name
	 */
	static DWORD getProcessByName(const CHAR * processName);

	/*
	 * Get memory region from address
	 */
	static bool getMemoryRegionFromAddress(DWORD_PTR address, DWORD_PTR * memoryRegionBase, SIZE_T * memoryRegionSize);


	/*
	 * Read PE Header from file
	 */
	static bool readHeaderFromFile(BYTE * buffer, DWORD bufferSize, const CHAR * filePath);

	static bool readHeaderFromCurrentFile(const CHAR * filePath);

	/*
	 * Get real sizeOfImage value
	 */
	static SIZE_T getSizeOfImageProcess(HANDLE processHandle, DWORD_PTR moduleBase);

	/*
	 * Get real sizeOfImage value current process
	 */
	static bool getSizeOfImageCurrentProcess();

	static LONGLONG getFileSize(HANDLE hFile);
	static LONGLONG getFileSize(const CHAR * filePath);

	static DWORD getEntryPointFromFile(const CHAR * filePath);

	static bool createBackupFile(const CHAR * filePath);

	static DWORD getModuleHandlesFromProcess(const HANDLE hProcess, HMODULE ** hMods );

	static void setCurrentProcessAsTarget();

	static bool suspendProcess();
	static bool resumeProcess();
	static bool terminateProcess();
	static bool isPageExecutable( DWORD Protect );
	static bool isPageAccessable( DWORD Protect );
	static SIZE_T getSizeOfImageProcessNative( HANDLE processHandle, DWORD_PTR moduleBase );
};
