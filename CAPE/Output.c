/*
CAPE - Config And Payload Extraction
Copyright(C) 2015, 2016 Context Information Security. (kevin.oreilly@contextis.com)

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
#include <time.h>
#include <stdio.h>
#include <tchar.h>
#include <windows.h>
#include <Shlwapi.h>
#include "CAPE.h"
#include "..\alloc.h"
#include "..\pipe.h"
#include "..\config.h"

//#define DEBUG_COMMENTS
#define MAX_INT_STRING_LEN	10 // 4294967294
#define BUFFER_SIZE			2*MAX_PATH

TCHAR DebugBuffer[BUFFER_SIZE];
TCHAR PipeBuffer[BUFFER_SIZE];
TCHAR ErrorBuffer[BUFFER_SIZE];
char *StringsFile;

extern char* GetResultsPath(char* FolderName);
extern BOOL is_wow64_process(void);
extern BOOL is_64bit_os;
extern BOOL StopTrace;
extern struct CapeMetadata *CapeMetaData;
extern ULONG_PTR base_of_dll_of_interest;
HANDLE DebuggerLog, Strings;
static volatile LONG DebuggerLogFailed;
static volatile LONG StringsLogFailed;

//**************************************************************************************
void OutputString(_In_ LPCTSTR lpOutputString, va_list args)
//**************************************************************************************
{
	if (g_config.disable_logging)
		return;

	memset(DebugBuffer, 0, sizeof(DebugBuffer));
	_vsntprintf_s(DebugBuffer, BUFFER_SIZE, _TRUNCATE, lpOutputString, args);

	if (g_config.standalone)
		OutputDebugString(DebugBuffer);
	else
	{
		memset(PipeBuffer, 0, sizeof(PipeBuffer));
#ifdef _WIN64
		if (is_64bit_os && is_wow64_process())
			_sntprintf_s(PipeBuffer, BUFFER_SIZE, _TRUNCATE, "DEBUG:%u_x64: %s", GetCurrentProcessId(), DebugBuffer);
		else
#endif
		_sntprintf_s(PipeBuffer, BUFFER_SIZE, _TRUNCATE, "DEBUG:%u: %s", GetCurrentProcessId(), DebugBuffer);
		pipe(PipeBuffer, strlen(PipeBuffer));
	}
	return;
}

//**************************************************************************************
void DebugOutput(_In_ LPCTSTR lpOutputString, ...)
//**************************************************************************************
{
	va_list args;
	va_start(args, lpOutputString);
	OutputString(lpOutputString, args);
	va_end(args);
	return;
}

//**************************************************************************************
void ErrorOutput(_In_ LPCTSTR lpOutputString, ...)
//**************************************************************************************
{
	va_list args;
	LPVOID lpMsgBuf = NULL;
	DWORD ErrorCode;

	if (g_config.disable_logging)
		return;

	ErrorCode = GetLastError();
	va_start(args, lpOutputString);

	FormatMessage(
		FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
		NULL,
		ErrorCode,
		MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
		(LPTSTR)&lpMsgBuf,
		0,
		NULL);

	memset(DebugBuffer, 0, sizeof(DebugBuffer));
	_vsntprintf_s(DebugBuffer, BUFFER_SIZE, _TRUNCATE, lpOutputString, args);

	memset(ErrorBuffer, 0, sizeof(ErrorBuffer));
	_sntprintf_s(ErrorBuffer, BUFFER_SIZE, _TRUNCATE, "Error %u (0x%x) - %s: %s", ErrorCode, ErrorCode, DebugBuffer, lpMsgBuf ? (char*)lpMsgBuf : "");
	if (lpMsgBuf)
		LocalFree(lpMsgBuf);
	if (g_config.standalone)
		OutputDebugString(ErrorBuffer);
	else
	{
		memset(PipeBuffer, 0, sizeof(PipeBuffer));
		_sntprintf_s(PipeBuffer, BUFFER_SIZE, _TRUNCATE, "DEBUG:%s", ErrorBuffer);
		pipe(PipeBuffer, strlen(PipeBuffer));
	}

	va_end(args);

	return;
}

//**************************************************************************************
void DoOutputFile(_In_ LPCTSTR lpOutputFile)
//**************************************************************************************
{
	TCHAR OutputBuffer[BUFFER_SIZE];
	memset(OutputBuffer, 0, sizeof(OutputBuffer));
	_sntprintf_s(OutputBuffer, MAX_PATH, _TRUNCATE, "FILE_DUMP:%s", lpOutputFile);
	pipe(OutputBuffer, strlen(OutputBuffer));
	return;
}

//**************************************************************************************
void CapeOutputFile(_In_ LPCTSTR lpOutputFile)
//**************************************************************************************
{
	SIZE_T BufferSize;
	char *MetadataString;

	if (CapeMetaData && CapeMetaData->DumpType == PROCDUMP)
	{
		BufferSize = 4 * (MAX_PATH + MAX_INT_STRING_LEN + 2) + 2; //// max size string can be

		MetadataString = calloc(BufferSize, sizeof(BYTE));

		// if our file of interest is a dll, we need to update cape module path now
		if (base_of_dll_of_interest)
		{
			if (g_config.file_of_interest == NULL)
			{
				DebugOutput("CAPE Error: g_config.file_of_interest is NULL.\n", g_config.file_of_interest);
				return;
			}

			CapeMetaData->ModulePath = (char*)calloc(MAX_PATH, sizeof(BYTE));
			WideCharToMultiByte(CP_ACP, WC_NO_BEST_FIT_CHARS, (LPCWSTR)g_config.file_of_interest, (int)wcslen(g_config.file_of_interest)+1, CapeMetaData->ModulePath, MAX_PATH, NULL, NULL);
		}
		else
			CapeMetaData->ModulePath = CapeMetaData->ProcessPath;

		// This metadata format is specific to process dumps
		_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath);

		memset(DebugBuffer, 0, sizeof(DebugBuffer));
		_sntprintf_s(DebugBuffer, MAX_PATH, _TRUNCATE, "Process dump output file: %s", lpOutputFile);
		if (g_config.standalone)
			OutputDebugString(DebugBuffer);
		else
		{
			char OutputBuffer[BUFFER_SIZE];
			memset(OutputBuffer, 0, sizeof(OutputBuffer));
			_snprintf_s(OutputBuffer, BUFFER_SIZE, _TRUNCATE, "FILE_DUMP:%s|%u|%u|%s", lpOutputFile, CapeMetaData->Pid, CapeMetaData->PPid, MetadataString);
			pipe(OutputBuffer, strlen(OutputBuffer));
		}
	}
	else if (CapeMetaData && CapeMetaData->DumpType != PROCDUMP)
	{
		BufferSize = 4 * (MAX_PATH + MAX_INT_STRING_LEN + 2) + 2; //// max size string can be

		MetadataString = calloc(BufferSize, sizeof(BYTE));

		if (!CapeMetaData->ProcessPath)
			CapeMetaData->ProcessPath = "Unknown path";
		CapeMetaData->ModulePath = CapeMetaData->ProcessPath;

		if (!CapeMetaData->DumpType && CapeMetaData->TypeString && strlen(CapeMetaData->TypeString))
		{
			CapeMetaData->DumpType = TYPE_STRING;
			_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?%s;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath, CapeMetaData->TypeString);
		}
		else if (CapeMetaData->DumpType == UNPACKED_PE || CapeMetaData->DumpType == UNPACKED_SHELLCODE)
		{
			// Unpacker-specific format
			_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?0x%p;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath, CapeMetaData->Address);
		}
		else if (CapeMetaData->DumpType == INJECTION_PE || CapeMetaData->DumpType == INJECTION_SHELLCODE)
		{
			if (CapeMetaData->TargetProcess)
			// Injection-specific format
				_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?%s;?%u;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath, CapeMetaData->TargetProcess, CapeMetaData->TargetPid);
			else
			{
				DebugOutput("Output: TargetProcess missing for dump from process %d", CapeMetaData->Pid);
				_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath);
			}
		}
		else
			_snprintf_s(MetadataString, BufferSize, BufferSize, "%u;?%s;?%s;?", CapeMetaData->DumpType, CapeMetaData->ProcessPath, CapeMetaData->ModulePath);

		if (g_config.standalone)
		{
			memset(DebugBuffer, 0, sizeof(DebugBuffer));
			_sntprintf_s(DebugBuffer, MAX_PATH, _TRUNCATE, "CAPE Output file: %s", lpOutputFile);
			OutputDebugString(DebugBuffer);
		}
		else
		{
			char OutputBuffer[BUFFER_SIZE];
			memset(OutputBuffer, 0, sizeof(OutputBuffer));
			_sntprintf_s(OutputBuffer, BUFFER_SIZE, _TRUNCATE, "FILE_CAPE:%s|%u|%u|%s", lpOutputFile, CapeMetaData->Pid, CapeMetaData->PPid, MetadataString);
			pipe(OutputBuffer, strlen(OutputBuffer));
		}
	}
	else
		DebugOutput("No CAPE metadata (or wrong type) for file: %s\n", lpOutputFile);

	CapeMetaData->DumpType = 0;

	return;
}

//**************************************************************************************
void DebuggerOutput(_In_ LPCTSTR lpOutputString, ...)
//**************************************************************************************
{
	va_list args;
	char *Character;
	HANDLE hLog;
	CHAR Line[BUFFER_SIZE];
	DWORD BytesWritten = 0;

	if (g_config.no_logs > 1 || StopTrace)
		return;

	va_start(args, lpOutputString);

	if (g_config.no_logs)
	{
		OutputString(lpOutputString, args);
		va_end(args);
		return;
	}

	hLog = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&DebuggerLog, NULL, NULL);
	if (!hLog)
	{
		if (InterlockedCompareExchange(&DebuggerLogFailed, 0, 0))
		{
			va_end(args);
			return;
		}

		char *FullPathName = GetResultsPath("debugger");
		CHAR OutputFilename[MAX_PATH];

		if (!FullPathName)
		{
			ErrorOutput("DebuggerOutput: failed to obtain debugger results path");
			va_end(args);
			return;
		}

		sprintf_s(OutputFilename, sizeof(OutputFilename), "%u.log", GetCurrentProcessId());
		PathAppend(FullPathName, OutputFilename);

		hLog = CreateFile(FullPathName, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if (hLog == INVALID_HANDLE_VALUE)
		{
			ErrorOutput("DebuggerOutput: Unable to open debugger logfile %s", FullPathName);
			free(FullPathName);
			InterlockedExchange(&DebuggerLogFailed, 1);
			va_end(args);
			return;
		}

		if (InterlockedCompareExchangePointer((PVOID volatile *)&DebuggerLog, hLog, NULL) != NULL)
		{
			CloseHandle(hLog);
			hLog = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&DebuggerLog, NULL, NULL);
		}
		else
		{
			time_t Time;
			CHAR TimeBuffer[64];
			CHAR HeaderLine[BUFFER_SIZE];
			DWORD HeaderWritten = 0;

			DebugOutput("DebuggerOutput: Debugger logfile %s.\n", FullPathName);

			time(&Time);
			memset(HeaderLine, 0, sizeof(HeaderLine));
			ctime_s(TimeBuffer, sizeof(TimeBuffer), (const time_t *)&Time);
			_snprintf_s(HeaderLine, MAX_PATH, _TRUNCATE, "CAPE Sandbox - Debugger log: %s" , TimeBuffer);
			WriteFile(hLog, HeaderLine, (DWORD)strlen(HeaderLine), &HeaderWritten, NULL);
			while (*lpOutputString == 0x0a)
				lpOutputString++;
		}

		free(FullPathName);
	}

	if (hLog != NULL && hLog != INVALID_HANDLE_VALUE)
	{
		memset(Line, 0, sizeof(Line));
		_vsnprintf_s(Line, MAX_PATH, _TRUNCATE, lpOutputString, args);
		Character = Line;
		while (*Character)
		{   // Restrict to ASCII range
			if (*Character < 0x0a || *Character > 0x7E)
				*Character = 0x3F;  // '?'
			Character++;
		}
		WriteFile(hLog, Line, (DWORD)strlen(Line), &BytesWritten, NULL);
	}

	va_end(args);

	return;
}

//**************************************************************************************
void StringsOutput(_In_ LPCTSTR lpOutputString, ...)
//**************************************************************************************
{
	va_list args;
	char *Character;
	HANDLE hStrings;
	CHAR Line[BUFFER_SIZE];
	DWORD BytesWritten = 0;

	va_start(args, lpOutputString);

	hStrings = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&Strings, NULL, NULL);
	if (!hStrings)
	{
		if (InterlockedCompareExchange(&StringsLogFailed, 0, 0))
		{
			va_end(args);
			return;
		}

		char *FilePath = (char *)InterlockedCompareExchangePointer((PVOID volatile *)&StringsFile, NULL, NULL);
		if (!FilePath)
		{
			char *NewPath = GetResultsPath("CAPE");
			CHAR OutputFilename[MAX_PATH];

			if (!NewPath)
			{
				ErrorOutput("StringsOutput: failed to obtain CAPE results path");
				va_end(args);
				return;
			}

			sprintf_s(OutputFilename, sizeof(OutputFilename), "%u.txt", GetCurrentProcessId());
			PathAppend(NewPath, OutputFilename);

			if (InterlockedCompareExchangePointer((PVOID volatile *)&StringsFile, NewPath, NULL) != NULL)
				free(NewPath);
			FilePath = (char *)InterlockedCompareExchangePointer((PVOID volatile *)&StringsFile, NULL, NULL);
		}

		hStrings = CreateFile(FilePath, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if (hStrings == INVALID_HANDLE_VALUE)
		{
			ErrorOutput("StringsOutput: Unable to open strings output file %s", FilePath);
			InterlockedExchange(&StringsLogFailed, 1);
			va_end(args);
			return;
		}

		if (InterlockedCompareExchangePointer((PVOID volatile *)&Strings, hStrings, NULL) != NULL)
		{
			CloseHandle(hStrings);
			hStrings = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&Strings, NULL, NULL);
		}
		else
			DebugOutput("StringsOutput: Output file %s.\n", FilePath);
	}

	if (hStrings != NULL && hStrings != INVALID_HANDLE_VALUE)
	{
		memset(Line, 0, sizeof(Line));
		_vsnprintf_s(Line, MAX_PATH, _TRUNCATE, lpOutputString, args);
		Character = Line;
		while (*Character)
		{   // Restrict to ASCII range
			if (*Character < 0x0a || *Character > 0x7E)
				*Character = 0x3F;  // '?'
			Character++;
		}

		DebuggerOutput("%.64s", Line);

		if (strlen(Line) + 1 < MAX_PATH)
			*Character = 0x0a;
		WriteFile(hStrings, Line, (DWORD)strlen(Line), &BytesWritten, NULL);
	}

	va_end(args);

	return;
}
