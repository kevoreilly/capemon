#pragma once

#include <windows.h>

#ifdef __cplusplus
extern "C" {
#endif

// Structurally resolves internal ntdll.dll targets from exported anchors using
// PE .pdata function bounds and distorm instruction decoding (no byte signatures).

PVOID ResolveVdbgPrintInternal(HMODULE hNtdll);

#ifdef _WIN64
BOOL ResolveNtdllLocks(
	HMODULE hNtdll,
	PVOID *OutInvFTLock,
	PVOID *OutMrdataLock,
	PVOID *OutDynFTLock
);

PVOID ResolveLdrpCallInitRoutine(HMODULE hNtdll);
#endif

#ifdef __cplusplus
}
#endif
