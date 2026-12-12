/*
CAPE - Config And Payload Extraction
Structural export-anchored resolver for internal ntdll.dll symbols and locks.

This program is free software : you can redistribute it and / or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.
*/

#include <string.h>
#include <windows.h>
#include <distorm.h>
#include <mnemonics.h>
#include "NtdllResolver.h"

#define DECODE_CHUNK_INSNS 128
#define MAX_FUNC_SCAN_BYTES 0x4000
#define MAX_CALLEES 64
#define MAX_LEAS 32
#define MAX_CALLERS 32

typedef struct _NTDLL_IMAGE_CTX {
	const BYTE *base;
	DWORD image_size;
	DWORD text_start;
	DWORD text_end;
	DWORD data_start;
	DWORD data_end;
	DWORD exp_rva;
	DWORD exp_size;
	const IMAGE_EXPORT_DIRECTORY *exp_dir;
#ifdef _WIN64
	const IMAGE_RUNTIME_FUNCTION_ENTRY *pdata;
	DWORD pdata_count;
#endif
} NTDLL_IMAGE_CTX;

static BOOL InitImageCtx(HMODULE hNtdll, NTDLL_IMAGE_CTX *ctx)
{
	const BYTE *base;
	const IMAGE_DOS_HEADER *dos;
	const IMAGE_NT_HEADERS *nt;
	const IMAGE_SECTION_HEADER *sec;
	WORD i;

	if (!hNtdll || !ctx)
		return FALSE;

	memset(ctx, 0, sizeof(*ctx));
	base = (const BYTE *)hNtdll;

	dos = (const IMAGE_DOS_HEADER *)base;
	if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || (DWORD)dos->e_lfanew > 0x1000)
		return FALSE;

	nt = (const IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
	if (nt->Signature != IMAGE_NT_SIGNATURE)
		return FALSE;

#ifdef _WIN64
	if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
		return FALSE;
#else
	if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
		return FALSE;
#endif

	ctx->base = base;
	ctx->image_size = nt->OptionalHeader.SizeOfImage;
	if (ctx->image_size < 0x2000)
		return FALSE;

	sec = IMAGE_FIRST_SECTION(nt);
	if ((const BYTE *)(sec + nt->FileHeader.NumberOfSections) > base + ctx->image_size)
		return FALSE;

	for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
	{
		DWORD va = sec[i].VirtualAddress;
		DWORD sz = sec[i].Misc.VirtualSize > sec[i].SizeOfRawData ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
		DWORD end;

		if (va >= ctx->image_size || sz == 0)
			continue;
		end = (sz > ctx->image_size - va) ? ctx->image_size : (va + sz);

		if (!memcmp(sec[i].Name, ".text\0\0\0", 8))
		{
			ctx->text_start = va;
			ctx->text_end = end;
		}
		else if (!memcmp(sec[i].Name, ".data\0\0\0", 8))
		{
			ctx->data_start = va;
			ctx->data_end = end;
		}
	}

	if (ctx->text_start == 0 || ctx->text_end <= ctx->text_start)
		return FALSE;

	if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXPORT)
	{
		const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
		if (dd->VirtualAddress && dd->Size >= sizeof(IMAGE_EXPORT_DIRECTORY) &&
			dd->VirtualAddress < ctx->image_size &&
			dd->Size <= ctx->image_size - dd->VirtualAddress)
		{
			ctx->exp_rva = dd->VirtualAddress;
			ctx->exp_size = dd->Size;
			ctx->exp_dir = (const IMAGE_EXPORT_DIRECTORY *)(base + dd->VirtualAddress);
		}
	}

	if (!ctx->exp_dir)
		return FALSE;

#ifdef _WIN64
	if (nt->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_EXCEPTION)
	{
		const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
		if (dd->VirtualAddress && dd->Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) &&
			dd->VirtualAddress < ctx->image_size &&
			dd->Size <= ctx->image_size - dd->VirtualAddress)
		{
			ctx->pdata = (const IMAGE_RUNTIME_FUNCTION_ENTRY *)(base + dd->VirtualAddress);
			ctx->pdata_count = dd->Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
		}
	}
#endif

	return TRUE;
}

static DWORD FindExportRva(const NTDLL_IMAGE_CTX *ctx, const char *name)
{
	const IMAGE_EXPORT_DIRECTORY *ed = ctx->exp_dir;
	const DWORD *names;
	const WORD *ordinals;
	const DWORD *funcs;
	DWORD lo, hi;

	if (!ed || !name || !ed->NumberOfNames || !ed->NumberOfFunctions)
		return 0;

	if (ed->AddressOfNames >= ctx->image_size ||
		ed->AddressOfNameOrdinals >= ctx->image_size ||
		ed->AddressOfFunctions >= ctx->image_size)
		return 0;
	if (ed->NumberOfNames > (ctx->image_size - ed->AddressOfNames) / sizeof(DWORD) ||
		ed->NumberOfNames > (ctx->image_size - ed->AddressOfNameOrdinals) / sizeof(WORD) ||
		ed->NumberOfFunctions > (ctx->image_size - ed->AddressOfFunctions) / sizeof(DWORD))
		return 0;

	names = (const DWORD *)(ctx->base + ed->AddressOfNames);
	ordinals = (const WORD *)(ctx->base + ed->AddressOfNameOrdinals);
	funcs = (const DWORD *)(ctx->base + ed->AddressOfFunctions);

	lo = 0;
	hi = ed->NumberOfNames;
	while (lo < hi)
	{
		DWORD mid = lo + (hi - lo) / 2;
		DWORD nrva = names[mid];
		int cmp;

		if (nrva >= ctx->image_size)
			return 0;
		cmp = strcmp((const char *)(ctx->base + nrva), name);
		if (cmp == 0)
		{
			WORD ord = ordinals[mid];
			DWORD rva;
			if (ord >= ed->NumberOfFunctions)
				return 0;
			rva = funcs[ord];
			// Reject forwarded exports pointing inside the export directory
			if (rva >= ctx->exp_rva && rva < ctx->exp_rva + ctx->exp_size)
				return 0;
			if (rva >= ctx->image_size)
				return 0;
			return rva;
		}
		if (cmp < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return 0;
}

#ifdef _WIN64

static BOOL AppendUniqueDword(DWORD *arr, DWORD *count, DWORD max_count, DWORD val)
{
	DWORD i;
	for (i = 0; i < *count; i++)
	{
		if (arr[i] == val)
			return TRUE;
	}
	if (*count >= max_count)
		return FALSE;
	arr[(*count)++] = val;
	return TRUE;
}

static BOOL ContainsDword(const DWORD *arr, DWORD count, DWORD val)
{
	DWORD i;
	for (i = 0; i < count; i++)
	{
		if (arr[i] == val)
			return TRUE;
	}
	return FALSE;
}

static BOOL IsExportedRva(const NTDLL_IMAGE_CTX *ctx, DWORD rva)
{
	const IMAGE_EXPORT_DIRECTORY *ed = ctx->exp_dir;
	const DWORD *funcs;
	DWORD i;

	if (!ed || !ed->NumberOfFunctions || ed->AddressOfFunctions >= ctx->image_size)
		return FALSE;
	if (ed->NumberOfFunctions > (ctx->image_size - ed->AddressOfFunctions) / sizeof(DWORD))
		return FALSE;

	funcs = (const DWORD *)(ctx->base + ed->AddressOfFunctions);
	for (i = 0; i < ed->NumberOfFunctions; i++)
	{
		if (funcs[i] == rva)
			return TRUE;
	}
	return FALSE;
}

static BOOL FindPdataBounds(const NTDLL_IMAGE_CTX *ctx, DWORD rva, DWORD *out_begin, DWORD *out_end)
{
	DWORD lo, hi;

	if (!ctx->pdata || ctx->pdata_count == 0)
		return FALSE;

	lo = 0;
	hi = ctx->pdata_count;
	while (lo < hi)
	{
		DWORD mid = lo + (hi - lo) / 2;
		DWORD b = ctx->pdata[mid].BeginAddress;
		DWORD e = ctx->pdata[mid].EndAddress;

		if (b == 0 && e == 0)
		{
			hi = mid;
			continue;
		}
		if (rva < b)
			hi = mid;
		else if (rva >= e)
			lo = mid + 1;
		else
		{
			if (b >= ctx->image_size || e <= b)
				return FALSE;
			if (e > ctx->image_size)
				e = ctx->image_size;
			if (e - b > MAX_FUNC_SCAN_BYTES)
				e = b + MAX_FUNC_SCAN_BYTES;
			*out_begin = b;
			*out_end = e;
			return TRUE;
		}
	}
	return FALSE;
}

static DWORD CollectDirectCalls64(const NTDLL_IMAGE_CTX *ctx, DWORD begin, DWORD end, DWORD *out_rvas, DWORD max_out)
{
	DWORD count = 0;
	DWORD cur = begin;

	if (begin >= end || end > ctx->image_size)
		return 0;

	while (cur < end)
	{
		_DInst insns[DECODE_CHUNK_INSNS];
		unsigned int used = 0, i;
		_CodeInfo ci;
		_DecodeResult res;

		ci.codeOffset = cur;
		ci.nextOffset = 0;
		ci.code = ctx->base + cur;
		ci.codeLen = (int)(end - cur);
		ci.dt = Decode64Bits;
		ci.features = DF_NONE;

		res = distorm_decompose(&ci, insns, DECODE_CHUNK_INSNS, &used);
		if (res == DECRES_INPUTERR || used == 0)
			break;

		for (i = 0; i < used; i++)
		{
			if (insns[i].flags == FLAG_NOT_DECODABLE)
				continue;
			if ((insns[i].opcode == I_CALL || insns[i].opcode == I_JMP) &&
				insns[i].ops[0].type == O_PC)
			{
				_OffsetType target = INSTRUCTION_GET_TARGET(&insns[i]);
				if (target >= ctx->text_start && target < ctx->text_end &&
					(target < begin || target >= end))
				{
					AppendUniqueDword(out_rvas, &count, max_out, (DWORD)target);
				}
			}
		}

		if (res == DECRES_SUCCESS || ci.nextOffset <= cur)
			break;
		cur = (DWORD)ci.nextOffset;
	}

	return count;
}

static DWORD CollectRipLeasInRange64(const NTDLL_IMAGE_CTX *ctx, DWORD begin, DWORD end, DWORD lo, DWORD hi, DWORD *out_rvas, DWORD max_out)
{
	DWORD count = 0;
	DWORD cur = begin;

	if (begin >= end || end > ctx->image_size || lo >= hi)
		return 0;

	while (cur < end)
	{
		_DInst insns[DECODE_CHUNK_INSNS];
		unsigned int used = 0, i;
		_CodeInfo ci;
		_DecodeResult res;

		ci.codeOffset = cur;
		ci.nextOffset = 0;
		ci.code = ctx->base + cur;
		ci.codeLen = (int)(end - cur);
		ci.dt = Decode64Bits;
		ci.features = DF_NONE;

		res = distorm_decompose(&ci, insns, DECODE_CHUNK_INSNS, &used);
		if (res == DECRES_INPUTERR || used == 0)
			break;

		for (i = 0; i < used; i++)
		{
			if (insns[i].flags == FLAG_NOT_DECODABLE)
				continue;
			if (insns[i].opcode == I_LEA && (insns[i].flags & FLAG_RIP_RELATIVE))
			{
				_OffsetType target = INSTRUCTION_GET_RIP_TARGET(&insns[i]);
				if (target >= lo && target < hi)
					AppendUniqueDword(out_rvas, &count, max_out, (DWORD)target);
			}
		}

		if (res == DECRES_SUCCESS || ci.nextOffset <= cur)
			break;
		cur = (DWORD)ci.nextOffset;
	}

	return count;
}

static BOOL FuncRefsRipRange64(const NTDLL_IMAGE_CTX *ctx, DWORD begin, DWORD end, DWORD lo, DWORD hi)
{
	DWORD cur = begin;

	if (begin >= end || end > ctx->image_size || lo >= hi)
		return FALSE;

	while (cur < end)
	{
		_DInst insns[DECODE_CHUNK_INSNS];
		unsigned int used = 0, i;
		_CodeInfo ci;
		_DecodeResult res;

		ci.codeOffset = cur;
		ci.nextOffset = 0;
		ci.code = ctx->base + cur;
		ci.codeLen = (int)(end - cur);
		ci.dt = Decode64Bits;
		ci.features = DF_NONE;

		res = distorm_decompose(&ci, insns, DECODE_CHUNK_INSNS, &used);
		if (res == DECRES_INPUTERR || used == 0)
			break;

		for (i = 0; i < used; i++)
		{
			if (insns[i].flags == FLAG_NOT_DECODABLE)
				continue;
			if (insns[i].flags & FLAG_RIP_RELATIVE)
			{
				_OffsetType target = INSTRUCTION_GET_RIP_TARGET(&insns[i]);
				if (target >= lo && target < hi)
					return TRUE;
			}
		}

		if (res == DECRES_SUCCESS || ci.nextOffset <= cur)
			break;
		cur = (DWORD)ci.nextOffset;
	}

	return FALSE;
}

static BOOL FuncHasIndirectCall64(const NTDLL_IMAGE_CTX *ctx, DWORD begin, DWORD end)
{
	DWORD cur = begin;

	if (begin >= end || end > ctx->image_size)
		return FALSE;

	while (cur < end)
	{
		_DInst insns[DECODE_CHUNK_INSNS];
		unsigned int used = 0, i;
		_CodeInfo ci;
		_DecodeResult res;

		ci.codeOffset = cur;
		ci.nextOffset = 0;
		ci.code = ctx->base + cur;
		ci.codeLen = (int)(end - cur);
		ci.dt = Decode64Bits;
		ci.features = DF_NONE;

		res = distorm_decompose(&ci, insns, DECODE_CHUNK_INSNS, &used);
		if (res == DECRES_INPUTERR || used == 0)
			break;

		for (i = 0; i < used; i++)
		{
			if (insns[i].flags == FLAG_NOT_DECODABLE)
				continue;
			if (insns[i].opcode == I_CALL && insns[i].ops[0].type != O_PC)
				return TRUE;
		}

		if (res == DECRES_SUCCESS || ci.nextOffset <= cur)
			break;
		cur = (DWORD)ci.nextOffset;
	}

	return FALSE;
}

static BOOL FuncContainsBytes4(const NTDLL_IMAGE_CTX *ctx, DWORD begin, DWORD end, BYTE b0, BYTE b1, BYTE b2, BYTE b3)
{
	DWORD p;
	if (begin >= end || end > ctx->image_size || end - begin < 4)
		return FALSE;
	for (p = begin; p <= end - 4; p++)
	{
		if (ctx->base[p] == b0 && ctx->base[p + 1] == b1 &&
			ctx->base[p + 2] == b2 && ctx->base[p + 3] == b3)
			return TRUE;
	}
	return FALSE;
}

static BOOL ResolveNtdllLocksInternal(
	const NTDLL_IMAGE_CTX *ctx,
	PVOID *OutInvFTLock,
	PVOID *OutMrdataLock,
	PVOID *OutDynFTLock)
{
	DWORD del_rva, ntprot_rva, ki_inv_rva;
	DWORD del_b, del_e;
	DWORD del_callees[MAX_CALLEES], del_callee_cnt;
	DWORD del_leas[MAX_LEAS], del_lea_cnt;
	DWORD mrdata_fn = 0, mrdata_lock = 0, dyn_lock = 0, inv_lock = 0;
	DWORD i;

	if (ctx->data_start == 0 || ctx->data_end <= ctx->data_start || !ctx->pdata)
		return FALSE;

	del_rva = FindExportRva(ctx, "RtlDeleteFunctionTable");
	ntprot_rva = FindExportRva(ctx, "NtProtectVirtualMemory");
	if (!del_rva || !ntprot_rva)
		return FALSE;

	if (!FindPdataBounds(ctx, del_rva, &del_b, &del_e))
		return FALSE;

	// Step 1: Locate LdrProtectMrdata (callee of RtlDeleteFunctionTable reaching
	// NtProtectVirtualMemory in 1-2 hops) and its unique .data LEA (LdrpMrdataLock).
	del_callee_cnt = CollectDirectCalls64(ctx, del_b, del_e, del_callees, MAX_CALLEES);
	for (i = 0; i < del_callee_cnt; i++)
	{
		DWORD b1, e1, c2s[MAX_CALLEES], c2_cnt, j;
		BOOL reaches_prot = FALSE;

		if (!FindPdataBounds(ctx, del_callees[i], &b1, &e1))
			continue;

		c2_cnt = CollectDirectCalls64(ctx, b1, e1, c2s, MAX_CALLEES);
		if (ContainsDword(c2s, c2_cnt, ntprot_rva))
		{
			reaches_prot = TRUE;
		}
		else
		{
			for (j = 0; j < c2_cnt; j++)
			{
				DWORD b2, e2, c3s[MAX_CALLEES], c3_cnt;
				if (!FindPdataBounds(ctx, c2s[j], &b2, &e2))
					continue;
				c3_cnt = CollectDirectCalls64(ctx, b2, e2, c3s, MAX_CALLEES);
				if (ContainsDword(c3s, c3_cnt, ntprot_rva))
				{
					reaches_prot = TRUE;
					break;
				}
			}
		}

		if (reaches_prot)
		{
			DWORD leas[MAX_LEAS];
			DWORD lea_cnt = CollectRipLeasInRange64(ctx, b1, e1, ctx->data_start, ctx->data_end, leas, MAX_LEAS);
			if (lea_cnt == 1)
			{
				mrdata_fn = b1;
				mrdata_lock = leas[0];
				break;
			}
		}
	}

	// Step 2: The single other .data LEA inside RtlDeleteFunctionTable is RtlpDynamicFunctionTableLock.
	if (mrdata_lock)
	{
		DWORD other_cnt = 0, other_val = 0;
		del_lea_cnt = CollectRipLeasInRange64(ctx, del_b, del_e, ctx->data_start, ctx->data_end, del_leas, MAX_LEAS);
		for (i = 0; i < del_lea_cnt; i++)
		{
			if (del_leas[i] != mrdata_lock)
			{
				other_val = del_leas[i];
				other_cnt++;
			}
		}
		if (other_cnt == 1)
			dyn_lock = other_val;
	}

	// Step 3: Locate LdrpInvertedFunctionTableSRWLock via callers of LdrProtectMrdata
	// that reference exported KiUserInvertedFunctionTable directly or via 1-hop callee.
	ki_inv_rva = FindExportRva(ctx, "KiUserInvertedFunctionTable");
	if (mrdata_fn && ki_inv_rva && ki_inv_rva + 0x20 <= ctx->image_size)
	{
		DWORD caller_begins[MAX_CALLERS], caller_ends[MAX_CALLERS];
		DWORD caller_cnt = 0;
		DWORD p;
		DWORD inv_cands[MAX_LEAS], inv_cand_cnt = 0;

		for (p = ctx->text_start; p + 5 <= ctx->text_end; p++)
		{
			BYTE op = ctx->base[p];
			if (op == 0xE8 || op == 0xE9)
			{
				INT32 disp;
				memcpy(&disp, ctx->base + p + 1, sizeof(disp));
				if ((DWORD)(p + 5 + disp) == mrdata_fn)
				{
					DWORD fb, fe;
					if (FindPdataBounds(ctx, p, &fb, &fe) && !ContainsDword(caller_begins, caller_cnt, fb))
					{
						if (caller_cnt < MAX_CALLERS)
						{
							caller_begins[caller_cnt] = fb;
							caller_ends[caller_cnt] = fe;
							caller_cnt++;
						}
					}
				}
			}
		}

		for (i = 0; i < caller_cnt; i++)
		{
			DWORD fb = caller_begins[i], fe = caller_ends[i];
			BOOL refs_ki = FuncRefsRipRange64(ctx, fb, fe, ki_inv_rva, ki_inv_rva + 0x20);
			if (!refs_ki)
			{
				DWORD subs[MAX_CALLEES], sub_cnt, j;
				sub_cnt = CollectDirectCalls64(ctx, fb, fe, subs, MAX_CALLEES);
				for (j = 0; j < sub_cnt; j++)
				{
					DWORD sb, se;
					if (FindPdataBounds(ctx, subs[j], &sb, &se) &&
						FuncRefsRipRange64(ctx, sb, se, ki_inv_rva, ki_inv_rva + 0x20))
					{
						refs_ki = TRUE;
						break;
					}
				}
			}
			if (refs_ki)
			{
				DWORD leas[MAX_LEAS], lea_cnt, j;
				DWORD non_mr_cnt = 0, non_mr_val = 0;
				lea_cnt = CollectRipLeasInRange64(ctx, fb, fe, ctx->data_start, ctx->data_end, leas, MAX_LEAS);
				for (j = 0; j < lea_cnt; j++)
				{
					if (leas[j] != mrdata_lock)
					{
						non_mr_val = leas[j];
						non_mr_cnt++;
					}
				}
				if (non_mr_cnt == 1)
					AppendUniqueDword(inv_cands, &inv_cand_cnt, MAX_LEAS, non_mr_val);
			}
		}

		if (inv_cand_cnt == 1)
			inv_lock = inv_cands[0];
	}

	if (OutInvFTLock && inv_lock && inv_lock <= ctx->image_size - sizeof(PVOID))
		*OutInvFTLock = (PVOID)(ctx->base + inv_lock);
	if (OutMrdataLock && mrdata_lock && mrdata_lock <= ctx->image_size - sizeof(PVOID))
		*OutMrdataLock = (PVOID)(ctx->base + mrdata_lock);
	if (OutDynFTLock && dyn_lock && dyn_lock <= ctx->image_size - sizeof(PVOID))
		*OutDynFTLock = (PVOID)(ctx->base + dyn_lock);

	return (inv_lock || mrdata_lock || dyn_lock) ? TRUE : FALSE;
}

static PVOID ResolveLdrpCallInitRoutineInternal(const NTDLL_IMAGE_CTX *ctx)
{
	DWORD st_rva, st_b, st_e;
	DWORD raw_callees[MAX_CALLEES], raw_cnt;
	DWORD st_callees[MAX_CALLEES], st_cnt = 0;
	DWORD excl[MAX_CALLEES], excl_cnt = 0;
	DWORD cands[MAX_CALLEES], cand_cnt = 0;
	DWORD i, j;

	if (!ctx->pdata)
		return NULL;

	st_rva = FindExportRva(ctx, "LdrShutdownThread");
	if (!st_rva || !FindPdataBounds(ctx, st_rva, &st_b, &st_e))
		return NULL;

	// Build exclusion list from LdrLockLoaderLock / LdrUnlockLoaderLock callees
	{
		static const char *const lock_exports[2] = { "LdrLockLoaderLock", "LdrUnlockLoaderLock" };
		for (i = 0; i < 2; i++)
		{
			DWORD erva = FindExportRva(ctx, lock_exports[i]);
			DWORD eb, ee;
			if (erva && FindPdataBounds(ctx, erva, &eb, &ee))
			{
				DWORD tmp[MAX_CALLEES], tcnt = CollectDirectCalls64(ctx, eb, ee, tmp, MAX_CALLEES);
				for (j = 0; j < tcnt; j++)
					AppendUniqueDword(excl, &excl_cnt, MAX_CALLEES, tmp[j]);
			}
		}
	}

	raw_cnt = CollectDirectCalls64(ctx, st_b, st_e, raw_callees, MAX_CALLEES);
	for (i = 0; i < raw_cnt; i++)
	{
		if (!IsExportedRva(ctx, raw_callees[i]) && !ContainsDword(excl, excl_cnt, raw_callees[i]))
			AppendUniqueDword(st_callees, &st_cnt, MAX_CALLEES, raw_callees[i]);
	}

	// Triangle invariant: LdrShutdownThread -> LdrpCallTlsInitializers -> LdrpCallInitRoutine
	// and LdrShutdownThread -> LdrpCallInitRoutine, verified by KUSER_SHARED_DATA 0x7FFE0384/85
	// (Win10 15063+) or indirect DllMain call (Win10 10240-14393).
	for (i = 0; i < st_cnt; i++)
	{
		DWORD cb, ce, subs[MAX_CALLEES], sub_cnt;
		if (!FindPdataBounds(ctx, st_callees[i], &cb, &ce))
			continue;
		sub_cnt = CollectDirectCalls64(ctx, cb, ce, subs, MAX_CALLEES);
		for (j = 0; j < sub_cnt; j++)
		{
			DWORD sub = subs[j], sb, se;
			BOOL valid = FALSE;

			if (sub == st_callees[i] || !ContainsDword(st_callees, st_cnt, sub))
				continue;
			if (!FindPdataBounds(ctx, sub, &sb, &se))
				continue;

			if (FuncContainsBytes4(ctx, sb, se, 0x84, 0x03, 0xFE, 0x7F) &&
				FuncContainsBytes4(ctx, sb, se, 0x85, 0x03, 0xFE, 0x7F))
			{
				valid = TRUE;
			}
			else if (FuncHasIndirectCall64(ctx, sb, se))
			{
				valid = TRUE;
			}
			else
			{
				DWORD s2[MAX_CALLEES], s2_cnt, k;
				s2_cnt = CollectDirectCalls64(ctx, sb, se, s2, MAX_CALLEES);
				for (k = 0; k < s2_cnt; k++)
				{
					DWORD b2, e2;
					if (!IsExportedRva(ctx, s2[k]) && FindPdataBounds(ctx, s2[k], &b2, &e2) &&
						FuncHasIndirectCall64(ctx, b2, e2))
					{
						valid = TRUE;
						break;
					}
				}
			}

			if (valid)
				AppendUniqueDword(cands, &cand_cnt, MAX_CALLEES, sb);
		}
	}

	if (cand_cnt == 1)
		return (PVOID)(ctx->base + cands[0]);
	return NULL;
}

BOOL ResolveNtdllLocks(
	HMODULE hNtdll,
	PVOID *OutInvFTLock,
	PVOID *OutMrdataLock,
	PVOID *OutDynFTLock)
{
	NTDLL_IMAGE_CTX ctx;

	if (OutInvFTLock)
		*OutInvFTLock = NULL;
	if (OutMrdataLock)
		*OutMrdataLock = NULL;
	if (OutDynFTLock)
		*OutDynFTLock = NULL;

	__try
	{
		if (!InitImageCtx(hNtdll, &ctx))
			return FALSE;
		return ResolveNtdllLocksInternal(&ctx, OutInvFTLock, OutMrdataLock, OutDynFTLock);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return FALSE;
	}
}

PVOID ResolveLdrpCallInitRoutine(HMODULE hNtdll)
{
	NTDLL_IMAGE_CTX ctx;

	__try
	{
		if (!InitImageCtx(hNtdll, &ctx))
			return NULL;
		return ResolveLdrpCallInitRoutineInternal(&ctx);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return NULL;
	}
}

#endif /* _WIN64 */

static PVOID ResolveVdbgPrintInternalCore(const NTDLL_IMAGE_CTX *ctx)
{
	DWORD exp_rva, begin, end;
	_DInst insns[64];
	unsigned int used = 0, i;
	_CodeInfo ci;
	_DecodeResult res;

	exp_rva = FindExportRva(ctx, "vDbgPrintExWithPrefix");
	if (!exp_rva || exp_rva < ctx->text_start || exp_rva >= ctx->text_end)
		return NULL;

#ifdef _WIN64
	if (!FindPdataBounds(ctx, exp_rva, &begin, &end))
	{
		begin = exp_rva;
		end = (exp_rva + 0x40 <= ctx->text_end) ? (exp_rva + 0x40) : ctx->text_end;
	}
	ci.dt = Decode64Bits;
#else
	begin = exp_rva;
	end = (exp_rva + 0x40 <= ctx->text_end) ? (exp_rva + 0x40) : ctx->text_end;
	ci.dt = Decode32Bits;
#endif

	ci.codeOffset = begin;
	ci.nextOffset = 0;
	ci.code = ctx->base + begin;
	ci.codeLen = (int)(end - begin);
	ci.features = DF_NONE;

	res = distorm_decompose(&ci, insns, 64, &used);
	if (res == DECRES_INPUTERR || used == 0)
		return NULL;

	for (i = 0; i < used; i++)
	{
		if (insns[i].flags == FLAG_NOT_DECODABLE)
			break;
		if ((insns[i].opcode == I_CALL || insns[i].opcode == I_JMP) &&
			insns[i].ops[0].type == O_PC)
		{
			_OffsetType target = INSTRUCTION_GET_TARGET(&insns[i]);
			if (target >= ctx->text_start && target < ctx->text_end &&
				(target < begin || target >= end))
				return (PVOID)(ctx->base + (DWORD)target);
		}
		if (insns[i].opcode == I_RET)
			break;
	}

	return NULL;
}

PVOID ResolveVdbgPrintInternal(HMODULE hNtdll)
{
	NTDLL_IMAGE_CTX ctx;

	__try
	{
		if (!InitImageCtx(hNtdll, &ctx))
			return NULL;
		return ResolveVdbgPrintInternalCore(&ctx);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return NULL;
	}
}
