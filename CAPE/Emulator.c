/*
CAPE - Config And Payload Extraction
User-mode x86/x64 CPU instruction emulator for legacy/constrained VM baselines (e.g. core2duo).

Emulates missing Tier 1 (scalar GPR/flags) and Tier 2 (128-bit XMM) instructions on
STATUS_ILLEGAL_INSTRUCTION (#UD) using Zydis for decoding and strict prefix validation.

Hot-path invariants:
- Zero Win32/NT API calls, zero heap allocations, zero locks, zero DebugOutput/LOQ_* calls.
- Preserves TEB LastError/LastStatus and operates safely under loader/ProcessHeap locks.
- Leaves AVX/AVX2/AVX-512 (YMM/ZMM) and kernel-only extensions unemulated so they fall through.
*/

#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>

#ifdef CAPEMON_EMU_HOST_TEST
#include "emu_host_compat.h"
#else
#include <windows.h>
#include <intrin.h>
#include "../config.h"
extern ULONG_PTR g_our_dll_base;
extern DWORD g_our_dll_size;
extern void DebugOutput(_In_ LPCTSTR lpOutputString, ...);

static void emu_cpuidex(int regs[4], int leaf, int subleaf)
{
	__cpuidex(regs, leaf, subleaf);
}

static uint64_t emu_rdtsc(void)
{
	return __rdtsc();
}

static uint64_t emu_read_teb_base(void)
{
#ifdef _WIN64
	return __readgsqword(0x30);
#else
	return __readfsdword(0x18);
#endif
}

static void emu_memory_barrier(void)
{
	MemoryBarrier();
}

#define EMU_TRY    __try
#define EMU_EXCEPT __except(EXCEPTION_EXECUTE_HANDLER)
#endif

#include <disasm.h>
#include "Emulator.h"

/* RFLAGS bit masks */
#define EFLAG_CF 0x0001U
#define EFLAG_PF 0x0004U
#define EFLAG_AF 0x0010U
#define EFLAG_ZF 0x0040U
#define EFLAG_SF 0x0080U
#define EFLAG_TF 0x0100U
#define EFLAG_OF 0x0800U
#define EFLAG_RF 0x00010000U
#define EFLAG_ARITH_MASK (EFLAG_CF | EFLAG_PF | EFLAG_AF | EFLAG_ZF | EFLAG_SF | EFLAG_OF)

typedef union _EMU_XMM {
	uint8_t  u8[16];
	int8_t   i8[16];
	uint16_t u16[8];
	int16_t  i16[8];
	uint32_t u32[4];
	int32_t  i32[4];
	uint64_t u64[2];
	int64_t  i64[2];
	float    f32[4];
	double   f64[2];
} EMU_XMM;

#if defined(_WIN64) || defined(CAPEMON_EMU_HOST_TEST_64)
#define EMU_IS64 1
C_ASSERT(offsetof(CONTEXT, R15) - offsetof(CONTEXT, Rax) == 15 * sizeof(DWORD64));
C_ASSERT(offsetof(CONTEXT, Xmm15) - offsetof(CONTEXT, Xmm0) == 15 * sizeof(M128A));
#else
#define EMU_IS64 0
#endif

/* Active runtime feature mask, RDTSCP fallback state, and lock-free telemetry counters */
static uint64_t g_emu_active_mask = 0;
static int g_emu_rdtscp_fallback = 1;

static LONG emu_atomic_load_acq(const volatile LONG *p)
{
#ifdef _MSC_VER
	LONG v = *p;
	_ReadWriteBarrier();
	return v;
#else
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

static LONG emu_atomic_cas(volatile LONG *p, LONG expected, LONG desired)
{
#ifdef _MSC_VER
	return _InterlockedCompareExchange(p, desired, expected);
#else
	return __sync_val_compare_and_swap(p, expected, desired);
#endif
}

static void emu_atomic_store_rel(volatile LONG *p, LONG val)
{
#ifdef _MSC_VER
	_ReadWriteBarrier();
	_InterlockedExchange(p, val);
#else
	__atomic_store_n(p, val, __ATOMIC_RELEASE);
#endif
}

enum {
	EMU_STAT_SSE41 = 0,
	EMU_STAT_SSE42,
	EMU_STAT_POPCNT,
	EMU_STAT_CRC32,
	EMU_STAT_RDTSCP,
	EMU_STAT_AES,
	EMU_STAT_PCLMUL,
	EMU_STAT_RDRAND,
	EMU_STAT_MOVBE,
	EMU_STAT_BMI1,
	EMU_STAT_BMI2,
	EMU_STAT_ADX,
	EMU_STAT_RDSEED,
	EMU_STAT_SHA,
	EMU_STAT_GFNI,
	EMU_STAT_RDPID,
	EMU_STAT_MISC,
	EMU_STAT_SSE4A,
	EMU_STAT_PREFETCHW,
	EMU_STAT_CLFLUSHOPT,
	EMU_STAT_CLWB,
	EMU_STAT_CLZERO,
	EMU_STAT_MWAITX,
	EMU_STAT_RDPRU,
	EMU_STAT_COUNT
};

static volatile LONG g_emu_counts[EMU_STAT_COUNT];
static volatile LONG g_emu_prng_ctr = 1;

static const struct {
	const char *name;
	uint64_t mask;
} g_emu_tokens[] = {
	{ "sse41",       EMU_FEAT_SSE41 },
	{ "sse4.1",      EMU_FEAT_SSE41 },
	{ "sse4_1",      EMU_FEAT_SSE41 },
	{ "sse42",       EMU_FEAT_SSE42 | EMU_FEAT_POPCNT | EMU_FEAT_CRC32 },
	{ "sse4.2",      EMU_FEAT_SSE42 | EMU_FEAT_POPCNT | EMU_FEAT_CRC32 },
	{ "sse4_2",      EMU_FEAT_SSE42 | EMU_FEAT_POPCNT | EMU_FEAT_CRC32 },
	{ "sse42xmm",    EMU_FEAT_SSE42 },
	{ "popcnt",      EMU_FEAT_POPCNT },
	{ "crc32",       EMU_FEAT_CRC32 },
	{ "rdtscp",      EMU_FEAT_RDTSCP },
	{ "aes",         EMU_FEAT_AES },
	{ "aesni",       EMU_FEAT_AES },
	{ "aes-ni",      EMU_FEAT_AES },
	{ "pclmul",      EMU_FEAT_PCLMUL },
	{ "pclmulqdq",   EMU_FEAT_PCLMUL },
	{ "rdrand",      EMU_FEAT_RDRAND },
	{ "movbe",       EMU_FEAT_MOVBE },
	{ "bmi1",        EMU_FEAT_BMI1 },
	{ "bmi2",        EMU_FEAT_BMI2 },
	{ "bmi",         EMU_FEAT_BMI1 | EMU_FEAT_BMI2 },
	{ "adx",         EMU_FEAT_ADX },
	{ "rdseed",      EMU_FEAT_RDSEED },
	{ "sha",         EMU_FEAT_SHA },
	{ "sha-ni",      EMU_FEAT_SHA },
	{ "sha_ni",      EMU_FEAT_SHA },
	{ "gfni",        EMU_FEAT_GFNI },
	{ "rdpid",       EMU_FEAT_RDPID },
	{ "misc",        EMU_FEAT_MISC | EMU_FEAT_CLFLUSHOPT | EMU_FEAT_CLWB },
	{ "sse4a",       EMU_FEAT_SSE4A },
	{ "sse4_a",      EMU_FEAT_SSE4A },
	{ "prefetchw",   EMU_FEAT_PREFETCHW },
	{ "3dnowprefetch", EMU_FEAT_PREFETCHW },
	{ "clflushopt",  EMU_FEAT_CLFLUSHOPT },
	{ "clwb",        EMU_FEAT_CLWB },
	{ "clzero",      EMU_FEAT_CLZERO },
	{ "mwaitx",      EMU_FEAT_MWAITX },
	{ "monitorx",    EMU_FEAT_MWAITX },
	{ "rdpru",       EMU_FEAT_RDPRU },
	{ "scalar",      EMU_FEAT_SCALAR_ALL },
	{ "xmm",         EMU_FEAT_XMM_ALL },
	{ "all",         EMU_FEAT_ALL },
	{ "auto",        EMU_FEAT_ALL },
	{ "1",           EMU_FEAT_ALL },
	{ "on",          EMU_FEAT_ALL },
	{ "penryn",      EMU_PROFILE_PENRYN },
	{ "nehalem",     EMU_PROFILE_NEHALEM },
	{ "westmere",    EMU_PROFILE_WESTMERE },
	{ "sandybridge", EMU_PROFILE_SANDYBRIDGE },
	{ "ivybridge",   EMU_PROFILE_IVYBRIDGE },
	{ "haswell",     EMU_PROFILE_HASWELL },
	{ "broadwell",   EMU_PROFILE_BROADWELL },
	{ "skylake",     EMU_PROFILE_SKYLAKE },
	{ "kabylake",    EMU_PROFILE_SKYLAKE },
	{ "coffeelake",  EMU_PROFILE_SKYLAKE },
	{ "icelake",     EMU_PROFILE_ICELAKE },
	{ "tigerlake",   EMU_PROFILE_ICELAKE },
	{ "alderlake",   EMU_PROFILE_RAPTORLAKE },
	{ "raptorlake",  EMU_PROFILE_RAPTORLAKE },
	{ "arrowlake",   EMU_PROFILE_RAPTORLAKE },
	{ "i9",          EMU_PROFILE_RAPTORLAKE },
	{ "k10",         EMU_PROFILE_K10 },
	{ "barcelona",   EMU_PROFILE_K10 },
	{ "phenom",      EMU_PROFILE_K10 },
	{ "bulldozer",   EMU_PROFILE_BULLDOZER },
	{ "piledriver",  EMU_PROFILE_BULLDOZER | EMU_FEAT_BMI1 },
	{ "steamroller", EMU_PROFILE_BULLDOZER | EMU_FEAT_BMI1 },
	{ "excavator",   EMU_PROFILE_EXCAVATOR },
	{ "zen",         EMU_PROFILE_ZEN },
	{ "zen1",        EMU_PROFILE_ZEN },
	{ "zen+",        EMU_PROFILE_ZEN },
	{ "zen2",        EMU_PROFILE_ZEN2 },
	{ "zen3",        EMU_PROFILE_ZEN2 },
	{ "zen4",        EMU_PROFILE_ZEN4 },
	{ "zen5",        EMU_PROFILE_ZEN4 },
	{ "epyc",        EMU_PROFILE_ZEN4 },
	{ "ryzen",       EMU_PROFILE_ZEN4 },
	{ "x86-64-v2",   EMU_PROFILE_NEHALEM },
	{ "x86-64-v3",   EMU_PROFILE_HASWELL },
};

static const struct {
	const char *name;
	uint64_t bit;
	int stat_idx;
} g_emu_single_feats[] = {
	{ "sse4.1",     EMU_FEAT_SSE41,      EMU_STAT_SSE41 },
	{ "sse4.2",     EMU_FEAT_SSE42,      EMU_STAT_SSE42 },
	{ "sse4a",      EMU_FEAT_SSE4A,      EMU_STAT_SSE4A },
	{ "popcnt",     EMU_FEAT_POPCNT,     EMU_STAT_POPCNT },
	{ "crc32",      EMU_FEAT_CRC32,      EMU_STAT_CRC32 },
	{ "rdtscp",     EMU_FEAT_RDTSCP,     EMU_STAT_RDTSCP },
	{ "aes",        EMU_FEAT_AES,        EMU_STAT_AES },
	{ "pclmul",     EMU_FEAT_PCLMUL,     EMU_STAT_PCLMUL },
	{ "rdrand",     EMU_FEAT_RDRAND,     EMU_STAT_RDRAND },
	{ "movbe",      EMU_FEAT_MOVBE,      EMU_STAT_MOVBE },
	{ "bmi1",       EMU_FEAT_BMI1,       EMU_STAT_BMI1 },
	{ "bmi2",       EMU_FEAT_BMI2,       EMU_STAT_BMI2 },
	{ "adx",        EMU_FEAT_ADX,        EMU_STAT_ADX },
	{ "rdseed",     EMU_FEAT_RDSEED,     EMU_STAT_RDSEED },
	{ "sha",        EMU_FEAT_SHA,        EMU_STAT_SHA },
	{ "gfni",       EMU_FEAT_GFNI,       EMU_STAT_GFNI },
	{ "rdpid",      EMU_FEAT_RDPID,      EMU_STAT_RDPID },
	{ "prefetchw",  EMU_FEAT_PREFETCHW,  EMU_STAT_PREFETCHW },
	{ "clflushopt", EMU_FEAT_CLFLUSHOPT, EMU_STAT_CLFLUSHOPT },
	{ "clwb",       EMU_FEAT_CLWB,       EMU_STAT_CLWB },
	{ "clzero",     EMU_FEAT_CLZERO,     EMU_STAT_CLZERO },
	{ "mwaitx",     EMU_FEAT_MWAITX,     EMU_STAT_MWAITX },
	{ "rdpru",      EMU_FEAT_RDPRU,      EMU_STAT_RDPRU },
	{ "misc",       EMU_FEAT_MISC,       EMU_STAT_MISC },
};

static inline int emu_ascii_tolower(int c)
{
	return (c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c;
}

static int ascii_stricmp(const char *a, const char *b)
{
	while (*a && *b) {
		int ca = emu_ascii_tolower((unsigned char)*a);
		int cb = emu_ascii_tolower((unsigned char)*b);
		if (ca != cb)
			return ca - cb;
		a++;
		b++;
	}
	return emu_ascii_tolower((unsigned char)*a) - emu_ascii_tolower((unsigned char)*b);
}

uint64_t EmulatorParseConfig(const char *spec)
{
	uint64_t mask = 0;
	const char *p = spec;

	if (!spec || !*spec)
		return 0;

	while (*p) {
		char tok[32];
		size_t len = 0;
		int negate = 0;

		while (*p && (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '|'))
			p++;
		if (!*p)
			break;

		if (*p == '-' || *p == '!') {
			negate = 1;
			p++;
		} else if (*p == '+') {
			p++;
		}

		while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' && *p != '|') {
			if (len + 1 < sizeof(tok))
				tok[len++] = *p;
			p++;
		}
		tok[len] = '\0';
		if (len == 0)
			continue;

		if (!ascii_stricmp(tok, "0") || !ascii_stricmp(tok, "off") || !ascii_stricmp(tok, "none") || !ascii_stricmp(tok, "false")) {
			mask = 0;
			continue;
		}

		for (size_t i = 0; i < sizeof(g_emu_tokens) / sizeof(g_emu_tokens[0]); i++) {
			if (!ascii_stricmp(tok, g_emu_tokens[i].name)) {
				if (negate)
					mask &= ~g_emu_tokens[i].mask;
				else
					mask |= g_emu_tokens[i].mask;
				break;
			}
		}
	}

	return mask;
}

int EmulatorConfigDisablesRdtscp(const char *spec)
{
	int disabled = 0;
	const char *p = spec;

	if (!spec || !*spec)
		return 0;

	while (*p) {
		char tok[32];
		size_t len = 0;
		int negate = 0;

		while (*p && (*p == ' ' || *p == '\t' || *p == ',' || *p == ';' || *p == '|'))
			p++;
		if (!*p)
			break;

		if (*p == '-' || *p == '!') {
			negate = 1;
			p++;
		} else if (*p == '+') {
			p++;
		}

		while (*p && *p != ' ' && *p != '\t' && *p != ',' && *p != ';' && *p != '|') {
			if (len + 1 < sizeof(tok))
				tok[len++] = *p;
			p++;
		}
		tok[len] = '\0';
		if (len == 0)
			continue;

		if (!ascii_stricmp(tok, "rdtscp"))
			disabled = negate ? 1 : 0;
	}

	return disabled;
}

void EmulatorSetRdtscpFallback(int enabled)
{
	g_emu_rdtscp_fallback = enabled ? 1 : 0;
}

uint64_t EmulatorDetectHostFeatures(void)
{
	int regs[4] = { 0, 0, 0, 0 };
	int max_leaf = 0;
	unsigned int max_ext = 0;
	uint64_t host = 0;

	emu_cpuidex(regs, 0, 0);
	max_leaf = regs[0];

	if (max_leaf >= 1) {
		emu_cpuidex(regs, 1, 0);
		if (regs[2] & (1 << 1))  host |= EMU_FEAT_PCLMUL;
		if (regs[2] & (1 << 19)) host |= EMU_FEAT_SSE41;
		if (regs[2] & (1 << 20)) host |= EMU_FEAT_SSE42 | EMU_FEAT_CRC32;
		if (regs[2] & (1 << 22)) host |= EMU_FEAT_MOVBE;
		if (regs[2] & (1 << 23)) host |= EMU_FEAT_POPCNT;
		if (regs[2] & (1 << 25)) host |= EMU_FEAT_AES;
		if (regs[2] & (1 << 30)) host |= EMU_FEAT_RDRAND;
	}

	if (max_leaf >= 7) {
		emu_cpuidex(regs, 7, 0);
		if (regs[1] & (1 << 3))  host |= EMU_FEAT_BMI1;
		if (regs[1] & (1 << 8))  host |= EMU_FEAT_BMI2;
		if (regs[1] & (1 << 18)) host |= EMU_FEAT_RDSEED;
		if (regs[1] & (1 << 19)) host |= EMU_FEAT_ADX;
		if (regs[1] & (1 << 29)) host |= EMU_FEAT_SHA;
		if (regs[2] & (1 << 8))  host |= EMU_FEAT_GFNI;
		if (regs[2] & (1 << 22)) host |= EMU_FEAT_RDPID;
		if (regs[1] & (1 << 23)) host |= EMU_FEAT_CLFLUSHOPT;
		if (regs[1] & (1 << 24)) host |= EMU_FEAT_CLWB;
		/* Mark MISC natively supported only if all Intel misc instructions are present */
		if ((regs[2] & (1 << 5)) && (regs[2] & (1 << 25)) &&
			(regs[2] & (1 << 27)) && (regs[2] & (1 << 28)) &&
			(regs[3] & (1 << 14)))
			host |= EMU_FEAT_MISC;
	}

	emu_cpuidex(regs, (int)0x80000000U, 0);
	max_ext = (unsigned int)regs[0];
	if (max_ext >= 0x80000001U) {
		emu_cpuidex(regs, (int)0x80000001U, 0);
		if (regs[2] & (1 << 6))  host |= EMU_FEAT_SSE4A;
		if (regs[2] & (1 << 8))  host |= EMU_FEAT_PREFETCHW;
		if (regs[2] & (1 << 29)) host |= EMU_FEAT_MWAITX;
		if (regs[3] & (1 << 27)) host |= EMU_FEAT_RDTSCP;
	}
	if (max_ext >= 0x80000008U) {
		emu_cpuidex(regs, (int)0x80000008U, 0);
		if (regs[1] & (1 << 0))  host |= EMU_FEAT_CLZERO;
		if (regs[1] & (1 << 4))  host |= EMU_FEAT_RDPRU;
	}

	return host;
}

uint64_t EmulatorInit(uint64_t requested_mask, int flags)
{
	uint64_t effective = requested_mask & EMU_FEAT_ALL;
	if (!(flags & EMU_INIT_FORCE)) {
		uint64_t host = EmulatorDetectHostFeatures();
		effective &= ~host;
	}
	g_emu_active_mask = effective;
	return effective;
}

void EmulatorFormatMask(uint64_t mask, char *buf, size_t buf_size)
{
	size_t pos = 0;
	if (!buf || !buf_size)
		return;
	buf[0] = '\0';
	if (!mask) {
		snprintf(buf, buf_size, "none");
		return;
	}
	for (size_t i = 0; i < sizeof(g_emu_single_feats) / sizeof(g_emu_single_feats[0]); i++) {
		if (mask & g_emu_single_feats[i].bit) {
			int n = snprintf(buf + pos, buf_size - pos, "%s%s", pos ? "," : "", g_emu_single_feats[i].name);
			if (n < 0 || (size_t)n >= buf_size - pos)
				break;
			pos += (size_t)n;
		}
	}
}

/* ============================================================================
 * Context Register & Safe Memory Helpers
 * ========================================================================== */

#if EMU_IS64
static uint64_t *emu_gpr64_ptr(PCONTEXT ctx, int idx)
{
	if (idx < 0 || idx > 15)
		return NULL;
	return (uint64_t *)(&ctx->Rax + idx);
}
#else
static uint32_t *emu_gpr32_ptr(PCONTEXT ctx, int idx)
{
	switch (idx) {
	case 0: return (uint32_t *)&ctx->Eax;
	case 1: return (uint32_t *)&ctx->Ecx;
	case 2: return (uint32_t *)&ctx->Edx;
	case 3: return (uint32_t *)&ctx->Ebx;
	case 4: return (uint32_t *)&ctx->Esp;
	case 5: return (uint32_t *)&ctx->Ebp;
	case 6: return (uint32_t *)&ctx->Esi;
	case 7: return (uint32_t *)&ctx->Edi;
	default: return NULL;
	}
}
#endif

/* Map ZydisRegister to architectural GPR index (0..15), width in bytes (1/2/4/8), and high8 flag */
static int emu_decode_gpr(ZydisRegister reg, int *idx_out, int *width_out, int *high8_out)
{
	*high8_out = 0;
	if (reg >= ZYDIS_REGISTER_AL && reg <= ZYDIS_REGISTER_BL) {
		*idx_out = (int)(reg - ZYDIS_REGISTER_AL);
		*width_out = 1;
		return 1;
	}
	if (reg >= ZYDIS_REGISTER_AH && reg <= ZYDIS_REGISTER_BH) {
		*idx_out = (int)(reg - ZYDIS_REGISTER_AH);
		*width_out = 1;
		*high8_out = 1;
		return 1;
	}
#if EMU_IS64
	if (reg >= ZYDIS_REGISTER_SPL && reg <= ZYDIS_REGISTER_R15B) {
		*idx_out = 4 + (int)(reg - ZYDIS_REGISTER_SPL);
		*width_out = 1;
		return 1;
	}
#endif
	if (reg >= ZYDIS_REGISTER_AX && reg <= ZYDIS_REGISTER_DI) {
		*idx_out = (int)(reg - ZYDIS_REGISTER_AX);
		*width_out = 2;
		return 1;
	}
#if EMU_IS64
	if (reg >= ZYDIS_REGISTER_R8W && reg <= ZYDIS_REGISTER_R15W) {
		*idx_out = 8 + (int)(reg - ZYDIS_REGISTER_R8W);
		*width_out = 2;
		return 1;
	}
#endif
	if (reg >= ZYDIS_REGISTER_EAX && reg <= ZYDIS_REGISTER_EDI) {
		*idx_out = (int)(reg - ZYDIS_REGISTER_EAX);
		*width_out = 4;
		return 1;
	}
#if EMU_IS64
	if (reg >= ZYDIS_REGISTER_R8D && reg <= ZYDIS_REGISTER_R15D) {
		*idx_out = 8 + (int)(reg - ZYDIS_REGISTER_R8D);
		*width_out = 4;
		return 1;
	}
	if (reg >= ZYDIS_REGISTER_RAX && reg <= ZYDIS_REGISTER_R15) {
		*idx_out = (int)(reg - ZYDIS_REGISTER_RAX);
		*width_out = 8;
		return 1;
	}
#endif
	return 0;
}

static int emu_read_gpr(PCONTEXT ctx, ZydisRegister reg, uint64_t *val_out)
{
	int idx, width, high8;
	uint64_t full;

	if (!emu_decode_gpr(reg, &idx, &width, &high8))
		return 0;

#if EMU_IS64
	full = *emu_gpr64_ptr(ctx, idx);
#else
	full = *emu_gpr32_ptr(ctx, idx);
#endif
	if (width == 1)
		*val_out = high8 ? ((full >> 8) & 0xFFULL) : (full & 0xFFULL);
	else if (width == 2)
		*val_out = full & 0xFFFFULL;
	else if (width == 4)
		*val_out = full & 0xFFFFFFFFULL;
	else
		*val_out = full;
	return 1;
}

static int emu_write_gpr(PCONTEXT ctx, ZydisRegister reg, uint64_t val)
{
	int idx, width, high8;

	if (!emu_decode_gpr(reg, &idx, &width, &high8))
		return 0;

#if EMU_IS64
	{
		uint64_t *slot = emu_gpr64_ptr(ctx, idx);
		if (width == 1) {
			if (high8)
				*slot = (*slot & ~0xFF00ULL) | ((val & 0xFFULL) << 8);
			else
				*slot = (*slot & ~0xFFULL) | (val & 0xFFULL);
		} else if (width == 2) {
			*slot = (*slot & ~0xFFFFULL) | (val & 0xFFFFULL);
		} else if (width == 4) {
			/* 32-bit write zero-extends bits [63:32] in 64-bit mode */
			*slot = (uint32_t)val;
		} else {
			*slot = val;
		}
	}
#else
	{
		uint32_t *slot = emu_gpr32_ptr(ctx, idx);
		if (width == 1) {
			if (high8)
				*slot = (*slot & ~0xFF00U) | (((uint32_t)val & 0xFFU) << 8);
			else
				*slot = (*slot & ~0xFFU) | ((uint32_t)val & 0xFFU);
		} else if (width == 2) {
			*slot = (*slot & ~0xFFFFU) | ((uint32_t)val & 0xFFFFU);
		} else {
			*slot = (uint32_t)val;
		}
	}
#endif
	return 1;
}

static int emu_xmm_index(ZydisRegister reg)
{
#if EMU_IS64
	if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15)
		return (int)(reg - ZYDIS_REGISTER_XMM0);
#else
	if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM7)
		return (int)(reg - ZYDIS_REGISTER_XMM0);
#endif
	return -1;
}

static int emu_read_xmm_idx(PCONTEXT ctx, int idx, EMU_XMM *out)
{
#if EMU_IS64
	if (idx < 0 || idx > 15 || !(ctx->ContextFlags & CONTEXT_FLOATING_POINT))
		return 0;
	memcpy(out, &ctx->Xmm0 + idx, 16);
	return 1;
#else
	if (idx < 0 || idx > 7 || !(ctx->ContextFlags & CONTEXT_EXTENDED_REGISTERS))
		return 0;
	memcpy(out, ctx->ExtendedRegisters + 0xA0 + idx * 16, 16);
	return 1;
#endif
}

static int emu_write_xmm_idx(PCONTEXT ctx, int idx, const EMU_XMM *val)
{
#if EMU_IS64
	if (idx < 0 || idx > 15 || !(ctx->ContextFlags & CONTEXT_FLOATING_POINT))
		return 0;
	memcpy(&ctx->Xmm0 + idx, val, 16);
	return 1;
#else
	if (idx < 0 || idx > 7 || !(ctx->ContextFlags & CONTEXT_EXTENDED_REGISTERS))
		return 0;
	memcpy(ctx->ExtendedRegisters + 0xA0 + idx * 16, val, 16);
	return 1;
#endif
}

static uint32_t emu_read_mxcsr(PCONTEXT ctx)
{
#if EMU_IS64
	return ctx->MxCsr;
#else
	if (ctx->ContextFlags & CONTEXT_EXTENDED_REGISTERS) {
		uint32_t mxcsr;
		memcpy(&mxcsr, ctx->ExtendedRegisters + 0x18, 4);
		return mxcsr;
	}
	return 0x1F80U;
#endif
}

static int emu_addr_valid(uintptr_t addr, size_t size)
{
	if (!size)
		return 1;
	if (addr < 0x10000U)
		return 0;
	if (addr + size < addr)
		return 0;
#if EMU_IS64 && !defined(CAPEMON_EMU_HOST_TEST)
	if (addr + size > 0x00007FFFFFFF0000ULL)
		return 0;
#elif !EMU_IS64 && !defined(CAPEMON_EMU_HOST_TEST)
	if (addr + size > 0xFFFEFFFFUL)
		return 0;
#endif
	return 1;
}

static int emu_mem_read(uintptr_t addr, void *dst, size_t size)
{
	if (!emu_addr_valid(addr, size))
		return 0;
	EMU_TRY {
		memcpy(dst, (const void *)addr, size);
	} EMU_EXCEPT {
		return 0;
	}
	return 1;
}

static int emu_mem_write(uintptr_t addr, const void *src, size_t size)
{
	if (!emu_addr_valid(addr, size))
		return 0;
	EMU_TRY {
		memcpy((void *)addr, src, size);
	} EMU_EXCEPT {
		return 0;
	}
	return 1;
}

static int emu_calc_mem_ea(PCONTEXT ctx, const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *op, uintptr_t *ea_out)
{
	uint64_t ea = 0;
	uint64_t seg_base = 0;

	if (op->type != ZYDIS_OPERAND_TYPE_MEMORY)
		return 0;

	switch (op->mem.segment) {
	case ZYDIS_REGISTER_NONE:
	case ZYDIS_REGISTER_CS:
	case ZYDIS_REGISTER_DS:
	case ZYDIS_REGISTER_ES:
	case ZYDIS_REGISTER_SS:
		seg_base = 0;
		break;
	case ZYDIS_REGISTER_GS:
#if EMU_IS64
		seg_base = emu_read_teb_base();
		break;
#else
		return 0;
#endif
	case ZYDIS_REGISTER_FS:
#if !EMU_IS64
		seg_base = emu_read_teb_base();
		break;
#else
		return 0;
#endif
	default:
		return 0;
	}

	if (op->mem.base == ZYDIS_REGISTER_RIP) {
#if EMU_IS64
		ea += ctx->Rip + insn->length;
#else
		return 0;
#endif
	} else if (op->mem.base == ZYDIS_REGISTER_EIP) {
#if !EMU_IS64
		ea += (uint32_t)(ctx->Eip + insn->length);
#else
		ea += (uint32_t)(ctx->Rip + insn->length);
#endif
	} else if (op->mem.base != ZYDIS_REGISTER_NONE) {
		uint64_t b = 0;
		if (!emu_read_gpr(ctx, op->mem.base, &b))
			return 0;
		ea += b;
	}

	if (op->mem.index != ZYDIS_REGISTER_NONE) {
		uint64_t idx = 0;
		if (!emu_read_gpr(ctx, op->mem.index, &idx))
			return 0;
		ea += idx * (uint64_t)(op->mem.scale ? op->mem.scale : 1);
	}

	if (op->mem.disp.has_displacement)
		ea += (uint64_t)op->mem.disp.value;

	if (insn->address_width == 32)
		ea = (uint32_t)ea;

	ea += seg_base;
	*ea_out = (uintptr_t)ea;
	return 1;
}

static int emu_read_scalar_op(PCONTEXT ctx, const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *op, uint64_t *val_out)
{
	if (op->type == ZYDIS_OPERAND_TYPE_REGISTER)
		return emu_read_gpr(ctx, op->reg.value, val_out);
	if (op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
		*val_out = op->imm.value.u;
		return 1;
	}
	if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
		uintptr_t ea = 0;
		size_t bytes = op->size / 8;
		uint64_t v = 0;
		if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8)
			return 0;
		if (!emu_calc_mem_ea(ctx, insn, op, &ea))
			return 0;
		if (!emu_mem_read(ea, &v, bytes))
			return 0;
		*val_out = v;
		return 1;
	}
	return 0;
}

static int emu_write_scalar_op(PCONTEXT ctx, const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *op, uint64_t val)
{
	if (op->type == ZYDIS_OPERAND_TYPE_REGISTER)
		return emu_write_gpr(ctx, op->reg.value, val);
	if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
		uintptr_t ea = 0;
		size_t bytes = op->size / 8;
		if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8)
			return 0;
		if (!emu_calc_mem_ea(ctx, insn, op, &ea))
			return 0;
		return emu_mem_write(ea, &val, bytes);
	}
	return 0;
}

/* Read an XMM register or memory operand of op->size bits (zero-padded to 16 bytes for narrow loads). */
static int emu_read_xmm_op(PCONTEXT ctx, const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *op, EMU_XMM *out)
{
	memset(out, 0, sizeof(*out));
	if (op->type == ZYDIS_OPERAND_TYPE_REGISTER) {
		int idx = emu_xmm_index(op->reg.value);
		return idx >= 0 && emu_read_xmm_idx(ctx, idx, out);
	}
	if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
		uintptr_t ea = 0;
		size_t bytes = op->size / 8;
		if (bytes == 0 || bytes > 16)
			return 0;
		if (!emu_calc_mem_ea(ctx, insn, op, &ea))
			return 0;
		return emu_mem_read(ea, out, bytes);
	}
	return 0;
}

static int emu_write_xmm_op(PCONTEXT ctx, const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *op, const EMU_XMM *val)
{
	if (op->type == ZYDIS_OPERAND_TYPE_REGISTER) {
		int idx = emu_xmm_index(op->reg.value);
		return idx >= 0 && emu_write_xmm_idx(ctx, idx, val);
	}
	if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
		uintptr_t ea = 0;
		size_t bytes = op->size / 8;
		if (bytes == 0 || bytes > 16)
			return 0;
		if (!emu_calc_mem_ea(ctx, insn, op, &ea))
			return 0;
		return emu_mem_write(ea, val, bytes);
	}
	return 0;
}

/* ============================================================================
 * Tier 1: Scalar Emulators (ADX, POPCNT, CRC32, MOVBE, BMI1, BMI2, RDRAND/RDSEED,
 *         RDTSCP, RDPID, MISC)
 * ========================================================================== */

static int emu_adx(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	uint64_t dst = 0, src = 0, res, carry_in, carry_out;
	uint32_t flag;
	int is_adox = (insn->mnemonic == ZYDIS_MNEMONIC_ADOX);

	if (!emu_read_scalar_op(ctx, insn, &ops[0], &dst) ||
		!emu_read_scalar_op(ctx, insn, &ops[1], &src))
		return 0;

	flag = is_adox ? EFLAG_OF : EFLAG_CF;
	carry_in = (ctx->EFlags & flag) ? 1ULL : 0ULL;

	if (ops[0].size == 64) {
		res = dst + src;
		carry_out = (res < dst) ? 1ULL : 0ULL;
		res += carry_in;
		carry_out |= (res < carry_in) ? 1ULL : 0ULL;
	} else {
		uint64_t sum = (uint64_t)(uint32_t)dst + (uint64_t)(uint32_t)src + carry_in;
		carry_out = (sum >> 32) & 1ULL;
		res = (uint32_t)sum;
	}

	if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
		return 0;

	ctx->EFlags = carry_out ? (ctx->EFlags | flag) : (ctx->EFlags & ~flag);
	InterlockedIncrement(&g_emu_counts[EMU_STAT_ADX]);
	return 1;
}

static int emu_popcnt(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	uint64_t src = 0, cnt = 0, v;
	if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
		return 0;

	if (ops[1].size == 16) src &= 0xFFFFULL;
	else if (ops[1].size == 32) src &= 0xFFFFFFFFULL;

	/* Branchless 64-bit SWAR popcount */
	v = src;
	v = v - ((v >> 1) & 0x5555555555555555ULL);
	v = (v & 0x3333333333333333ULL) + ((v >> 2) & 0x3333333333333333ULL);
	cnt = (((v + (v >> 4)) & 0x0F0F0F0F0F0F0F0FULL) * 0x0101010101010101ULL) >> 56;

	if (!emu_write_scalar_op(ctx, insn, &ops[0], cnt))
		return 0;

	ctx->EFlags &= ~EFLAG_ARITH_MASK;
	if (src == 0)
		ctx->EFlags |= EFLAG_ZF;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_POPCNT]);
	return 1;
}

static const uint32_t CRC32C_TABLE[256] = {
	0x00000000U, 0xf26b8303U, 0xe13b70f7U, 0x1350f3f4U, 0xc79a971fU, 0x35f1141cU, 0x26a1e7e8U, 0xd4ca64ebU,
	0x8ad958cfU, 0x78b2dbccU, 0x6be22838U, 0x9989ab3bU, 0x4d43cfd0U, 0xbf284cd3U, 0xac78bf27U, 0x5e133c24U,
	0x105ec76fU, 0xe235446cU, 0xf165b798U, 0x030e349bU, 0xd7c45070U, 0x25afd373U, 0x36ff2087U, 0xc494a384U,
	0x9a879fa0U, 0x68ec1ca3U, 0x7bbcef57U, 0x89d76c54U, 0x5d1d08bfU, 0xaf768bbcU, 0xbc267848U, 0x4e4dfb4bU,
	0x20bd8edeU, 0xd2d60dddU, 0xc186fe29U, 0x33ed7d2aU, 0xe72719c1U, 0x154c9ac2U, 0x061c6936U, 0xf477ea35U,
	0xaa64d611U, 0x580f5512U, 0x4b5fa6e6U, 0xb93425e5U, 0x6dfe410eU, 0x9f95c20dU, 0x8cc531f9U, 0x7eaeb2faU,
	0x30e349b1U, 0xc288cab2U, 0xd1d83946U, 0x23b3ba45U, 0xf779deaeU, 0x05125dadU, 0x1642ae59U, 0xe4292d5aU,
	0xba3a117eU, 0x4851927dU, 0x5b016189U, 0xa96ae28aU, 0x7da08661U, 0x8fcb0562U, 0x9c9bf696U, 0x6ef07595U,
	0x417b1dbcU, 0xb3109ebfU, 0xa0406d4bU, 0x522bee48U, 0x86e18aa3U, 0x748a09a0U, 0x67dafa54U, 0x95b17957U,
	0xcba24573U, 0x39c9c670U, 0x2a993584U, 0xd8f2b687U, 0x0c38d26cU, 0xfe53516fU, 0xed03a29bU, 0x1f682198U,
	0x5125dad3U, 0xa34e59d0U, 0xb01eaa24U, 0x42752927U, 0x96bf4dccU, 0x64d4cecfU, 0x77843d3bU, 0x85efbe38U,
	0xdbfc821cU, 0x2997011fU, 0x3ac7f2ebU, 0xc8ac71e8U, 0x1c661503U, 0xee0d9600U, 0xfd5d65f4U, 0x0f36e6f7U,
	0x61c69362U, 0x93ad1061U, 0x80fde395U, 0x72966096U, 0xa65c047dU, 0x5437877eU, 0x4767748aU, 0xb50cf789U,
	0xeb1fcbadU, 0x197448aeU, 0x0a24bb5aU, 0xf84f3859U, 0x2c855cb2U, 0xdeeedfb1U, 0xcdbe2c45U, 0x3fd5af46U,
	0x7198540dU, 0x83f3d70eU, 0x90a324faU, 0x62c8a7f9U, 0xb602c312U, 0x44694011U, 0x5739b3e5U, 0xa55230e6U,
	0xfb410cc2U, 0x092a8fc1U, 0x1a7a7c35U, 0xe811ff36U, 0x3cdb9bddU, 0xceb018deU, 0xdde0eb2aU, 0x2f8b6829U,
	0x82f63b78U, 0x709db87bU, 0x63cd4b8fU, 0x91a6c88cU, 0x456cac67U, 0xb7072f64U, 0xa457dc90U, 0x563c5f93U,
	0x082f63b7U, 0xfa44e0b4U, 0xe9141340U, 0x1b7f9043U, 0xcfb5f4a8U, 0x3dde77abU, 0x2e8e845fU, 0xdce5075cU,
	0x92a8fc17U, 0x60c37f14U, 0x73938ce0U, 0x81f80fe3U, 0x55326b08U, 0xa759e80bU, 0xb4091bffU, 0x466298fcU,
	0x1871a4d8U, 0xea1a27dbU, 0xf94ad42fU, 0x0b21572cU, 0xdfeb33c7U, 0x2d80b0c4U, 0x3ed04330U, 0xccbbc033U,
	0xa24bb5a6U, 0x502036a5U, 0x4370c551U, 0xb11b4652U, 0x65d122b9U, 0x97baa1baU, 0x84ea524eU, 0x7681d14dU,
	0x2892ed69U, 0xdaf96e6aU, 0xc9a99d9eU, 0x3bc21e9dU, 0xef087a76U, 0x1d63f975U, 0x0e330a81U, 0xfc588982U,
	0xb21572c9U, 0x407ef1caU, 0x532e023eU, 0xa145813dU, 0x758fe5d6U, 0x87e466d5U, 0x94b49521U, 0x66df1622U,
	0x38cc2a06U, 0xcaa7a905U, 0xd9f75af1U, 0x2b9cd9f2U, 0xff56bd19U, 0x0d3d3e1aU, 0x1e6dcdeeU, 0xec064eedU,
	0xc38d26c4U, 0x31e6a5c7U, 0x22b65633U, 0xd0ddd530U, 0x0417b1dbU, 0xf67c32d8U, 0xe52cc12cU, 0x1747422fU,
	0x49547e0bU, 0xbb3ffd08U, 0xa86f0efcU, 0x5a048dffU, 0x8ecee914U, 0x7ca56a17U, 0x6ff599e3U, 0x9d9e1ae0U,
	0xd3d3e1abU, 0x21b862a8U, 0x32e8915cU, 0xc083125fU, 0x144976b4U, 0xe622f5b7U, 0xf5720643U, 0x07198540U,
	0x590ab964U, 0xab613a67U, 0xb831c993U, 0x4a5a4a90U, 0x9e902e7bU, 0x6cfbad78U, 0x7fab5e8cU, 0x8dc0dd8fU,
	0xe330a81aU, 0x115b2b19U, 0x020bd8edU, 0xf0605beeU, 0x24aa3f05U, 0xd6c1bc06U, 0xc5914ff2U, 0x37faccf1U,
	0x69e9f0d5U, 0x9b8273d6U, 0x88d28022U, 0x7ab90321U, 0xae7367caU, 0x5c18e4c9U, 0x4f48173dU, 0xbd23943eU,
	0xf36e6f75U, 0x0105ec76U, 0x12551f82U, 0xe03e9c81U, 0x34f4f86aU, 0xc69f7b69U, 0xd5cf889dU, 0x27a40b9eU,
	0x79b737baU, 0x8bdcb4b9U, 0x988c474dU, 0x6ae7c44eU, 0xbe2da0a5U, 0x4c4623a6U, 0x5f16d052U, 0xad7d5351U,
};

static inline uint32_t crc32c_step_byte(uint32_t crc, uint8_t b)
{
	return (crc >> 8) ^ CRC32C_TABLE[(crc ^ b) & 0xFFU];
}

static int emu_crc32(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	uint64_t dst = 0, src = 0;
	uint32_t crc;
	size_t bytes = ops[1].size / 8;

	if (!emu_read_scalar_op(ctx, insn, &ops[0], &dst) ||
		!emu_read_scalar_op(ctx, insn, &ops[1], &src))
		return 0;

	crc = (uint32_t)dst;
	for (size_t i = 0; i < bytes; i++)
		crc = crc32c_step_byte(crc, (uint8_t)(src >> (i * 8)));

	/* Intel SDM: 64-bit destination zero-extends 32-bit CRC result into bits [63:32] */
	if (!emu_write_scalar_op(ctx, insn, &ops[0], (uint64_t)crc))
		return 0;

	InterlockedIncrement(&g_emu_counts[EMU_STAT_CRC32]);
	return 1;
}

static uint64_t bswap_n(uint64_t v, int bits)
{
	if (bits == 16)
		return ((v & 0xFFULL) << 8) | ((v >> 8) & 0xFFULL);
	if (bits == 32) {
		uint32_t x = (uint32_t)v;
		return ((x & 0x000000FFU) << 24) | ((x & 0x0000FF00U) << 8) |
			   ((x & 0x00FF0000U) >> 8)  | ((x & 0xFF000000U) >> 24);
	}
	return ((v & 0x00000000000000FFULL) << 56) | ((v & 0x000000000000FF00ULL) << 40) |
		   ((v & 0x0000000000FF0000ULL) << 24) | ((v & 0x00000000FF000000ULL) << 8)  |
		   ((v & 0x000000FF00000000ULL) >> 8)  | ((v & 0x0000FF0000000000ULL) >> 24) |
		   ((v & 0x00FF000000000000ULL) >> 40) | ((v & 0xFF00000000000000ULL) >> 56);
}

static int emu_movbe(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	uint64_t src = 0;
	if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
		return 0;
	if (!emu_write_scalar_op(ctx, insn, &ops[0], bswap_n(src, ops[0].size)))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_MOVBE]);
	return 1;
}

static int emu_bmi1(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	int bits = ops[0].size;
	uint64_t mask = (bits == 64) ? ~0ULL : 0xFFFFFFFFULL;
	uint64_t sign_bit = (bits == 64) ? (1ULL << 63) : (1ULL << 31);
	uint64_t res = 0;
	uint32_t eflags = ctx->EFlags & ~EFLAG_ARITH_MASK;

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_ANDN: {
		uint64_t s1 = 0, s2 = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &s1) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &s2))
			return 0;
		res = ((~s1) & s2) & mask;
		if (res == 0) eflags |= EFLAG_ZF;
		if (res & sign_bit) eflags |= EFLAG_SF;
		break;
	}
	case ZYDIS_MNEMONIC_BEXTR: {
		uint64_t src = 0, ctrl = 0;
		unsigned int start, len;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &ctrl))
			return 0;
		src &= mask;
		start = (unsigned int)(ctrl & 0xFFU);
		len = (unsigned int)((ctrl >> 8) & 0xFFU);
		if (start >= (unsigned int)bits || len == 0) {
			res = 0;
		} else {
			uint64_t shifted = src >> start;
			if (len >= (unsigned int)bits)
				res = shifted & mask;
			else
				res = shifted & ((1ULL << len) - 1ULL);
		}
		if (res == 0) eflags |= EFLAG_ZF;
		break;
	}
	case ZYDIS_MNEMONIC_BLSI: {
		uint64_t src = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
			return 0;
		src &= mask;
		res = ((0ULL - src) & src) & mask;
		if (src != 0) eflags |= EFLAG_CF;
		if (res == 0) eflags |= EFLAG_ZF;
		if (res & sign_bit) eflags |= EFLAG_SF;
		break;
	}
	case ZYDIS_MNEMONIC_BLSMSK: {
		uint64_t src = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
			return 0;
		src &= mask;
		res = ((src - 1ULL) ^ src) & mask;
		if (src == 0) eflags |= EFLAG_CF;
		if (res & sign_bit) eflags |= EFLAG_SF;
		break;
	}
	case ZYDIS_MNEMONIC_BLSR: {
		uint64_t src = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
			return 0;
		src &= mask;
		res = ((src - 1ULL) & src) & mask;
		if (src == 0) eflags |= EFLAG_CF;
		if (res == 0) eflags |= EFLAG_ZF;
		if (res & sign_bit) eflags |= EFLAG_SF;
		break;
	}
	default:
		return 0;
	}

	if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
		return 0;
	ctx->EFlags = eflags;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_BMI1]);
	return 1;
}

static void mul64x64_u128(uint64_t a, uint64_t b, uint64_t *hi_out, uint64_t *lo_out)
{
	uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
	uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
	uint64_t p0 = a_lo * b_lo;
	uint64_t p1 = a_lo * b_hi;
	uint64_t p2 = a_hi * b_lo;
	uint64_t p3 = a_hi * b_hi;
	uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
	*lo_out = (p0 & 0xFFFFFFFFULL) | (mid << 32);
	*hi_out = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static int emu_bmi2(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	int bits = ops[0].size;
	uint64_t mask = (bits == 64) ? ~0ULL : 0xFFFFFFFFULL;
	uint64_t sign_bit = (bits == 64) ? (1ULL << 63) : (1ULL << 31);

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_BZHI: {
		uint64_t src = 0, idx = 0, res;
		unsigned int n;
		uint32_t eflags = ctx->EFlags & ~EFLAG_ARITH_MASK;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &idx))
			return 0;
		src &= mask;
		n = (unsigned int)(idx & 0xFFU);
		if (n >= (unsigned int)bits) {
			res = src;
			eflags |= EFLAG_CF;
		} else {
			res = src & ((1ULL << n) - 1ULL);
		}
		if (res == 0) eflags |= EFLAG_ZF;
		if (res & sign_bit) eflags |= EFLAG_SF;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		ctx->EFlags = eflags;
		break;
	}
	case ZYDIS_MNEMONIC_MULX: {
		/* MULX hi(ops[0]), lo(ops[1]), src2(ops[2]); implicit src1 = RDX/EDX */
		uint64_t src1 = 0, src2 = 0, hi = 0, lo = 0;
		if (!emu_read_gpr(ctx, (bits == 64) ? ZYDIS_REGISTER_RDX : ZYDIS_REGISTER_EDX, &src1) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &src2))
			return 0;
		if (bits == 64) {
			mul64x64_u128(src1, src2, &hi, &lo);
		} else {
			uint64_t prod = (uint64_t)(uint32_t)src1 * (uint64_t)(uint32_t)src2;
			lo = (uint32_t)prod;
			hi = (uint32_t)(prod >> 32);
		}
		/* Write lo first, then hi so if dst1 == dst2, hi overwrites lo (per Intel SDM) */
		if (!emu_write_scalar_op(ctx, insn, &ops[1], lo) ||
			!emu_write_scalar_op(ctx, insn, &ops[0], hi))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_PDEP: {
		uint64_t src = 0, m = 0, res = 0;
		unsigned int k = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &m))
			return 0;
		src &= mask;
		m &= mask;
		while (m) {
			uint64_t lsb = m & (0ULL - m);
			if (src & (1ULL << k))
				res |= lsb;
			k++;
			m ^= lsb;
		}
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_PEXT: {
		uint64_t src = 0, m = 0, res = 0;
		unsigned int k = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &m))
			return 0;
		src &= mask;
		m &= mask;
		while (m) {
			uint64_t lsb = m & (0ULL - m);
			if (src & lsb)
				res |= (1ULL << k);
			k++;
			m ^= lsb;
		}
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_RORX: {
		uint64_t src = 0, imm = 0, res;
		unsigned int cnt;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &imm))
			return 0;
		src &= mask;
		cnt = (unsigned int)(imm & (uint64_t)(bits - 1));
		if (cnt == 0)
			res = src;
		else
			res = ((src >> cnt) | (src << (bits - cnt))) & mask;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_SARX: {
		uint64_t src = 0, cntv = 0, res;
		unsigned int cnt;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &cntv))
			return 0;
		cnt = (unsigned int)(cntv & (uint64_t)(bits - 1));
		if (bits == 64)
			res = (uint64_t)((int64_t)src >> cnt);
		else
			res = (uint32_t)((int32_t)(uint32_t)src >> cnt);
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_SHLX: {
		uint64_t src = 0, cntv = 0, res;
		unsigned int cnt;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &cntv))
			return 0;
		cnt = (unsigned int)(cntv & (uint64_t)(bits - 1));
		res = ((src & mask) << cnt) & mask;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_SHRX: {
		uint64_t src = 0, cntv = 0, res;
		unsigned int cnt;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src) ||
			!emu_read_scalar_op(ctx, insn, &ops[2], &cntv))
			return 0;
		cnt = (unsigned int)(cntv & (uint64_t)(bits - 1));
		res = (src & mask) >> cnt;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], res))
			return 0;
		break;
	}
	default:
		return 0;
	}

	InterlockedIncrement(&g_emu_counts[EMU_STAT_BMI2]);
	return 1;
}

static uint64_t emu_next_rand64(void)
{
	uint64_t c = (uint64_t)(uint32_t)InterlockedIncrement(&g_emu_prng_ctr);
	uint64_t z = emu_rdtsc() ^ (c * 0x9E3779B97F4A7C15ULL);
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

static int emu_rdrand_rdseed(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	uint64_t val = emu_next_rand64();
	if (!emu_write_scalar_op(ctx, insn, &ops[0], val))
		return 0;
	ctx->EFlags = (ctx->EFlags & ~EFLAG_ARITH_MASK) | EFLAG_CF;
	InterlockedIncrement(&g_emu_counts[insn->mnemonic == ZYDIS_MNEMONIC_RDSEED ? EMU_STAT_RDSEED : EMU_STAT_RDRAND]);
	return 1;
}

static int emu_rdtscp(PCONTEXT ctx, const ZydisDecodedInstruction *insn)
{
	uint64_t ts = emu_rdtsc();
	(void)insn;
#if EMU_IS64
	ctx->Rax = (uint32_t)ts;
	ctx->Rdx = (uint32_t)(ts >> 32);
	ctx->Rcx = 0;
#else
	ctx->Eax = (uint32_t)ts;
	ctx->Edx = (uint32_t)(ts >> 32);
	ctx->Ecx = 0;
#endif
	InterlockedIncrement(&g_emu_counts[EMU_STAT_RDTSCP]);
	return 1;
}

static int emu_rdpid(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	if (!emu_write_scalar_op(ctx, insn, &ops[0], 0))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_RDPID]);
	return 1;
}

static int emu_misc(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	int stat_idx = EMU_STAT_MISC;
	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_CLFLUSHOPT:
	case ZYDIS_MNEMONIC_CLWB: {
		uintptr_t ea = 0;
		uint8_t dummy = 0;
		if (!emu_calc_mem_ea(ctx, insn, &ops[0], &ea))
			return 0;
		/* Intel SDM / AMD APM: CLFLUSHOPT/CLWB fault (#PF) on unmapped memory */
		if (!emu_mem_read(ea, &dummy, 1))
			return 0;
		stat_idx = (insn->mnemonic == ZYDIS_MNEMONIC_CLFLUSHOPT) ? EMU_STAT_CLFLUSHOPT : EMU_STAT_CLWB;
		break;
	}
	case ZYDIS_MNEMONIC_CLDEMOTE: {
		uintptr_t ea = 0;
		/* Intel SDM: CLDEMOTE is a non-faulting cache hint */
		if (!emu_calc_mem_ea(ctx, insn, &ops[0], &ea))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_PREFETCHW: {
		uintptr_t ea = 0;
		/* AMD APM / Intel SDM: PREFETCHW is a non-faulting cache hint */
		if (!emu_calc_mem_ea(ctx, insn, &ops[0], &ea))
			return 0;
		stat_idx = EMU_STAT_PREFETCHW;
		break;
	}
	case ZYDIS_MNEMONIC_CLZERO: {
		uint64_t addr = 0;
		uint8_t zeros[64];
		if (!emu_read_scalar_op(ctx, insn, &ops[0], &addr))
			return 0;
		/* AMD APM: CLZERO clears the 64-byte cache line containing rAX (masked to 64B boundary) */
		memset(zeros, 0, sizeof(zeros));
		if (!emu_mem_write((uintptr_t)(addr & ~63ULL), zeros, sizeof(zeros)))
			return 0;
		stat_idx = EMU_STAT_CLZERO;
		break;
	}
	case ZYDIS_MNEMONIC_MONITORX:
	case ZYDIS_MNEMONIC_MWAITX:
		/* AMD APM: user-mode monitor/wait; exit immediately to avoid sandbox stalls */
		stat_idx = EMU_STAT_MWAITX;
		break;
	case ZYDIS_MNEMONIC_RDPRU: {
		uint64_t ecx = 0;
		uint64_t val = 0;
		emu_read_gpr(ctx, ZYDIS_REGISTER_ECX, &ecx);
		/* AMD APM: ECX=0 -> MPERF, ECX=1 -> APERF; unrecognized ECX returns 0 */
		if (ecx == 0 || ecx == 1)
			val = emu_rdtsc();
#if EMU_IS64
		ctx->Rax = (uint32_t)val;
		ctx->Rdx = (uint32_t)(val >> 32);
#else
		ctx->Eax = (uint32_t)val;
		ctx->Edx = (uint32_t)(val >> 32);
#endif
		stat_idx = EMU_STAT_RDPRU;
		break;
	}
	case ZYDIS_MNEMONIC_SERIALIZE:
		emu_memory_barrier();
		break;
	case ZYDIS_MNEMONIC_UMONITOR:
		break;
	case ZYDIS_MNEMONIC_UMWAIT:
	case ZYDIS_MNEMONIC_TPAUSE:
		/* Report CF=1 (deadline reached) so sandbox wait loops exit immediately */
		ctx->EFlags = (ctx->EFlags & ~EFLAG_ARITH_MASK) | EFLAG_CF;
		break;
	case ZYDIS_MNEMONIC_MOVDIRI: {
		uint64_t src = 0;
		if (!emu_read_scalar_op(ctx, insn, &ops[1], &src))
			return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], src))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_MOVDIR64B: {
		uint64_t dst_addr = 0;
		uintptr_t src_ea = 0;
		uint8_t buf64[64];
		if (!emu_read_scalar_op(ctx, insn, &ops[0], &dst_addr) ||
			!emu_calc_mem_ea(ctx, insn, &ops[1], &src_ea))
			return 0;
		/* Intel SDM: MOVDIR64B requires 64-byte aligned destination (#GP(0)) */
		if ((dst_addr & 63ULL) != 0)
			return 0;
		if (!emu_mem_read(src_ea, buf64, 64))
			return 0;
		if (!emu_mem_write((uintptr_t)dst_addr, buf64, 64))
			return 0;
		break;
	}
	default:
		return 0;
	}
	InterlockedIncrement(&g_emu_counts[stat_idx]);
	return 1;
}

/* ============================================================================
 * Tier 2: 128-bit XMM Emulators (AES-NI, PCLMULQDQ, SHA-NI, GFNI, SSE4.1, SSE4.2)
 * ========================================================================== */

static const uint8_t AES_SBOX[256] = {
	0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
	0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
	0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
	0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
	0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
	0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
	0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
	0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
	0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
	0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
	0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
	0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
	0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
	0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
	0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
	0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t AES_INV_SBOX[256] = {
	0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
	0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
	0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
	0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
	0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
	0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
	0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
	0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
	0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
	0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
	0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
	0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
	0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
	0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
	0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
	0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
};

static uint8_t gf256_mul(uint8_t a, uint8_t b)
{
	uint8_t r = 0;
	for (int i = 0; i < 8; i++) {
		if (b & 1) r ^= a;
		a = (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1B : 0));
		b >>= 1;
	}
	return r;
}

static void aes_shift_rows_sub(const uint8_t in[16], uint8_t out[16])
{
	static const uint8_t sr[16] = { 0,5,10,15, 4,9,14,3, 8,13,2,7, 12,1,6,11 };
	for (int i = 0; i < 16; i++)
		out[i] = AES_SBOX[in[sr[i]]];
}

static void aes_inv_shift_rows_sub(const uint8_t in[16], uint8_t out[16])
{
	static const uint8_t isr[16] = { 0,13,10,7, 4,1,14,11, 8,5,2,15, 12,9,6,3 };
	for (int i = 0; i < 16; i++)
		out[i] = AES_INV_SBOX[in[isr[i]]];
}

static inline uint8_t aes_xtime(uint8_t x)
{
	return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1BU : 0U));
}

static void aes_mix_columns(const uint8_t in[16], uint8_t out[16])
{
	for (int c = 0; c < 4; c++) {
		const uint8_t *s = in + c * 4;
		uint8_t *d = out + c * 4;
		uint8_t t = (uint8_t)(s[0] ^ s[1] ^ s[2] ^ s[3]);
		d[0] = (uint8_t)(s[0] ^ t ^ aes_xtime((uint8_t)(s[0] ^ s[1])));
		d[1] = (uint8_t)(s[1] ^ t ^ aes_xtime((uint8_t)(s[1] ^ s[2])));
		d[2] = (uint8_t)(s[2] ^ t ^ aes_xtime((uint8_t)(s[2] ^ s[3])));
		d[3] = (uint8_t)(s[3] ^ t ^ aes_xtime((uint8_t)(s[3] ^ s[0])));
	}
}

static void aes_inv_mix_columns(const uint8_t in[16], uint8_t out[16])
{
	for (int c = 0; c < 4; c++) {
		const uint8_t *s = in + c * 4;
		uint8_t *d = out + c * 4;
		uint8_t u = aes_xtime(aes_xtime((uint8_t)(s[0] ^ s[2])));
		uint8_t v = aes_xtime(aes_xtime((uint8_t)(s[1] ^ s[3])));
		uint8_t a0 = (uint8_t)(s[0] ^ u);
		uint8_t a1 = (uint8_t)(s[1] ^ v);
		uint8_t a2 = (uint8_t)(s[2] ^ u);
		uint8_t a3 = (uint8_t)(s[3] ^ v);
		uint8_t t = (uint8_t)(a0 ^ a1 ^ a2 ^ a3);
		d[0] = (uint8_t)(a0 ^ t ^ aes_xtime((uint8_t)(a0 ^ a1)));
		d[1] = (uint8_t)(a1 ^ t ^ aes_xtime((uint8_t)(a1 ^ a2)));
		d[2] = (uint8_t)(a2 ^ t ^ aes_xtime((uint8_t)(a2 ^ a3)));
		d[3] = (uint8_t)(a3 ^ t ^ aes_xtime((uint8_t)(a3 ^ a0)));
	}
}

static uint32_t aes_sub_word(uint32_t w)
{
	return ((uint32_t)AES_SBOX[w & 0xFF]) |
		   ((uint32_t)AES_SBOX[(w >> 8) & 0xFF] << 8) |
		   ((uint32_t)AES_SBOX[(w >> 16) & 0xFF] << 16) |
		   ((uint32_t)AES_SBOX[(w >> 24) & 0xFF] << 24);
}

static uint32_t rotr32(uint32_t x, unsigned int n)
{
	return (x >> n) | (x << (32 - n));
}

static uint32_t rotl32(uint32_t x, unsigned int n)
{
	return (x << n) | (x >> (32 - n));
}

static int emu_aes(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM dst, src, res;
	uint8_t tmp[16], tmp2[16];

	if (!emu_read_xmm_op(ctx, insn, &ops[1], &src))
		return 0;

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_AESENC:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst)) return 0;
		aes_shift_rows_sub(dst.u8, tmp);
		aes_mix_columns(tmp, tmp2);
		for (int i = 0; i < 16; i++) res.u8[i] = (uint8_t)(tmp2[i] ^ src.u8[i]);
		break;
	case ZYDIS_MNEMONIC_AESENCLAST:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst)) return 0;
		aes_shift_rows_sub(dst.u8, tmp);
		for (int i = 0; i < 16; i++) res.u8[i] = (uint8_t)(tmp[i] ^ src.u8[i]);
		break;
	case ZYDIS_MNEMONIC_AESDEC:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst)) return 0;
		aes_inv_shift_rows_sub(dst.u8, tmp);
		aes_inv_mix_columns(tmp, tmp2);
		for (int i = 0; i < 16; i++) res.u8[i] = (uint8_t)(tmp2[i] ^ src.u8[i]);
		break;
	case ZYDIS_MNEMONIC_AESDECLAST:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst)) return 0;
		aes_inv_shift_rows_sub(dst.u8, tmp);
		for (int i = 0; i < 16; i++) res.u8[i] = (uint8_t)(tmp[i] ^ src.u8[i]);
		break;
	case ZYDIS_MNEMONIC_AESIMC:
		aes_inv_mix_columns(src.u8, res.u8);
		break;
	case ZYDIS_MNEMONIC_AESKEYGENASSIST: {
		uint32_t rcon = (uint32_t)(ops[2].imm.value.u & 0xFFU);
		uint32_t w1 = aes_sub_word(src.u32[1]);
		uint32_t w3 = aes_sub_word(src.u32[3]);
		res.u32[0] = w1;
		res.u32[1] = rotr32(w1, 8) ^ rcon;
		res.u32[2] = w3;
		res.u32[3] = rotr32(w3, 8) ^ rcon;
		break;
	}
	default:
		return 0;
	}

	if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_AES]);
	return 1;
}

static int emu_pclmulqdq(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM dst, src, res;
	uint64_t a, b, lo = 0, hi = 0;
	uint8_t imm = (uint8_t)ops[2].imm.value.u;

	if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
		!emu_read_xmm_op(ctx, insn, &ops[1], &src))
		return 0;

	a = dst.u64[imm & 1];
	b = src.u64[(imm >> 4) & 1];

	for (int i = 0; i < 64; i++) {
		if ((b >> i) & 1ULL) {
			lo ^= (a << i);
			if (i > 0)
				hi ^= (a >> (64 - i));
		}
	}

	res.u64[0] = lo;
	res.u64[1] = hi;
	if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_PCLMUL]);
	return 1;
}

static int emu_sha(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM dst, src, res;
	if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
		!emu_read_xmm_op(ctx, insn, &ops[1], &src))
		return 0;

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_SHA1RNDS4: {
		uint8_t func = (uint8_t)(ops[2].imm.value.u & 3U);
		uint32_t A = dst.u32[3], B = dst.u32[2], C = dst.u32[1], D = dst.u32[0];
		uint32_t E = 0;
		for (int i = 0; i < 4; i++) {
			uint32_t w = src.u32[3 - i];
			uint32_t f, k, nextA;
			if (func == 0)      { f = (B & C) ^ ((~B) & D); k = 0x5A827999U; }
			else if (func == 1) { f = B ^ C ^ D;            k = 0x6ED9EBA1U; }
			else if (func == 2) { f = (B & C) ^ (B & D) ^ (C & D); k = 0x8F1BBCDCU; }
			else                { f = B ^ C ^ D;            k = 0xCA62C1D6U; }
			nextA = f + rotl32(A, 5) + w + k + (i == 0 ? 0U : E);
			E = D;
			D = C;
			C = rotl32(B, 30);
			B = A;
			A = nextA;
		}
		res.u32[3] = A; res.u32[2] = B; res.u32[1] = C; res.u32[0] = D;
		break;
	}
	case ZYDIS_MNEMONIC_SHA1NEXTE:
		res = src;
		res.u32[3] = src.u32[3] + rotl32(dst.u32[3], 30);
		break;
	case ZYDIS_MNEMONIC_SHA1MSG1:
		res.u32[3] = dst.u32[3] ^ dst.u32[1];
		res.u32[2] = dst.u32[2] ^ dst.u32[0];
		res.u32[1] = dst.u32[1] ^ src.u32[3];
		res.u32[0] = dst.u32[0] ^ src.u32[2];
		break;
	case ZYDIS_MNEMONIC_SHA1MSG2: {
		uint32_t e13 = rotl32(dst.u32[3] ^ src.u32[2], 1);
		uint32_t e14 = rotl32(dst.u32[2] ^ src.u32[1], 1);
		uint32_t e15 = rotl32(dst.u32[1] ^ src.u32[0], 1);
		uint32_t e16 = rotl32(dst.u32[0] ^ e13, 1);
		res.u32[3] = e13; res.u32[2] = e14; res.u32[1] = e15; res.u32[0] = e16;
		break;
	}
	case ZYDIS_MNEMONIC_SHA256RNDS2: {
		EMU_XMM xmm0;
		if (!emu_read_xmm_idx(ctx, 0, &xmm0))
			return 0;
		uint32_t A = src.u32[3], B = src.u32[2], E = src.u32[1], F = src.u32[0];
		uint32_t C = dst.u32[3], D = dst.u32[2], G = dst.u32[1], H = dst.u32[0];
		for (int i = 0; i < 2; i++) {
			uint32_t wk = xmm0.u32[i];
			uint32_t ch = (E & F) ^ ((~E) & G);
			uint32_t maj = (A & B) ^ (A & C) ^ (B & C);
			uint32_t s1 = rotr32(E, 6) ^ rotr32(E, 11) ^ rotr32(E, 25);
			uint32_t s0 = rotr32(A, 2) ^ rotr32(A, 13) ^ rotr32(A, 22);
			uint32_t t1 = H + s1 + ch + wk;
			uint32_t t2 = s0 + maj;
			uint32_t newA = t1 + t2;
			uint32_t newE = D + t1;
			H = G; G = F; F = E; E = newE;
			D = C; C = B; B = A; A = newA;
		}
		res.u32[3] = A; res.u32[2] = B; res.u32[1] = E; res.u32[0] = F;
		break;
	}
	case ZYDIS_MNEMONIC_SHA256MSG1: {
		uint32_t w[5] = { dst.u32[0], dst.u32[1], dst.u32[2], dst.u32[3], src.u32[0] };
		for (int i = 0; i < 4; i++) {
			uint32_t sig0 = rotr32(w[i + 1], 7) ^ rotr32(w[i + 1], 18) ^ (w[i + 1] >> 3);
			res.u32[i] = w[i] + sig0;
		}
		break;
	}
	case ZYDIS_MNEMONIC_SHA256MSG2: {
		uint32_t w14 = src.u32[2], w15 = src.u32[3];
		uint32_t s1_14 = rotr32(w14, 17) ^ rotr32(w14, 19) ^ (w14 >> 10);
		uint32_t w16 = dst.u32[0] + s1_14;
		uint32_t s1_15 = rotr32(w15, 17) ^ rotr32(w15, 19) ^ (w15 >> 10);
		uint32_t w17 = dst.u32[1] + s1_15;
		uint32_t s1_16 = rotr32(w16, 17) ^ rotr32(w16, 19) ^ (w16 >> 10);
		uint32_t w18 = dst.u32[2] + s1_16;
		uint32_t s1_17 = rotr32(w17, 17) ^ rotr32(w17, 19) ^ (w17 >> 10);
		uint32_t w19 = dst.u32[3] + s1_17;
		res.u32[0] = w16; res.u32[1] = w17; res.u32[2] = w18; res.u32[3] = w19;
		break;
	}
	default:
		return 0;
	}

	if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_SHA]);
	return 1;
}

static const uint8_t GF256_INV[256] = {
	0x00, 0x01, 0x8d, 0xf6, 0xcb, 0x52, 0x7b, 0xd1, 0xe8, 0x4f, 0x29, 0xc0, 0xb0, 0xe1, 0xe5, 0xc7,
	0x74, 0xb4, 0xaa, 0x4b, 0x99, 0x2b, 0x60, 0x5f, 0x58, 0x3f, 0xfd, 0xcc, 0xff, 0x40, 0xee, 0xb2,
	0x3a, 0x6e, 0x5a, 0xf1, 0x55, 0x4d, 0xa8, 0xc9, 0xc1, 0x0a, 0x98, 0x15, 0x30, 0x44, 0xa2, 0xc2,
	0x2c, 0x45, 0x92, 0x6c, 0xf3, 0x39, 0x66, 0x42, 0xf2, 0x35, 0x20, 0x6f, 0x77, 0xbb, 0x59, 0x19,
	0x1d, 0xfe, 0x37, 0x67, 0x2d, 0x31, 0xf5, 0x69, 0xa7, 0x64, 0xab, 0x13, 0x54, 0x25, 0xe9, 0x09,
	0xed, 0x5c, 0x05, 0xca, 0x4c, 0x24, 0x87, 0xbf, 0x18, 0x3e, 0x22, 0xf0, 0x51, 0xec, 0x61, 0x17,
	0x16, 0x5e, 0xaf, 0xd3, 0x49, 0xa6, 0x36, 0x43, 0xf4, 0x47, 0x91, 0xdf, 0x33, 0x93, 0x21, 0x3b,
	0x79, 0xb7, 0x97, 0x85, 0x10, 0xb5, 0xba, 0x3c, 0xb6, 0x70, 0xd0, 0x06, 0xa1, 0xfa, 0x81, 0x82,
	0x83, 0x7e, 0x7f, 0x80, 0x96, 0x73, 0xbe, 0x56, 0x9b, 0x9e, 0x95, 0xd9, 0xf7, 0x02, 0xb9, 0xa4,
	0xde, 0x6a, 0x32, 0x6d, 0xd8, 0x8a, 0x84, 0x72, 0x2a, 0x14, 0x9f, 0x88, 0xf9, 0xdc, 0x89, 0x9a,
	0xfb, 0x7c, 0x2e, 0xc3, 0x8f, 0xb8, 0x65, 0x48, 0x26, 0xc8, 0x12, 0x4a, 0xce, 0xe7, 0xd2, 0x62,
	0x0c, 0xe0, 0x1f, 0xef, 0x11, 0x75, 0x78, 0x71, 0xa5, 0x8e, 0x76, 0x3d, 0xbd, 0xbc, 0x86, 0x57,
	0x0b, 0x28, 0x2f, 0xa3, 0xda, 0xd4, 0xe4, 0x0f, 0xa9, 0x27, 0x53, 0x04, 0x1b, 0xfc, 0xac, 0xe6,
	0x7a, 0x07, 0xae, 0x63, 0xc5, 0xdb, 0xe2, 0xea, 0x94, 0x8b, 0xc4, 0xd5, 0x9d, 0xf8, 0x90, 0x6b,
	0xb1, 0x0d, 0xd6, 0xeb, 0xc6, 0x0e, 0xcf, 0xad, 0x08, 0x4e, 0xd7, 0xe3, 0x5d, 0x50, 0x1e, 0xb3,
	0x5b, 0x23, 0x38, 0x34, 0x68, 0x46, 0x03, 0x8c, 0xdd, 0x9c, 0x7d, 0xa0, 0xcd, 0x1a, 0x41, 0x1c,
};

static inline uint8_t gf256_inv(uint8_t a)
{
	return GF256_INV[a];
}

static uint8_t gf2p8_affine_byte(uint64_t mat, uint8_t x, uint8_t imm)
{
	uint8_t ret = 0;
	for (int bit = 0; bit < 8; bit++) {
		uint8_t row = (uint8_t)(mat >> (bit * 8));
		uint8_t prod = (uint8_t)(row & x);
		/* Parity of prod */
		prod ^= (uint8_t)(prod >> 4);
		prod ^= (uint8_t)(prod >> 2);
		prod ^= (uint8_t)(prod >> 1);
		if (prod & 1U)
			ret |= (uint8_t)(1U << (7 - bit));
	}
	return (uint8_t)(ret ^ imm);
}

static int emu_gfni(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM dst, src, res;
	if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
		!emu_read_xmm_op(ctx, insn, &ops[1], &src))
		return 0;

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_GF2P8MULB:
		for (int i = 0; i < 16; i++)
			res.u8[i] = gf256_mul(dst.u8[i], src.u8[i]);
		break;
	case ZYDIS_MNEMONIC_GF2P8AFFINEQB: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		for (int q = 0; q < 2; q++)
			for (int b = 0; b < 8; b++)
				res.u8[q * 8 + b] = gf2p8_affine_byte(src.u64[q], dst.u8[q * 8 + b], imm);
		break;
	}
	case ZYDIS_MNEMONIC_GF2P8AFFINEINVQB: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		for (int q = 0; q < 2; q++)
			for (int b = 0; b < 8; b++)
				res.u8[q * 8 + b] = gf2p8_affine_byte(src.u64[q], gf256_inv(dst.u8[q * 8 + b]), imm);
		break;
	}
	default:
		return 0;
	}

	if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_GFNI]);
	return 1;
}

/* Pure IEEE-754 bit-exact scalar float/double rounding (no FPU/MXCSR mutation).
 * mode: 0 = nearest-even, 1 = floor (-inf), 2 = ceil (+inf), 3 = trunc (toward 0). */
static uint32_t emu_round_f32_bits(uint32_t bits, int mode)
{
	uint32_t sign = bits & 0x80000000U;
	int exp = (int)((bits >> 23) & 0xFFU) - 127;
	uint32_t frac = bits & 0x7FFFFFU;

	if (exp == 128) {
		/* Inf or NaN: quieten SNaN */
		return frac ? (bits | 0x00400000U) : bits;
	}
	if (exp >= 23)
		return bits; /* Already an integer */
	if (exp < 0) {
		if ((bits & 0x7FFFFFFFU) == 0)
			return sign; /* +-0.0 preserves sign */
		int inc = 0;
		if (mode == 0) {
			/* Nearest even: round to 1 only if strictly > 0.5 (since 0 is even) */
			inc = (exp == -1 && frac != 0);
		} else if (mode == 1) {
			inc = (sign != 0);
		} else if (mode == 2) {
			inc = (sign == 0);
		}
		return inc ? (sign | 0x3F800000U) : sign;
	}
	{
		int frac_bits = 23 - exp;
		uint32_t mask = (1U << frac_bits) - 1U;
		uint32_t half = 1U << (frac_bits - 1);
		uint32_t rem = bits & mask;
		uint32_t res = bits & ~mask;
		int inc = 0;
		if (rem != 0) {
			if (mode == 0) {
				if (rem > half || (rem == half && ((res >> frac_bits) & 1U)))
					inc = 1;
			} else if (mode == 1) {
				if (sign) inc = 1;
			} else if (mode == 2) {
				if (!sign) inc = 1;
			}
		}
		if (inc)
			res += (1U << frac_bits);
		return res;
	}
}

static uint64_t emu_round_f64_bits(uint64_t bits, int mode)
{
	uint64_t sign = bits & 0x8000000000000000ULL;
	int exp = (int)((bits >> 52) & 0x7FFU) - 1023;
	uint64_t frac = bits & 0x000FFFFFFFFFFFFFULL;

	if (exp == 1024)
		return frac ? (bits | 0x0008000000000000ULL) : bits;
	if (exp >= 52)
		return bits;
	if (exp < 0) {
		if ((bits & 0x7FFFFFFFFFFFFFFFULL) == 0)
			return sign;
		int inc = 0;
		if (mode == 0)
			inc = (exp == -1 && frac != 0);
		else if (mode == 1)
			inc = (sign != 0);
		else if (mode == 2)
			inc = (sign == 0);
		return inc ? (sign | 0x3FF0000000000000ULL) : sign;
	}
	{
		int frac_bits = 52 - exp;
		uint64_t mask = (1ULL << frac_bits) - 1ULL;
		uint64_t half = 1ULL << (frac_bits - 1);
		uint64_t rem = bits & mask;
		uint64_t res = bits & ~mask;
		int inc = 0;
		if (rem != 0) {
			if (mode == 0) {
				if (rem > half || (rem == half && ((res >> frac_bits) & 1ULL)))
					inc = 1;
			} else if (mode == 1) {
				if (sign) inc = 1;
			} else if (mode == 2) {
				if (!sign) inc = 1;
			}
		}
		if (inc)
			res += (1ULL << frac_bits);
		return res;
	}
}

static int emu_sse41(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM dst, src, res;
	memset(&res, 0, sizeof(res));

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_PTEST: {
		uint64_t and_lo, and_hi, andn_lo, andn_hi;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		and_lo  = dst.u64[0] & src.u64[0];
		and_hi  = dst.u64[1] & src.u64[1];
		andn_lo = (~dst.u64[0]) & src.u64[0];
		andn_hi = (~dst.u64[1]) & src.u64[1];
		ctx->EFlags &= ~EFLAG_ARITH_MASK;
		if ((and_lo | and_hi) == 0) ctx->EFlags |= EFLAG_ZF;
		if ((andn_lo | andn_hi) == 0) ctx->EFlags |= EFLAG_CF;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_PBLENDVB: {
		EMU_XMM mask;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src) ||
			!emu_read_xmm_idx(ctx, 0, &mask))
			return 0;
		for (int i = 0; i < 16; i++)
			res.u8[i] = (mask.u8[i] & 0x80U) ? src.u8[i] : dst.u8[i];
		break;
	}
	case ZYDIS_MNEMONIC_BLENDVPS: {
		EMU_XMM mask;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src) ||
			!emu_read_xmm_idx(ctx, 0, &mask))
			return 0;
		for (int i = 0; i < 4; i++)
			res.u32[i] = (mask.u32[i] & 0x80000000U) ? src.u32[i] : dst.u32[i];
		break;
	}
	case ZYDIS_MNEMONIC_BLENDVPD: {
		EMU_XMM mask;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src) ||
			!emu_read_xmm_idx(ctx, 0, &mask))
			return 0;
		for (int i = 0; i < 2; i++)
			res.u64[i] = (mask.u64[i] & 0x8000000000000000ULL) ? src.u64[i] : dst.u64[i];
		break;
	}
	case ZYDIS_MNEMONIC_PBLENDW: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		for (int i = 0; i < 8; i++)
			res.u16[i] = ((imm >> i) & 1U) ? src.u16[i] : dst.u16[i];
		break;
	}
	case ZYDIS_MNEMONIC_BLENDPS: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		for (int i = 0; i < 4; i++)
			res.u32[i] = ((imm >> i) & 1U) ? src.u32[i] : dst.u32[i];
		break;
	}
	case ZYDIS_MNEMONIC_BLENDPD: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		for (int i = 0; i < 2; i++)
			res.u64[i] = ((imm >> i) & 1U) ? src.u64[i] : dst.u64[i];
		break;
	}
	case ZYDIS_MNEMONIC_PMOVSXBW:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) res.i16[i] = (int16_t)src.i8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVSXBD:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.i32[i] = (int32_t)src.i8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVSXBQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.i64[i] = (int64_t)src.i8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVSXWD:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.i32[i] = (int32_t)src.i16[i];
		break;
	case ZYDIS_MNEMONIC_PMOVSXWQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.i64[i] = (int64_t)src.i16[i];
		break;
	case ZYDIS_MNEMONIC_PMOVSXDQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.i64[i] = (int64_t)src.i32[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXBW:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) res.u16[i] = (uint16_t)src.u8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXBD:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = (uint32_t)src.u8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXBQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.u64[i] = (uint64_t)src.u8[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXWD:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = (uint32_t)src.u16[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXWQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.u64[i] = (uint64_t)src.u16[i];
		break;
	case ZYDIS_MNEMONIC_PMOVZXDQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.u64[i] = (uint64_t)src.u32[i];
		break;
	case ZYDIS_MNEMONIC_PMULLD:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = dst.u32[i] * src.u32[i];
		break;
	case ZYDIS_MNEMONIC_PMULDQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		res.i64[0] = (int64_t)dst.i32[0] * (int64_t)src.i32[0];
		res.i64[1] = (int64_t)dst.i32[2] * (int64_t)src.i32[2];
		break;
	case ZYDIS_MNEMONIC_PCMPEQQ:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		res.u64[0] = (dst.u64[0] == src.u64[0]) ? ~0ULL : 0ULL;
		res.u64[1] = (dst.u64[1] == src.u64[1]) ? ~0ULL : 0ULL;
		break;
	case ZYDIS_MNEMONIC_PMINSB:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 16; i++) res.i8[i] = dst.i8[i] < src.i8[i] ? dst.i8[i] : src.i8[i];
		break;
	case ZYDIS_MNEMONIC_PMINSD:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.i32[i] = dst.i32[i] < src.i32[i] ? dst.i32[i] : src.i32[i];
		break;
	case ZYDIS_MNEMONIC_PMINUW:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) res.u16[i] = dst.u16[i] < src.u16[i] ? dst.u16[i] : src.u16[i];
		break;
	case ZYDIS_MNEMONIC_PMINUD:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = dst.u32[i] < src.u32[i] ? dst.u32[i] : src.u32[i];
		break;
	case ZYDIS_MNEMONIC_PMAXSB:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 16; i++) res.i8[i] = dst.i8[i] > src.i8[i] ? dst.i8[i] : src.i8[i];
		break;
	case ZYDIS_MNEMONIC_PMAXSD:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.i32[i] = dst.i32[i] > src.i32[i] ? dst.i32[i] : src.i32[i];
		break;
	case ZYDIS_MNEMONIC_PMAXUW:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) res.u16[i] = dst.u16[i] > src.u16[i] ? dst.u16[i] : src.u16[i];
		break;
	case ZYDIS_MNEMONIC_PMAXUD:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = dst.u32[i] > src.u32[i] ? dst.u32[i] : src.u32[i];
		break;
	case ZYDIS_MNEMONIC_PACKUSDW:
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) {
			int32_t v0 = dst.i32[i], v1 = src.i32[i];
			res.u16[i]     = (v0 < 0) ? 0 : ((v0 > 65535) ? 65535 : (uint16_t)v0);
			res.u16[i + 4] = (v1 < 0) ? 0 : ((v1 > 65535) ? 65535 : (uint16_t)v1);
		}
		break;
	case ZYDIS_MNEMONIC_PHMINPOSUW: {
		uint16_t minv = 0xFFFFU;
		uint16_t mini = 0;
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) {
			if (src.u16[i] < minv) {
				minv = src.u16[i];
				mini = (uint16_t)i;
			}
		}
		res.u16[0] = minv;
		res.u16[1] = mini;
		break;
	}
	case ZYDIS_MNEMONIC_MPSADBW: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int src_off = (imm & 3) * 4;
		int dst_off = ((imm >> 2) & 1) * 4;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 8; i++) {
			uint16_t sum = 0;
			for (int k = 0; k < 4; k++) {
				int diff = (int)dst.u8[dst_off + i + k] - (int)src.u8[src_off + k];
				sum = (uint16_t)(sum + (diff < 0 ? -diff : diff));
			}
			res.u16[i] = sum;
		}
		break;
	}
	case ZYDIS_MNEMONIC_PEXTRB: {
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 15U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], (uint64_t)src.u8[lane])) return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_PEXTRW: {
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 7U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], (uint64_t)src.u16[lane])) return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_PEXTRD: {
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], (uint64_t)src.u32[lane])) return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_PEXTRQ: {
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 1U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], src.u64[lane])) return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_EXTRACTPS: {
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		if (!emu_write_scalar_op(ctx, insn, &ops[0], (uint64_t)src.u32[lane])) return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
		return 1;
	}
	case ZYDIS_MNEMONIC_PINSRB: {
		uint64_t v = 0;
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 15U);
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_scalar_op(ctx, insn, &ops[1], &v)) return 0;
		res.u8[lane] = (uint8_t)v;
		break;
	}
	case ZYDIS_MNEMONIC_PINSRD: {
		uint64_t v = 0;
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_scalar_op(ctx, insn, &ops[1], &v)) return 0;
		res.u32[lane] = (uint32_t)v;
		break;
	}
	case ZYDIS_MNEMONIC_PINSRQ: {
		uint64_t v = 0;
		uint8_t lane = (uint8_t)(ops[2].imm.value.u & 1U);
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_scalar_op(ctx, insn, &ops[1], &v)) return 0;
		res.u64[lane] = v;
		break;
	}
	case ZYDIS_MNEMONIC_INSERTPS: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int count_s = (ops[1].type == ZYDIS_OPERAND_TYPE_MEMORY) ? 0 : ((imm >> 6) & 3);
		int count_d = (imm >> 4) & 3;
		uint8_t zmask = imm & 0x0FU;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		res.u32[count_d] = src.u32[count_s];
		for (int i = 0; i < 4; i++)
			if ((zmask >> i) & 1U) res.u32[i] = 0;
		break;
	}
	case ZYDIS_MNEMONIC_ROUNDPS: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int mode = (imm & 4U) ? (int)((emu_read_mxcsr(ctx) >> 13) & 3U) : (int)(imm & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++) res.u32[i] = emu_round_f32_bits(src.u32[i], mode);
		break;
	}
	case ZYDIS_MNEMONIC_ROUNDPD: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int mode = (imm & 4U) ? (int)((emu_read_mxcsr(ctx) >> 13) & 3U) : (int)(imm & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 2; i++) res.u64[i] = emu_round_f64_bits(src.u64[i], mode);
		break;
	}
	case ZYDIS_MNEMONIC_ROUNDSS: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int mode = (imm & 4U) ? (int)((emu_read_mxcsr(ctx) >> 13) & 3U) : (int)(imm & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		res.u32[0] = emu_round_f32_bits(src.u32[0], mode);
		break;
	}
	case ZYDIS_MNEMONIC_ROUNDSD: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int mode = (imm & 4U) ? (int)((emu_read_mxcsr(ctx) >> 13) & 3U) : (int)(imm & 3U);
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &res) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		res.u64[0] = emu_round_f64_bits(src.u64[0], mode);
		break;
	}
	case ZYDIS_MNEMONIC_DPPS: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		float t[4], sum;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		for (int i = 0; i < 4; i++)
			t[i] = ((imm >> (4 + i)) & 1U) ? (dst.f32[i] * src.f32[i]) : 0.0f;
		sum = (t[0] + t[1]) + (t[2] + t[3]);
		for (int i = 0; i < 4; i++)
			res.f32[i] = ((imm >> i) & 1U) ? sum : 0.0f;
		break;
	}
	case ZYDIS_MNEMONIC_DPPD: {
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		double t0, t1, sum;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) || !emu_read_xmm_op(ctx, insn, &ops[1], &src)) return 0;
		t0 = (imm & 0x10U) ? (dst.f64[0] * src.f64[0]) : 0.0;
		t1 = (imm & 0x20U) ? (dst.f64[1] * src.f64[1]) : 0.0;
		sum = t0 + t1;
		res.f64[0] = (imm & 0x01U) ? sum : 0.0;
		res.f64[1] = (imm & 0x02U) ? sum : 0.0;
		break;
	}
	case ZYDIS_MNEMONIC_MOVNTDQA:
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &res)) return 0;
		break;
	default:
		return 0;
	}

	if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
		return 0;
	InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE41]);
	return 1;
}

static int pcmpstr_elem_val(const EMU_XMM *v, int idx, int is_word, int is_signed)
{
	if (is_word)
		return is_signed ? (int)v->i16[idx] : (int)v->u16[idx];
	return is_signed ? (int)v->i8[idx] : (int)v->u8[idx];
}

static int pcmpstr_explicit_len(PCONTEXT ctx, const ZydisDecodedInstruction *insn, int is_edx, int max_elems)
{
	uint64_t raw = 0;
	int64_t slen;
	int use64 = (EMU_IS64 && insn->operand_width == 64);

	if (use64) {
		emu_read_gpr(ctx, is_edx ? ZYDIS_REGISTER_RDX : ZYDIS_REGISTER_RAX, &raw);
		slen = (int64_t)raw;
	} else {
		emu_read_gpr(ctx, is_edx ? ZYDIS_REGISTER_EDX : ZYDIS_REGISTER_EAX, &raw);
		slen = (int64_t)(int32_t)(uint32_t)raw;
	}
	if (slen == INT64_MIN)
		return max_elems;
	if (slen < 0)
		slen = -slen;
	if (slen > max_elems)
		slen = max_elems;
	return (int)slen;
}

static int pcmpstr_implicit_len(const EMU_XMM *v, int is_word, int max_elems)
{
	for (int i = 0; i < max_elems; i++) {
		if ((is_word ? v->u16[i] : v->u8[i]) == 0)
			return i;
	}
	return max_elems;
}

static int emu_sse42_xmm(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_XMM s1, s2, res;
	if (!emu_read_xmm_op(ctx, insn, &ops[0], &s1) ||
		!emu_read_xmm_op(ctx, insn, &ops[1], &s2))
		return 0;

	if (insn->mnemonic == ZYDIS_MNEMONIC_PCMPGTQ) {
		res.u64[0] = (s1.i64[0] > s2.i64[0]) ? ~0ULL : 0ULL;
		res.u64[1] = (s1.i64[1] > s2.i64[1]) ? ~0ULL : 0ULL;
		if (!emu_write_xmm_op(ctx, insn, &ops[0], &res))
			return 0;
		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE42]);
		return 1;
	}

	/* PCMPESTRI / PCMPESTRM / PCMPISTRI / PCMPISTRM */
	{
		uint8_t imm = (uint8_t)ops[2].imm.value.u;
		int is_word = (imm & 1) != 0;
		int is_signed = (imm & 2) != 0;
		int agg = (imm >> 2) & 3;
		int pol = (imm >> 4) & 3;
		int out_sel = (imm >> 6) & 1;
		int is_explicit = (insn->mnemonic == ZYDIS_MNEMONIC_PCMPESTRI ||
						   insn->mnemonic == ZYDIS_MNEMONIC_PCMPESTRM);
		int is_mask = (insn->mnemonic == ZYDIS_MNEMONIC_PCMPESTRM ||
					   insn->mnemonic == ZYDIS_MNEMONIC_PCMPISTRM);
		int max_elems = is_word ? 8 : 16;
		int len1 = is_explicit ? pcmpstr_explicit_len(ctx, insn, 0, max_elems)
							   : pcmpstr_implicit_len(&s1, is_word, max_elems);
		int len2 = is_explicit ? pcmpstr_explicit_len(ctx, insn, 1, max_elems)
							   : pcmpstr_implicit_len(&s2, is_word, max_elems);
		uint8_t bres[16][16];
		uint32_t int_res1 = 0, int_res2 = 0;

		/* Step 1: pairwise comparison matrix bres[i][j] */
		for (int i = 0; i < max_elems; i++) {
			int v1 = pcmpstr_elem_val(&s1, i, is_word, is_signed);
			for (int j = 0; j < max_elems; j++) {
				int v2 = pcmpstr_elem_val(&s2, j, is_word, is_signed);
				if (agg == 1) {
					/* Ranges: even i tests v2 >= v1, odd i tests v2 <= v1 */
					bres[i][j] = (i & 1) ? (uint8_t)(v2 <= v1) : (uint8_t)(v2 >= v1);
				} else {
					bres[i][j] = (uint8_t)(v1 == v2);
				}
			}
		}

		/* Step 2: invalid-character overrides + aggregation into int_res1 */
		if (agg == 0) {
			/* Equal any */
			for (int j = 0; j < max_elems; j++) {
				int bit = 0;
				if (j < len2) {
					for (int i = 0; i < len1; i++)
						if (bres[i][j]) { bit = 1; break; }
				}
				if (bit) int_res1 |= (1U << j);
			}
		} else if (agg == 1) {
			/* Ranges */
			for (int j = 0; j < max_elems; j++) {
				int bit = 0;
				if (j < len2) {
					for (int i = 0; i + 1 < len1; i += 2) {
						if (bres[i][j] && bres[i + 1][j]) { bit = 1; break; }
					}
				}
				if (bit) int_res1 |= (1U << j);
			}
		} else if (agg == 2) {
			/* Equal each */
			for (int j = 0; j < max_elems; j++) {
				int bit;
				if (j < len1 && j < len2) bit = bres[j][j];
				else if (j >= len1 && j >= len2) bit = 1;
				else bit = 0;
				if (bit) int_res1 |= (1U << j);
			}
		} else {
			/* Equal ordered (substring search of s1 inside s2) */
			for (int j = 0; j < max_elems; j++) {
				int match = 1;
				for (int i = 0; i < max_elems && (i + j) < max_elems; i++) {
					int k = i + j;
					int ok;
					if (i < len1 && k < len2) ok = bres[i][k];
					else if (i >= len1) ok = 1;
					else ok = 0;
					if (!ok) { match = 0; break; }
				}
				if (match) int_res1 |= (1U << j);
			}
		}

		/* Step 3: Polarity -> int_res2 */
		{
			uint32_t full_mask = (1U << max_elems) - 1U;
			if (pol == 0 || pol == 2) {
				int_res2 = int_res1 & full_mask;
			} else if (pol == 1) {
				int_res2 = (~int_res1) & full_mask;
			} else {
				/* Masked negative polarity: invert only valid s2 lanes (< len2) */
				uint32_t valid2 = (len2 == max_elems) ? full_mask : ((1U << len2) - 1U);
				int_res2 = (int_res1 ^ valid2) & full_mask;
			}
		}

		/* Step 4: Output selection */
		if (is_mask) {
			memset(&res, 0, sizeof(res));
			if (out_sel == 0) {
				res.u32[0] = int_res2;
			} else if (is_word) {
				for (int j = 0; j < 8; j++)
					res.u16[j] = ((int_res2 >> j) & 1U) ? 0xFFFFU : 0U;
			} else {
				for (int j = 0; j < 16; j++)
					res.u8[j] = ((int_res2 >> j) & 1U) ? 0xFFU : 0U;
			}
			if (!emu_write_xmm_idx(ctx, 0, &res))
				return 0;
		} else {
			uint32_t idx = (uint32_t)max_elems;
			if (int_res2 != 0) {
				if (out_sel == 0) {
					for (int j = 0; j < max_elems; j++)
						if ((int_res2 >> j) & 1U) { idx = (uint32_t)j; break; }
				} else {
					for (int j = max_elems - 1; j >= 0; j--)
						if ((int_res2 >> j) & 1U) { idx = (uint32_t)j; break; }
				}
			}
			emu_write_gpr(ctx, ZYDIS_REGISTER_ECX, (uint64_t)idx);
		}

		/* Step 5: Flags */
		{
			uint32_t eflags = ctx->EFlags & ~EFLAG_ARITH_MASK;
			if (int_res2 != 0) eflags |= EFLAG_CF;
			if (len2 < max_elems) eflags |= EFLAG_ZF;
			if (len1 < max_elems) eflags |= EFLAG_SF;
			if (int_res2 & 1U) eflags |= EFLAG_OF;
			ctx->EFlags = eflags;
		}

		InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE42]);
		return 1;
	}
}

static int emu_sse4a(PCONTEXT ctx, const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_EXTRQ: {
		EMU_XMM dst, ctrl;
		unsigned int len, idx;
		uint64_t extracted;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst))
			return 0;
		if (insn->operand_count_visible == 3) {
			len = (unsigned int)(ops[1].imm.value.u & 0x3FU);
			idx = (unsigned int)(ops[2].imm.value.u & 0x3FU);
		} else if (insn->operand_count_visible == 2) {
			if (!emu_read_xmm_op(ctx, insn, &ops[1], &ctrl))
				return 0;
			len = (unsigned int)(ctrl.u8[0] & 0x3FU);
			idx = (unsigned int)(ctrl.u8[1] & 0x3FU);
		} else {
			return 0;
		}
		if (len == 0)
			len = 64;
		extracted = dst.u64[0] >> idx;
		if (len < 64)
			extracted &= (1ULL << len) - 1ULL;
		dst.u64[0] = extracted;
		if (!emu_write_xmm_op(ctx, insn, &ops[0], &dst))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_INSERTQ: {
		EMU_XMM dst, src;
		unsigned int len, idx;
		uint64_t field_mask, shifted_mask;
		if (!emu_read_xmm_op(ctx, insn, &ops[0], &dst) ||
			!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		if (insn->operand_count_visible == 4) {
			len = (unsigned int)(ops[2].imm.value.u & 0x3FU);
			idx = (unsigned int)(ops[3].imm.value.u & 0x3FU);
		} else if (insn->operand_count_visible == 2) {
			len = (unsigned int)(src.u8[8] & 0x3FU);
			idx = (unsigned int)(src.u8[9] & 0x3FU);
		} else {
			return 0;
		}
		if (len == 0)
			len = 64;
		field_mask = (len == 64) ? ~0ULL : ((1ULL << len) - 1ULL);
		shifted_mask = field_mask << idx;
		dst.u64[0] = (dst.u64[0] & ~shifted_mask) | ((src.u64[0] & field_mask) << idx);
		if (!emu_write_xmm_op(ctx, insn, &ops[0], &dst))
			return 0;
		break;
	}
	case ZYDIS_MNEMONIC_MOVNTSD:
	case ZYDIS_MNEMONIC_MOVNTSS: {
		EMU_XMM src;
		if (!emu_read_xmm_op(ctx, insn, &ops[1], &src))
			return 0;
		if (!emu_write_xmm_op(ctx, insn, &ops[0], &src))
			return 0;
		break;
	}
	default:
		return 0;
	}

	InterlockedIncrement(&g_emu_counts[EMU_STAT_SSE4A]);
	return 1;
}

/* ============================================================================
 * Top-Level Dispatch, Decode Cache & Batch Lookahead
 * ========================================================================== */

#define EMU_DECODE_CACHE_SIZE 64U
#define EMU_MAX_BATCH         32

typedef struct _EMU_CACHE_SLOT {
	volatile LONG seq; /* even = stable, odd = writer active */
	uintptr_t ip;
	uint64_t feat;
	ZydisMnemonic mnemonic;
	uint8_t length;
	uint8_t addr_width;
	uint8_t op_width;
	uint8_t op_count;
	uint8_t raw[15];
	ZydisDecodedOperand ops[4];
} EMU_CACHE_SLOT;

static EMU_CACHE_SLOT g_emu_cache[EMU_DECODE_CACHE_SIZE];

static inline unsigned int emu_cache_index(uintptr_t ip)
{
	return (unsigned int)(((ip >> 2) ^ (ip >> 9)) & (EMU_DECODE_CACHE_SIZE - 1U));
}

/* Fast first-byte pre-filter: returns 1 only if b can start an emulatable instruction.
 * Rejects native ALU/branch/stack ops and unsupported encodings (EVEX 0x62, 2-byte VEX 0xC5,
 * XOP 0x8F, LOCK 0xF0) before invoking Zydis. */
static inline int emu_can_start_byte(uint8_t b)
{
	if (b == 0x0F || b == 0xC4 || b == 0x66 || b == 0x67 || b == 0xF2 || b == 0xF3 ||
		b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65)
		return 1;
#if EMU_IS64
	if ((b & 0xF0U) == 0x40U)
		return 1;
#endif
	return 0;
}

static uint64_t emu_feature_for_insn(const ZydisDecodedInstruction *insn)
{
	/* Never emulate VEX/EVEX vector instructions (only VEX GPR BMI1/BMI2 are allowed below) */
	if (insn->encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX ||
		insn->encoding == ZYDIS_INSTRUCTION_ENCODING_MVEX ||
		insn->encoding == ZYDIS_INSTRUCTION_ENCODING_XOP)
		return 0;

	switch (insn->meta.isa_ext) {
	case ZYDIS_ISA_EXT_ADOX_ADCX: {
		/* Intel SDM: combining 0x66 and 0xF3 on ADCX/ADOX is #UD */
		int has_66 = 0, has_f3 = 0;
		for (uint8_t i = 0; i < insn->raw.prefix_count; i++) {
			if (insn->raw.prefixes[i].value == 0x66) has_66 = 1;
			else if (insn->raw.prefixes[i].value == 0xF3) has_f3 = 1;
		}
		return (has_66 && has_f3) ? 0 : EMU_FEAT_ADX;
	}
	case ZYDIS_ISA_EXT_BMI1:
		return (insn->mnemonic == ZYDIS_MNEMONIC_TZCNT) ? 0 : EMU_FEAT_BMI1;
	case ZYDIS_ISA_EXT_BMI2:
		return EMU_FEAT_BMI2;
	case ZYDIS_ISA_EXT_MOVBE:
		return EMU_FEAT_MOVBE;
	case ZYDIS_ISA_EXT_RDRAND:
		return EMU_FEAT_RDRAND;
	case ZYDIS_ISA_EXT_RDSEED:
		return EMU_FEAT_RDSEED;
	case ZYDIS_ISA_EXT_RDTSCP:
		return EMU_FEAT_RDTSCP;
	case ZYDIS_ISA_EXT_RDPID:
		return EMU_FEAT_RDPID;
	case ZYDIS_ISA_EXT_AES:
		return (insn->encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY) ? EMU_FEAT_AES : 0;
	case ZYDIS_ISA_EXT_PCLMULQDQ:
		return (insn->encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY) ? EMU_FEAT_PCLMUL : 0;
	case ZYDIS_ISA_EXT_SHA:
		return EMU_FEAT_SHA;
	case ZYDIS_ISA_EXT_GFNI:
		return (insn->encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY) ? EMU_FEAT_GFNI : 0;
	case ZYDIS_ISA_EXT_SSE4:
		if (insn->mnemonic == ZYDIS_MNEMONIC_POPCNT) return EMU_FEAT_POPCNT;
		if (insn->mnemonic == ZYDIS_MNEMONIC_CRC32)  return EMU_FEAT_CRC32;
		if (insn->mnemonic == ZYDIS_MNEMONIC_PCMPGTQ ||
			insn->mnemonic == ZYDIS_MNEMONIC_PCMPESTRI ||
			insn->mnemonic == ZYDIS_MNEMONIC_PCMPESTRM ||
			insn->mnemonic == ZYDIS_MNEMONIC_PCMPISTRI ||
			insn->mnemonic == ZYDIS_MNEMONIC_PCMPISTRM)
			return EMU_FEAT_SSE42;
		return EMU_FEAT_SSE41;
	case ZYDIS_ISA_EXT_SSE4A:
		return EMU_FEAT_SSE4A;
	case ZYDIS_ISA_EXT_AMD3DNOW_PREFETCH:
		return (insn->mnemonic == ZYDIS_MNEMONIC_PREFETCHW) ? EMU_FEAT_PREFETCHW : 0;
	case ZYDIS_ISA_EXT_CLFLUSHOPT:
		return EMU_FEAT_CLFLUSHOPT;
	case ZYDIS_ISA_EXT_CLWB:
		return EMU_FEAT_CLWB;
	case ZYDIS_ISA_EXT_CLZERO:
		return EMU_FEAT_CLZERO;
	case ZYDIS_ISA_EXT_MONITORX:
		return EMU_FEAT_MWAITX;
	case ZYDIS_ISA_EXT_RDPRU:
		return EMU_FEAT_RDPRU;
	case ZYDIS_ISA_EXT_CLDEMOTE:
	case ZYDIS_ISA_EXT_SERIALIZE:
	case ZYDIS_ISA_EXT_WAITPKG:
		return EMU_FEAT_MISC;
	case ZYDIS_ISA_EXT_MOVDIR:
		return (insn->mnemonic == ZYDIS_MNEMONIC_MOVDIRI ||
				insn->mnemonic == ZYDIS_MNEMONIC_MOVDIR64B) ? EMU_FEAT_MISC : 0;
	default:
		break;
	}

	if (insn->mnemonic == ZYDIS_MNEMONIC_POPCNT)
		return EMU_FEAT_POPCNT;
	if (insn->mnemonic == ZYDIS_MNEMONIC_RDTSCP)
		return EMU_FEAT_RDTSCP;
	return 0;
}

static int emu_cache_lookup(uintptr_t ip, const uint8_t *code, size_t nbytes,
	uint64_t *feat_out, ZydisDecodedInstruction *insn_out, ZydisDecodedOperand *ops_out)
{
	const EMU_CACHE_SLOT *slot = &g_emu_cache[emu_cache_index(ip)];
	LONG s1 = emu_atomic_load_acq(&slot->seq);
	uint8_t len, op_count;

	if (s1 & 1)
		return 0;
	if (slot->ip != ip)
		return 0;
	len = slot->length;
	op_count = slot->op_count;
	if (len == 0 || len > nbytes || op_count > 4)
		return 0;
	/* Verify exact instruction bytes so self-modifying/JIT code is never stale */
	if (memcmp(code, slot->raw, len) != 0)
		return 0;

	*feat_out = slot->feat;
	insn_out->mnemonic = slot->mnemonic;
	insn_out->length = len;
	insn_out->address_width = slot->addr_width;
	insn_out->operand_width = slot->op_width;
	insn_out->operand_count_visible = op_count;
	if (op_count > 0)
		memcpy(ops_out, slot->ops, (size_t)op_count * sizeof(ops_out[0]));

	if (emu_atomic_load_acq(&slot->seq) != s1)
		return 0;
	return 1;
}

static void emu_cache_store(uintptr_t ip, const uint8_t *code, uint64_t feat,
	const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	EMU_CACHE_SLOT *slot = &g_emu_cache[emu_cache_index(ip)];
	LONG s;

	if (insn->length == 0 || insn->length > 15 || insn->operand_count_visible > 4)
		return;

	s = emu_atomic_load_acq(&slot->seq);
	if (s & 1)
		return;
	if (emu_atomic_cas(&slot->seq, s, s + 1) != s)
		return;

	slot->ip = ip;
	slot->feat = feat;
	slot->mnemonic = insn->mnemonic;
	slot->length = insn->length;
	slot->addr_width = insn->address_width;
	slot->op_width = insn->operand_width;
	slot->op_count = insn->operand_count_visible;
	memcpy(slot->raw, code, insn->length);
	if (insn->operand_count_visible > 0)
		memcpy(slot->ops, ops, (size_t)insn->operand_count_visible * sizeof(ops[0]));

	emu_atomic_store_rel(&slot->seq, s + 2);
}

static int emu_dispatch_one(PCONTEXT Context, uint64_t feat,
	const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops)
{
	switch (feat) {
	case EMU_FEAT_ADX:
		return emu_adx(Context, insn, ops);
	case EMU_FEAT_POPCNT:
		return emu_popcnt(Context, insn, ops);
	case EMU_FEAT_CRC32:
		return emu_crc32(Context, insn, ops);
	case EMU_FEAT_MOVBE:
		return emu_movbe(Context, insn, ops);
	case EMU_FEAT_BMI1:
		return emu_bmi1(Context, insn, ops);
	case EMU_FEAT_BMI2:
		return emu_bmi2(Context, insn, ops);
	case EMU_FEAT_RDRAND:
	case EMU_FEAT_RDSEED:
		return emu_rdrand_rdseed(Context, insn, ops);
	case EMU_FEAT_RDTSCP:
		return emu_rdtscp(Context, insn);
	case EMU_FEAT_RDPID:
		return emu_rdpid(Context, insn, ops);
	case EMU_FEAT_MISC:
	case EMU_FEAT_PREFETCHW:
	case EMU_FEAT_CLFLUSHOPT:
	case EMU_FEAT_CLWB:
	case EMU_FEAT_CLZERO:
	case EMU_FEAT_MWAITX:
	case EMU_FEAT_RDPRU:
		return emu_misc(Context, insn, ops);
	case EMU_FEAT_AES:
		return emu_aes(Context, insn, ops);
	case EMU_FEAT_PCLMUL:
		return emu_pclmulqdq(Context, insn, ops);
	case EMU_FEAT_SHA:
		return emu_sha(Context, insn, ops);
	case EMU_FEAT_GFNI:
		return emu_gfni(Context, insn, ops);
	case EMU_FEAT_SSE41:
		return emu_sse41(Context, insn, ops);
	case EMU_FEAT_SSE42:
		return emu_sse42_xmm(Context, insn, ops);
	case EMU_FEAT_SSE4A:
		return emu_sse4a(Context, insn, ops);
	default:
		return 0;
	}
}

static int emu_step_context(PCONTEXT Context, const ZydisDecoder *decoder)
{
	uint8_t code[15];
	uintptr_t ip;
	ZydisDecoderContext dctx;
	ZydisDecodedInstruction insn;
	ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
	uint64_t feat = 0;
	size_t page_rem, first_len;
	volatile size_t nbytes = 0;

#if EMU_IS64
	ip = (uintptr_t)Context->Rip;
#else
	ip = (uintptr_t)Context->Eip;
#endif

	/* Read byte 0 first and fast-reject impossible start bytes (and native instructions
	 * during batch lookahead) before copying up to the 4 KB page boundary. Only cross
	 * into the next page if Zydis reports ZYDIS_STATUS_NO_MORE_DATA. */
	page_rem = 0x1000U - (size_t)(ip & 0xFFFU);
	first_len = (page_rem < 15U) ? page_rem : 15U;

	EMU_TRY {
		uint8_t b0 = ((const uint8_t *)ip)[0];
		code[0] = b0;
		nbytes = 1;
		if (emu_can_start_byte(b0)) {
			for (size_t i = 1; i < first_len; i++) {
				code[i] = ((const uint8_t *)ip)[i];
				nbytes = i + 1;
			}
		}
	} EMU_EXCEPT {
		/* Keep nbytes readable prior to fault */
	}
	if (nbytes == 0 || !emu_can_start_byte(code[0]))
		return 0;
	if (code[0] == 0x0F && nbytes >= 2 && code[1] == 0x0B)
		return 0;

	if (!emu_cache_lookup(ip, code, (size_t)nbytes, &feat, &insn, ops)) {
		ZyanStatus status = ZydisDecoderDecodeInstruction(decoder, &dctx, code, (size_t)nbytes, &insn);
		if (status == ZYDIS_STATUS_NO_MORE_DATA && nbytes < 15U) {
			EMU_TRY {
				for (size_t i = (size_t)nbytes; i < 15U; i++) {
					code[i] = ((const uint8_t *)ip)[i];
					nbytes = i + 1;
				}
			} EMU_EXCEPT {
				/* Keep nbytes readable prior to fault */
			}
			status = ZydisDecoderDecodeInstruction(decoder, &dctx, code, (size_t)nbytes, &insn);
		}
		if (!ZYAN_SUCCESS(status) || insn.length == 0)
			return 0;

		feat = emu_feature_for_insn(&insn);
		if (!feat || !(g_emu_active_mask & feat))
			return 0;

		if (insn.operand_count_visible > 0 &&
			!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(decoder, &dctx, &insn, ops, insn.operand_count_visible)))
			return 0;

		emu_cache_store(ip, code, feat, &insn, ops);
	} else {
		if (!feat || !(g_emu_active_mask & feat))
			return 0;
	}

	if (!emu_dispatch_one(Context, feat, &insn, ops))
		return 0;

#if EMU_IS64
	Context->Rip += insn.length;
#else
	Context->Eip += insn.length;
#endif
	return 1;
}

BOOL EmulatorEmulateContext(PCONTEXT Context)
{
	const ZydisDecoder *decoder;
	int max_steps = EMU_MAX_BATCH;
	int emulated = 0;
	uint32_t had_tf;

	if (!Context || !g_emu_active_mask)
		return FALSE;

	had_tf = Context->EFlags & EFLAG_TF;

	/* Never batch across single-step (TF) or active hardware breakpoints (Dr0..Dr3) */
	if (had_tf)
		max_steps = 1;
	else if ((Context->ContextFlags & CONTEXT_DEBUG_REGISTERS) && (Context->Dr7 & 0xFFU))
		max_steps = 1;

	decoder = disasm_get_decoder(EMU_IS64, 0);
	for (int step = 0; step < max_steps; step++) {
		if (!emu_step_context(Context, decoder))
			break;
		emulated++;
	}

	if (emulated > 0) {
		/* Per Intel SDM Vol 3A 17.3.1.1, RF is cleared once an instruction completes
		 * so a hardware execution breakpoint on the next instruction is not suppressed. */
		Context->EFlags &= ~EFLAG_RF;
		if (had_tf)
			Context->EFlags |= EFLAG_TF;
		return TRUE;
	}

	return FALSE;
}

#ifndef CAPEMON_EMU_HOST_TEST

static int emu_is_rdtscp_at(uintptr_t ip)
{
	const uint8_t *p = (const uint8_t *)ip;
	int match = 0;
	EMU_TRY {
		if (p[0] == 0x0F && p[1] == 0x01 && p[2] == 0xF9)
			match = 1;
	} EMU_EXCEPT {
		match = 0;
	}
	return match;
}

static int emu_try_nop_rdtscp(uintptr_t ip)
{
	DWORD old_prot = 0;
	int ok = 0;
	EMU_TRY {
		if (VirtualProtect((PVOID)ip, 3, PAGE_EXECUTE_READWRITE, &old_prot)) {
			memcpy((PVOID)ip, "\x90\x90\x90", 3);
			VirtualProtect((PVOID)ip, 3, old_prot, &old_prot);
			ok = 1;
		}
	} EMU_EXCEPT {
		ok = 0;
	}
	return ok;
}

BOOL EmulateInstruction(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context)
{
	uintptr_t ip;

	if (!ExceptionRecord || !Context)
		return FALSE;

	if (ExceptionRecord->ExceptionCode != STATUS_ILLEGAL_INSTRUCTION &&
		ExceptionRecord->ExceptionCode != STATUS_PRIVILEGED_INSTRUCTION)
		return FALSE;

	/* Never emulate faults originating inside capemon itself */
	if (g_our_dll_base &&
		(ULONG_PTR)ExceptionRecord->ExceptionAddress >= g_our_dll_base &&
		(ULONG_PTR)ExceptionRecord->ExceptionAddress < (g_our_dll_base + g_our_dll_size))
		return FALSE;

#if EMU_IS64
	ip = (uintptr_t)Context->Rip;
#else
	ip = (uintptr_t)Context->Eip;
#endif

	/* Consolidated RDTSCP handler (handles both #UD on legacy CPUs and #GP under CR4.TSD=1,
	 * preserving default-on behavior and nop-rdtscp=1 even when cpu-emulate is off). */
	if (emu_is_rdtscp_at(ip)) {
		if (g_config.nop_rdtscp) {
			if (emu_try_nop_rdtscp(ip)) {
				InterlockedIncrement(&g_emu_counts[EMU_STAT_RDTSCP]);
				return TRUE;
			}
		}
		if (g_config.nop_rdtscp || g_emu_rdtscp_fallback || (g_emu_active_mask & EMU_FEAT_RDTSCP)) {
			uint64_t ts = emu_rdtsc();
#if EMU_IS64
			Context->Rax = (uint32_t)ts;
			Context->Rdx = (uint32_t)(ts >> 32);
			Context->Rcx = 0;
			Context->Rip += 3;
#else
			Context->Eax = (uint32_t)ts;
			Context->Edx = (uint32_t)(ts >> 32);
			Context->Ecx = 0;
			Context->Eip += 3;
#endif
			Context->EFlags &= ~EFLAG_RF;
			InterlockedIncrement(&g_emu_counts[EMU_STAT_RDTSCP]);
			return TRUE;
		}
		return FALSE;
	}

	/* Never emulate non-RDTSCP privileged instructions */
	if (ExceptionRecord->ExceptionCode == STATUS_PRIVILEGED_INSTRUCTION)
		return FALSE;

	if (!g_emu_active_mask)
		return FALSE;

	return EmulatorEmulateContext(Context);
}

void EmulatorLogSummary(void)
{
	char buf[512];
	size_t pos = 0;
	LONG total = 0;

	for (size_t i = 0; i < sizeof(g_emu_single_feats) / sizeof(g_emu_single_feats[0]); i++) {
		LONG c = g_emu_counts[g_emu_single_feats[i].stat_idx];
		if (c > 0) {
			int n = _snprintf_s(buf + pos, sizeof(buf) - pos, _TRUNCATE, "%s%s=%ld",
				pos ? ", " : "", g_emu_single_feats[i].name, c);
			if (n > 0 && (size_t)n < sizeof(buf) - pos)
				pos += (size_t)n;
			total += c;
		}
	}

	if (total > 0)
		DebugOutput("Emulator: emulated %ld instruction(s): %s\n", total, buf);
}

#endif /* !CAPEMON_EMU_HOST_TEST */
