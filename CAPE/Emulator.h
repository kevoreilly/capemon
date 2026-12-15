#ifndef CAPE_EMULATOR_H
#define CAPE_EMULATOR_H

#include <stdint.h>

#ifndef CAPEMON_EMU_HOST_TEST
#include <windows.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Individual user-mode ISA feature bits emulatable via #UD (STATUS_ILLEGAL_INSTRUCTION) */
#define EMU_FEAT_SSE41      (1ULL << 0)  /* SSE4.1 (47 legacy 128-bit XMM instructions) */
#define EMU_FEAT_SSE42      (1ULL << 1)  /* SSE4.2 XMM (PCMPGTQ, PCMPESTRI/M, PCMPISTRI/M) */
#define EMU_FEAT_POPCNT     (1ULL << 2)  /* POPCNT */
#define EMU_FEAT_CRC32      (1ULL << 3)  /* CRC32 (SSE4.2 scalar) */
#define EMU_FEAT_RDTSCP     (1ULL << 4)  /* RDTSCP */
#define EMU_FEAT_AES        (1ULL << 5)  /* AES-NI (6 legacy 128-bit instructions) */
#define EMU_FEAT_PCLMUL     (1ULL << 6)  /* PCLMULQDQ */
#define EMU_FEAT_RDRAND     (1ULL << 7)  /* RDRAND */
#define EMU_FEAT_MOVBE      (1ULL << 8)  /* MOVBE */
#define EMU_FEAT_BMI1       (1ULL << 9)  /* ANDN, BEXTR, BLSI, BLSMSK, BLSR */
#define EMU_FEAT_BMI2       (1ULL << 10) /* BZHI, MULX, PDEP, PEXT, RORX, SARX, SHLX, SHRX */
#define EMU_FEAT_ADX        (1ULL << 11) /* ADCX, ADOX */
#define EMU_FEAT_RDSEED     (1ULL << 12) /* RDSEED */
#define EMU_FEAT_SHA        (1ULL << 13) /* SHA-NI (SHA1*, SHA256*) */
#define EMU_FEAT_GFNI       (1ULL << 14) /* GFNI legacy SSE (GF2P8MULB, GF2P8AFFINE*QB) */
#define EMU_FEAT_RDPID      (1ULL << 15) /* RDPID */
#define EMU_FEAT_MISC       (1ULL << 16) /* CLDEMOTE, SERIALIZE, WAITPKG, MOVDIRI, MOVDIR64B */
#define EMU_FEAT_SSE4A      (1ULL << 17) /* AMD SSE4a (EXTRQ, INSERTQ, MOVNTSD, MOVNTSS) */
#define EMU_FEAT_PREFETCHW  (1ULL << 18) /* PREFETCHW (AMD 3DNow!Prefetch / Intel Broadwell+) */
#define EMU_FEAT_CLFLUSHOPT (1ULL << 19) /* CLFLUSHOPT (Skylake+ / Zen 1+) */
#define EMU_FEAT_CLWB       (1ULL << 20) /* CLWB (Ice Lake+ / Zen 2+) */
#define EMU_FEAT_CLZERO     (1ULL << 21) /* AMD CLZERO (Zen 1+) */
#define EMU_FEAT_MWAITX     (1ULL << 22) /* AMD MONITORX / MWAITX (Excavator / Zen 1+) */
#define EMU_FEAT_RDPRU      (1ULL << 23) /* AMD RDPRU (Zen 2+) */

#define EMU_FEAT_SCALAR_ALL (EMU_FEAT_POPCNT | EMU_FEAT_CRC32 | EMU_FEAT_RDTSCP | \
                             EMU_FEAT_RDRAND | EMU_FEAT_MOVBE | EMU_FEAT_BMI1 | \
                             EMU_FEAT_BMI2 | EMU_FEAT_ADX | EMU_FEAT_RDSEED | \
                             EMU_FEAT_RDPID | EMU_FEAT_MISC | EMU_FEAT_PREFETCHW | \
                             EMU_FEAT_CLFLUSHOPT | EMU_FEAT_CLWB | EMU_FEAT_CLZERO | \
                             EMU_FEAT_MWAITX | EMU_FEAT_RDPRU)

#define EMU_FEAT_XMM_ALL    (EMU_FEAT_SSE41 | EMU_FEAT_SSE42 | EMU_FEAT_SSE4A | \
                             EMU_FEAT_AES | EMU_FEAT_PCLMUL | EMU_FEAT_SHA | EMU_FEAT_GFNI)

#define EMU_FEAT_ALL        (EMU_FEAT_SCALAR_ALL | EMU_FEAT_XMM_ALL)

/* Cumulative Intel CPU profiles over QEMU core2duo (Merom/Conroe) baseline */
#define EMU_PROFILE_PENRYN      (EMU_FEAT_SSE41)
#define EMU_PROFILE_NEHALEM     (EMU_PROFILE_PENRYN | EMU_FEAT_SSE42 | EMU_FEAT_POPCNT | EMU_FEAT_CRC32 | EMU_FEAT_RDTSCP)
#define EMU_PROFILE_WESTMERE    (EMU_PROFILE_NEHALEM | EMU_FEAT_AES | EMU_FEAT_PCLMUL)
#define EMU_PROFILE_SANDYBRIDGE (EMU_PROFILE_WESTMERE)
#define EMU_PROFILE_IVYBRIDGE   (EMU_PROFILE_SANDYBRIDGE | EMU_FEAT_RDRAND)
#define EMU_PROFILE_HASWELL     (EMU_PROFILE_IVYBRIDGE | EMU_FEAT_MOVBE | EMU_FEAT_BMI1 | EMU_FEAT_BMI2)
#define EMU_PROFILE_BROADWELL   (EMU_PROFILE_HASWELL | EMU_FEAT_ADX | EMU_FEAT_RDSEED | EMU_FEAT_PREFETCHW)
#define EMU_PROFILE_SKYLAKE     (EMU_PROFILE_BROADWELL | EMU_FEAT_CLFLUSHOPT)
#define EMU_PROFILE_ICELAKE     (EMU_PROFILE_SKYLAKE | EMU_FEAT_SHA | EMU_FEAT_GFNI | EMU_FEAT_RDPID | EMU_FEAT_CLWB)
#define EMU_PROFILE_RAPTORLAKE  (EMU_PROFILE_ICELAKE | EMU_FEAT_MISC)

/* Cumulative AMD CPU profiles (non-AVX scalar + 128-bit XMM subset) */
#define EMU_PROFILE_K10         (EMU_FEAT_POPCNT | EMU_FEAT_RDTSCP | EMU_FEAT_SSE4A | EMU_FEAT_PREFETCHW)
#define EMU_PROFILE_BULLDOZER   (EMU_PROFILE_WESTMERE | EMU_FEAT_SSE4A | EMU_FEAT_PREFETCHW)
#define EMU_PROFILE_EXCAVATOR   (EMU_PROFILE_HASWELL | EMU_FEAT_SSE4A | EMU_FEAT_PREFETCHW | EMU_FEAT_MWAITX)
#define EMU_PROFILE_ZEN         (EMU_PROFILE_BROADWELL | EMU_FEAT_SHA | EMU_FEAT_SSE4A | \
                                 EMU_FEAT_CLFLUSHOPT | EMU_FEAT_CLZERO | EMU_FEAT_MWAITX)
#define EMU_PROFILE_ZEN2        (EMU_PROFILE_ZEN | EMU_FEAT_CLWB | EMU_FEAT_RDPID | EMU_FEAT_RDPRU)
#define EMU_PROFILE_ZEN4        (EMU_PROFILE_ZEN2 | EMU_FEAT_GFNI)

/* Parse a cpu-emulate config value ("off", "auto", "1", CPU profile name, or comma-separated
 * features/profiles with optional '-' negation, e.g. "broadwell,-rdrand" or "adx,bmi2,popcnt"). */
uint64_t EmulatorParseConfig(const char *spec);

/* Returns non-zero if spec explicitly negates RDTSCP (e.g. "-rdtscp" / "!rdtscp")
 * without re-enabling it later in the specification. */
int EmulatorConfigDisablesRdtscp(const char *spec);

/* Enable/disable unconditional RDTSCP fallback (enabled by default to preserve legacy
 * RDTSCP handling even when cpu-emulate is off or host CPUID reports RDTSCP under CR4.TSD). */
void EmulatorSetRdtscpFallback(int enabled);

/* Query the host CPU via CPUID and return bitmask of EMU_FEAT_* natively supported. */
uint64_t EmulatorDetectHostFeatures(void);

/* Initialize emulator state from requested feature mask (masks out host-supported features
 * unless EMU_INIT_FORCE is set). Returns effective active emulation mask. */
#define EMU_INIT_FORCE 1
uint64_t EmulatorInit(uint64_t requested_mask, int flags);

/* Format a feature mask into a human-readable comma-separated string. */
void EmulatorFormatMask(uint64_t mask, char *buf, size_t buf_size);

#ifndef CAPEMON_EMU_HOST_TEST
/* Attempt to emulate an illegal/privileged instruction in-place in Context.
 * Returns TRUE if emulated and Context->Rip/Eip advanced; FALSE to fall through. */
BOOL EmulateInstruction(PEXCEPTION_RECORD ExceptionRecord, PCONTEXT Context);

/* Emit a single shutdown summary line via DebugOutput if any instructions were emulated. */
void EmulatorLogSummary(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* CAPE_EMULATOR_H */
