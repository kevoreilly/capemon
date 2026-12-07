#include <stdio.h>
#include <string.h>
#ifdef _MSC_VER
#include <intrin.h>
#endif
#include "disasm.h"

#define DISASM_DEFAULT_MODES ( \
	(1U << ZYDIS_DECODER_MODE_MPX) | \
	(1U << ZYDIS_DECODER_MODE_CET) | \
	(1U << ZYDIS_DECODER_MODE_LZCNT) | \
	(1U << ZYDIS_DECODER_MODE_TZCNT) | \
	(1U << ZYDIS_DECODER_MODE_CLDEMOTE) | \
	(1U << ZYDIS_DECODER_MODE_IPREFETCH))

static const ZydisDecoder g_decoder_64 = {
	ZYDIS_MACHINE_MODE_LONG_64,
	ZYDIS_STACK_WIDTH_64,
	DISASM_DEFAULT_MODES
};

static const ZydisDecoder g_decoder_32 = {
	ZYDIS_MACHINE_MODE_LEGACY_32,
	ZYDIS_STACK_WIDTH_32,
	DISASM_DEFAULT_MODES
};

static const ZydisDecoder g_decoder_64_min = {
	ZYDIS_MACHINE_MODE_LONG_64,
	ZYDIS_STACK_WIDTH_64,
	DISASM_DEFAULT_MODES | (1U << ZYDIS_DECODER_MODE_MINIMAL)
};

static const ZydisDecoder g_decoder_32_min = {
	ZYDIS_MACHINE_MODE_LEGACY_32,
	ZYDIS_STACK_WIDTH_32,
	DISASM_DEFAULT_MODES | (1U << ZYDIS_DECODER_MODE_MINIMAL)
};

const ZydisDecoder *disasm_get_decoder(int is64, int minimal)
{
	if (is64)
		return minimal ? &g_decoder_64_min : &g_decoder_64;
	return minimal ? &g_decoder_32_min : &g_decoder_32;
}

void disasm_init_decoder(ZydisDecoder *decoder, int is64)
{
	if (!decoder)
		return;
	*decoder = *disasm_get_decoder(is64, 0);
}

unsigned int disasm_decode_visible(const ZydisDecoder *decoder, const void *addr,
	size_t max_len, ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops)
{
	ZydisDecoderContext ctx;

	if (!decoder || !addr || !max_len || !insn || !ops)
		return 0;

	if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder, &ctx, addr, max_len, insn)))
		return 0;

	if (insn->operand_count_visible > 0 &&
		!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(decoder, &ctx, insn, ops,
			insn->operand_count_visible)))
		return 0;

	return insn->length;
}

unsigned int disasm_decode_insn(const void *addr, size_t max_len, int is64,
	ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops)
{
	if (!addr || !max_len || !insn)
		return 0;

	if (ops)
		return disasm_decode_visible(disasm_get_decoder(is64, 0), addr, max_len, insn, ops);

	if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(disasm_get_decoder(is64, 1), NULL,
		addr, max_len, insn)))
		return 0;

	return insn->length;
}

static void init_distorm_style_formatter(ZydisFormatter *fmt)
{
	ZydisFormatterInit(fmt, ZYDIS_FORMATTER_STYLE_INTEL);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_FORCE_SIZE, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_FORCE_SEGMENT, ZYAN_FALSE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_BRANCHES, ZYAN_FALSE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_FORCE_RELATIVE_RIPREL, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_UPPERCASE_PREFIXES, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_UPPERCASE_MNEMONIC, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_UPPERCASE_REGISTERS, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_UPPERCASE_TYPECASTS, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_UPPERCASE_DECORATORS, ZYAN_TRUE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_HEX_UPPERCASE, ZYAN_FALSE);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_ADDR_PADDING_ABSOLUTE, ZYDIS_PADDING_DISABLED);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_ADDR_PADDING_RELATIVE, ZYDIS_PADDING_DISABLED);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_DISP_PADDING, ZYDIS_PADDING_DISABLED);
	ZydisFormatterSetProperty(fmt, ZYDIS_FORMATTER_PROP_IMM_PADDING, ZYDIS_PADDING_DISABLED);
}

static ZydisFormatter g_formatter;
static volatile long g_formatter_state = 0; /* 0 = uninit, 1 = initing, 2 = ready */

static long disasm_atomic_load_acq(const volatile long *p)
{
#ifdef _MSC_VER
	long v = *p;
	_ReadWriteBarrier();
	return v;
#else
	return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

static long disasm_atomic_cas(volatile long *p, long expected, long desired)
{
#ifdef _MSC_VER
	return _InterlockedCompareExchange(p, desired, expected);
#else
	return __sync_val_compare_and_swap(p, expected, desired);
#endif
}

static void disasm_atomic_store_rel(volatile long *p, long val)
{
#ifdef _MSC_VER
	_ReadWriteBarrier();
	_InterlockedExchange(p, val);
#else
	__atomic_store_n(p, val, __ATOMIC_RELEASE);
#endif
}

/* Return cached read-only formatter; lock-free and spin-free (safe under loader lock). */
static const ZydisFormatter *get_cached_formatter(ZydisFormatter *fallback)
{
	if (disasm_atomic_load_acq(&g_formatter_state) == 2)
		return &g_formatter;

	if (disasm_atomic_cas(&g_formatter_state, 0, 1) == 0) {
		init_distorm_style_formatter(&g_formatter);
		disasm_atomic_store_rel(&g_formatter_state, 2);
		return &g_formatter;
	}

	if (disasm_atomic_load_acq(&g_formatter_state) == 2)
		return &g_formatter;

	/* Another thread is mid-init; avoid spinning (prevents single-vCPU livelock). */
	init_distorm_style_formatter(fallback);
	return fallback;
}

static inline char ascii_toupper(char c)
{
	return (c >= 'a' && c <= 'z') ? (char)(c - ('a' - 'A')) : c;
}

static inline char ascii_tolower(char c)
{
	return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static inline int ascii_isxdigit(char c)
{
	return (c >= '0' && c <= '9') ||
		(c >= 'a' && c <= 'f') ||
		(c >= 'A' && c <= 'F');
}

static void copy_str_field(DISASM_STR *dst, const char *src, size_t len)
{
	if (len >= sizeof(dst->p))
		len = sizeof(dst->p) - 1;
	if (len > 0)
		memcpy(dst->p, src, len);
	dst->p[len] = '\0';
	dst->length = (unsigned int)len;
}

static void format_hex_bytes(DISASM_STR *dst, const unsigned char *bytes, unsigned int len)
{
	static const char hex[] = "0123456789abcdef";
	unsigned int i, pos = 0;

	if (!bytes) {
		dst->p[0] = '\0';
		dst->length = 0;
		return;
	}

	if (len > 15)
		len = 15;

	for (i = 0; i < len && pos + 2 < sizeof(dst->p); i++) {
		dst->p[pos++] = hex[(bytes[i] >> 4) & 0xF];
		dst->p[pos++] = hex[bytes[i] & 0xF];
	}
	dst->p[pos] = '\0';
	dst->length = pos;
}

/* Normalize Zydis Intel operand syntax directly into dst (single-pass, locale-free):
 *  - Remove "PTR " after memory size specifiers ("QWORD PTR [" -> "QWORD [")
 *  - Move segment prefix inside brackets ("FS:[" -> "[FS:", "GS:[" -> "[GS:")
 *  - Strip leading zeros on far-pointer segment selectors ("0x0033:" -> "0x33:")
 */
static void normalize_operands(const char *src, DISASM_STR *dst)
{
	char *out = dst->p;
	size_t cap = sizeof(dst->p) - 1;
	size_t i = 0, o = 0;
	int in_hex = 0;

	while (src[i] != '\0' && o < cap) {
		char c = src[i];

		/* Strip "ptr " / "PTR " after memory size specifiers */
		if ((c == 'p' || c == 'P') &&
			(src[i + 1] == 't' || src[i + 1] == 'T') &&
			(src[i + 2] == 'r' || src[i + 2] == 'R') &&
			src[i + 3] == ' ' &&
			(i == 0 || src[i - 1] == ' ')) {
			i += 4;
			in_hex = 0;
			continue;
		}
		/* Move segment prefix inside brackets ("FS:[" -> "[FS:") */
		if ((c == 'C' || c == 'D' || c == 'E' || c == 'F' || c == 'G' || c == 'S' ||
			 c == 'c' || c == 'd' || c == 'e' || c == 'f' || c == 'g' || c == 's') &&
			(src[i + 1] == 'S' || src[i + 1] == 's') &&
			src[i + 2] == ':' && src[i + 3] == '[' &&
			(i == 0 || src[i - 1] == ' ' || src[i - 1] == ',')) {
			if (o + 4 > cap)
				break;
			out[o++] = '[';
			out[o++] = ascii_toupper(c);
			out[o++] = 'S';
			out[o++] = ':';
			i += 4;
			in_hex = 0;
			continue;
		}
		/* Strip leading zeros on far-pointer segment selector (e.g. "0x0033:" -> "0x33:") */
		if (c == '0' && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
			if (i == 0 || src[i - 1] == ' ' || src[i - 1] == ',') {
				size_t j = i + 2;
				while (ascii_isxdigit(src[j]))
					j++;
				if (j > i + 2 && src[j] == ':') {
					size_t k = i + 2;
					while (k + 1 < j && src[k] == '0')
						k++;
					if (o + 2 > cap)
						break;
					out[o++] = '0';
					out[o++] = 'x';
					while (k < j && o < cap)
						out[o++] = ascii_tolower(src[k++]);
					i = j;
					in_hex = 0;
					continue;
				}
			}
			if (o + 2 > cap)
				break;
			out[o++] = '0';
			out[o++] = 'x';
			i += 2;
			in_hex = 1;
			continue;
		}
		if (in_hex) {
			if (ascii_isxdigit(c)) {
				out[o++] = ascii_tolower(c);
				i++;
				continue;
			}
			in_hex = 0;
		}
		out[o++] = ascii_toupper(c);
		i++;
	}
	out[o] = '\0';
	dst->length = (unsigned int)o;
}

static int is_prefix_token(const char *tok, size_t len)
{
	return (len == 3 && memcmp(tok, "REP", 3) == 0) ||
		(len == 4 && (memcmp(tok, "REPE", 4) == 0 || memcmp(tok, "REPZ", 4) == 0 ||
			memcmp(tok, "LOCK", 4) == 0)) ||
		(len == 5 && (memcmp(tok, "REPNE", 5) == 0 || memcmp(tok, "REPNZ", 5) == 0));
}

void disasm_format_insn(uint64_t runtime_addr, const void *bytes,
	const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops,
	int is64, DISASM_INST *out)
{
	ZydisFormatter fallback_fmt;
	const ZydisFormatter *fmt;
	char full[160];
	const char *p, *sp, *ops_start;
	size_t mnem_len;

	(void)is64;
	if (!insn || !out)
		return;

	out->size = insn->length;
	out->offset = runtime_addr;
	format_hex_bytes(&out->instructionHex, (const unsigned char *)bytes, insn->length);

	fmt = get_cached_formatter(&fallback_fmt);
	if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(fmt, insn, ops,
		insn->operand_count_visible, full, sizeof(full), runtime_addr, NULL))) {
		copy_str_field(&out->mnemonic, "DB", 2);
		out->operands.p[0] = '\0';
		out->operands.length = 0;
		return;
	}

	/* Split mnemonic (keeping leading REP/LOCK prefix or trailing FAR in mnemonic) from operands */
	p = full;
	sp = strchr(p, ' ');
	if (!sp) {
		mnem_len = strlen(p);
		ops_start = "";
	} else {
		const char *tok1_end = sp;
		const char *next = sp + 1;
		while (*next == ' ')
			next++;

		if (is_prefix_token(p, (size_t)(tok1_end - p))) {
			const char *sp2 = strchr(next, ' ');
			if (!sp2) {
				mnem_len = strlen(p);
				ops_start = "";
			} else {
				mnem_len = (size_t)(sp2 - p);
				ops_start = sp2 + 1;
			}
		} else if (strncmp(next, "FAR ", 4) == 0) {
			mnem_len = (size_t)((next + 3) - p);
			ops_start = next + 4;
		} else {
			mnem_len = (size_t)(tok1_end - p);
			ops_start = next;
		}
	}

	while (*ops_start == ' ')
		ops_start++;

	/* Match distorm's PUSHF/POPF naming (Trace.c checks strcmp(mnemonic, "PUSHF"/"POPF")) */
	if (mnem_len == 6 && (memcmp(p, "PUSHFD", 6) == 0 || memcmp(p, "PUSHFQ", 6) == 0)) {
		copy_str_field(&out->mnemonic, "PUSHF", 5);
	} else if (mnem_len == 5 && (memcmp(p, "POPFD", 5) == 0 || memcmp(p, "POPFQ", 5) == 0)) {
		copy_str_field(&out->mnemonic, "POPF", 4);
	} else {
		copy_str_field(&out->mnemonic, p, mnem_len);
	}

	if (*ops_start) {
		normalize_operands(ops_start, &out->operands);
	} else {
		out->operands.p[0] = '\0';
		out->operands.length = 0;
	}
}

int disasm_decode_text(uint64_t runtime_addr, const void *addr, size_t max_len,
	int is64, DISASM_INST *out)
{
	ZydisDecodedInstruction insn;
	ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];

	if (!out)
		return 0;

	if (!addr || !max_len ||
		!disasm_decode_visible(disasm_get_decoder(is64, 0), addr, max_len, &insn, ops)) {
		memset(out, 0, sizeof(*out));
		return 0;
	}

	disasm_format_insn(runtime_addr, addr, &insn, ops, is64, out);
	return 1;
}

unsigned int disasm_decode_buffer_text(uint64_t runtime_addr, const void *addr,
	size_t len, int is64, DISASM_INST *out, unsigned int max_insns)
{
	const ZydisDecoder *decoder;
	ZydisDecodedInstruction insn;
	ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
	const unsigned char *p = (const unsigned char *)addr;
	size_t off = 0;
	unsigned int count = 0;

	if (!addr || !len || !out || !max_insns)
		return 0;

	decoder = disasm_get_decoder(is64, 0);

	while (off < len && count < max_insns) {
		if (disasm_decode_visible(decoder, p + off, len - off, &insn, ops) > 0) {
			disasm_format_insn(runtime_addr + off, p + off, &insn, ops, is64, &out[count]);
			off += insn.length;
		} else {
			char db_op[16];
			out[count].size = 1;
			out[count].offset = runtime_addr + off;
			format_hex_bytes(&out[count].instructionHex, p + off, 1);
			copy_str_field(&out[count].mnemonic, "DB", 2);
			snprintf(db_op, sizeof(db_op), "0x%02x", p[off]);
			copy_str_field(&out[count].operands, db_op, strlen(db_op));
			off += 1;
		}
		count++;
	}

	return count;
}

int disasm_is_rip_relative(const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *ops)
{
	unsigned int i;

	if (!insn || !ops || !(insn->attributes & ZYDIS_ATTRIB_IS_RELATIVE))
		return 0;

	for (i = 0; i < insn->operand_count_visible; i++) {
		if (ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY &&
			ops[i].mem.base == ZYDIS_REGISTER_RIP)
			return 1;
	}
	return 0;
}

int disasm_is_flow_control(const ZydisDecodedInstruction *insn)
{
	if (!insn)
		return 0;

	switch (insn->meta.category) {
	case ZYDIS_CATEGORY_CALL:
	case ZYDIS_CATEGORY_RET:
	case ZYDIS_CATEGORY_UNCOND_BR:
	case ZYDIS_CATEGORY_COND_BR:
	case ZYDIS_CATEGORY_SYSCALL:
	case ZYDIS_CATEGORY_SYSRET:
	case ZYDIS_CATEGORY_INTERRUPT:
		return 1;
	default:
		break;
	}

	switch (insn->mnemonic) {
	case ZYDIS_MNEMONIC_UD0:
	case ZYDIS_MNEMONIC_UD1:
	case ZYDIS_MNEMONIC_UD2:
		return 1;
	default:
		return 0;
	}
}
