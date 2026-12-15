#ifndef CAPEMON_DISASM_H
#define CAPEMON_DISASM_H

#include <stddef.h>
#include <stdint.h>
#include "Zydis.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _DISASM_STR {
	unsigned int length;
	char p[96];
} DISASM_STR;

typedef struct _DISASM_INST {
	DISASM_STR mnemonic;
	DISASM_STR operands;
	DISASM_STR instructionHex;
	unsigned int size;
	uint64_t offset;
} DISASM_INST;

/* Return a cached immutable ZydisDecoder for 64-bit (is64 != 0) or 32-bit (is64 == 0).
 * When minimal != 0, ZYDIS_DECODER_MODE_MINIMAL is enabled (fast length-only decoding). */
const ZydisDecoder *disasm_get_decoder(int is64, int minimal);

/* Initialize a ZydisDecoder for 64-bit (is64 != 0) or 32-bit (is64 == 0). */
void disasm_init_decoder(ZydisDecoder *decoder, int is64);

/* Decode one instruction and its visible operands (ops must hold at least
 * ZYDIS_MAX_OPERAND_COUNT_VISIBLE entries). Returns length (1..15) or 0 on failure. */
unsigned int disasm_decode_visible(const ZydisDecoder *decoder, const void *addr,
	size_t max_len, ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops);

/* Decode one instruction; if ops is NULL, uses ZYDIS_DECODER_MODE_MINIMAL for length only.
 * Otherwise decodes visible operands (ops must hold ZYDIS_MAX_OPERAND_COUNT_VISIBLE entries).
 * Returns instruction length in bytes (1..15), or 0 on decode failure. */
unsigned int disasm_decode_insn(const void *addr, size_t max_len, int is64,
	ZydisDecodedInstruction *insn, ZydisDecodedOperand *ops);

/* Format an already-decoded instruction into distorm-compatible uppercase Intel text. */
void disasm_format_insn(uint64_t runtime_addr, const void *bytes,
	const ZydisDecodedInstruction *insn, const ZydisDecodedOperand *ops,
	int is64, DISASM_INST *out);

/* Decode and format one instruction into out. Returns 1 on success, 0 on failure. */
int disasm_decode_text(uint64_t runtime_addr, const void *addr, size_t max_len,
	int is64, DISASM_INST *out);

/* Decode and format up to max_insns instructions from [addr, addr + len).
 * Unrecognized bytes are emitted as 1-byte "DB 0x.." entries so callers advancing
 * by out[i].size stay synchronized. Returns number of entries written. */
unsigned int disasm_decode_buffer_text(uint64_t runtime_addr, const void *addr,
	size_t len, int is64, DISASM_INST *out, unsigned int max_insns);

/* Returns 1 if the decoded instruction has a RIP-relative memory operand. */
int disasm_is_rip_relative(const ZydisDecodedInstruction *insn,
	const ZydisDecodedOperand *ops);

/* Returns 1 if the decoded instruction alters control flow (excluding CMOVcc). */
int disasm_is_flow_control(const ZydisDecodedInstruction *insn);

#ifdef __cplusplus
}
#endif

#endif /* CAPEMON_DISASM_H */
