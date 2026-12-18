#include "IATSearch.h"
#include "Architecture.h"

//#define DEBUG_COMMENTS

extern "C" void DebugOutput(_In_ LPCTSTR lpOutputString, ...);
extern "C" void ErrorOutput(_In_ LPCTSTR lpOutputString, ...);

bool IATSearch::searchImportAddressTableInProcess( DWORD_PTR startAddress, DWORD_PTR* addressIAT, DWORD* sizeIAT, bool advanced )
{
	DWORD_PTR addressInIAT = 0;

	*addressIAT = 0;
	*sizeIAT = 0;

	if (advanced)
	{
		return findIATAdvanced(startAddress, addressIAT, sizeIAT);
	}
	
	addressInIAT = findAPIAddressInIAT(startAddress);
	
	if(!addressInIAT)
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("searchImportAddressTableInProcess :: addressInIAT not found, startAddress " PRINTF_DWORD_PTR_FULL, startAddress);
#endif
		return false;
	}
	else
	{
		return findIATStartAndSize(addressInIAT, addressIAT,sizeIAT);
	}
}

bool IATSearch::findIATAdvanced( DWORD_PTR startAddress, DWORD_PTR* addressIAT, DWORD* sizeIAT )
{
	BYTE *dataBuffer;
	DWORD_PTR baseAddress;
	SIZE_T memorySize;

	findExecutableMemoryPagesByStartAddress(startAddress, &baseAddress, &memorySize);

	if (memorySize == 0)
		return false;

	dataBuffer = new BYTE[memorySize];

	if (!readMemoryFromProcess((DWORD_PTR)baseAddress, memorySize,dataBuffer))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("findAPIAddressInIAT2 :: error reading memory");
#endif
		delete [] dataBuffer;
		return false;
	}

	std::set<DWORD_PTR> iatPointers;
	std::set<DWORD_PTR> movPointers;
	DWORD_PTR next;
	BYTE * tempBuf = dataBuffer;
	while(decomposeMemory(tempBuf, memorySize, (DWORD_PTR)baseAddress) && decomposerInstructionsCount != 0)
	{
		findIATPointers(iatPointers, &movPointers);

		next = (DWORD_PTR)(decomposerResult[decomposerInstructionsCount - 1].addr - baseAddress);
		next += decomposerResult[decomposerInstructionsCount - 1].insn.length;
		// Advance ptr and recalc offset.
		tempBuf += next;

		if (memorySize <= next)
		{
			break;
		}
		memorySize -= next;
		baseAddress += next;
	}

	delete [] dataBuffer;
	dataBuffer = 0;

	if (iatPointers.size() > 0)
	{
		filterIATPointersList(iatPointers);
	}

	if (iatPointers.empty() && !movPointers.empty())
	{
		std::set<DWORD_PTR> validMovPointers;
		for (std::set<DWORD_PTR>::const_iterator it = movPointers.begin(); it != movPointers.end(); ++it)
		{
			if (isIATPointerValid(*it, false))
			{
				validMovPointers.insert(*it);
			}
		}

		if (!validMovPointers.empty())
		{
			std::set<DWORD_PTR>::const_iterator it = validMovPointers.begin();
			DWORD_PTR curStart = *it;
			DWORD_PTR curEnd = *it;
			DWORD_PTR prev = *it;
			size_t curCount = 1;

			DWORD_PTR bestStart = curStart;
			DWORD_PTR bestEnd = curEnd;
			size_t bestCount = curCount;

			for (++it; it != validMovPointers.end(); ++it)
			{
				if ((*it - prev) <= 0x100)
				{
					curEnd = *it;
					curCount++;
				}
				else
				{
					if (curCount > bestCount || (curCount == bestCount && (curEnd - curStart) > (bestEnd - bestStart)))
					{
						bestStart = curStart;
						bestEnd = curEnd;
						bestCount = curCount;
					}
					curStart = *it;
					curEnd = *it;
					curCount = 1;
				}
				prev = *it;
			}
			if (curCount > bestCount || (curCount == bestCount && (curEnd - curStart) > (bestEnd - bestStart)))
			{
				bestStart = curStart;
				bestEnd = curEnd;
				bestCount = curCount;
			}

			if (bestCount >= 2)
			{
				while (bestStart >= targetImageBase + sizeof(DWORD_PTR))
				{
					if (isIATPointerValid(bestStart - sizeof(DWORD_PTR), false))
					{
						bestStart -= sizeof(DWORD_PTR);
					}
					else if (bestStart >= targetImageBase + 2 * sizeof(DWORD_PTR))
					{
						DWORD_PTR sep = 0;
						if (readMemoryFromProcess(bestStart - sizeof(DWORD_PTR), sizeof(DWORD_PTR), &sep) &&
							sep == 0 &&
							isIATPointerValid(bestStart - 2 * sizeof(DWORD_PTR), false))
						{
							bestStart -= 2 * sizeof(DWORD_PTR);
						}
						else
						{
							break;
						}
					}
					else
					{
						break;
					}
				}

				while (targetSizeOfImage >= 2 * sizeof(DWORD_PTR) &&
					(bestEnd - targetImageBase) <= targetSizeOfImage - 2 * sizeof(DWORD_PTR))
				{
					if (isIATPointerValid(bestEnd + sizeof(DWORD_PTR), false))
					{
						bestEnd += sizeof(DWORD_PTR);
					}
					else if (targetSizeOfImage >= 3 * sizeof(DWORD_PTR) &&
						(bestEnd - targetImageBase) <= targetSizeOfImage - 3 * sizeof(DWORD_PTR))
					{
						DWORD_PTR sep = 0;
						if (readMemoryFromProcess(bestEnd + sizeof(DWORD_PTR), sizeof(DWORD_PTR), &sep) &&
							sep == 0 &&
							isIATPointerValid(bestEnd + 2 * sizeof(DWORD_PTR), false))
						{
							bestEnd += 2 * sizeof(DWORD_PTR);
						}
						else
						{
							break;
						}
					}
					else
					{
						break;
					}
				}

				iatPointers.insert(bestStart);
				iatPointers.insert(bestEnd);
			}
		}
	}

	if (iatPointers.size() == 0)
		return false;

	*addressIAT = *(iatPointers.begin());
	*sizeIAT = (DWORD)(*(--iatPointers.end()) - *(iatPointers.begin()) + sizeof(DWORD_PTR));

	//some check, more than 2 million addresses?
	if ((DWORD)(2000000*sizeof(DWORD_PTR)) < *sizeIAT)
	{
		*addressIAT = 0;
		*sizeIAT = 0;
		return false;
	}

#ifdef DEBUG_COMMENTS
	DebugOutput("IAT Search: Found %d possible IAT entries: first " PRINTF_DWORD_PTR_FULL " last " PRINTF_DWORD_PTR_FULL ".", iatPointers.size(), *(iatPointers.begin()), *(--iatPointers.end()));
#endif

	return true;
}

DWORD_PTR IATSearch::findAPIAddressInIAT(DWORD_PTR startAddress)
{
	const size_t MEMORY_READ_SIZE = 200;
	BYTE dataBuffer[MEMORY_READ_SIZE];

	DWORD_PTR iatPointer = 0;
	int counter = 0;

	// to detect stolen api
	memoryAddress = 0;
	memorySize = 0;

	do 
	{
		counter++;

		if (!readMemoryFromProcess(startAddress, sizeof(dataBuffer), dataBuffer))
		{
#ifdef DEBUG_COMMENTS
			DebugOutput("findAPIAddressInIAT :: error reading memory " PRINTF_DWORD_PTR_FULL, startAddress);
#endif
			return 0;
		}

		if (decomposeMemory(dataBuffer, sizeof(dataBuffer), startAddress))
		{
			iatPointer = findIATPointer();
			if (iatPointer)
			{
				if (isIATPointerValid(iatPointer, true))
				{
					return iatPointer;
				}
			}
		}

		startAddress = findNextFunctionAddress();
		//printf("startAddress %08X\n",startAddress);
	} while (startAddress != 0 && counter != 8);

	return 0;
}

DWORD_PTR IATSearch::findNextFunctionAddress()
{
#ifdef DEBUG_COMMENTS
	DISASM_INST inst;
#endif
	for (unsigned int i = 0; i < decomposerInstructionsCount; i++)
	{
		ScyllaInsn & di = decomposerResult[i];
		if (di.valid)
		{
			if (di.insn.meta.category == ZYDIS_CATEGORY_CALL || di.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR)
			{
				if (di.insn.length >= 5)
				{
					if (di.insn.operand_count_visible > 0 && di.ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && di.ops[0].imm.is_relative)
					{
						ZyanU64 target = 0;
						if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&di.insn, &di.ops[0], di.addr, &target)))
						{
#ifdef DEBUG_COMMENTS
							disasm_format_insn(di.addr, di.bytes, &di.insn, di.ops, is64, &inst);
							DebugOutput("%s %s %d %d - target address: " PRINTF_DWORD_PTR_FULL, inst.mnemonic.p, inst.operands.p, di.ops[0].type, di.insn.length, (DWORD_PTR)target);
#endif
							return (DWORD_PTR)target;
						}
					}
				}
			}
		}
	}

	return 0;
}

DWORD_PTR IATSearch::findIATPointer()
{
#ifdef DEBUG_COMMENTS
	DISASM_INST inst;
#endif
	for (unsigned int i = 0; i < decomposerInstructionsCount; i++)
	{
		ScyllaInsn & di = decomposerResult[i];
		if (di.valid)
		{
			if (di.insn.meta.category == ZYDIS_CATEGORY_CALL || di.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR)
			{
				if (di.insn.length >= 5 && di.insn.operand_count_visible > 0)
				{
#ifdef _WIN64
					if (di.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && di.ops[0].mem.base == ZYDIS_REGISTER_RIP)
					{
						ZyanU64 target = 0;
						if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&di.insn, &di.ops[0], di.addr, &target)))
						{
#ifdef DEBUG_COMMENTS
							disasm_format_insn(di.addr, di.bytes, &di.insn, di.ops, is64, &inst);
							DebugOutput("%s %s %d %d - target address: " PRINTF_DWORD_PTR_FULL, inst.mnemonic.p, inst.operands.p, di.ops[0].type, di.insn.length, (DWORD_PTR)target);
#endif
							return (DWORD_PTR)target;
						}
					}
#else
					if (di.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
						di.ops[0].mem.base == ZYDIS_REGISTER_NONE &&
						di.ops[0].mem.index == ZYDIS_REGISTER_NONE &&
						di.ops[0].mem.disp.has_displacement)
					{
						//jmp dword ptr || call dword ptr
#ifdef DEBUG_COMMENTS
						disasm_format_insn(di.addr, di.bytes, &di.insn, di.ops, is64, &inst);
						DebugOutput("%s %s %d %d - target address: " PRINTF_DWORD_PTR_FULL, inst.mnemonic.p, inst.operands.p, di.ops[0].type, di.insn.length, (DWORD_PTR)di.ops[0].mem.disp.value);
#endif
						return (DWORD_PTR)di.ops[0].mem.disp.value;
					}
#endif
				}
			}
		}
	}

	return 0;
}

bool IATSearch::isIATPointerValid(DWORD_PTR iatPointer, bool checkRedirects)
{
	DWORD_PTR apiAddress = 0;

	if (!readMemoryFromProcess(iatPointer,sizeof(DWORD_PTR),&apiAddress))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("isIATPointerValid :: error reading memory");
#endif
		return false;
	}

	//printf("Win api ? %08X\n",apiAddress);

	if (isApiAddressValid(apiAddress) != 0)
	{
		return true;
	}
	else
	{

		if (checkRedirects)
		{
			//maybe redirected import?
			//if the address is 2 times inside a memory region it is possible a redirected api
			if (apiAddress > memoryAddress && apiAddress < (memoryAddress+memorySize))
			{
				return true;
			}
			else
			{
				getMemoryRegionFromAddress(apiAddress, &memoryAddress, &memorySize);
			}
		} 
	}

	return false;
}

bool IATSearch::findIATStartAndSize(DWORD_PTR address, DWORD_PTR * addressIAT, DWORD * sizeIAT)
{
	BYTE *dataBuffer = 0;
	DWORD_PTR baseAddress = 0;
	DWORD baseSize = 0;

	getMemoryBaseAndSizeForIat(address, &baseAddress, &baseSize);

	if (!baseAddress)
		return false;

	dataBuffer = new BYTE[baseSize * (sizeof(DWORD_PTR)*3)];

	if (!dataBuffer)
		return false;

	ZeroMemory(dataBuffer, baseSize * (sizeof(DWORD_PTR)*3));

	if (!readMemoryFromProcess(baseAddress, baseSize, dataBuffer))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("findIATStartAddress :: error reading memory");
#endif
		delete [] dataBuffer;
		return false;
	}

	//printf("address %X memBasic.BaseAddress %X memBasic.RegionSize %X\n",address,memBasic.BaseAddress,memBasic.RegionSize);

	*addressIAT = findIATStartAddress(baseAddress, address, dataBuffer);

	*sizeIAT = findIATSize(baseAddress, *addressIAT, dataBuffer, baseSize);

	delete [] dataBuffer;

	return true;
}

DWORD_PTR IATSearch::findIATStartAddress(DWORD_PTR baseAddress, DWORD_PTR startAddress, BYTE * dataBuffer)
{
	DWORD_PTR *pIATAddress = 0;

	pIATAddress = (DWORD_PTR *)((startAddress - baseAddress) + (DWORD_PTR)dataBuffer);

	while((DWORD_PTR)pIATAddress != (DWORD_PTR)dataBuffer)
	{
		if (isInvalidMemoryForIat(*pIATAddress))
		{
			if ((DWORD_PTR)(pIATAddress - 1) >= (DWORD_PTR)dataBuffer)
			{
				if (isInvalidMemoryForIat(*(pIATAddress - 1)))
				{
					if ((DWORD_PTR)(pIATAddress - 2) >= (DWORD_PTR)dataBuffer)
					{
						if (!isApiAddressValid(*(pIATAddress - 2)))
						{
							return (((DWORD_PTR)pIATAddress - (DWORD_PTR)dataBuffer) + baseAddress);
						}
					}
				}
			}
		}

		pIATAddress--;
	}

	return baseAddress;
}

DWORD IATSearch::findIATSize(DWORD_PTR baseAddress, DWORD_PTR iatAddress, BYTE * dataBuffer, DWORD bufferSize)
{
	DWORD_PTR *pIATAddress = 0;

	pIATAddress = (DWORD_PTR *)((iatAddress - baseAddress) + (DWORD_PTR)dataBuffer);

#ifdef DEBUG_COMMENTS
	DebugOutput("findIATSize :: baseAddress %X iatAddress %X dataBuffer %X pIATAddress %X", baseAddress, iatAddress, dataBuffer, pIATAddress);
#endif

	while((DWORD_PTR)pIATAddress < ((DWORD_PTR)dataBuffer + bufferSize - 1))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("findIATSize :: %X %X %X", pIATAddress, *pIATAddress, *(pIATAddress + 1));
#endif
		if (isInvalidMemoryForIat(*pIATAddress)) //normal is 0
		{
			if (isInvalidMemoryForIat(*(pIATAddress + 1)))
			{
				//IAT end
				if (!isApiAddressValid(*(pIATAddress + 2)))
				{
					return (DWORD)((DWORD_PTR)pIATAddress - (DWORD_PTR)dataBuffer - (iatAddress - baseAddress));
				}
			}
		}

		pIATAddress++;
	}

	return bufferSize;
}

void IATSearch::findIATPointers(std::set<DWORD_PTR> & iatPointers, std::set<DWORD_PTR> * movPointers)
{
#ifdef DEBUG_COMMENTS
	DISASM_INST inst;
#endif
	for (unsigned int i = 0; i < decomposerInstructionsCount; i++)
	{
		ScyllaInsn & di = decomposerResult[i];
		if (di.valid)
		{
			if (di.insn.meta.category == ZYDIS_CATEGORY_CALL || di.insn.meta.category == ZYDIS_CATEGORY_UNCOND_BR)
			{
				if (di.insn.length >= 5 && di.insn.operand_count_visible > 0)
				{
#ifdef _WIN64
					if (di.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && di.ops[0].mem.base == ZYDIS_REGISTER_RIP)
					{
						ZyanU64 target = 0;
						if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&di.insn, &di.ops[0], di.addr, &target)))
						{
#ifdef DEBUG_COMMENTS
							disasm_format_insn(di.addr, di.bytes, &di.insn, di.ops, is64, &inst);
							DebugOutput("%s %s %d %d - target address: " PRINTF_DWORD_PTR_FULL, inst.mnemonic.p, inst.operands.p, di.ops[0].type, di.insn.length, (DWORD_PTR)target);
#endif
							iatPointers.insert((DWORD_PTR)target);
						}
					}
#else
					if (di.ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
						di.ops[0].mem.base == ZYDIS_REGISTER_NONE &&
						di.ops[0].mem.index == ZYDIS_REGISTER_NONE &&
						di.ops[0].mem.disp.has_displacement)
					{
						//jmp dword ptr || call dword ptr
#ifdef DEBUG_COMMENTS
						disasm_format_insn(di.addr, di.bytes, &di.insn, di.ops, is64, &inst);
						DebugOutput("%s %s %d %d - target address: " PRINTF_DWORD_PTR_FULL, inst.mnemonic.p, inst.operands.p, di.ops[0].type, di.insn.length, (DWORD_PTR)di.ops[0].mem.disp.value);
#endif
						iatPointers.insert((DWORD_PTR)di.ops[0].mem.disp.value);
					}
#endif
				}
			}
			else if (movPointers && decomposerResult[i].opcode == I_MOV && decomposerResult[i].size >= 5 && decomposerResult[i].ops[0].type == O_REG)
			{
				BYTE seg = SEGMENT_GET(decomposerResult[i].segment);
				if (seg == R_NONE || seg == R_DS)
				{
					DWORD_PTR target = 0;
					bool hasTarget = false;
#ifdef _WIN64
					if (decomposerResult[i].flags & FLAG_RIP_RELATIVE)
					{
						target = (DWORD_PTR)INSTRUCTION_GET_RIP_TARGET(&decomposerResult[i]);
						hasTarget = true;
					}
#else
					if (decomposerResult[i].ops[1].type == O_DISP)
					{
						target = (DWORD_PTR)decomposerResult[i].disp;
						hasTarget = true;
					}
#endif
					if (hasTarget && targetImageBase && target >= targetImageBase &&
						targetSizeOfImage >= sizeof(DWORD_PTR) &&
						(target - targetImageBase) <= (targetSizeOfImage - sizeof(DWORD_PTR)) &&
						(target % sizeof(DWORD_PTR)) == 0)
					{
						movPointers->insert(target);
					}
				}
			}
		}
	}


}

void IATSearch::findExecutableMemoryPagesByStartAddress( DWORD_PTR startAddress, DWORD_PTR* baseAddress, SIZE_T* memorySize )
{
	MEMORY_BASIC_INFORMATION memBasic = {0};
	DWORD_PTR tempAddress;

	*memorySize = 0;
	*baseAddress = 0;

	if (VirtualQueryEx(hProcess,(LPCVOID)startAddress, &memBasic, sizeof(MEMORY_BASIC_INFORMATION)) != sizeof(MEMORY_BASIC_INFORMATION))
	{
#ifdef DEBUG_COMMENTS
		DebugOutput("findIATStartAddress :: VirtualQueryEx error %u", GetLastError());
#endif
		return;
	}

	while (!isPageExecutable(memBasic.Protect))
	{
		tempAddress = (DWORD_PTR)memBasic.BaseAddress + memBasic.RegionSize;
		if (!targetImageBase || tempAddress >= targetImageBase + targetSizeOfImage)
			return;
		if (VirtualQueryEx(hProcess, (LPCVOID)tempAddress, &memBasic, sizeof(MEMORY_BASIC_INFORMATION)) != sizeof(MEMORY_BASIC_INFORMATION))
			return;
	}

	//search down
	do
	{
		*memorySize = memBasic.RegionSize;
		*baseAddress = (DWORD_PTR)memBasic.BaseAddress;
		tempAddress = (DWORD_PTR)memBasic.BaseAddress - 1;

		if (VirtualQueryEx(hProcess, (LPCVOID)tempAddress, &memBasic, sizeof(MEMORY_BASIC_INFORMATION)) != sizeof(MEMORY_BASIC_INFORMATION))
		{
			break;
		}
	} while (isPageExecutable(memBasic.Protect));

	tempAddress = *baseAddress;
	memBasic.RegionSize = *memorySize;
	*memorySize = 0;
	//search up
	do
	{
		tempAddress += memBasic.RegionSize;
		*memorySize += memBasic.RegionSize;

		if (VirtualQueryEx(hProcess, (LPCVOID)tempAddress, &memBasic, sizeof(MEMORY_BASIC_INFORMATION)) != sizeof(MEMORY_BASIC_INFORMATION))
		{
			break;
		}
	} while (isPageExecutable(memBasic.Protect));
}

void IATSearch::filterIATPointersList( std::set<DWORD_PTR> & iatPointers )
{
	std::set<DWORD_PTR>::iterator iter;

	if (iatPointers.size() <= 2)
	{
		return;
	}

	iter = iatPointers.begin();
	std::advance(iter, iatPointers.size() / 2); //start in the middle, important!

	DWORD_PTR lastPointer = *iter;
	iter++;

	for (; iter != iatPointers.end(); iter++)
	{
		if ((*iter - lastPointer) > 0x100) //check difference
		{
			if (isIATPointerValid(lastPointer, false) == false || isIATPointerValid(*iter, false) == false)
			{
				iatPointers.erase(iter, iatPointers.end());
				break;
			}
			else
			{
				lastPointer = *iter;
			}
		}
		else
		{
			lastPointer = *iter;
		}
	}

	if (iatPointers.empty()) {
		return;
	}

	//delete bad code pointers.

	bool erased = true;

	while(erased)
	{
		if (iatPointers.size() <= 1)
			break;

		iter = iatPointers.begin();
		lastPointer = *iter;
		iter++;

		for (; iter != iatPointers.end(); iter++)
		{
			if ((*iter - lastPointer) > 0x100) //check pointer difference, a typical difference is 4 on 32bit systems
			{
				bool isLastValid = isIATPointerValid(lastPointer, false);
				bool isCurrentValid = isIATPointerValid(*iter, false);
				if (isLastValid == false || isCurrentValid == false)
				{
					if (isLastValid == false)
					{
						iter--;
					}
					
					iatPointers.erase(iter);
					erased = true;
					break;
				}
				else
				{
					erased = false;
					lastPointer = *iter;
				}
			}
			else
			{
				erased = false;
				lastPointer = *iter;
			}
		}
	}

}

//A big section size is a common anti-debug/anti-dump trick, limit the max size to 100 000 000 bytes

void adjustSizeForBigSections(DWORD * badValue)
{
	if (*badValue > 100000000)
	{
		*badValue = 100000000;
	}
}

bool isSectionSizeTooBig(SIZE_T sectionSize) {
	return (sectionSize > 100000000);
}

void IATSearch::getMemoryBaseAndSizeForIat( DWORD_PTR address, DWORD_PTR* baseAddress, DWORD* baseSize )
{
	MEMORY_BASIC_INFORMATION memBasic1 = {0};
	MEMORY_BASIC_INFORMATION memBasic2 = {0};
	MEMORY_BASIC_INFORMATION memBasic3 = {0};

	DWORD_PTR start = 0, end = 0;
	*baseAddress = 0;
	*baseSize = 0;

	if (!VirtualQueryEx(hProcess,(LPCVOID)address, &memBasic2, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		return;
	}

	*baseAddress = (DWORD_PTR)memBasic2.BaseAddress;
	*baseSize = (DWORD)memBasic2.RegionSize;

	adjustSizeForBigSections(baseSize);

	//Get the neighbours
	if (VirtualQueryEx(hProcess,(LPCVOID)((DWORD_PTR)memBasic2.BaseAddress - 1), &memBasic1, sizeof(MEMORY_BASIC_INFORMATION)))
	{
		if (VirtualQueryEx(hProcess,(LPCVOID)((DWORD_PTR)memBasic2.BaseAddress + (DWORD_PTR)memBasic2.RegionSize), &memBasic3, sizeof(MEMORY_BASIC_INFORMATION)))
		{
			if (memBasic3.State != MEM_COMMIT || 
				memBasic1.State != MEM_COMMIT || 
				memBasic3.Protect & PAGE_NOACCESS || 
				memBasic1.Protect & PAGE_NOACCESS)
			{
				return;
			}
			else
			{
				if (isSectionSizeTooBig(memBasic1.RegionSize) || 
					isSectionSizeTooBig(memBasic2.RegionSize) || 
					isSectionSizeTooBig(memBasic3.RegionSize)) {
					return;
				}

				start = (DWORD_PTR)memBasic1.BaseAddress;
				end = (DWORD_PTR)memBasic3.BaseAddress + (DWORD_PTR)memBasic3.RegionSize;

				*baseAddress = start;
				*baseSize = (DWORD)(end - start);
			}
		}
	}
}
