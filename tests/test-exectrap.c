/*
 * Test for the execute trap (exec-trap option).
 *
 * Enables exec-trap=1 by writing <pid>.ini next to capemon.dll before loading
 * it, then checks what a sample can observe:
 *  - memory made executable is armed (actually non-executable until first run)
 *  - the code runs normally and gets the protection it asked for afterwards
 *  - protection changes report the protection the caller believes it had
 *  - partial re-protection, release/reuse, concurrent first execution and the
 *    per-allocation trap limit all leave the code runnable
 *  - protections with modifier flags are left alone
 *  - 32-bit: the sample still sees its original DEP state, can change it as
 *    it could without capemon, and if it would run without DEP, code run from
 *    a plain read/write page works (DEP-off emulation) instead of crashing
 *
 * Built as test-exectrap.exe (NX_COMPAT, starts with DEP on under OptIn) and
 * test-exectrap-nonx.exe (no NX_COMPAT, starts with DEP off under OptIn) so
 * that both 32-bit DEP paths are exercised.
 *
 * Each test prints PASS/FAIL; the exit code is the number of failures. A crash
 * means a trap was not handled: the last "running" line names the test.
 * Why a range was or was not armed is in the monitor's "ExecTrap:" output.
 */
#include <stdio.h>
#include <string.h>
#include <windows.h>

#ifndef PROCESS_DEP_ENABLE
#define PROCESS_DEP_ENABLE 0x00000001
#endif

typedef BOOL (WINAPI *pfnSetProcessDEPPolicy)(DWORD dwFlags);
typedef BOOL (WINAPI *pfnGetProcessDEPPolicy)(HANDLE hProcess, LPDWORD lpFlags, PBOOL lpPermanent);
typedef int (*code_t)(void);

// mov eax, 42 ; ret  (same encoding for x86 and x64)
static const unsigned char Code[] = { 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3 };

static int Failures;
static DWORD PageSize;
#ifndef _WIN64
static int OriginalDepKnown;
static DWORD OriginalDepFlags;
static BOOL OriginalDepPermanent;
#endif

static void result(const char *name, int ok, const char *detail)
{
	printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, detail ? ": " : "", detail ? detail : "");
	fflush(stdout);
	if (!ok)
		Failures++;
}

static DWORD protection_of(void *p)
{
	MEMORY_BASIC_INFORMATION mbi;
	if (!VirtualQuery(p, &mbi, sizeof(mbi)))
		return 0xFFFFFFFF;
	return mbi.Protect;
}

static int run(const char *name, void *p)
{
	printf("running %s at %p\n", name, p);
	fflush(stdout);
	return ((code_t)p)();
}

static int write_config(char *ini_path, size_t len)
{
	char dll_path[MAX_PATH];
	char *slash;
	FILE *fp;

	if (!GetFullPathNameA("..\\capemon.dll", sizeof(dll_path), dll_path, NULL)) {
		printf("GetFullPathName failed, error %lu\n", GetLastError());
		return 0;
	}
	slash = strrchr(dll_path, '\\');
	if (!slash)
		return 0;
	*slash = '\0';

	_snprintf(ini_path, len, "%s\\%lu.ini", dll_path, GetCurrentProcessId());
	ini_path[len - 1] = '\0';

	fp = fopen(ini_path, "w");
	if (!fp) {
		printf("Could not write %s\n", ini_path);
		return 0;
	}
	fputs("exec-trap=1\n", fp);
	fclose(fp);
	return 1;
}

#ifndef _WIN64
static pfnGetProcessDEPPolicy get_dep_policy(void)
{
	return (pfnGetProcessDEPPolicy)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "GetProcessDEPPolicy");
}
#endif

static void record_original_dep(void)
{
#ifndef _WIN64
	pfnGetProcessDEPPolicy pGet = get_dep_policy();

	if (!pGet)
		printf("DEP before capemon: GetProcessDEPPolicy not available, error %lu\n", GetLastError());
	else if (!pGet(GetCurrentProcess(), &OriginalDepFlags, &OriginalDepPermanent))
		printf("DEP before capemon: GetProcessDEPPolicy failed, error %lu\n", GetLastError());
	else {
		OriginalDepKnown = 1;
		printf("DEP before capemon: flags 0x%lx (%s), permanent %s\n", OriginalDepFlags, (OriginalDepFlags & PROCESS_DEP_ENABLE) ? "enabled" : "disabled", OriginalDepPermanent ? "yes" : "no");
	}
#else
	printf("DEP: always enabled for 64-bit processes\n");
#endif
}

// 32-bit: capemon keeps DEP on for its traps, but the sample must still see
// the DEP state it started with
static void test_dep_view(void)
{
#ifndef _WIN64
	char detail[160];
	pfnGetProcessDEPPolicy pGet = get_dep_policy();
	DWORD flags = 0;
	BOOL permanent = FALSE;

	if (!OriginalDepKnown || !pGet) {
		result("dep_view", 0, "original DEP state unknown");
		return;
	}
	if (!pGet(GetCurrentProcess(), &flags, &permanent)) {
		_snprintf(detail, sizeof(detail), "GetProcessDEPPolicy failed, error %lu", GetLastError());
		result("dep_view", 0, detail);
		return;
	}
	_snprintf(detail, sizeof(detail), "flags 0x%lx permanent %d, before capemon 0x%lx permanent %d", flags, permanent, OriginalDepFlags, OriginalDepPermanent);
	result("dep_view", flags == OriginalDepFlags && permanent == OriginalDepPermanent, detail);
#endif
}

// 32-bit, sample that would run without DEP: executing a plain read/write page
// (never made executable) must work, as it would without capemon
static void test_dep_off_emulation(void)
{
#ifndef _WIN64
	char detail[160];
	void *p;
	int ret;
	DWORD after;

	if (!OriginalDepKnown || (OriginalDepFlags & PROCESS_DEP_ENABLE)) {
		printf("SKIP dep_off_emulation: this process started with DEP on (run test-exectrap-nonx.exe)\n");
		return;
	}
	p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("dep_off_emulation", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	ret = run("dep_off_emulation", p);
	after = protection_of(p);
	_snprintf(detail, sizeof(detail), "returned %d, protection after 0x%lx (want 0x%x)", ret, after, PAGE_EXECUTE_READWRITE);
	result("dep_off_emulation", ret == 42 && after == PAGE_EXECUTE_READWRITE, detail);
	VirtualFree(p, 0, MEM_RELEASE);
#endif
}

// 32-bit, sample that would run without DEP: it turns DEP on itself, which
// must succeed and be reported back, while traps keep working. Run last, as
// SetProcessDEPPolicy(PROCESS_DEP_ENABLE) is permanent.
static void test_dep_set(void)
{
#ifndef _WIN64
	char detail[200];
	pfnSetProcessDEPPolicy pSet = (pfnSetProcessDEPPolicy)(void *)GetProcAddress(GetModuleHandleA("kernel32"), "SetProcessDEPPolicy");
	pfnGetProcessDEPPolicy pGet = get_dep_policy();
	DWORD flags = 0;
	BOOL permanent = FALSE, set;
	void *p;
	int ret;

	if (!OriginalDepKnown || (OriginalDepFlags & PROCESS_DEP_ENABLE) || OriginalDepPermanent) {
		printf("SKIP dep_set: this process started with DEP on or permanent (run test-exectrap-nonx.exe)\n");
		return;
	}
	if (!pSet || !pGet) {
		result("dep_set", 0, "SetProcessDEPPolicy or GetProcessDEPPolicy not available");
		return;
	}
	set = pSet(PROCESS_DEP_ENABLE);
	pGet(GetCurrentProcess(), &flags, &permanent);

	p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("dep_set", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	ret = run("dep_set", p);

	_snprintf(detail, sizeof(detail), "SetProcessDEPPolicy %s, now flags 0x%lx permanent %d (want enabled, permanent), trapped code returned %d", set ? "succeeded" : "failed", flags, permanent, ret);
	result("dep_set", set && (flags & PROCESS_DEP_ENABLE) && permanent && ret == 42, detail);
	VirtualFree(p, 0, MEM_RELEASE);
#endif
}

// 1: allocation with an executable protection
static void test_alloc_rwx(void)
{
	char detail[160];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	DWORD before, after;
	int ret;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("alloc_rwx", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	before = protection_of(p);
	ret = run("alloc_rwx", p);
	after = protection_of(p);

	_snprintf(detail, sizeof(detail), "protection before run 0x%lx (armed = 0x%x), returned %d, protection after 0x%lx", before, PAGE_READWRITE, ret, after);
	result("alloc_rwx", before == PAGE_READWRITE && ret == 42 && after == PAGE_EXECUTE_READWRITE, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 2: RW then protect RX; old protection reported for an armed range
static void test_protect_rx(void)
{
	char detail[200];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	DWORD old1 = 0, armed, old2 = 0, old3 = 0, after;
	int ret;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("protect_rx", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	VirtualProtect(p, PageSize, PAGE_EXECUTE_READ, &old1);
	armed = protection_of(p);
	// back to RW before running: the old protection must be what we asked for
	VirtualProtect(p, PageSize, PAGE_READWRITE, &old2);
	VirtualProtect(p, PageSize, PAGE_EXECUTE_READ, &old3);
	ret = run("protect_rx", p);
	after = protection_of(p);

	_snprintf(detail, sizeof(detail), "old 0x%lx, armed 0x%lx, old on re-protect 0x%lx (want 0x%x), returned %d, after 0x%lx", old1, armed, old2, PAGE_EXECUTE_READ, ret, after);
	result("protect_rx", old1 == PAGE_READWRITE && armed == PAGE_READONLY && old2 == PAGE_EXECUTE_READ && old3 == PAGE_READWRITE && ret == 42 && after == PAGE_EXECUTE_READ, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 3: re-protecting the middle of an armed range splits it
static void test_split(void)
{
	char detail[200];
	unsigned char *p = (unsigned char *)VirtualAlloc(NULL, PageSize * 3, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	DWORD old;
	int r0, r1, r2, i;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("split", 0, detail);
		return;
	}
	for (i = 0; i < 3; i++)
		memcpy(p + i * PageSize, Code, sizeof(Code));
	VirtualProtect(p, PageSize * 3, PAGE_EXECUTE_READ, &old);
	VirtualProtect(p + PageSize, PageSize, PAGE_READWRITE, &old);
	VirtualProtect(p + PageSize, PageSize, PAGE_EXECUTE_READ, &old);

	r2 = run("split tail", p + 2 * PageSize);
	r0 = run("split head", p);
	r1 = run("split middle", p + PageSize);

	_snprintf(detail, sizeof(detail), "returned %d/%d/%d, protections 0x%lx/0x%lx/0x%lx", r0, r1, r2, protection_of(p), protection_of(p + PageSize), protection_of(p + 2 * PageSize));
	result("split", r0 == 42 && r1 == 42 && r2 == 42, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 4: an armed range released and the address space reused
static void test_release_reuse(void)
{
	char detail[160];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), *q;
	int ret;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("release_reuse", 0, detail);
		return;
	}
	VirtualFree(p, 0, MEM_RELEASE);
	q = VirtualAlloc(p, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!q)
		q = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!q) {
		_snprintf(detail, sizeof(detail), "second VirtualAlloc failed, error %lu", GetLastError());
		result("release_reuse", 0, detail);
		return;
	}
	memcpy(q, Code, sizeof(Code));
	ret = run("release_reuse", q);

	_snprintf(detail, sizeof(detail), "same address %s, returned %d", q == p ? "yes" : "no", ret);
	result("release_reuse", ret == 42, detail);
	VirtualFree(q, 0, MEM_RELEASE);
}

// 5: several threads executing an armed range for the first time together
static volatile LONG Go;
static int ThreadResults[4];
static void *ThreadCode;

static DWORD WINAPI exec_thread(LPVOID param)
{
	int index = (int)(ULONG_PTR)param;
	while (!Go)
		YieldProcessor();
	ThreadResults[index] = ((code_t)ThreadCode)();
	return 0;
}

static void test_threads(void)
{
	char detail[160];
	HANDLE threads[4];
	int i, ok = 1;

	ThreadCode = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!ThreadCode) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("threads", 0, detail);
		return;
	}
	memcpy(ThreadCode, Code, sizeof(Code));
	printf("running threads at %p\n", ThreadCode);
	fflush(stdout);

	for (i = 0; i < 4; i++) {
		threads[i] = CreateThread(NULL, 0, exec_thread, (LPVOID)(ULONG_PTR)i, 0, NULL);
		if (!threads[i]) {
			_snprintf(detail, sizeof(detail), "CreateThread %d failed, error %lu", i, GetLastError());
			InterlockedExchange(&Go, 1);
			while (--i >= 0) {
				WaitForSingleObject(threads[i], 10000);
				CloseHandle(threads[i]);
			}
			result("threads", 0, detail);
			VirtualFree(ThreadCode, 0, MEM_RELEASE);
			return;
		}
	}
	InterlockedExchange(&Go, 1);
	WaitForMultipleObjects(4, threads, TRUE, 10000);
	for (i = 0; i < 4; i++) {
		CloseHandle(threads[i]);
		if (ThreadResults[i] != 42)
			ok = 0;
	}

	_snprintf(detail, sizeof(detail), "returned %d/%d/%d/%d", ThreadResults[0], ThreadResults[1], ThreadResults[2], ThreadResults[3]);
	result("threads", ok, detail);
	VirtualFree(ThreadCode, 0, MEM_RELEASE);
}

// 6: repeated RW/RX cycles (sleep-mask style) beyond the per-allocation limit
static void test_limit(void)
{
	char detail[200];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	DWORD old, armed[5];
	int i, ok = 1, armed_count = 0;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("limit", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	for (i = 0; i < 5; i++) {
		VirtualProtect(p, PageSize, PAGE_EXECUTE_READ, &old);
		armed[i] = protection_of(p);
		if (armed[i] == PAGE_READONLY)
			armed_count++;
		if (run("limit cycle", p) != 42)
			ok = 0;
		VirtualProtect(p, PageSize, PAGE_READWRITE, &old);
	}

	_snprintf(detail, sizeof(detail), "all cycles ran: %s, cycles armed %d of 5 (want 3, the limit)", ok ? "yes" : "no", armed_count);
	result("limit", ok && armed_count == 3, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 7: executable protection with a modifier is not changed
static void test_modifiers(void)
{
	char detail[160];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ | PAGE_GUARD);
	DWORD prot;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("modifiers", 0, detail);
		return;
	}
	prot = protection_of(p);
	_snprintf(detail, sizeof(detail), "protection 0x%lx (want 0x%x)", prot, PAGE_EXECUTE_READ | PAGE_GUARD);
	result("modifiers", prot == (PAGE_EXECUTE_READ | PAGE_GUARD), detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 8: PAGE_EXECUTE (execute-only) protection arms, runs, and restores cleanly
static void test_page_execute(void)
{
	char detail[200];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	DWORD old = 0, armed, after;
	int ret;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("page_execute", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	VirtualProtect(p, PageSize, PAGE_EXECUTE, &old);
	armed = protection_of(p);
	ret = run("page_execute", p);
	after = protection_of(p);

	_snprintf(detail, sizeof(detail), "armed 0x%lx (want 0x%x), returned %d, after 0x%lx (want 0x%x)", armed, PAGE_READONLY, ret, after, PAGE_EXECUTE);
	result("page_execute", armed == PAGE_READONLY && ret == 42 && after == PAGE_EXECUTE, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 9: MEM_COMMIT re-protection to PAGE_READWRITE disarms an already-armed range
static void test_commit_disarm(void)
{
	char detail[200];
	void *p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	DWORD old = 0;

	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("commit_disarm", 0, detail);
		return;
	}
	if (!VirtualAlloc(p, PageSize, MEM_COMMIT, PAGE_READWRITE)) {
		_snprintf(detail, sizeof(detail), "re-commit VirtualAlloc failed, error %lu", GetLastError());
		result("commit_disarm", 0, detail);
		VirtualFree(p, 0, MEM_RELEASE);
		return;
	}
	VirtualProtect(p, PageSize, PAGE_READONLY, &old);
	_snprintf(detail, sizeof(detail), "old protection after MEM_COMMIT->RW 0x%lx (want 0x%x)", old, PAGE_READWRITE);
	result("commit_disarm", old == PAGE_READWRITE, detail);
	VirtualFree(p, 0, MEM_RELEASE);
}

// 10: 32-bit DEP-off emulation still works after a trapped range is re-protected to RW
static void test_dep_off_after_trap_reuse(void)
{
#ifndef _WIN64
	char detail[200];
	void *p;
	DWORD old = 0, after;
	int r1, r2;

	if (!OriginalDepKnown || (OriginalDepFlags & PROCESS_DEP_ENABLE)) {
		printf("SKIP dep_off_after_trap_reuse: this process started with DEP on (run test-exectrap-nonx.exe)\n");
		return;
	}
	p = VirtualAlloc(NULL, PageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!p) {
		_snprintf(detail, sizeof(detail), "VirtualAlloc failed, error %lu", GetLastError());
		result("dep_off_after_trap_reuse", 0, detail);
		return;
	}
	memcpy(p, Code, sizeof(Code));
	r1 = run("dep_off_after_trap_reuse (trapped)", p);
	VirtualProtect(p, PageSize, PAGE_READWRITE, &old);
	r2 = run("dep_off_after_trap_reuse (rw after disarm)", p);
	after = protection_of(p);

	_snprintf(detail, sizeof(detail), "returned %d/%d, protection after 0x%lx (want 0x%x)", r1, r2, after, PAGE_EXECUTE_READWRITE);
	result("dep_off_after_trap_reuse", r1 == 42 && r2 == 42 && after == PAGE_EXECUTE_READWRITE, detail);
	VirtualFree(p, 0, MEM_RELEASE);
#endif
}

int main(void)
{
	SYSTEM_INFO si;
	char ini_path[MAX_PATH];
	int have_ini;

	GetSystemInfo(&si);
	PageSize = si.dwPageSize;

	record_original_dep();

	have_ini = write_config(ini_path, sizeof(ini_path));
	if (!LoadLibraryA("../capemon.dll")) {
		printf("Could not load ../capemon.dll, error %lu\n", GetLastError());
		if (have_ini)
			DeleteFileA(ini_path);
		return 1;
	}
	if (have_ini)
		DeleteFileA(ini_path);

	test_alloc_rwx();
	test_protect_rx();
	test_split();
	test_release_reuse();
	test_threads();
	test_limit();
	test_modifiers();
	test_page_execute();
	test_commit_disarm();
	test_dep_view();
	test_dep_off_emulation();
	test_dep_off_after_trap_reuse();
	test_dep_set();

	printf("%d failure(s)\n", Failures);
	return Failures;
}
