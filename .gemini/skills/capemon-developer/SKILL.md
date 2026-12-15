---
name: capemon-developer
description: Expert capability for navigating, modifying, and extending the capemon malware monitoring codebase. Includes deep knowledge of Windows API hooking, PE structures, and the CAPEv2 sandbox architecture.
---

# Capemon Skills

`capemon` is a monitoring and instrumentation engine designed for malware analysis, configuration extraction, and payload recovery. It acts as the core injection component for the CAPEv2 sandbox.

## Core Capabilities

### 1. API Hooking & Monitoring
`capemon` implements an extensive hooking engine derived from `cuckoomon-modified`, providing deep visibility into application behavior across multiple subsystems:
- **Process & Thread Management:** Monitoring creation, termination, and manipulation of processes and threads.
- **File System Operations:** Tracking file creation, deletion, reading, and writing.
- **Registry Activity:** Capturing configuration changes and persistence mechanisms.
- **Network Communication:** Intercepting socket operations, DNS queries, and high-level protocol activity (HTTP, etc.).
- **Cryptography:** Extracting keys and monitoring encryption/decryption routines.
- **Synchronization & Services:** Monitoring mutexes, events, and Windows Service interactions.
- **Windows Management Instrumentation (WMI):** Intercepting WMI queries used for anti-analysis or reconnaissance.
- **Scripting Engines:** Specific hooks for VBScript and other language runtimes.

### 2. Debugging & Tracing
`capemon` implements an in-process debugger independent of Windows debugging interfaces, but harnessing the capabilities of the processor:
- **Hardware breakpoints:** Four breakpoints bp0-bp3 that can be set on execute, read or write
- **Software breakpoints:** Unlimited INT3 or 'CC' breakpoints overwriting instruction byte
- **Single-step:** Tracing allows instruction-level capture enhanced with configurable step-over, trace-length, register changes, function names, strings & more
- **Actions:** Configurable actions allow control flow manipulation with skipped or taken jumps, arbitrary register changes or jumps, string capture, dumps, scans & more
- **Programmable:** Debugger configurable either on submission with simple text options or via dynamic YARA signature scans during unpacking or detonation
- **Integration:** Hooking engine integrated with optional behavior log output & breakpoints set on return from hooked APIs (break-on-return)
- **Stealth:** Debugger does not rely upon Windows interface and thus evades detection by a slew of interface-related indicators, with additional stealth from hook-based protections

### 3. Automated Unpacking
'capemon' implements an unpacking engine using a combination of techniques
- **Memory region tracking:** Regions of memory revealed through indicators of execution, allocation or protection are tracked
- **Early capture:** Multiple possible triggers allow payload capture at earliest moment often resulting in working unpacked samples
- **Injection capture:** Strong coverage of injection techniques for inter-process payload capture
- **PE unmapping:** Integrated Scylla engine allows capture of memory or file-mapped PE images in memory
- **Shellcode dumping:** Shellcode & non-PE regions equally captured as payloads
- **Import Reconstruction:** Repairing Import Address Tables (IAT) to create functional dumped executables.
- **AMSI Dumping:** Intercepting and dumping buffers passed to the Antimalware Scan Interface (AMSI).

### 4. Config Extraction
Automated Static & Dynamic malware configuration extraction relies on 'capemon' capabilities
- **Static extraction:** Typically reliant upon capemon's unpacking or process dump capture before static parsing
- **Dynamic extraction:** When parser implementation is onerous, dynamic capture of decrypted configs can be performed by debugger via YARA signature

### 5. YARA integration
Integration of YARA for in-memory scanning
- **Dynamic configuration:** Sandbox configuration such as hooking exclusions or options implemented during detonation
- **Debugger programming:** Precise dynamic breakpoint address resolution using YARA signatures & cape-specific metadata
- **Unpacking engine integration:** Dynamic scanning of all memory regions prior to unpacking capture
- **Function resolution:** Allows dynamic address resolution for APIs or functions for hooking or other purposes

## Technical Foundations
- **Platform:** Windows (x86 and x64).
- **Hooking Method:** Inline hooking of Win32 and Native APIs (NTAPI).
- **Debugger:** Native in-process 'self' debugging utilising minimal OS interfaces & hardware capabilities (breakpoint, single-step)
- **Dependencies:** 
    - `distorm` for instruction decoding.
    - `libyara` for pattern matching.
    - `Scylla` for PE reconstruction.
    - `bson` for data serialization.

## Architectural Idioms (MANDATORY - read before designing any feature)

capemon has one established way of doing each of the following. New code MUST plug into these paths; parallel mechanisms will be rejected in review.

### A. Detection = YARA, not C scanners
- Byte-pattern, magic-value or header detection is a YARA rule. Monitor-wide detections go in the built-in `InternalYara[]` string (`CAPE/YaraHarness.c`); family/config detections go in the analyzer yara directory.
- Do NOT write `for (p = start; p < end; p++) if (*(DWORD*)p == MAGIC)` loops. Express header validation in the rule condition (`uint32(@s[i] + N)`, `for any i in (1..#s) : (...)`).

### B. Where detection runs = the unpacking engine's region scans
- `CAPE_post_init()` runs BEFORE unpacking. Anything packed (UPX, crypters, shellcode loaders) is not yet visible there.
- `YaraScan(Address, Size)` is already invoked on the initial image (`CAPE.c`), on tracked regions when they are executed or change protection (`ProcessTrackedRegion` etc. in `CAPE.c`), and on debugger-driven scans (`Trace.c`). A rule added to the rule set fires on all of these automatically.
- Never tie a feature to the `ImageBase` global or `GetModuleHandle(NULL)` alone.

### C. Action dispatch = `cape_options` metadata
- A rule triggers behaviour via `meta: cape_options = "..."`. `YaraCallback` parses it with `user_data` = base of the scanned region, and `ParseOptionLine` resolves `$string` references to match addresses.
- A new action is a new keyword handled in `YaraCallback`, which calls the feature with an explicit address (region base and/or `base + Match->offset`).
- Features take the base address as a parameter: no globals, and no re-discovery of what YARA has already located.
- Regions are re-scanned; expect repeated hits on the same region and make features idempotent (dedup by address).

### D. Debugger ownership
- Each breakpoint owns its handler: `SetBreakpoint(..., Callback)` for hardware breakpoints, `SetSoftwareBreakpoint(BPs, Address, Callback)` for INT3.
- NEVER modify `SoftwareBreakpointHandler`, `SoftwareBreakpointCallback`, `SingleStepHandler` or `CAPEExceptionFilter` to dispatch a feature. Doing so hijacks every other debugger consumer (traces, YARA `bp` options, syscall breakpoints).
- Single-step state is per thread; do not overwrite the global `SingleStepHandler` to service a feature.

### E. Behaviour log: one `LOQ_*` call per API call or breakpoint hit
- Every hook or breakpoint emits at most ONE `LOQ_*` record per hit. Gather every relevant field first (function name, arguments, buffers, resolved names), then emit them together in a single call with a multi-field format string (e.g. `"sSS"`).
- Do NOT log a generic "function called" record and then one record per parameter. Unreadable arguments are logged as empty or zero-length values inside the same record.
- A call that spans entry and return (e.g. output buffers) logs once, at the point where the data is available (usually on return). Stay silent at entry.
- Bulk metadata (module info, file lists, dependency trees) is one record per object, not one per item. Filter out noise (stdlib, dependencies already listed elsewhere) and cap the size.
- `DebugOutput` goes to the debug log, not the behaviour log, but it should not emit per-item floods either.

### F. Design review checklist (answer before writing code)
1. Does an existing mechanism already do this? Check `YaraScan` callers, `YaraCallback` options, `SetBreakpoint*`, tracked regions, `DumpRegion`.
2. Does it work on a UPX-packed sample? On a non-PE (shellcode) region?
3. Are addresses passed as arguments rather than read from globals?
4. Does it modify a shared handler? If yes, redesign.
5. Is it gated by a config option and documented in `docs/configuration.md`?
6. Does each hit produce at most one behaviour log record?

### G. Target Runtime Internals & Re-entrancy Audit (MANDATORY before hooking a runtime or subsystem)
Before writing any hook, callback, or instrumentation for a target runtime (Win32/NT loader, .NET CLR/CoreCLR, Go runtime, scripting engines, thread pools), research and verify the runtime's internal execution invariants along five axes:

1. **Lock Hierarchy & Hook Re-entrancy (`hook_disable` / `enter_hook`)**:
   - Every hooked Win32/NT API (`VirtualAlloc`, `VirtualProtect`, `VirtualQuery`, `CreateFile`, etc.) called while `hook_info()->disable_count == 0` enters `enter_hook()` -> `operate_on_backtrace()` -> `our_stackwalk()` -> `RtlLookupFunctionEntry()` (acquires the Windows loader lock / `LdrpInvertedFunctionTableSRWLock` on x64) and invokes unpacker handlers (`AllocationHandler`, `ProtectionHandler`).
   - Any non-HOOKDEF callback (CLR `compileMethod`, `ICorProfilerCallback`, VEH `CAPEExceptionFilter` / `SoftwareBreakpointHandler` / `RestoreSoftwareBreakpoint`, Go inline/breakpoint dispatch, APC callbacks) MUST wrap internal Win32/NT/dump calls in `hook_disable()` / `hook_enable()` and preserve `lasterror_t` (`get_lasterrors` / `set_lasterrors`, with `lasterror.Eflags = 0` inside exception filters).
   - **`loq()` refcounting**: `hook_disable()`/`hook_enable()` (`hooking.c`) reference-count `hook_info()->disable_count` (`++`/`--`), so `loq()` balances its own `hook_disable()`/`hook_enable()` without resetting an outer `hook_disable()`. Still avoid extra unbalanced `hook_enable()` calls after `LOQ_*` / `log_syscall` inside an already-disabled region.

2. **No `CRITICAL_SECTION` Inside Hooks or Runtime Callbacks (`lookup.h` + Atomics)**:
   - Never introduce `EnterCriticalSection` inside hooks, JIT callbacks, or VEH handlers: a thread holding a custom lock while calling a Win32 API (or triggering `RtlLookupFunctionEntry` / `LdrLoadDll`) causes lock-order inversion deadlocks against the OS loader lock, CLR JIT locks (`JitListLock`), or GC stop-the-world suspension.
   - Replace locks with `lookup.h` (`lookup_t`) and atomic primitives:
     - **Per-thread state**: `LOOKUP_THREAD(&table, type)` (`lookup_get_or_create` keyed by `GetCurrentThreadId()`). Never use `TlsAlloc`/`TlsGetValue` (clobbers `LastError = 0`) and never add fields to `hook_info_t` (clobbered by `tmphookinfo` and `memcpy` in `hook_file.c`/`hook_special.c`).
     - **Deduplication sets**: `LOOKUP_MARK_SEEN(&table, key)` or `lookup_get` + `lookup_add`.
     - **Counters & budgets**: `InterlockedIncrement` / `InterlockedCompareExchange` on `volatile LONG`.
     - **`lookup_get_or_create` shared-key trap**: `lookup_get_or_create` is ONLY safe for per-thread (`TID`) keys. On shared keys across threads (`LOOKUP_SHARED`), concurrent misses both call `lookup_add` and insert duplicate nodes. For shared keys, fast-path `lookup_get`, and on miss guard `lookup_get` + `lookup_add` with a short `InterlockedCompareExchange` spinlock.

3. **Stack Geometry & Unwind/SEH Constraints**:
   - Check what stack the target runtime executes on: Go goroutines run on 2 KB heap-allocated split stacks (`_StackMin = 2048`) with no guard page and `~stackGuard` bytes (`928 + 4096`) headroom; `CONTEXT` (1232B) + `loq()` (2KB) overflows them silently into adjacent heap memory.
   - Callbacks on runtime-managed stacks must switch to `hook_call_on_alt_stack` (updating `TEB->StackBase`/`StackLimit` on x64 and `NtTib.ExceptionList` on x86 so `RtlDispatchException` accepts `__try/__except` frames).

4. **Initialization Ordering & Environment Latching**:
   - `DllMain` (`DLL_PROCESS_ATTACH`) runs under the OS loader lock before delay-loaded DLLs (`oleaut32.dll`) or target runtimes (`clr.dll`, `coreclr.dll`) initialize.
   - Never call `oleaut32.dll` (`SysAllocString*`) in `DllMain`.
   - Never scrub environment variables (`COR_ENABLE_PROFILING`, `COR_PROFILER`) in `DllMain` before the target runtime (`clr.dll`) loads and latches them; defer scrubbing to the runtime's initialization callback (`CorProfiler::Initialize`).

5. **Runtime Object Layout & Vtable Versioning**:
   - Never assume internal runtime structs (`ICorJitCompiler`, `ICorJitInfo`, `MethodTable`, Go `pclntab`) are stable across versions.
   - Verify vtable slots and header magic across all supported runtime versions (e.g., .NET Framework 4.0–4.8.1 vs CoreCLR 1.0–10.0; Go 1.2/1.16/1.18/1.20 `pclntab` and register vs stack ABI), fail closed (`-1` / skip) on unknown versions, and validate object headers (`MethodTable` flags, unclamped lengths, `[addr, addr+len)` accessibility via `IsBufferAccessible` / `our_isbadreadptr`) before reading or passing buffers to `loq()` (which holds `g_mutex` without `__finally`).

### Case study: Go hooking (kevoreilly review, PR #181)
- **Rejected:** `GoRecoverSymbols(GetModuleHandle(NULL))` called from `CAPE_post_init()`, a hand-written C pclntab scanner, and `GoBreakpointHandler` dispatched from `SoftwareBreakpointHandler` for every software breakpoint. Missed all UPX-packed Go samples.
- **Accepted:** `rule golang` in `InternalYara` -> `cape_options = "golang"` -> `YaraCallback` -> `GoRecoverSymbols(base, ...)`; Go hooks registered with `SetSoftwareBreakpoint(..., GoBreakpointHandler)`.

### H. Pre-Push Cross-Boundary & Adversarial Self-Review

Before committing or pushing, inspect every non-trivial hunk **beyond the diff** by tracing callers, hooked API post-conditions, x86/x64/WoW64 boundaries, and CAPEv2 analyzer/parser contracts:

- **Re-entrancy, locks & `ProcessHeap`**: verify `hook_disable()`/`hook_enable()` (`hooking.c`, refcounted) and `enter_hooking()`/`leave_hooking()` balance across all early returns and error paths. Never acquire `CRITICAL_SECTION` or trigger `LdrpLoaderLock` / `LdrpModuleDatatableLock` / `LdrpInvertedFunctionTableSRWLock` inside hooks, `DllMain`, `LdrLoadDll`, or `InstrumentationCallback` (check `!srw_lock_held()`). Never call `DebugOutput`/`pipe()` (`CallNamedPipeW`) or Win32 path helpers that allocate on `PEB->ProcessHeap` when `return_address` is inside `ntdll.dll` (`RtlAllocateHeap` -> `NtAllocateVirtualMemory`).
- **Untrusted malware memory, `PAGE_GUARD` & SEH**: treat all caller pointers, `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, and in-memory PE headers (`e_lfanew`, `IMAGE_NT_HEADERS`, section RVAs/sizes, `NumberOfSections`) as adversarial. Pre-validate readable ranges with `VirtualQuery` (`!(Protect & (PAGE_GUARD | PAGE_NOACCESS))`) / `IsBufferAccessible` / `our_isbadreadptr` **before** dereferencing, calling `ReadProcessMemory` (which disarms `PAGE_GUARD` in `MmAccessFault`), or passing buffers to `loq()` (holds `g_mutex` without `__finally`). Do not rely on `__try`/`__except` to probe pointers inside `InstrumentationCallback` or under locks (dispatches first-chance VEHs and risks re-entrancy/deadlock).
- **Caller state preservation**: save and restore caller state with `get_lasterrors(&lasterror)` / `set_lasterrors(&lasterror)` (`lasterror_t`: Win32 `LastError`, `NTSTATUS`, and `Eflags` — zero `lasterror.Eflags = 0` in VEH/exception filters) across logging, pipe I/O, and dump paths. Never call `TlsGetValue` (resets `LastError = 0`).
- **x86 / x64 / WoW64 & hook-table parity**: check every modified hook, struct, and asm/TEB offset across native x64, native x86, and WoW64 (`SIZE_T`/`ULONG_PTR` vs `DWORD` truncation, calling conventions, `hooking_32.c` vs `hooking_64.c`, all hook tables in `hooks.c`, `CONTEXT` layouts, `InstrHook32.asm`/`InstrHook64.asm`, and `wowmon` `BSON_ID` in `log.c`).
- **Cross-boundary CAPEv2 & resource lifecycle**: check CAPEv2 consumers (`analyzer/windows`, `modules/processing`) whenever changing BSON/`LOQ_*` fields, `pipe()` commands, or `CAPEMETADATA`/`CapeMetaData` (`SetCapeMetaData`, `CapeOutputFile`, `DumpImageInCurrentProcess`). Clean up handle tracking in `New_NtClose`, tolerate handle/TID reuse (`DLL_THREAD_DETACH` never fires due to `hide_module_from_peb()` and `lookup.h` never frees nodes), and gate dump paths with `g_config.dump_limit` / `DumpCount`.
- **Verification & OPSEC honesty**: on Windows, compile both `Win32` and `x64` via MSBuild and confirm failure before the fix; on Linux without MSVC, do not fake build claims — validate pure C logic with a POSIX harness (`gcc -Wall -Wextra -fsanitize=address,undefined,thread`) where applicable and state exact verification scope in the PR. Audit for new evasion signals (mutated `LastError`, `PAGE_GUARD` consumption, heap/timing spikes, leaked handles, or monitor strings).

## Engineering & Documentation Mandates
- **Always update `@docs/configuration.md`:** Whenever a new configurable option is introduced to the engine (such as `log-format`, `sleep-skip-seconds`, etc.), you must immediately append its documentation details to the appropriate table inside the configuration reference document to ensure the user and the system documentation are fully up-to-date.
- **Always Fetch and Merge Upstream (`upstream/capemon`):** Before starting any development task, creating a new branch, or preparing changes, you MUST always fetch from upstream (`git fetch upstream`) and merge `upstream/capemon` into your working branch so all work builds upon the latest commits. Never work on stale code. If any merge conflicts arise, you MUST resolve all conflicts completely and verify that compilation and functionality remain intact across all targets (Win32, x64).

## Source Control Workflow

### Upstream Synchronization & Conflict Resolution Mandate

> [!IMPORTANT]
> **Always Work on Latest Upstream (`upstream/capemon`):**
> 1. **Always Fetch Upstream**: Before creating a new branch, starting any task, or making changes, always ensure your working branch is updated with the latest upstream commits:
>    ```bash
>    git fetch upstream
>    git merge upstream/capemon
>    ```
>    Ensure the local base branch and working branches are strictly in sync with `upstream/capemon` (`kevoreilly/capemon`).
> 2. **Resolve All Conflicts**: If any conflicts arise when merging upstream changes into an active branch or worktree, inspect each conflicting file, resolve all conflicts thoroughly, and verify that the resulting code compiles cleanly for both Win32 and x64. Never leave conflict markers or unresolved states.
> 3. **Sync Before PR & Finalization**: Before pushing commits or finalizing PR branches, fetch and merge `upstream/capemon` again to guarantee clean, fast-forwardable or conflict-free integration.
> 4. **Maintainer Commits First on Shared PRs**: Maintainers (e.g. kevoreilly) push directly to PR head branches. Before applying review fixes, fetch the PR head (`agent_worktree.py update <name>` or `git pull --ff-only`) and confirm the maintainer's latest commit is in your branch. Never force-push over a PR head; never start fixes on a head that predates the maintainer's push.

### Isolated Checkouts for Review and Testing

`capemon` uses the fork convention: `origin` is your own fork, `upstream` is
`kevoreilly/capemon`, and the default branch is `capemon` (not `master`).
Reviewing someone's PR or testing a branch therefore means juggling two
remotes, and doing it with `git checkout` in your working clone risks the
uncommitted work most clones carry.

Use `.gemini/skills/capemon-developer/scripts/agent_worktree.py`, a wrapper
around `git worktree` that handles the remote and PR plumbing. It is Python
standard library only - no virtualenv, no dependencies, and it does not care
that this is a C project.

```bash
python .gemini/skills/capemon-developer/scripts/agent_worktree.py new --pr 123
python .gemini/skills/capemon-developer/scripts/agent_worktree.py new --branch some-topic-branch
python .gemini/skills/capemon-developer/scripts/agent_worktree.py new --from upstream/capemon --name scratch

python .gemini/skills/capemon-developer/scripts/agent_worktree.py list
python .gemini/skills/capemon-developer/scripts/agent_worktree.py path pr123
python .gemini/skills/capemon-developer/scripts/agent_worktree.py update pr123
python .gemini/skills/capemon-developer/scripts/agent_worktree.py remove pr123
python .gemini/skills/capemon-developer/scripts/agent_worktree.py cleanup
python .gemini/skills/capemon-developer/scripts/agent_worktree.py info
```

Behaviour relevant to this fork layout:

* The canonical repository is read from `upstream` when it exists, so
  `new --pr <id>` queries `kevoreilly/capemon` rather than your fork.
* `new --pr` asks `gh` which fork the head branch lives in and fetches from
  the matching remote, or straight from the fork URL when no remote matches.
* `new --branch` tries `origin`, then `upstream`, then any other remote, and
  reports which one supplied the branch. Force one with `--remote`.
* Worktrees default to `~/.cache/agent-worktrees/capemon/<name>`; override
  with `--base-dir`, `--path` or `$AGENT_WORKTREE_DIR`.
* Only worktrees the tool created are ever removed - they are tagged inside
  the repository's git admin directory, so `git status` stays clean and a
  hand-made `git worktree add` is never touched by `cleanup`.
* `remove` and `cleanup` refuse to discard uncommitted changes or unpushed
  commits, and the main worktree can never be removed. `--force` overrides.

Add `--json` to any command for scripted use. `gh` is required only for
`--pr`.

> The same script is maintained in the CAPEv2 repository as
> `utils/agent_worktree.py`; keep the two copies in sync when changing it.

### Building a Worktree

A worktree is a full checkout, so the MSBuild commands in the next section
work unchanged inside one - point the solution path at the worktree instead
of your main clone. Build output stays in the worktree and disappears with
it.

## Build & Compilation Guide

### 1. Locating MSBuild
On a standard Windows development machine, MSBuild may not be present in the global `PATH`. You can locate it using PowerShell by running a query over the standard Microsoft Visual Studio or Build Tools installation directories:

```powershell
Get-ChildItem -Path "C:\Program Files", "C:\Program Files (x86)" -Filter "MSBuild.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
```

Typical installation paths include:
* **Visual Studio 2022 Build Tools (32-bit/64-bit host):**
  `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe`
* **Visual Studio 2022 Community Edition:**
  `C:\Program Files (x86)\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe`

### 2. Compilation Targets and Toolset Overrides
The `capemon` project files (`capemon.vcxproj`, `bson/bson.vcxproj`, `loader/loader/loader.vcxproj`) target Visual Studio 2022 (`v143`). Pass `/p:WholeProgramOptimization=false` (and `/p:PlatformToolset=...` if building with a different toolset) if needed to avoid `LTCG` linker mismatches against precompiled static `.lib` dependencies (like `libyara`).

#### Compiling Win32 (x86) Release Target:
```powershell
$msbuild = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
& $msbuild /m /p:Configuration=Release /p:Platform=Win32 /p:PlatformToolset=v143 /p:WholeProgramOptimization=false capemon.sln
```

#### Compiling x64 (64-bit) Release Target:
```powershell
$msbuild = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
& $msbuild /m /p:Configuration=Release /p:Platform=x64 /p:PlatformToolset=v143 /p:WholeProgramOptimization=false capemon.sln
```

### 3. C++ Compilation & Include Order Guidelines
When developing or integrating C++ components (such as the `.NET` profiler) into the `capemon` C codebase, adhere to these guidelines to prevent compiler/linker errors:

* **Preventing Winsock Redefinition Conflicts**: Always include `WinSock2.h` before `windows.h` inside C++ files or headers to prevent legacy definitions from being pulled in by default:
  ```cpp
  #ifdef _MSC_VER
  #include <WinSock2.h>
  #endif
  #include <windows.h>
  ```
* **Required Include Order for .NET Profiler Headers**: `corprof.h` relies on definitions from `cor.h` and `corhdr.h`. To avoid compilation/syntax errors, use this exact order:
  ```cpp
  #include <unknwn.h>
  #include <cor.h>
  #include <corhdr.h>
  #include <corprof.h>
  ```
  Additionally, add `#pragma comment(lib, "corguids.lib")` in your source files to link the standard GUID definitions for COM callbacks and profiler interfaces.
* **C++ Keyword and Redefinition Conflicts (`hooks.h`)**: Never include `hooks.h` inside C++ files. `hooks.h` contains parameter declarations using `this` (which is a C++ keyword) and tentative global variable declarations (which cause `LNK2005` duplicate symbol errors in C++). If you need to access monitor/dump functions like `SetCapeMetaData` and `DumpMemoryRaw`, declare them manually as `extern "C"` rather than including `hooks.h` or `CAPE/CAPE.h`.
* **C++ Type-Safety for Allocations (`alloc.h`)**: Since C++ does not support implicit conversion from `void*`, any allocation calls from `alloc.h` inline functions (e.g., `cm_alloc`, `cm_calloc`, `cm_strdup`) inside C++ compilation contexts must be explicitly cast to `(char*)` or the appropriate pointer type.

