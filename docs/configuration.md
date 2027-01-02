# Capemon Configuration Reference

This document outlines the available configuration options for `capemon`, the monitoring component of CAPE Sandbox. These options control various aspects of the analysis, including hooking behavior, logging, anti-evasion techniques, and payload dumping.

They are typically defined in the analysis configuration file (e.g., `config.ini`) or passed dynamically by the sandbox agent.

## General Configuration

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `pipe` | String | Name of the pipe used to communicate with the analyzer (Cuckoo/CAPE). |
| `logserver` | String | IP address or path for the log server. |
| `results` | Path | Directory where analysis results will be stored. |
| `analyzer` | Path | Directory where the analyzer is located (also sets the DLL path). |
| `pythonpath` | Path | Directory for Python (used for Python-based analysis tools). |
| `shutdown-mutex` | String | Name of the mutex that signals a shutdown/termination. |
| `first-process` | Boolean | (Internal) Flag indicating if this is the first process in the analysis tree. |
| `loaded-process-identity` | Boolean | (Internal) Flag indicating that the analyzer accepts `LOADED:<pid>,i:<FILETIME>` acknowledgements tagged with the process creation time. |
| `startup-time` | Integer | System startup time in milliseconds. |
| `debug` | Integer | Debug level: `1` = Report critical exceptions, `2` = Report all exceptions. |
| `lang` | Integer | Override the system and UI language code (LCID/LANGID), e.g. `0x0409`. |
| `terminate-event` | String | Name of the event set by the analyzer to signal termination. |
| `terminate-processes` | Boolean | If `true`, terminate processes when `terminate-event` is signaled. |
| `geoid` | Integer | Override the user's GeoID (`GetUserGeoID` with `GEOCLASS_NATION`, `GetUserDefaultGeoName`), e.g. `244` for the United States. |
| `monitor` | PID/String | Inject the monitor into a specific PID or `explorer` (for interactive mode). |
| `watchdog` | Boolean | Enable watchdog thread to periodically sample execution contexts and stack traces of application threads. |
| `watchdog-interval` | Integer | Sampling interval in milliseconds for the watchdog thread (default: 5000). |

## Logging & Output

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `full-logs` | Boolean | Disable log suppression (by default, logs before network/file activity are suppressed). |
| `force-flush` | Integer | `1` = Flush logs after any non-duplicate API, `2` = Force flush every log. |
| `log-exceptions` | Boolean | Enable logging of exceptions (via `RtlDispatchException`). |
| `log-vexcept` | Boolean | Enable logging of Vectored Exception Handlers. |
| `log-breakpoints` / `log-bps` | Boolean | Enable logging of breakpoints to the behavior log. |
| `trace-times` / `tt` | Boolean | Enable timing information in traces. |
| `buffer-max` | Integer | Maximum size for the log buffer. |
| `large-buffer-max` | Integer | Maximum size for large log buffers. |
| `no-logs` | Integer | Divert debugger logs (1 - divert to analysis log, 2 - throw away completely) |
| `disable-logging` | Boolean | Completely disable the analysis log. |

## Hooking Behavior

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `hook-type` | String | Hooking method: `indirect`, `pushret`, `direct`, `safe`. Defaults to `indirect` (x64) or `hotpatch` (x86). |
| `hook-range` | Integer | Limit the number of applied hooks (useful for testing). |
| `hook-low` | Boolean | (x64) Allocate hook trampolines in low memory (<2GB). |
| `hook-restore` | Boolean | Attempt to restore hooks if modification is detected by the unhook thread. |
| `disable-hook-content` | Integer | `1` = Remove payload of non-critical hooks, `2` = Remove payload of all hooks. |
| `hook-protect` | Boolean | Enable write protection on hook pages. |
| `minhook` | Boolean | Enable only a minimal set of hooks. |
| `zerohook` | Boolean | Disable all hooks except those essential for process monitoring. |
| `native` | Boolean | Install only native (ntdll) hooks. |
| `syscall` | Boolean | Enable syscall hooks. |
| `hook-watch` | Boolean | Enable monitoring/watching of hooks integrity. |
| `coverage-modules` | List | Colon-separated list of DLLs to include in monitoring (exclude from 'dll range' filtering). |
| `exclude-apis` | List | Colon-separated list of APIs to exclude from hooking. |
| `exclude-dlls` | List | Colon-separated list of DLLs to exclude from hooking. |
| `unhook-apis` | List | Colon-separated list of already hooked APIs to unhook at runtime. |
| `unhook-on-terminate` | Boolean | If `true`, restore all hooked API original bytes to memory when the process terminates. |
| `api-rate-cap` | Integer | Limit the rate of API logging. |
| `api-cap` | Integer | Limit the total number of API logs allowed. The hooks that hide the sandbox go on working past it, without logging. |

## Anti-Evasion & Stealth

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `no-stealth` | Boolean | Disable anti-anti-VM/sandbox tricks. |
| `force-sleepskip` | Boolean | `0` = Disable sleep skipping, `1` = Skip all sleeps. |
| `sleep-skip-seconds` | Integer | Threshold and delay (in seconds) to replace clamped/skipped sleeps and timeouts with (default: 10). |
| `real-profile` | Path | Hide the folder that the profile of the user is a junction to, when the analyzer renames the profile (e.g. `C:\Users\user`, or only `user`): it is left out of listings, and the junction looks like a plain folder. |
| `serial` | Hex | Spoof the system volume serial number. |
| `sysvol_ctimelow` | Hex | Spoof the low part of the creation time of the system volume. |
| `sysvol_ctimehigh` | Hex | Spoof the high part of the creation time of the system volume. |
| `sys32_ctimelow` | Hex | Spoof the low part of the creation time of the System32 directory. |
| `sys32_ctimehigh` | Hex | Spoof the high part of the creation time of the System32 directory. |
| `fake-rdtsc` | Boolean | Enable fake RDTSC (Read Time-Stamp Counter) results. |
| `nop-rdtscp` | Boolean | Patch faulting `RDTSCP` instructions in-place with `NOP`s (handled by `CAPE/Emulator.c`). |
| `cpu-emulate` | String | Emulate missing user-mode CPU instructions on `STATUS_ILLEGAL_INSTRUCTION` (`#UD`) for legacy/constrained VM CPUs (e.g. `core2duo`). Accepts `1`/`auto`/`all` (default: `auto`), `0`/`off`, cumulative Intel/AMD CPU profiles (`penryn`, `nehalem`, `westmere`, `ivybridge`, `haswell`, `broadwell`, `skylake`, `icelake`, `raptorlake`, `k10`, `bulldozer`, `excavator`, `zen`/`zen1`, `zen2`, `zen3`, `zen4`, `zen5`, `epyc`, `ryzen`, `x86-64-v2`, `x86-64-v3`), or comma-separated feature tokens with optional `-` negation (`sse4.1`, `sse4.2`, `sse4a`, `popcnt`, `crc32`, `rdtscp`, `aes`, `pclmul`, `rdrand`, `movbe`, `bmi1`, `bmi2`, `adx`, `rdseed`, `sha`, `gfni`, `rdpid`, `prefetchw`, `clflushopt`, `clwb`, `clzero`, `mwaitx`, `rdpru`, `misc`, `scalar`, `xmm`, e.g. `broadwell,-rdrand` or `zen4`). Automatically masks out features already supported by the host CPU via `CPUID`. `RDTSCP` emulation/NOP consolidation stays active by default unless explicitly negated with `-rdtscp`. Profiles such as `haswell`+ / `zen`+ / `x86-64-v3` emulate the non-AVX scalar + 128-bit XMM subset (AVX/AVX2/FMA/AVX-512 require OS `XSAVE`/`XCR0` and remain unemulated); `CPUID` is intentionally left unspoofed so CPUID-dispatching libraries take their native SSE2 paths rather than trapping `#UD`. |
| `cpu-count` | Integer | Spoof the number of CPU cores (default: 4). |
| `wmi-board-vendor` | String | Spoof the motherboard manufacturer returned via WMI Win32_BaseBoard queries (default: "ASUSTeK COMPUTER INC."). |
| `wmi-board-product` | String | Spoof the motherboard product model returned via WMI Win32_BaseBoard queries (default: "PRIME Z390-A"). |
| `wmi-board-serial` | String | Spoof the motherboard serial number returned via WMI Win32_BaseBoard queries (default: "190442345001294"). |
| `wmi-disk-model` | String | Spoof the physical disk drive model returned via WMI Win32_DiskDrive queries (default: "Samsung SSD 860 EVO 500GB"). |
| `wmi-disk-serial` | String | Spoof the physical disk drive serial number returned via WMI Win32_DiskDrive queries (default: "S3Y1NX0K412941X"). |
| `wmi-bios-vendor` | String | Spoof the BIOS manufacturer returned via WMI Win32_BIOS queries (default: "American Megatrends Inc."). |
| `wmi-bios-serial` | String | Spoof the BIOS serial number returned via WMI Win32_BIOS queries (default: "System Serial Number"). |
| `ntdll-protect` | Boolean | Enable write protection on `ntdll.dll` code (enabled by default). |
| `ntdll-unhook` | Boolean | Enable protection against `ntdll` unhooking (via `NtReadFile`). |
| `ntdll-remap` | Boolean | Enable `ntdll` remapping protection. |
| `protected-pids` | Boolean | Enable protection for critical PIDs (prevent termination/injection). |

## Dumping & Payloads

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `dump-limit` | Integer | Limit the number of payload dumps (default: 10). |
| `dropped-limit` | Integer | Limit the number of dropped files logged (default: 100). |
| `procdump` | Integer | Enable process memory dumping on exit/timeout (1 - dump if changed from image (default), 2 - always dump). |
| `procmemdump` | Boolean | Enable *full* process memory dumping. |
| `import-reconstruction` | Boolean | Perform import reconstruction on process dumps. |
| `dump-on-api` | List | Dump the calling module when specific APIs (colon-separated) are called. |
| `dump-on-api-type` | Integer | Type of dump to perform for `dump-on-api`. |
| `dump-config-region` | Boolean | Dump memory regions suspected to contain C2 configuration. |
| `dump-crypto` | Boolean | Dump buffers from Crypto APIs. |
| `dump-keys` | Boolean | Dump keys from `CryptImportKey`. |
| `amsidump` | Boolean | Enable AMSI buffer dumping (Windows 10+). |
| `yarascan` | Boolean | Enable in-memory YARA scanning of process memory, including JIT-compiled native code and decrypted MSIL bytecode payloads. |
| `yara-timeout` | Integer | Timeout limit in milliseconds for in-memory YARA scanning (default: 60000). |
| `dumpsize` | Integer | Maximum size in bytes allowed for a single raw memory dump. |
| `jit-dumps` | Integer | Limit for .NET JIT cache and MSIL bytecode dumps. |
| `tlsdump` | Boolean | Enable dumping of TLS secrets. |
| `regdump` | Boolean | Enable dumping of Registry data. |
| `unpacker` | Integer | `1` = Passive unpacking (default), `2` = Active unpacking. |
| `injection` | Boolean | Enable capture of injected payloads between processes (enabled by default). |

## Debugging & Tracing (Advanced)

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `debugger` | Boolean | Enable the internal debugger engine (implicitly set by bp/trace options, not used directly). |
| `bp0`...`bp3` | Addr/String | Set hardware breakpoint. Format: `0xAddress`, `Module:Export`, `zero` (clear), or `ep` (entrypoint). |
| `br0`, `br1` | Addr/String | Set "break-on-return" addresses. |
| `bp` | List | Colon-separated list of addresses for software breakpoints. |
| `sysbp` | List | Colon-separated list of addresses for syscall breakpoints. |
| `sysbpmode` | Integer | Mode for syscall breakpoints. |
| `softbpmode` | Integer | Execution mode behavior for software breakpoints. |
| `break-on-return` | List | Colon-separated list of APIs to break on return. |
| `break-on-jit` | Boolean | Break on .NET JIT compiled native code. |
| `dotnet-api-trace` | Boolean | Log calls to an allowlist of .NET BCL methods (network, process, loader, reflection, crypto, filesystem, registry) as `DotNetApi` behaviour records in their respective categories, with decoded string/byte[] arguments; `Assembly.Load(byte[])` payloads are dumped as `DOTNET_ASSEMBLY`. The monitor disables precompiled BCL images (NGEN / ReadyToRun) in the target process at start so every method is JIT compiled and visible. Implies `debugger`. |
| `dotnet-api-strings` | Boolean | With `dotnet-api-trace`, also log `Convert.FromBase64String` and `Encoding.GetString` (high volume). |
| `idbg` | Boolean | Enable interactive remote debugger interface (CAPEsolo internal). |
| `trace-all` | Boolean | Enable full execution tracing. |
| `trace-into-api` | List | Colon-separated list of APIs to trace into. |
| `branch-trace` | Boolean | Enable branch tracing. |
| `depth` | Integer/All | Trace depth limit (or "all"). |
| `count` | Integer/All | Trace instruction count limit (or "all"). |
| `step-out` | Address | Set a step-out breakpoint at a specific address. |
| `stepmode` | Integer | Custom trace stepping behavior. |
| `loopskip` | Boolean | Enable loop skipping in instruction traces. |
| `base-on-api` | List | Set base address for breakpoints based on specific APIs. |
| `base-on-alloc` | Boolean | Base breakpoints on executable memory allocations. |
| `base-on-caller` | Boolean | Base breakpoints on new calling regions. |
| `file-offsets` | Boolean | Interpret breakpoints as file offsets instead of RVAs. |
| `loaderlock` | Boolean | Allow scans/dumps while the Loader Lock is held. |
| `snaps` | Boolean | Enable Windows Loader Snaps output (LdrSnap). |

## Target Specific

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `file-of-interest` | String | The specific file or URL being analyzed. |
| `referrer` | String | Fake referrer to use for URL analysis. |
| `single-process` | Boolean | Prevent monitoring of child processes. |
| `interactive` | Boolean | Enable interactive desktop mode. |
| `pdf` | Boolean | Enable specific hooks/behavior for Adobe Reader. |
| `standalone` | Boolean | Run in standalone mode (no Cuckoo pipe). |

## Beta Testing

| Option | Value Type | Description |
| :--- | :--- | :--- |
| `wowmon` | Boolean | Enable Heaven's Gate monitoring in wow64 processes |
| `go-hooks` | Boolean | Enable Go dynamic pclntab symbol recovery, buildinfo extraction, and breakpoint tracing (beta, off by default). Triggered by the internal `golang` YARA rule on the main image and on every region scanned by the unpacking engine (e.g. UPX-unpacked images); requires `yarascan` (default on) and the debugger. |
| `crypto-hooks` | Boolean | Enable breakpoint hooking for statically linked BoringSSL, Rust `ring` / `aws-lc-rs` (`rustls`), and OpenSSL 1.1/3.x Windows assembly crypto primitives (AES key schedules, AES-CBC, AES-GCM/VAES-GCM, ChaCha20, ChaCha20-Poly1305) (beta, off by default). Triggered by the internal `static_crypto` YARA rule on the main image and unpacked/reflective regions; implies `debugger` and `yarascan`. |
