# .NET JIT VTable Offset Extraction, Reconstruction, & Hooking Guide

This folder contains documentation, reference tables, and tooling for analyzing the Common Language Runtime (CLR) JIT-EE (Execution Engine) interface across various .NET versions (from classic .NET Framework 1.1 up to modern .NET Core / .NET 11.0+).

In the .NET runtime, the JIT compiler (`clrjit.dll` / `mscorjit.dll`) communicates with the Execution Engine (`coreclr.dll` / `clr.dll` / `mscorwks.dll`) via this virtual interface. Because they reside in separate binaries, the virtual method slots are strictly versioned. When creating runtime hooks or modifying compiler behaviors, knowing the exact virtual slot index of JIT methods like `getMethodName` or `getMethodNameFromMetadata` is critical to prevent system crashes.

---

## Technical Background

During .NET compilation, the JIT compiler implements the `ICorJitCompiler::compileMethod` entry point. To log which managed method is being compiled (crucial for config extraction and dynamic malware unpacking), the sandbox hooks `compileMethod`.

Inside this hook, the runtime passes a pointer to the Execution Engine (`ICorJitInfo* compHnd`). Because `ICorJitInfo` is an unmanaged C++ interface, method calls (like retrieving the method name) must be dispatched via its **Virtual Function Table (VTable)**.

### The Problem: VTable Instability & ABI Evolution
Microsoft does not guarantee ABI stability for the internal JIT-EE interface between runtime versions. On almost every major release of .NET Core (and occasionally during servicing/minor releases of .NET Framework), virtual methods are added, removed, or reordered inside `ICorStaticInfo` and `ICorMethodInfo`.
* Calling an incorrect vtable slot will invoke the wrong function signature, corrupting the CPU registers or the call stack, resulting in an immediate process crash or FailFast termination.
* To solve this, `capemon` dynamically checks the loaded module's file version (using a custom memory resource parser) and gates the vtable call using version-verified slots and signatures.

---

## Verified Method Signatures (ABI Shapes)

Through symbol analysis and JIT-EE design research, the retrieval methods fall into four distinct binary signatures depending on the .NET version:

### 1. **Framework V2 (ABI V2)**
*   **Method Name:** `getMethodName`
*   **Availability:** .NET Framework 2.0-4.8.1, CoreCLR 1.x / 2.0
*   **Signature:**
    ```cpp
    const char* getMethodName(CORINFO_METHOD_HANDLE ftn, const char** moduleName);
    ```
*   **Parameters (2 args, excluding `this`):** Method handle, and a double-pointer output where the module/class name pointer is written.

### 2. **Core V3 (ABI V3)**
*   **Method Name:** `getMethodNameFromMetadata`
*   **Availability:** .NET Core 2.1 - 2.2
*   **Signature:**
    ```cpp
    const char* getMethodNameFromMetadata(CORINFO_METHOD_HANDLE ftn, const char** className, const char** namespaceName);
    ```
*   **Parameters (3 args, excluding `this`):** Method handle, class name output pointer, and namespace name output pointer.

### 3. **Core V4 (ABI V4)**
*   **Method Name:** `getMethodNameFromMetadata`
*   **Availability:** .NET Core 3.0 - 3.1, .NET 5.0 - 8.0
*   **Signature:**
    ```cpp
    const char* getMethodNameFromMetadata(CORINFO_METHOD_HANDLE ftn, const char** className, const char** namespaceName, const char** enclosingClassName);
    ```
*   **Parameters (4 args, excluding `this`):** Adds a 4th argument, `enclosingClassName`, for nested types.

### 4. **Core V5 (ABI V5)**
*   **Method Name:** `getMethodNameFromMetadata`
*   **Availability:** .NET 9.0 - 11.0
*   **Signature:**
    ```cpp
    const char* getMethodNameFromMetadata(CORINFO_METHOD_HANDLE ftn, const char** className, const char** namespaceName, const char** enclosingClassName, size_t maxEnclosingClassNames);
    ```
*   **Parameters (5 args, excluding `this`):** Adds a 5th argument, `maxEnclosingClassNames`, representing the recursion limit to prevent stack overflows while traversing highly nested classes.

---

## Calling Convention & Function Pointer Correctness

To invoke the unmanaged JIT-EE virtual methods, we must strictly respect the underlying C++ calling conventions:

### 1. On x64 Platforms
On x64, Windows uses a single unified calling convention (Microsoft x64 calling convention / `__fastcall` under the hood). The first four arguments are passed in registers (`RCX`, `RDX`, `R8`, `R9`), and subsequent arguments are passed on the stack.
* The unmanaged C++ interface expects `this` (pointer to the vtable interface) in `RCX`, and subsequent arguments in `RDX`, `R8`, and `R9`.
* Consequently, declaring our function pointers as standard C function pointers is 100% correct:
  ```c
  typedef const char* (*fnGetMethodName_v2)(PVOID _this, PVOID ftn, const char** moduleName);
  ```
  `_this` maps to `RCX`, `ftn` to `RDX`, and `moduleName` to `R8`, which perfectly matches the C++ compiler's register assignments.

### 2. On x86 (32-bit) Platforms
On x86, MSVC compiles C++ virtual member functions using the `__thiscall` calling convention:
* **`__thiscall`:** Passes the `this` pointer in the `ECX` register. All other parameters are pushed onto the stack (right-to-left), and the callee is responsible for cleaning up the stack.
* **The C Language Constraint:** Pure C compilation (`/TC`) does not support the C++ `__thiscall` keyword for function pointers.
* **Our Emulation Solution:** We leverage `__fastcall`:
  * `__fastcall` on x86 passes the first argument in `ECX`, the second argument in `EDX`, and the remaining arguments on the stack (callee cleans up the stack).
  * We declare our function pointers using `__fastcall` with a **second dummy parameter** mapped to `EDX`:
    ```c
    typedef const char* (__fastcall *fnGetMethodName_v2)(PVOID _this, PVOID dummy, PVOID ftn, const char** moduleName);
    ```
  * When invoked, we pass the interface pointer (`compHnd`) as `_this` (which the compiler places in `ECX`), and `NULL` as `dummy` (which goes to `EDX`).
  * The rest of the parameters (`ftn` and `moduleName`) are pushed onto the stack exactly as `__thiscall` expects.
  * Since `EDX` is volatile/scratch in `__thiscall` anyway, the callee interface method safely ignores `EDX`, and pops the parameters off the stack correctly, preventing stack misalignment or register corruption. This is mathematically and executionally **100% correct and stable**.

---

## Consolidated Slot Index Reference

This table contains the exact, 0-based vtable slot indexes and method signatures verified empirically against public symbols and live shipping binaries.

| Runtime Family | Runtime Version | Runtime DLL | Method Name | Slot Index (0-based) | Arguments (excluding `this`) | ABI Version |
| :--- | :--- | :--- | :--- | :---: | :--- | :---: |
| **.NET Framework** | **1.1** | `mscorwks.dll` | `getMethodName` | **105** (x86) | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **2.0 - 3.5 SP1** | `mscorwks.dll` | `getMethodName` | **16** (x64) / **110** (x86) | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **4.0 - 4.5.2** | `clr.dll` | `getMethodName` | **101** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **4.6 - 4.6.2** | `clr.dll` | `getMethodName` | **102** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **4.7 - 4.7.2** | `clr.dll` | `getMethodName` | **106** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **4.8.0** (`4.8.3752` - `4.8.4xxx`) | `clr.dll` | `getMethodName` | **113** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Framework** | **4.8.1** (`4.8.9032+`) | `clr.dll` | `getMethodName` | **117** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Core** | **1.1** (`1.1.0` - `1.1.13`, FV `4.6.*`) | `coreclr.dll` | `getMethodName` | **105** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Core** | **2.0** (`2.0.0` - `2.0.9`, FV `4.6.*`) | `coreclr.dll` | `getMethodName` | **106** | `(CORINFO_METHOD_HANDLE ftn, const char** moduleName)` | **ABI V2** |
| **.NET Core** | **2.1 - 2.2** (`2.1.0` - `2.2.8`, FV `4.6.*`) | `coreclr.dll` | `getMethodNameFromMetadata` | **114** | `(CORINFO_METHOD_HANDLE, const char**, const char**)` | **ABI V3** |
| **.NET Core** | **3.0 - 3.1** (`3.0.0` - `3.1.32`, FV `4.700.*`) | `coreclr.dll` | `getMethodNameFromMetadata` | **118** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**)` | **ABI V4** |
| **.NET** | **5.0** (`5.0.0` - `5.0.17`) | `coreclr.dll` | `getMethodNameFromMetadata` | **113** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**)` | **ABI V4** |
| **.NET** | **6.0** (`6.0.0` - `6.0.36`) | `coreclr.dll` | `getMethodNameFromMetadata` | **115** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**)` | **ABI V4** |
| **.NET** | **7.0** (`7.0.0` - `7.0.20`) | `coreclr.dll` | `getMethodNameFromMetadata` | **117** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**)` | **ABI V4** |
| **.NET** | **8.0** (`8.0.0` - `8.0.34`) | `coreclr.dll` | `getMethodNameFromMetadata` | **115** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**)` | **ABI V4** |
| **.NET** | **9.0** (`9.0.0` - `9.0.23`) | `coreclr.dll` | `getMethodNameFromMetadata` | **120** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**, size_t)` | **ABI V5** |
| **.NET** | **10.0** (`10.0.0` - `10.0.15`) | `coreclr.dll` | `getMethodNameFromMetadata` | **122** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**, size_t)` | **ABI V5** |
| **.NET** | **11.0** (`11.0.0` RC1+ / GA, `11.0.26.42628+`) | `coreclr.dll` | `getMethodNameFromMetadata` | **125** | `(CORINFO_METHOD_HANDLE, const char**, const char**, const char**, size_t)` | **ABI V5** |

---

## Exhaustive Validation Run Results

Verified against official Microsoft NuGet runtime packages (`win-x64` and `win-x86`) and Microsoft Symbol Server PDBs (`CEEJitInfo::vftable`) through the latest releases as of December 2026:

1.  **.NET Core 1.0.1 / 1.0.2-rc2:** Slot **102** (V2, `1.0.1` FV `4.6.23123.0`) — left unresolved (`-1`) in `hook_clr.c` because `1.0.2`–`1.0.16` shifted to slot **105** (FV `1.0.24214.1`–`1.0.27406.1`).
2.  **.NET Core 1.1.x (`1.1.0` - `1.1.13`):** Slot **105** (V2; embeds FV `4.6.*`, resolved via `Microsoft.NETCore.App\<ver>\` directory).
3.  **.NET Core 2.0.x (`2.0.0` - `2.0.9`):** Slot **106** (V2; embeds FV `4.6.*`, resolved via `Microsoft.NETCore.App\<ver>\` directory).
4.  **.NET Core 2.1 / 2.2 (`2.1.0` - `2.2.8`):** Slot **114** (V3; embeds FV `4.6.*`, resolved via `Microsoft.NETCore.App\<ver>\` directory).
5.  **.NET Core 3.0 / 3.1 (`3.0.0` - `3.1.32`):** Slot **118** (V4; embeds FV `4.700.*`, matched directly by `FileVersion` for both shared and self-contained apps).
6.  **.NET 5.0 (`5.0.0` - `5.0.17`):** Slot **113** (V4)
7.  **.NET 6.0 (`6.0.0` - `6.0.36`):** Slot **115** (V4)
8.  **.NET 7.0 (`7.0.0` - `7.0.20`):** Slot **117** (V4)
9.  **.NET 8.0 (`8.0.0` - `8.0.34`):** Slot **115** (V4)
10. **.NET 9.0 (`9.0.0` - `9.0.23`):** Slot **120** (V5)
11. **.NET 10.0 (`10.0.0` - `10.0.15`):** Slot **122** (V5; every servicing release `10.0.0`–`10.0.15` verified stable at slot `122`)
12. **.NET 11.0 (`11.0.0-rc.1` - `11.0.0` GA, `11.0.26.42628` - `11.0.26.53018`):** Slot **125** (V5; pre-RC1 previews shifted between `123` on preview 1/2/6/7 and `124` on preview 3–5, so `hook_clr.c` fails closed to `-1` when `major == 11 && minor == 0 && build == 26 && revision < 42628`).

Note on legacy CoreCLR `FileVersion` resources: `coreclr.dll` in Core 1.1–2.2 reports `VS_FIXEDFILEINFO` `FileVersion` `4.6.x.x` (overlapping build ranges across 1.1, 2.0, 2.1, and 2.2) and Core 3.0–3.1 reports `4.700.x.x`. Starting with .NET 5.0, `FileVersion` major matches the .NET runtime major version (`5.0.*` through `11.0.*`).

---

## Tooling & Automation

We provide three automation scripts to manage and analyze .NET runtime engines:

### 1. `extract_dotnet_runtimes.py`
A unified Python script that automatically downloads, extracts, and structures essential .NET Engine and JIT Compiler binaries (`clr.dll`, `clrjit.dll`, `mscorwks.dll`, `mscorjit.dll`) for both architectures (`x86` and `x64`).
*   **NuGet / Core Runtimes (`--core`):** Searches and downloads the NuGet package index from .NET Core 1.0 up to .NET 11.0+ and fetches public PDB debugging symbols using `dotnet-symbol`.
*   **Offline installers (`--framework`):** Surgically downloads official Microsoft offline installers, extracts their cabinet databases (`.cab`/`.msp`/`.mzz`/`.msi`), pulls the essential binaries, renames them, and maps them to clean, architecture-isolated directories under `"C:\Users\Doome\Dotnet libs"`.
*   **Usage:**
    ```bash
    python docs/dotnet/extract_dotnet_runtimes.py --core       # Core / Modern .NET only
    python docs/dotnet/extract_dotnet_runtimes.py --framework  # Classic Framework only
    python docs/dotnet/extract_dotnet_runtimes.py --all        # Fully build both libraries
    ```

### 2. `Extract-DotNetJitLayout.ps1`
A PowerShell analysis tool that resolves the virtual function table (`vftable`) layout of any provided `coreclr.dll`, `clr.dll`, or `mscorwks.dll` target by loading public Microsoft symbols via the **Microsoft Console Debugger (CDB)**.
*   **How it Works:** 
    1. Loads the target binary in CDB under symbolic paths.
    2. Runs `x <module>!CEEJitInfo::*vftable*` to identify CEEJitInfo virtual function table bases.
    3. Dumps and maps the virtual methods sequentially:
       $$\text{Slot Index} = \frac{\text{Method Address} - \text{VTable Base Address}}{\text{Pointer Size (8 for x64, 4 for x86)}}$$
    4. Computes the exact 0-based index, reads PE `Arch` (`x64`/`x86`) and `FileVersion`, and retrieves the C++ method signature.
*   **Usage:**
    ```powershell
    Set-ExecutionPolicy Bypass -Scope Process
    .\Extract-DotNetJitLayout.ps1 -RootFolder "C:\Users\Doome\Dotnet libs"
    ```

### 3. `extract_dotnet_jit_layout.py` (Cross-Platform: Linux / macOS / Windows)
A cross-platform Python equivalent of `Extract-DotNetJitLayout.ps1` that resolves `CEEJitInfo::vftable` slots, `FileVersion`, architecture (`x64`/`x86`), ABI shape (`V2`–`V5`), and C++ signatures without PowerShell or Windows CDB.
*   **Dependencies:** Python 3.8+, `pefile`, and `llvm-pdbutil` (optional `llvm-undname` for signature demangling).
*   **Features:** Supports both standard CoreCLR PDBs and OMAP-reordered `.NET Framework` (`clr.dll`) PDBs; can scan local directories (`--root`) or fetch CoreCLR runtimes and PDBs directly from NuGet and Microsoft Symbol Server (`--nuget`).
*   **Usage:**
    ```bash
    # Scan a local directory of extracted .NET binaries (clr.dll / coreclr.dll / mscorwks.dll)
    python3 docs/dotnet/extract_dotnet_jit_layout.py --root /path/to/dotnet_libs

    # Audit specific CoreCLR versions directly from NuGet + MSDL (x64 & x86)
    python3 docs/dotnet/extract_dotnet_jit_layout.py --nuget --versions 10.0.15,11.0.0 --arch both

    # Audit the latest release of every channel from Microsoft's releases-index.json
    python3 docs/dotnet/extract_dotnet_jit_layout.py --nuget --latest --arch x64
    ```

---

## How to Source Runtime Binaries Manually

If manual retrieval is ever required to analyze or verify a specific servicing build of an engine module:

### 1. Sourcing .NET Core / 5+ Binaries
Standard NuGet packages contain pristine, architecture-isolated copies of the runtime:
1. Construct the download link:
   `https://www.nuget.org/api/v2/package/Microsoft.NETCore.App.Runtime.win-x64/<VERSION>`
   *(e.g., https://www.nuget.org/api/v2/package/Microsoft.NETCore.App.Runtime.win-x64/8.0.11)*
2. Download and rename the package extension from `.nupkg` to `.zip`.
3. Extract and navigate to `/runtimes/win-x64/native/coreclr.dll` and `clrjit.dll`.

### 2. Sourcing .NET Framework Binaries
To extract the binaries from official offline installer packages without full installation:
1. Download the offline installer executable (e.g., `ndp48-x86-x64-allos-enu.exe`).
2. Run extraction from the command line:
   ```cmd
   ndp48-x86-x64-allos-enu.exe /x:C:\ExtractedFramework
   ```
3. Open the `.cab`/`.msp`/`.mzz` archives inside the extraction folder to locate `clr.dll` or `mscorwks.dll`.
