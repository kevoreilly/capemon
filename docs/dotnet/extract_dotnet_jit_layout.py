#!/usr/bin/env python3
"""
extract_dotnet_jit_layout.py - Cross-platform .NET JIT VTable Layout Extractor

Extracts CEEJitInfo vftable slot indices, FileVersion, architecture, ABI shape,
and C++ signatures for getMethodNameFromMetadata / getMethodName from shipping
coreclr.dll, clr.dll, and mscorwks.dll binaries using pefile + llvm-pdbutil and
Microsoft Symbol Server PDBs (no Windows or PowerShell/CDB required).

Supports both standard CoreCLR PDBs and OMAP-reordered .NET Framework PDBs.

Requirements:
    - Python 3.8+
    - pefile (`pip install pefile`)
    - llvm-pdbutil (from LLVM toolchain; optional llvm-undname for demangling)

Examples:
    # Scan a local directory of extracted .NET binaries
    python3 docs/dotnet/extract_dotnet_jit_layout.py --root /path/to/dotnet_libs

    # Audit specific CoreCLR versions directly from NuGet + Microsoft Symbol Server
    python3 docs/dotnet/extract_dotnet_jit_layout.py --nuget --versions 10.0.15,11.0.0 --arch both

    # Audit the latest release of every channel from Microsoft's releases-index.json
    python3 docs/dotnet/extract_dotnet_jit_layout.py --nuget --latest --arch x64
"""

import argparse
import bisect
import concurrent.futures
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import urllib.request
import zipfile

try:
    import pefile
except ImportError:
    sys.exit("Error: 'pefile' module is required. Install with: pip install pefile")

MSDL_BASE = "https://msdl.microsoft.com/download/symbols"
NUGET_FLAT = "https://api.nuget.org/v3-flatcontainer"
RELEASES_INDEX_URL = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json"
HEADERS = {"User-Agent": "Microsoft-Symbol-Server/10.0.10036.206"}
TARGET_DLLS = {"coreclr.dll", "clr.dll", "mscorwks.dll"}
DEFAULT_CACHE_DIR = os.path.join(os.path.expanduser("~"), ".cache", "capemon-dotnet-jit")
MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"


def find_tool(names):
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def download_bytes(url, timeout=60):
    req = urllib.request.Request(url, headers=HEADERS)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def nuget_package_for_version(version, arch):
    """Map a .NET Core / .NET version string and arch (x64/x86) to its NuGet runtime package."""
    major_str = version.split(".")[0]
    try:
        major = int(major_str)
    except ValueError:
        major = 5
    if major <= 1:
        return f"runtime.win7-{arch}.microsoft.netcore.runtime.coreclr"
    if major == 2:
        return f"runtime.win-{arch}.microsoft.netcore.app"
    return f"microsoft.netcore.app.runtime.win-{arch}"


def fetch_latest_channel_versions():
    data = json.loads(download_bytes(RELEASES_INDEX_URL, timeout=30).decode("utf-8"))
    versions = []
    for entry in data.get("releases-index", []):
        ver = entry.get("latest-runtime")
        if ver:
            versions.append(ver)
    return versions


def fetch_coreclr_from_nuget(version, arch, cache_dir):
    pkg_id = nuget_package_for_version(version, arch)
    out_dir = os.path.join(cache_dir, "nuget", pkg_id, version)
    dll_path = os.path.join(out_dir, "coreclr.dll")
    if os.path.exists(dll_path):
        return dll_path

    os.makedirs(out_dir, exist_ok=True)
    url = f"{NUGET_FLAT}/{pkg_id}/{version}/{pkg_id}.{version}.nupkg"
    data = download_bytes(url)
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for name in zf.namelist():
            low = name.lower()
            if low.endswith("/coreclr.dll") or low == "coreclr.dll":
                with open(dll_path, "wb") as f:
                    f.write(zf.read(name))
                return dll_path
    raise RuntimeError(f"coreclr.dll not found inside {pkg_id} {version}")


def extract_pe_metadata(dll_path):
    pe = pefile.PE(dll_path, fast_load=True)
    pe.parse_data_directories(
        directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
        ]
    )

    machine = pe.FILE_HEADER.Machine
    if machine == 0x8664:
        arch = "x64"
    elif machine == 0x014C:
        arch = "x86"
    else:
        arch = f"0x{machine:04X}"

    image_base = pe.OPTIONAL_HEADER.ImageBase

    fv = (0, 0, 0, 0)
    if hasattr(pe, "VS_FIXEDFILEINFO") and pe.VS_FIXEDFILEINFO:
        ffi = pe.VS_FIXEDFILEINFO[0]
        fv = (
            (ffi.FileVersionMS >> 16) & 0xFFFF,
            ffi.FileVersionMS & 0xFFFF,
            (ffi.FileVersionLS >> 16) & 0xFFFF,
            ffi.FileVersionLS & 0xFFFF,
        )

    pdb_name = None
    pdb_id = None
    if hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
        for dbg in pe.DIRECTORY_ENTRY_DEBUG:
            if dbg.struct.Type == 2 and hasattr(dbg, "entry") and dbg.entry:
                e = dbg.entry
                if getattr(e, "CvSignature", None) in (0x53445352, b"RSDS"):
                    guid_hex = (
                        f"{e.Signature_Data1:08X}"
                        f"{e.Signature_Data2:04X}"
                        f"{e.Signature_Data3:04X}"
                        f"{e.Signature_Data4:02X}{e.Signature_Data5:02X}"
                        + "".join(f"{b:02X}" for b in e.Signature_Data6)
                    )
                    pdb_id = f"{guid_hex}{e.Age:X}"
                    raw_name = e.PdbFileName.rstrip(b"\x00").decode("utf-8", errors="replace")
                    pdb_name = os.path.basename(raw_name.replace("\\", "/"))
                    break

    return pe, arch, image_base, fv, pdb_name, pdb_id


def locate_or_fetch_pdb(dll_path, pdb_name, pdb_id, symbol_cache, offline=False):
    # 1. Local sibling PDB next to the DLL
    local_pdb = os.path.join(os.path.dirname(dll_path), pdb_name)
    if os.path.exists(local_pdb) and os.path.getsize(local_pdb) > 0:
        return local_pdb

    # 2. Standard symbol-cache layout: <cache>/<pdb_name>/<pdb_id>/<pdb_name>
    cached_pdb = os.path.join(symbol_cache, pdb_name, pdb_id, pdb_name)
    if os.path.exists(cached_pdb) and os.path.getsize(cached_pdb) > 0:
        return cached_pdb

    if offline:
        raise RuntimeError(f"PDB not found locally/cache (offline mode): {pdb_name}/{pdb_id}")

    os.makedirs(os.path.dirname(cached_pdb), exist_ok=True)
    url = f"{MSDL_BASE}/{pdb_name}/{pdb_id}/{pdb_name}"
    data = download_bytes(url)
    with open(cached_pdb, "wb") as f:
        f.write(data)
    return cached_pdb


def _read_msf_streams(pdb_path):
    """Minimal MSF v7 reader to extract DBI optional debug streams (OMAP From Src & Original Section Headers)."""
    with open(pdb_path, "rb") as f:
        data = f.read()
    if not data.startswith(MSF7_MAGIC):
        return None

    block_size, _, _, num_dir_bytes, _, block_map_addr = struct.unpack_from("<6I", data, 32)
    num_dir_blocks = (num_dir_bytes + block_size - 1) // block_size
    dir_block_addrs = struct.unpack_from(f"<{num_dir_blocks}I", data, block_map_addr * block_size)

    dir_bytes = bytearray()
    for b in dir_block_addrs:
        dir_bytes.extend(data[b * block_size : (b + 1) * block_size])
    dir_bytes = bytes(dir_bytes[:num_dir_bytes])

    num_streams = struct.unpack_from("<I", dir_bytes, 0)[0]
    sizes = struct.unpack_from(f"<{num_streams}I", dir_bytes, 4)
    offset = 4 + 4 * num_streams

    stream_blocks = []
    for sz in sizes:
        if sz == 0xFFFFFFFF or sz == 0:
            stream_blocks.append([])
            continue
        nb = (sz + block_size - 1) // block_size
        blocks = struct.unpack_from(f"<{nb}I", dir_bytes, offset)
        offset += 4 * nb
        stream_blocks.append(blocks)

    def read_stream(idx):
        if idx >= num_streams or sizes[idx] in (0, 0xFFFFFFFF):
            return b""
        buf = bytearray()
        for b in stream_blocks[idx]:
            buf.extend(data[b * block_size : (b + 1) * block_size])
        return bytes(buf[: sizes[idx]])

    return read_stream


def load_omap_translator(pdb_path, pe):
    """
    Returns (sec_vas, omap_translate_fn).
    For OMAP-reordered PDBs (e.g. .NET Framework clr.dll), uses Original Section Headers
    and the OMAP From Src table to translate PDB section:offset into live PE RVAs.
    For non-OMAP PDBs (CoreCLR), uses live PE section VirtualAddresses directly.
    """
    live_sec_vas = {idx: sec.VirtualAddress for idx, sec in enumerate(pe.sections, start=1)}
    read_stream = _read_msf_streams(pdb_path)
    if read_stream is None:
        return live_sec_vas, lambda rva: rva

    dbi = read_stream(3)
    if len(dbi) < 64:
        return live_sec_vas, lambda rva: rva

    opt_dbg_hdr_size = struct.unpack_from("<I", dbi, 48)[0]
    if opt_dbg_hdr_size < 10 or opt_dbg_hdr_size > len(dbi) - 64:
        return live_sec_vas, lambda rva: rva

    dbg_hdr_off = len(dbi) - opt_dbg_hdr_size
    num_entries = opt_dbg_hdr_size // 2
    dbg_streams = struct.unpack_from(f"<{num_entries}H", dbi, dbg_hdr_off)

    # DbgHeaderType indices: 4 = OmapFromSrc, 10 = SectionHdrOrig
    omap_from_src_sn = dbg_streams[4] if len(dbg_streams) > 4 else 0xFFFF
    orig_sec_hdr_sn = dbg_streams[10] if len(dbg_streams) > 10 else 0xFFFF

    if omap_from_src_sn == 0xFFFF:
        return live_sec_vas, lambda rva: rva

    omap_raw = read_stream(omap_from_src_sn)
    if len(omap_raw) < 8:
        return live_sec_vas, lambda rva: rva

    omap_keys = []
    omap_vals = []
    for off in range(0, len(omap_raw) - 7, 8):
        rva_from, rva_to = struct.unpack_from("<II", omap_raw, off)
        omap_keys.append(rva_from)
        omap_vals.append(rva_to)

    sec_vas = live_sec_vas
    if orig_sec_hdr_sn != 0xFFFF:
        orig_hdr_raw = read_stream(orig_sec_hdr_sn)
        if len(orig_hdr_raw) >= 40:
            sec_vas = {}
            for idx, off in enumerate(range(0, len(orig_hdr_raw) - 39, 40), start=1):
                va = struct.unpack_from("<I", orig_hdr_raw, off + 12)[0]
                sec_vas[idx] = va

    def translate(orig_rva):
        pos = bisect.bisect_right(omap_keys, orig_rva) - 1
        if pos < 0:
            return None
        rva_to = omap_vals[pos]
        if rva_to == 0:
            return None
        return rva_to + (orig_rva - omap_keys[pos])

    return sec_vas, translate


def parse_pdb_publics(pdb_path, pe, pdbutil_bin):
    sec_vas, translate = load_omap_translator(pdb_path, pe)
    out = subprocess.check_output(
        [pdbutil_bin, "dump", "-publics", pdb_path],
        text=True,
        errors="replace",
    )
    rva_to_syms = {}
    sym_to_rva = {}
    cur_sym = None
    for line in out.splitlines():
        m = re.search(r"S_PUB32 .* `([^`]+)`", line)
        if m:
            cur_sym = m.group(1)
            continue
        if cur_sym:
            m2 = re.search(r"addr = (\d{4}):(\d+)", line)
            if m2:
                seg = int(m2.group(1), 10)
                off = int(m2.group(2), 10)
                if seg in sec_vas:
                    rva = translate(sec_vas[seg] + off)
                    if rva is not None:
                        rva_to_syms.setdefault(rva, []).append(cur_sym)
                        sym_to_rva[cur_sym] = rva
            cur_sym = None
    return sym_to_rva, rva_to_syms


def demangle_signature(mangled, undname_bin):
    if undname_bin:
        try:
            out = subprocess.check_output(
                [undname_bin, mangled], text=True, stderr=subprocess.DEVNULL
            ).strip()
            m = re.search(r"(\([^)]*\))", out)
            if m:
                return m.group(1)
        except Exception:
            pass
    return mangled


def classify_abi(method_name, mangled):
    if method_name == "getMethodName":
        return "ABI V2"
    # MSVC mangled parameter list suffix for getMethodNameFromMetadata:
    # x64: PEAUCORINFO_METHOD_STRUCT_@@PEAPEBD...  x86: PAUCORINFO_METHOD_STRUCT_@@PAPBD...
    # 3 args: ...PEAPEBD1@Z / ...PAPBD1@Z
    # 4 args: ...PEAPEBD11@Z / ...PAPBD11@Z
    # 5 args: ...PEAPEBD11_K@Z (x64 size_t) / ...PAPBD11I@Z (x86 size_t)
    if mangled.endswith(("11_K@Z", "11I@Z")):
        return "ABI V5"
    if mangled.endswith("11@Z"):
        return "ABI V4"
    if mangled.endswith("1@Z"):
        return "ABI V3"
    return "Unknown"


def version_label_from_path(dll_path):
    parent_dir = os.path.dirname(dll_path)
    leaf = os.path.basename(parent_dir)
    if leaf.lower() in ("x86", "x64"):
        grand = os.path.basename(os.path.dirname(parent_dir))
        if grand:
            return f"{grand}/{leaf}"
    return leaf or "."


def analyze_dll(dll_path, pdbutil_bin, undname_bin, symbol_cache, offline=False, version_override=None):
    file_name = os.path.basename(dll_path).lower()
    runtime = (
        "CoreCLR"
        if file_name == "coreclr.dll"
        else "Framework (v2/v3.5)"
        if file_name == "mscorwks.dll"
        else "Framework"
    )
    version_label = version_override or version_label_from_path(dll_path)

    try:
        pe, arch, image_base, fv, pdb_name, pdb_id = extract_pe_metadata(dll_path)
        fv_str = ".".join(map(str, fv))
        if arch not in ("x64", "x86"):
            return {
                "Runtime": runtime,
                "Version": version_label,
                "Arch": arch,
                "FileVersion": fv_str,
                "Method": "-",
                "Slot": f"Unsupported arch ({arch})",
                "ABI": "-",
                "Signature": "-",
                "Path": dll_path,
            }
        if not pdb_name or not pdb_id:
            return {
                "Runtime": runtime,
                "Version": version_label,
                "Arch": arch,
                "FileVersion": fv_str,
                "Method": "-",
                "Slot": "No RSDS PDB info",
                "ABI": "-",
                "Signature": "-",
                "Path": dll_path,
            }

        pdb_path = locate_or_fetch_pdb(dll_path, pdb_name, pdb_id, symbol_cache, offline=offline)
        sym_to_rva, rva_to_syms = parse_pdb_publics(pdb_path, pe, pdbutil_bin)

        vftables = [(s, rva) for s, rva in sym_to_rva.items() if "CEEJitInfo" in s and "??_7" in s]
        ptr_size = 8 if arch == "x64" else 4
        fmt = "<Q" if arch == "x64" else "<I"
        primary = "getMethodNameFromMetadata" if file_name == "coreclr.dll" else "getMethodName"

        best = None
        fallback = None
        for _, vft_rva in vftables:
            raw = pe.get_data(vft_rva, ptr_size * 260)
            if not raw:
                continue
            max_slots = len(raw) // ptr_size
            for slot in range(max_slots):
                va = struct.unpack_from(fmt, raw, slot * ptr_size)[0]
                if va < image_base:
                    continue
                syms = rva_to_syms.get(va - image_base, [])
                for s in syms:
                    if f"?{primary}@" in s:
                        best = (primary, slot, s)
                        break
                    if file_name == "coreclr.dll" and "?getMethodName@" in s and fallback is None:
                        fallback = ("getMethodName", slot, s)
                if best:
                    break
            if best:
                break

        chosen = best or fallback
        if not chosen:
            return {
                "Runtime": runtime,
                "Version": version_label,
                "Arch": arch,
                "FileVersion": fv_str,
                "Method": primary,
                "Slot": "Not Found",
                "ABI": "-",
                "Signature": "-",
                "Path": dll_path,
            }

        method_name, slot_idx, mangled = chosen
        return {
            "Runtime": runtime,
            "Version": version_label,
            "Arch": arch,
            "FileVersion": fv_str,
            "Method": method_name,
            "Slot": slot_idx,
            "ABI": classify_abi(method_name, mangled),
            "Signature": demangle_signature(mangled, undname_bin),
            "Path": dll_path,
        }
    except Exception as exc:
        return {
            "Runtime": runtime,
            "Version": version_label,
            "Arch": "?",
            "FileVersion": "?",
            "Method": "-",
            "Slot": f"Error: {exc}",
            "ABI": "-",
            "Signature": "-",
            "Path": dll_path,
        }


def print_table(rows):
    cols = ["Runtime", "Version", "Arch", "FileVersion", "Method", "Slot", "ABI", "Signature"]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    header = "  ".join(c.ljust(widths[c]) for c in cols)
    sep = "  ".join("-" * widths[c] for c in cols)
    print(header)
    print(sep)
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))


def main():
    parser = argparse.ArgumentParser(
        description="Cross-platform .NET CEEJitInfo vtable slot & signature extractor."
    )
    parser.add_argument("--root", help="Scan a local folder recursively for coreclr.dll / clr.dll / mscorwks.dll.")
    parser.add_argument("--nuget", action="store_true", help="Download CoreCLR runtimes directly from NuGet.")
    parser.add_argument("--latest", action="store_true", help="With --nuget: audit the latest runtime of every channel from Microsoft's releases-index.json.")
    parser.add_argument("--versions", help="With --nuget: comma-separated version list (e.g. 10.0.15,11.0.0).")
    parser.add_argument("--arch", choices=["x64", "x86", "both"], default="x64", help="Architecture(s) for --nuget mode (default: x64).")
    parser.add_argument("--cache-dir", default=DEFAULT_CACHE_DIR, help=f"Cache directory for NuGet DLLs and PDBs (default: {DEFAULT_CACHE_DIR}).")
    parser.add_argument("--symbol-cache", help="Override PDB symbol cache directory (default: <cache-dir>/symbols).")
    parser.add_argument("--offline", action="store_true", help="Do not download PDBs from Microsoft Symbol Server.")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker threads (default: 4).")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of a formatted table.")
    args = parser.parse_args()

    if not args.root and not args.nuget:
        parser.error("Specify --root <dir> and/or --nuget (--latest or --versions ...).")
    if args.nuget and not (args.latest or args.versions):
        parser.error("--nuget requires --latest and/or --versions <v1,v2,...>.")

    pdbutil_bin = find_tool(["llvm-pdbutil", "llvm-pdbutil-20", "llvm-pdbutil-19", "llvm-pdbutil-18"])
    if not pdbutil_bin:
        sys.exit("Error: 'llvm-pdbutil' not found in PATH. Install LLVM (e.g. apt install llvm / brew install llvm).")
    undname_bin = find_tool(["llvm-undname", "llvm-undname-20", "llvm-undname-19", "llvm-undname-18"])

    symbol_cache = args.symbol_cache or os.path.join(args.cache_dir, "symbols")
    os.makedirs(symbol_cache, exist_ok=True)

    jobs = []  # list of (dll_path, version_override)

    if args.root:
        for dirpath, dirnames, filenames in os.walk(args.root):
            dirnames.sort()
            for fn in sorted(filenames):
                if fn.lower() in TARGET_DLLS:
                    jobs.append((os.path.join(dirpath, fn), None))

    if args.nuget:
        versions = []
        if args.latest:
            versions.extend(fetch_latest_channel_versions())
        if args.versions:
            for v in args.versions.split(","):
                v = v.strip()
                if v and v not in versions:
                    versions.append(v)
        arches = ["x64", "x86"] if args.arch == "both" else [args.arch]

        def fetch_job(ver_arch):
            ver, arch = ver_arch
            return fetch_coreclr_from_nuget(ver, arch, args.cache_dir), ver

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
            futs = [ex.submit(fetch_job, (v, a)) for v in versions for a in arches]
            for f in futs:
                jobs.append(f.result())

    if not jobs:
        sys.exit("No target binaries found.")

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        results = list(
            ex.map(
                lambda j: analyze_dll(
                    j[0], pdbutil_bin, undname_bin, symbol_cache, offline=args.offline, version_override=j[1]
                ),
                jobs,
            )
        )

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_table(results)


if __name__ == "__main__":
    main()
