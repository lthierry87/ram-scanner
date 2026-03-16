#!/usr/bin/env python3
"""
memscan.py — CheatEngine-style RAM scanner for Windows processes.

Scan a process's memory for a value, then narrow down candidates with
successive rescans — exactly as CheatEngine's "first scan / next scan" flow.

Usage:
    python memscan.py <process_name_or_pid> --type <type> --value <value>

Types:
    byte    1-byte unsigned  (0..255)
    2byte   2-byte unsigned  (0..65535)
    4byte   4-byte unsigned  (0..4294967295)
    int     4-byte signed    (-2147483648..2147483647)
    float   4-byte IEEE-754 float

Example:
    python memscan.py game.exe --type 4byte --value 100
    > 95          # rescan: keep only addresses that now hold 95
    > list        # show current candidates with live values
    > write 0x1A2B3C4D 999   # patch a candidate address
    > help        # full command reference
"""

import ctypes
import ctypes.wintypes
import struct
import sys
import argparse
import subprocess
from typing import List, Optional


# ── Windows API constants ────────────────────────────────────────────────────

PROCESS_VM_READ           = 0x0010
PROCESS_VM_WRITE          = 0x0020
PROCESS_VM_OPERATION      = 0x0008
PROCESS_QUERY_INFORMATION = 0x0400

MEM_COMMIT    = 0x1000
PAGE_GUARD    = 0x100
PAGE_NOACCESS = 0x001

# Page-protection flags that allow reading
READABLE_PROTECTIONS = {
    0x02,  # PAGE_READONLY
    0x04,  # PAGE_READWRITE
    0x08,  # PAGE_WRITECOPY
    0x20,  # PAGE_EXECUTE_READ
    0x40,  # PAGE_EXECUTE_READWRITE
    0x80,  # PAGE_EXECUTE_WRITECOPY
}


# ── Value-type registry ───────────────────────────────────────────────────────
#   name  →  (struct_format, byte_size)

VALUE_TYPES = {
    "byte":  ("B",  1),
    "2byte": ("<H", 2),
    "4byte": ("<I", 4),
    "int":   ("<i", 4),
    "float": ("<f", 4),
}


# ── Windows structures ────────────────────────────────────────────────────────

class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress",       ctypes.c_size_t),
        ("AllocationBase",    ctypes.c_size_t),
        ("AllocationProtect", ctypes.wintypes.DWORD),
        ("RegionSize",        ctypes.c_size_t),
        ("State",             ctypes.wintypes.DWORD),
        ("Protect",           ctypes.wintypes.DWORD),
        ("Type",              ctypes.wintypes.DWORD),
    ]


kernel32 = ctypes.windll.kernel32


# ── Process utilities ─────────────────────────────────────────────────────────

def resolve_pid(target: str) -> Optional[int]:
    """Return the PID for a process name or numeric PID string."""
    if target.isdigit():
        return int(target)
    result = subprocess.run(
        ["tasklist", "/FI", f"IMAGENAME eq {target}", "/FO", "CSV", "/NH"],
        capture_output=True, text=True,
    )
    for line in result.stdout.strip().splitlines():
        parts = [p.strip('"') for p in line.split('","')]
        if len(parts) >= 2:
            try:
                return int(parts[1])
            except ValueError:
                pass
    return None


def open_process(pid: int) -> Optional[int]:
    """Open the process with read+write access; fall back to read-only."""
    full_access = (
        PROCESS_VM_READ | PROCESS_VM_WRITE |
        PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION
    )
    handle = kernel32.OpenProcess(full_access, False, pid)
    if handle:
        return handle
    # Read-only fallback (write commands won't work)
    handle = kernel32.OpenProcess(
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid
    )
    return handle or None


# ── Memory region iterator ────────────────────────────────────────────────────

def iter_readable_regions(handle: int):
    """Yield (base_address, data_bytes) for every readable committed region."""
    mbi   = MEMORY_BASIC_INFORMATION()
    mbi_sz = ctypes.sizeof(mbi)
    addr  = 0

    while True:
        if not kernel32.VirtualQueryEx(
                handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_sz):
            break

        if (mbi.State == MEM_COMMIT
                and mbi.Protect in READABLE_PROTECTIONS
                and not (mbi.Protect & PAGE_GUARD)):
            buf  = ctypes.create_string_buffer(mbi.RegionSize)
            read = ctypes.c_size_t(0)
            if kernel32.ReadProcessMemory(
                    handle, ctypes.c_void_p(mbi.BaseAddress),
                    buf, mbi.RegionSize, ctypes.byref(read)):
                yield mbi.BaseAddress, buf.raw[: read.value]

        next_addr = mbi.BaseAddress + mbi.RegionSize
        if next_addr <= addr:
            break
        addr = next_addr
        if addr >= (1 << 48):   # past user-space ceiling
            break


# ── Value encoding / decoding ─────────────────────────────────────────────────

def encode_value(value_str: str, type_name: str) -> bytes:
    """Parse a value string and pack it into the correct byte representation."""
    fmt, _ = VALUE_TYPES[type_name]
    if type_name == "float":
        v = float(value_str)
    else:
        v = int(value_str, 0)   # accepts decimal and 0x… hex
    return struct.pack(fmt, v)


def decode_value(data: bytes, type_name: str) -> str:
    """Unpack bytes into a human-readable string."""
    fmt, size = VALUE_TYPES[type_name]
    (v,) = struct.unpack(fmt, data[:size])
    return f"{v:.6g}" if type_name == "float" else str(v)


# ── Core scanning routines ────────────────────────────────────────────────────

def first_scan(
        handle: int,
        value_bytes: bytes,
        type_name: str,
        aligned: bool = True,
) -> List[int]:
    """
    Walk every readable region and collect addresses that contain value_bytes.

    When aligned=True (default) only addresses that are a natural multiple of
    the value size are checked — this matches how compilers lay out variables
    and is much faster than a byte-by-byte search.
    """
    size  = len(value_bytes)
    step  = size if aligned else 1
    found: List[int] = []

    for base, data in iter_readable_regions(handle):
        # Compute the first aligned offset inside this region
        start = 0
        if aligned:
            rem   = base % size
            start = (size - rem) % size

        idx = start
        end = len(data) - size
        while idx <= end:
            if data[idx: idx + size] == value_bytes:
                found.append(base + idx)
            idx += step

    return found


def rescan(
        handle: int,
        addresses: List[int],
        value_bytes: bytes,
        type_name: str,
) -> List[int]:
    """
    Re-read every candidate address and keep only those whose current value
    matches value_bytes.  This is the "next scan" step that eliminates
    addresses which did not transition to the new value.
    """
    size = len(value_bytes)
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    kept: List[int] = []

    for addr in addresses:
        if (kernel32.ReadProcessMemory(
                handle, ctypes.c_void_p(addr),
                buf, size, ctypes.byref(read))
                and read.value == size
                and buf.raw == value_bytes):
            kept.append(addr)

    return kept


# ── Low-level helpers ─────────────────────────────────────────────────────────

def read_value_at(handle: int, addr: int, size: int) -> Optional[bytes]:
    buf  = ctypes.create_string_buffer(size)
    read = ctypes.c_size_t(0)
    if (kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(read))
            and read.value == size):
        return buf.raw
    return None


def write_value(handle: int, addr: int, value_bytes: bytes) -> bool:
    buf     = ctypes.create_string_buffer(value_bytes)
    written = ctypes.c_size_t(0)
    return bool(
        kernel32.WriteProcessMemory(
            handle, ctypes.c_void_p(addr),
            buf, len(value_bytes), ctypes.byref(written))
        and written.value == len(value_bytes)
    )


# ── Interactive REPL ──────────────────────────────────────────────────────────

HELP_TEXT = """
Commands
--------
  <value>              Next scan — keep only addresses holding <value> now
                       (This is the core filter: addresses surviving successive
                        scans had the 1st value, then the 2nd, then the 3rd…)

  list [N]             Show up to N candidates with live values (default 20)
  count                Show number of remaining candidate addresses
  write <addr> <val>   Patch <addr> (hex) with <val> in the target process
  reset                Discard results and run a brand-new full scan
  help                 Show this help
  quit / exit          Exit
"""


def interactive_loop(handle: int, addresses: List[int], type_name: str) -> None:
    size = VALUE_TYPES[type_name][1]
    _print_count(addresses)

    while True:
        try:
            raw = input("\n> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not raw:
            continue

        parts = raw.split()
        cmd   = parts[0].lower()

        # ── Named commands ─────────────────────────────────────────────────
        if cmd in ("quit", "exit", "q"):
            break

        elif cmd == "help":
            print(HELP_TEXT)

        elif cmd == "count":
            _print_count(addresses)

        elif cmd == "list":
            n = 20
            if len(parts) > 1:
                try:
                    n = int(parts[1])
                except ValueError:
                    print("  Usage: list [N]")
                    continue
            _list_addresses(handle, addresses, type_name, n)

        elif cmd == "write":
            if len(parts) != 3:
                print("  Usage: write <address_hex> <value>")
                continue
            try:
                addr   = int(parts[1], 16)
                vbytes = encode_value(parts[2], type_name)
            except (ValueError, struct.error) as exc:
                print(f"  Error: {exc}")
                continue
            if write_value(handle, addr, vbytes):
                print(f"  Written {parts[2]} → 0x{addr:016X}")
            else:
                err = kernel32.GetLastError()
                print(f"  Write failed (Windows error {err}).")
                print("  Tip: run as Administrator for write access.")

        elif cmd == "reset":
            print("  Enter new search value (fresh full scan):")
            try:
                raw2 = input("  value> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            try:
                vbytes = encode_value(raw2, type_name)
            except (ValueError, struct.error) as exc:
                print(f"  Error: {exc}")
                continue
            print("  Scanning…", end="", flush=True)
            addresses = first_scan(handle, vbytes, type_name)
            print(f"\r  Scanning… done.")
            _print_count(addresses)

        # ── Treat anything else as a "next scan" value ─────────────────────
        else:
            try:
                vbytes = encode_value(raw, type_name)
            except (ValueError, struct.error) as exc:
                print(f"  Not a valid {type_name} value: {exc}")
                continue
            addresses = rescan(handle, addresses, vbytes, type_name)
            _print_count(addresses)
            if not addresses:
                print("  No candidates left. Use 'reset' to start over.")


def _print_count(addresses: List[int]) -> None:
    n = len(addresses)
    if n == 0:
        print("  0 candidates.")
    elif n == 1:
        print("  1 candidate address.")
    else:
        print(f"  {n} candidate addresses.")


def _list_addresses(
        handle: int,
        addresses: List[int],
        type_name: str,
        n: int,
) -> None:
    size   = VALUE_TYPES[type_name][1]
    shown  = addresses[:n]
    width  = max(len(str(len(addresses))), 1)

    for i, addr in enumerate(shown, 1):
        data = read_value_at(handle, addr, size)
        val  = decode_value(data, type_name) if data else "???"
        print(f"  [{i:{width}}]  0x{addr:016X}  =  {val}")

    remaining = len(addresses) - n
    if remaining > 0:
        print(f"  … and {remaining} more (use 'list {n + remaining}' to see all)")


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="memscan",
        description="CheatEngine-style RAM scanner — find and track in-memory values.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Types:
  byte    1-byte unsigned integer  (0..255)
  2byte   2-byte unsigned integer  (0..65535)
  4byte   4-byte unsigned integer  (0..4294967295)
  int     4-byte signed integer    (-2147483648..2147483647)
  float   4-byte IEEE-754 float

Examples:
  python memscan.py game.exe  --type 4byte --value 100
  python memscan.py 3192      --type float --value 3.14
  python memscan.py app.exe   --type int   --value -50 --unaligned
""",
    )
    parser.add_argument(
        "process",
        help="Target process name (e.g. game.exe) or numeric PID",
    )
    parser.add_argument(
        "--type", dest="type_name", required=True,
        choices=list(VALUE_TYPES),
        metavar="TYPE",
        help="Value type: byte | 2byte | 4byte | int | float",
    )
    parser.add_argument(
        "--value", required=True,
        help="Initial value to search for (decimal or 0x… hex for integer types)",
    )
    parser.add_argument(
        "--unaligned", action="store_true",
        help="Scan every byte offset instead of only aligned addresses "
             "(slower; rarely needed)",
    )
    args = parser.parse_args()

    # ── Resolve PID ──────────────────────────────────────────────────────────
    pid = resolve_pid(args.process)
    if pid is None:
        print(f"Error: process '{args.process}' not found.", file=sys.stderr)
        print("  Is the process running? Names are case-insensitive on tasklist.",
              file=sys.stderr)
        sys.exit(1)
    print(f"Target PID : {pid}")

    # ── Open process ─────────────────────────────────────────────────────────
    handle = open_process(pid)
    if not handle:
        err = kernel32.GetLastError()
        print(f"Error: cannot open process {pid} (Windows error {err}).",
              file=sys.stderr)
        print("  Try running this tool as Administrator.", file=sys.stderr)
        sys.exit(1)
    print(f"Handle     : 0x{handle:X}")

    # ── Encode initial search value ───────────────────────────────────────────
    try:
        vbytes = encode_value(args.value, args.type_name)
    except (ValueError, struct.error) as exc:
        print(f"Error: '{args.value}' is not a valid {args.type_name}: {exc}",
              file=sys.stderr)
        kernel32.CloseHandle(handle)
        sys.exit(1)

    # ── First scan ────────────────────────────────────────────────────────────
    aligned = not args.unaligned
    print(f"Scanning for {args.type_name} = {args.value} "
          f"({'aligned' if aligned else 'unaligned'})…",
          end="", flush=True)

    addresses = first_scan(handle, vbytes, args.type_name, aligned=aligned)
    print(f"\r  Scanning… done.                  ")

    # ── Interactive session ───────────────────────────────────────────────────
    print(
        "\nEnter a new value to narrow results, or type 'help' for all commands."
    )
    try:
        interactive_loop(handle, addresses, args.type_name)
    finally:
        kernel32.CloseHandle(handle)
        print("Handle closed. Bye.")


if __name__ == "__main__":
    main()
