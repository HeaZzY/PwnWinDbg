"""findref - find every pointer in the process that references the page/region
an address lives in.

Given an address, ``findref`` first resolves the memory region it belongs to
(the contiguous VirtualQueryEx run - its "page"), then sweeps all committed,
readable memory for pointer-sized values that fall anywhere inside that region.
Each hit is reported as the slot that holds the pointer (with its module /
symbol / protection) together with the value it points to and the offset it
lands at inside the target region.

This answers "what points into here?" - useful to find who holds a heap
object, a buffer, a structure or a mapped view, when the exact pointer value
is not known ahead of time (unlike ``search -p``, which matches one value).

Usage:
    findref <addr|symbol|expr>        references into addr's whole region
    findref <addr> -u                 also catch unaligned pointers (slower)
    findref <addr> -m <N>             cap the number of results (default 512)
    findref <addr> --exact            only pointers equal to addr, not its region

Address resolution goes through the standard expression evaluator, so
``findref rax``, ``findref ntdll!Peb`` and ``findref 0x1400+0x20`` all work.
"""

import argparse
import shlex
import struct

from rich.text import Text

from ..core.memory import (
    enumerate_memory_regions,
    read_memory_safe,
    virtual_query,
)
from ..display.formatters import banner, console, error, info, success
from ..utils.addr_expr import eval_expr
from ..utils.constants import MEM_COMMIT, prot_to_str, mem_type_to_str


# Read large regions in 4 MB chunks to avoid huge single allocations.
READ_CHUNK_SIZE = 4 * 1024 * 1024

PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100


def _mbi_base(mbi):
    """BaseAddress of an MBI as a plain int."""
    ba = mbi.BaseAddress
    if not ba:
        return 0
    return ba if isinstance(ba, int) else (ba or 0)


def _is_readable(protect: int) -> bool:
    """True when the protection flags make the region readable and non-guarded."""
    base = protect & 0xFF
    if base in (0x00, PAGE_NOACCESS):
        return False
    if protect & PAGE_GUARD:
        return False
    return True


def _iter_pointers(data: bytes, base: int, ptr_size: int, aligned: bool):
    """Yield (slot_address, value) for every pointer-sized slot in *data*.

    When *aligned* is True the data is read ptr_size at a time (the common
    case, and far faster); otherwise every byte offset is considered.
    """
    n = len(data)
    if n < ptr_size:
        return
    fmt1 = "<Q" if ptr_size == 8 else "<I"
    if aligned:
        count = n // ptr_size
        # One C-level unpack of the whole chunk, then a flat Python loop.
        values = struct.unpack_from("<%d%s" % (count, "Q" if ptr_size == 8 else "I"), data, 0)
        off = base
        for v in values:
            yield off, v
            off += ptr_size
    else:
        for off in range(0, n - ptr_size + 1):
            yield base + off, struct.unpack_from(fmt1, data, off)[0]


def region_of(debugger, addr: int):
    """Return (lo, hi, mbi) for the committed region containing *addr*, or None.

    The region is the contiguous VirtualQueryEx run - what the tools call the
    address's "page".
    """
    mbi = virtual_query(debugger.process_handle, addr)
    if mbi is None:
        return None
    base = _mbi_base(mbi)
    size = mbi.RegionSize
    if size == 0:
        return None
    return base, base + size, mbi


def iter_region_refs(debugger, lo: int, hi: int, *, aligned: bool = True,
                     max_hits=None):
    """Yield (slot, value, protect) for every pointer in committed, readable
    memory whose value lands in ``[lo, hi)``.

    Shared by ``findref`` and ``findrefto``. Dedupes the chunk overlap by slot
    and stops after *max_hits* results when given.
    """
    ph = debugger.process_handle
    ptr_size = debugger.ptr_size
    seen = set()
    count = 0
    for _b, mbi in enumerate_memory_regions(ph):
        if mbi.State != MEM_COMMIT or not _is_readable(mbi.Protect):
            continue
        region_base = _mbi_base(mbi)
        region_size = mbi.RegionSize
        protect = mbi.Protect
        offset = 0
        while offset < region_size:
            chunk_size = min(READ_CHUNK_SIZE, region_size - offset)
            data = read_memory_safe(ph, region_base + offset, chunk_size)
            if data:
                for slot, value in _iter_pointers(data, region_base + offset,
                                                  ptr_size, aligned=aligned):
                    if lo <= value < hi and slot not in seen:
                        seen.add(slot)
                        yield slot, value, protect
                        count += 1
                        if max_hits is not None and count >= max_hits:
                            return
            if chunk_size < READ_CHUNK_SIZE:
                break
            offset += chunk_size if aligned else chunk_size - (ptr_size - 1)


def _describe_slot(debugger, addr: int, protect: int) -> str:
    """Short 'where is this pointer stored' description for a slot address."""
    prot_str = prot_to_str(protect)
    sym = debugger.symbols.resolve_address(addr) if debugger.symbols else None
    if sym:
        return f"{sym} {prot_str}"
    mod = debugger.symbols.get_module_at(addr) if debugger.symbols else None
    if mod:
        try:
            off = addr - mod.base_address
        except Exception:
            off = 0
        return f"{mod.name}+{off:#x} {prot_str}"
    return prot_str


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="findref", add_help=False,
                                description="Find references to an address's region")
    p.add_argument("address", nargs="?", default=None,
                   help="address / symbol / expression to find references to")
    p.add_argument("-u", "--unaligned", action="store_true",
                   help="also match pointers at unaligned offsets (slower)")
    p.add_argument("-m", "--max", dest="max_results", type=int, default=512,
                   help="maximum number of results to display (default: 512)")
    p.add_argument("--exact", action="store_true",
                   help="match only the exact address, not its whole region")
    return p


def cmd_findref(debugger, args):
    """Find every pointer in the process that references an address's region.

    Usage:
        findref <addr|symbol|expr> [-u] [-m N] [--exact]
    """
    if not debugger.process_handle:
        error("No process attached")
        return None

    try:
        arg_list = shlex.split(args) if isinstance(args, str) else list(args)
    except ValueError:
        arg_list = args.split() if isinstance(args, str) else list(args)

    parser = _build_parser()
    try:
        parsed = parser.parse_args(arg_list)
    except SystemExit:
        return None

    if not parsed.address:
        error("Usage: findref <addr|symbol|expr> [-u] [-m N] [--exact]")
        return None

    addr = eval_expr(debugger, parsed.address)
    if addr is None:
        error(f"Cannot resolve: {parsed.address}")
        return None

    ptr_size = debugger.ptr_size
    ptr_width = ptr_size * 2

    # ------------------------------------------------------------------
    # Resolve the target region (the "page" the address lives in).
    # ------------------------------------------------------------------
    if parsed.exact:
        lo, hi = addr, addr + 1
        region_desc = f"exact address {addr:#x}"
    else:
        mbi = virtual_query(debugger.process_handle, addr)
        if mbi is None:
            error(f"VirtualQueryEx failed for {addr:#x} - not a valid address")
            return None
        base = _mbi_base(mbi)
        size = mbi.RegionSize
        if size == 0:
            error(f"{addr:#x} has an empty region")
            return None
        lo, hi = base, base + size
        mod = debugger.symbols.get_module_at(addr) if debugger.symbols else None
        where = f"{mod.name} " if mod else ""
        region_desc = (f"{where}region {base:#x}-{hi:#x} "
                       f"({size:#x} bytes, {mem_type_to_str(mbi.Type)}, "
                       f"{prot_to_str(mbi.Protect)})")

    banner(f"findref {addr:#x}")
    info(f"Target: {region_desc}")
    if not parsed.exact:
        info(f"Searching all committed memory for pointers into "
             f"[bold]{lo:#x}-{hi:#x}[/bold]"
             f"{'  (aligned + unaligned)' if parsed.unaligned else ''}")

    # ------------------------------------------------------------------
    # Sweep every committed, readable region for pointers into [lo, hi).
    # ------------------------------------------------------------------
    max_results = parsed.max_results
    results = []  # (slot_addr, value, protect)
    aligned = not parsed.unaligned
    truncated = False

    for slot, value, protect in iter_region_refs(debugger, lo, hi,
                                                 aligned=aligned,
                                                 max_hits=max_results):
        results.append((slot, value, protect))
        if len(results) >= max_results:
            truncated = True
            break

    # ------------------------------------------------------------------
    # Report.
    # ------------------------------------------------------------------
    if not results:
        info("No references found")
        return None

    count_str = f"{len(results)}" if not truncated else f"{len(results)}+"
    success(f"Found {count_str} reference{'s' if len(results) != 1 else ''} "
            f"into the target region")
    console.print()

    for slot, value, protect in results:
        delta = value - lo
        line = Text()
        line.append(f"  0x{slot:0{ptr_width}x}", style="bold green")
        line.append(f"  ({_describe_slot(debugger, slot, protect)})", style="cyan")
        line.append(f"  -> 0x{value:0{ptr_width}x}", style="bright_yellow")
        if not parsed.exact and delta:
            line.append(f"  (region+{delta:#x})", style="bright_black")
        console.print(line)

    if truncated:
        info(f"Results limited to {max_results} - use -m to raise the cap")
    return None
