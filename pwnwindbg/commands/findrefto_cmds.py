"""findrefto - find a read path from a starting page to a target address.

Where ``findref`` answers "what points here?", ``findrefto`` answers
"starting from this memory page, how do I read my way to this address?".

It walks ``findref`` backwards: starting at the target it looks for pointers
that land in the target's region, then for pointers that land in *their*
regions, and so on, until a pointer that lives inside the starting page is
reached. The surviving chain is a replayable sequence of dereferences with a
small offset at each hop - exactly the kind of pointer chain you hardcode to
reach a heap object from a known global (e.g. a .data list head -> node ->
object -> buffer).

Each level is resolved with a single sweep of memory (a beam search over the
frontier), so the cost is roughly ``depth`` full scans rather than one scan
per node.

Usage:
    findrefto <addr> <from>              path from the page of <from> to <addr>
    findrefto <addr> <from> -d <N>       max hops (default 5)
    findrefto <addr> <from> -w <N>       candidates kept per node (default 6)
    findrefto <addr> <from> -D <N>       max |offset| allowed at a hop (default 0x1000)
    findrefto <addr> <from> --exact      pure pointer chain (offset 0 at every hop)
    findrefto <addr> <from> -u           also consider unaligned pointers (slower)

Both addresses go through the standard expression evaluator.
"""

import argparse
import bisect
import shlex
import struct

from rich.text import Text

from ..core.memory import enumerate_memory_regions, read_memory_safe
from ..display.formatters import banner, console, error, info, success, warn
from ..utils.addr_expr import eval_expr
from ..utils.constants import MEM_COMMIT
from .findref_cmds import (
    READ_CHUNK_SIZE,
    _describe_slot,
    _is_readable,
    _iter_pointers,
    _mbi_base,
    region_of,
)


def _read_ptr(debugger, addr):
    """Read a pointer-sized value at *addr*, or None."""
    data = read_memory_safe(debugger.process_handle, addr, debugger.ptr_size)
    if not data or len(data) < debugger.ptr_size:
        return None
    return struct.unpack("<Q" if debugger.ptr_size == 8 else "<I", data)[0]


def _sweep_all_pointers(debugger, aligned):
    """Yield (slot, value, protect) for every pointer slot in committed,
    readable memory. One full pass over the address space."""
    ph = debugger.process_handle
    ptr_size = debugger.ptr_size
    for _b, mbi in enumerate_memory_regions(ph):
        if mbi.State != MEM_COMMIT or not _is_readable(mbi.Protect):
            continue
        base = _mbi_base(mbi)
        size = mbi.RegionSize
        protect = mbi.Protect
        offset = 0
        while offset < size:
            chunk_size = min(READ_CHUNK_SIZE, size - offset)
            data = read_memory_safe(ph, base + offset, chunk_size)
            if data:
                for slot, value in _iter_pointers(data, base + offset,
                                                  ptr_size, aligned=aligned):
                    yield slot, value, protect
            if chunk_size < READ_CHUNK_SIZE:
                break
            offset += chunk_size if aligned else chunk_size - (ptr_size - 1)


def _build_parser():
    p = argparse.ArgumentParser(prog="findrefto", add_help=False,
                                description="Find a read path from a page to an address")
    p.add_argument("target", nargs="?", default=None,
                   help="address the chain must reach")
    p.add_argument("source", nargs="?", default=None,
                   help="address inside the page the chain must start from")
    p.add_argument("-d", "--depth", type=int, default=5,
                   help="maximum number of hops (default: 5)")
    p.add_argument("-w", "--width", type=int, default=6,
                   help="candidate predecessors kept per node (default: 6)")
    p.add_argument("-b", "--beam", type=int, default=16,
                   help="frontier nodes carried to the next level (default: 16)")
    p.add_argument("-D", "--max-delta", dest="max_delta", default="0x1000",
                   help="max |offset| allowed at a hop (default: 0x1000)")
    p.add_argument("--exact", action="store_true",
                   help="pure pointer chain: offset 0 at every hop")
    p.add_argument("-u", "--unaligned", action="store_true",
                   help="also consider unaligned pointers (slower)")
    return p


def cmd_findrefto(debugger, args):
    """Find a read path from a starting page to a target address.

    Usage:
        findrefto <addr> <from> [-d N] [-w N] [-D delta] [--exact] [-u]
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

    if not parsed.target or not parsed.source:
        error("Usage: findrefto <addr> <from> [-d N] [-w N] [-D delta] [--exact] [-u]")
        return None

    target = eval_expr(debugger, parsed.target)
    if target is None:
        error(f"Cannot resolve target: {parsed.target}")
        return None
    source = eval_expr(debugger, parsed.source)
    if source is None:
        error(f"Cannot resolve source: {parsed.source}")
        return None

    try:
        max_delta = 0 if parsed.exact else int(str(parsed.max_delta), 0)
    except ValueError:
        error(f"Invalid --max-delta: {parsed.max_delta}")
        return None

    ptr_size = debugger.ptr_size
    ptr_width = ptr_size * 2
    aligned = not parsed.unaligned

    # Starting page = the region the source address lives in.
    src_region = region_of(debugger, source)
    if src_region is None:
        error(f"VirtualQueryEx failed for source {source:#x}")
        return None
    page_lo, page_hi, src_mbi = src_region

    banner(f"findrefto {target:#x}  from page {page_lo:#x}-{page_hi:#x}")
    smod = debugger.symbols.get_module_at(source) if debugger.symbols else None
    info(f"Start page : {page_lo:#x}-{page_hi:#x}"
         + (f"  ({smod.name})" if smod else ""))
    info(f"Target     : {target:#x}")
    info(f"Limits     : depth<={parsed.depth}, width={parsed.width}, "
         f"beam={parsed.beam}, max|offset|={max_delta:#x}"
         + ("  (exact)" if parsed.exact else ""))

    # Trivial case: target already inside the start page.
    if page_lo <= target < page_hi:
        success(f"Target {target:#x} is already inside the start page "
                f"(offset +{target - page_lo:#x})")
        return None

    # parent_edge[slot] = (succ_node, value_read_at_slot, delta_to_add, protect)
    #   forward:  at `slot` read `value`, add `delta` -> arrive at `succ_node`
    parent_edge = {}
    visited = set()          # slot/node addresses already assigned an edge
    frontier = [target]      # nodes we currently want a pointer to reach
    found_root = None

    for hop in range(parsed.depth):
        if not frontier:
            break

        # Regions of the current frontier, and value -> node(s) lookup.
        region_nodes = {}    # (lo, hi) -> [node, ...]
        for node in frontier:
            r = region_of(debugger, node)
            if r is None:
                continue
            region_nodes.setdefault((r[0], r[1]), []).append(node)
        if not region_nodes:
            break
        intervals = sorted(region_nodes)          # disjoint, sorted by lo
        los = [iv[0] for iv in intervals]

        # Collect predecessor candidates for every frontier node in ONE sweep.
        cands = {}  # node -> list of (abs_delta, slot, value, protect)
        for slot, value, protect in _sweep_all_pointers(debugger, aligned):
            idx = bisect.bisect_right(los, value) - 1
            if idx < 0:
                continue
            lo, hi = intervals[idx]
            if value >= hi:
                continue
            # Nearest frontier node inside this region.
            best_node = None
            best_delta = None
            for node in region_nodes[(lo, hi)]:
                delta = node - value
                if abs(delta) <= max_delta and (best_delta is None
                                                or abs(delta) < abs(best_delta)):
                    best_delta, best_node = delta, node
            if best_node is None or slot in visited:
                continue
            cands.setdefault(best_node, []).append(
                (abs(best_delta), slot, value, best_node - value, protect))

        # Promote the best candidates; stop as soon as one lands in the page.
        next_frontier = []
        for node, lst in cands.items():
            lst.sort(key=lambda t: t[0])             # smallest |offset| first
            for _ad, slot, value, delta, protect in lst[:parsed.width]:
                if slot in visited:
                    continue
                visited.add(slot)
                parent_edge[slot] = (node, value, delta, protect)
                if page_lo <= slot < page_hi:
                    found_root = slot
                    break
                next_frontier.append((_ad, slot))
            if found_root is not None:
                break
        if found_root is not None:
            break

        # Keep the most canonical nodes (smallest offsets) for the next level.
        next_frontier.sort(key=lambda t: t[0])
        frontier = [slot for _ad, slot in next_frontier[:parsed.beam]]

    if found_root is None:
        info("No read path found within the given limits "
             "(raise -d / -w / -D, or widen the start page)")
        return None

    # ------------------------------------------------------------------
    # Reconstruct the forward chain: root(in page) -> ... -> target.
    # ------------------------------------------------------------------
    chain = []  # (slot, value, delta, node, protect)
    cur = found_root
    guard = 0
    while cur != target and guard <= parsed.depth + 2:
        node, value, delta, protect = parent_edge[cur]
        chain.append((cur, value, delta, node, protect))
        cur = node
        guard += 1

    success(f"Read path found: {len(chain)} hop{'s' if len(chain) != 1 else ''} "
            f"from the start page to {target:#x}")
    console.print()

    # One line per hop, and a live replay to confirm it still holds.
    ok = True
    for i, (slot, value, delta, node, protect) in enumerate(chain):
        got = _read_ptr(debugger, slot)
        step_ok = got is not None and got == value and (got + delta) == node
        ok = ok and step_ok
        line = Text()
        line.append(f"  [{i}] ", style="bold")
        line.append(f"0x{slot:0{ptr_width}x}", style="bold green")
        line.append(f"  ({_describe_slot(debugger, slot, protect)})", style="cyan")
        line.append(f"   read -> 0x{(got if got is not None else value):0{ptr_width}x}",
                    style="bright_yellow")
        if delta:
            line.append(f"   {'+' if delta >= 0 else '-'}{abs(delta):#x}",
                        style="magenta")
        line.append(f"   => 0x{node:0{ptr_width}x}", style="white")
        if not step_ok:
            line.append("   [stale]", style="bold red")
        console.print(line)

    console.print()
    if ok:
        success(f"Verified live: dereferencing the chain reaches {target:#x}")
    else:
        warn("Chain did not fully verify against live memory "
             "(it may have changed since the sweep - re-run to refresh)")

    # Compact, copy-pasteable summary of the offsets applied after each read.
    offs = ", ".join((f"+{d:#x}" if d >= 0 else f"-{abs(d):#x}")
                     for _s, _v, d, _n, _p in chain)
    info(f"root {found_root:#x}  ->  offsets after each read: [{offs}]  ->  {target:#x}")
    return None
