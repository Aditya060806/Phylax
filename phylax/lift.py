"""Lift machine code from any supported chip into Ghidra P-code.

One linear sweep over the executable bytes produces:
  * a stream of normalised P-code tokens (chip identity removed), and
  * the system-call numbers the code requests, recovered by a small
    constant-propagation pass over the P-code.

Nothing is executed: P-code is only read and pattern-matched.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

import numpy as np
import pypcode

from .archs import ArchSpec

OP = pypcode.OpCode
# Anything SLEIGH can raise on bytes it cannot decode (data in code, a
# delay slot past the end of a section, unimplemented instructions).
DECODE_ERRORS = (pypcode.BadDataError, pypcode.DecoderError, pypcode.LowlevelError, pypcode.UnimplError, IndexError)
CONTROL_FLOW = {OP.BRANCH, OP.CBRANCH, OP.BRANCHIND, OP.CALL, OP.CALLIND, OP.RETURN}
MEMORY_OPS = {OP.LOAD, OP.STORE}


@dataclass
class LiftResult:
    tokens: list[str] = field(default_factory=list)      # normalised P-code tokens
    syscalls: list[str] = field(default_factory=list)    # unified syscall names, one per site
    unknown_syscall_sites: int = 0                       # sites where the number wasn't constant
    n_insn: int = 0
    n_ops: int = 0
    bad_bytes: int = 0
    dropped_bytes: int = 0                               # bytes in windows judged to be data, not code
    mode_bytes: dict[int, int] = field(default_factory=dict)  # bytes lifted per instruction mode (0 = main)
    code_ranges: list[tuple[int, int]] = field(default_factory=list)  # [start, end) vaddrs lifted as code
    opcode_counts: dict[str, int] = field(default_factory=dict)
    mode_ranges: list[tuple[int, int, int]] = field(default_factory=list)  # [start, end) vaddrs and their mode
    # bookkeeping for syscalls made through a shared helper ("stub")
    _calls: list[tuple[int, int]] = field(default_factory=list, repr=False)
    _unknown_sites: list[int] = field(default_factory=list, repr=False)
    # addresses whose instruction mode is known independently of the classifier:
    # targets of mode-switching calls, and function symbols that record their mode
    _switches: list[tuple[int, int]] = field(default_factory=list, repr=False)
    _symbol_modes: list[tuple[int, int]] = field(default_factory=list, repr=False)

    def mode_check(self) -> dict[str, int]:
        """Cross-check the window classifier against two independent truths.

        * calls: a MIPS32 `jalx` always lands in MIPS16 code and a MIPS16 `jalx`
          in MIPS32 code (ARM `blx` likewise between ARM and Thumb).
        * symbols: MIPS function symbols flag MIPS16 functions (STO_MIPS16 or an
          odd address); ARM symbols flag Thumb functions with an odd address.

        For each, `agree` / `disagree` count distinct addresses inside lifted code whose
        window got the right / wrong mode; `unlifted` counts addresses in
        windows dropped as data or outside the lifted sections.
        """
        import bisect
        ranges = sorted(self.mode_ranges)
        starts = [r[0] for r in ranges]
        out = {f"{k}_{v}": 0 for k in ("call", "sym") for v in ("agree", "disagree", "unlifted")}
        # distinct targets: one helper called 3,000 times is one misread function
        for kind, pairs in (("call", sorted(set(self._switches))), ("sym", self._symbol_modes)):
            for addr, want in pairs:
                i = bisect.bisect_right(starts, addr) - 1
                if i < 0 or addr >= ranges[i][1]:
                    out[f"{kind}_unlifted"] += 1
                elif ranges[i][2] == want:
                    out[f"{kind}_agree"] += 1
                else:
                    out[f"{kind}_disagree"] += 1
        return out

    def resolve_stubs(self, table: dict[int, str], window: int = 96) -> None:
        """Some C libraries put the syscall instruction in one helper and pass
        the number in the syscall register. A call to an address just before
        an unresolved syscall site, made with a constant in that register,
        is counted as that syscall."""
        if not self._unknown_sites or not self._calls:
            return
        sites = sorted(self._unknown_sites)
        import bisect
        for target, num in self._calls:
            i = bisect.bisect_left(sites, target)
            if i < len(sites) and sites[i] - target <= window and num in table:
                self.syscalls.append(table[num])
        self._calls.clear()


def new_context(language: str, var: str | None = None, value: int = 0) -> pypcode.Context:
    """A fresh pypcode context for one (language, instruction mode).

    Fresh matters: SLEIGH stores mode switches it decodes (MIPS jalx, ARM blx)
    as context for the *target address*, inside the Context object. Shared
    across files, that memory leaks into every later file mapped at the same
    addresses and changes how it decodes. So every file gets its own.
    """
    ctx = pypcode.Context(language)
    if var is not None:
        ctx.setVariableDefault(var, value)
    return ctx


@lru_cache(maxsize=None)
def context(language: str, var: str | None = None, value: int = 0) -> pypcode.Context:
    """Shared context: for display-only disassembly (Rosetta), never for lifting."""
    return new_context(language, var, value)


@lru_cache(maxsize=None)
def syscall_table(abi: str) -> dict[int, str]:
    data = json.loads(resources.files("phylax.data").joinpath("syscalls.json").read_text())
    return {int(k): v for k, v in data[abi].items()}


# ---------------------------------------------------------------- normalisation
def _vclass(v: pypcode.Varnode) -> str:
    """Collapse a varnode to a chip-neutral class.

    Register names, temporaries and addresses differ between chips, so they
    all become a few coarse classes. This is what makes the tokens comparable.
    """
    sp = v.space.name
    if sp == "const":
        if v.offset == 0:
            return "0"
        return "c" if v.offset <= 0xFF else "K"
    if sp in ("register", "unique"):
        return "v"
    return "m"


def normalise(op: pypcode.PcodeOp) -> str | None:
    """Turn one P-code op into a token, or None for pure plumbing."""
    if op.opcode == OP.IMARK:
        return None
    # COPY into a temporary is how SLEIGH shuffles values between steps of one
    # instruction. It varies with the chip's encoding, not the program's logic.
    if op.opcode == OP.COPY and op.output is not None and op.output.space.name == "unique":
        return None
    ins = op.inputs[1:] if op.opcode in MEMORY_OPS else op.inputs
    if op.opcode == OP.CALLOTHER:
        return "CALLOTHER"
    return f"{op.opcode.name}({','.join(_vclass(i) for i in ins)})"


# ---------------------------------------------------------- constant propagation
_MASK = lambda size: (1 << (8 * size)) - 1  # noqa: E731


def _eval(op: pypcode.PcodeOp, state: dict) -> int | None:
    def val(v):
        if v.space.name == "const":
            return v.offset
        return state.get((v.space.name, v.offset, v.size))

    vals = [val(i) for i in op.inputs]
    if any(x is None for x in vals):
        return None
    o, n = op.opcode, op.output.size
    m = _MASK(n)
    a = vals[0]
    b = vals[1] if len(vals) > 1 else None
    if o in (OP.COPY, OP.INT_ZEXT):
        return a & m
    if o == OP.INT_SEXT:
        isz = op.inputs[0].size * 8
        return (a - (1 << isz) if a >> (isz - 1) & 1 else a) & m
    if o == OP.INT_ADD:
        return (a + b) & m
    if o == OP.INT_SUB:
        return (a - b) & m
    if o == OP.INT_OR:
        return (a | b) & m
    if o == OP.INT_AND:
        return (a & b) & m
    if o == OP.INT_XOR:
        return (a ^ b) & m
    if o == OP.INT_LEFT:
        return (a << b) & m if b < 64 else 0
    if o == OP.INT_RIGHT:
        return (a >> b) & m
    if o == OP.INT_MULT:
        return (a * b) & m
    if o == OP.SUBPIECE:
        return (a >> (8 * b)) & m
    if o == OP.PIECE:
        return ((a << (8 * op.inputs[1].size)) | b) & m
    return None


def _write(state: dict, out: pypcode.Varnode, value: int | None) -> None:
    sp = out.space.name
    if sp == "register":  # drop overlapping aliases (EAX inside RAX, etc.)
        lo, hi = out.offset, out.offset + out.size
        for k in [k for k in state if k[0] == "register" and k[1] < hi and k[1] + k[2] > lo]:
            del state[k]
    key = (sp, out.offset, out.size)
    if value is None:
        state.pop(key, None)
    else:
        state[key] = value


# ------------------------------------------------- mode-switch neutralisation
def neutralise_mode_switches(data: bytes, chip: str, mode: int) -> bytes:
    """Rewrite mode-switching calls into plain calls to the same target.

    When SLEIGH translates MIPS `jalx` or ARM `blx <imm>`, it records "the
    other instruction set starts here" for the whole address range from the
    target onward, and every later decode there changes. A linear sweep must
    not inherit that. For the features a call is a call, so `jalx` becomes
    `jal` and `blx` becomes `bl` in our in-memory copy (never on disk).
    """
    if chip not in ("mips", "mipsel", "arm", "armeb") or len(data) < 4:
        return data
    big = chip in ("mips", "armeb")
    if mode == 0:  # 32-bit words
        n = len(data) // 4 * 4
        w = np.frombuffer(data[:n], dtype=">u4" if big else "<u4").copy()
        if chip.startswith("mips"):
            m = (w >> 26) == 0b011101                       # jalx
            w[m] = (w[m] & 0x03FFFFFF) | (0b000011 << 26)   # -> jal
        else:
            m = (w >> 25) == 0b1111101                      # blx <imm>
            w[m] = 0xEB000000 | (w[m] & 0x00FFFFFF)         # -> bl (always)
        return w.astype(">u4" if big else "<u4").tobytes() + data[n:]
    # 16-bit mode: halfwords
    n = len(data) // 2 * 2
    h = np.frombuffer(data[:n], dtype=">u2" if big else "<u2").copy()
    if chip.startswith("mips"):
        m = ((h >> 11) == 0b00011) & ((h >> 10) & 1 == 1)  # MIPS16 jalx (x bit set)
        h[m] = h[m] & ~np.uint16(1 << 10)                  # -> jal
    else:
        first = (h[:-1] >> 11) == 0b11110
        second = (h[1:] >> 11) == 0b11101                   # Thumb blx, 2nd halfword
        idx = np.nonzero(first & second)[0] + 1
        h[idx] = h[idx] | np.uint16(0x1000)                # -> bl
    return h.astype(">u2" if big else "<u2").tobytes() + data[n:]


def mode_switch_targets(data: bytes, chip: str, mode: int, base: int) -> list[tuple[int, int, int]]:
    """Targets of the mode-switching calls in a code run, before neutralisation.

    Returns (call site, target vaddr, mode the target must be in). 32-bit modes are
    scanned word by word; 16-bit modes are walked instruction by instruction
    so the second half of a 32-bit instruction is never read as a call.
    """
    if chip not in ("mips", "mipsel", "arm", "armeb") or len(data) < 4:
        return []
    big = chip in ("mips", "armeb")
    mips = chip.startswith("mips")
    out: list[tuple[int, int, int]] = []
    if mode == 0:
        n = len(data) // 4 * 4
        w = np.frombuffer(data[:n], dtype=">u4" if big else "<u4").astype(np.int64)
        site = base + 4 * np.arange(len(w), dtype=np.int64)
        if mips:
            m = (w >> 26) == 0b011101                                     # jalx -> MIPS16
            tgt = ((site[m] + 4) & 0xF0000000) | ((w[m] & 0x03FFFFFF) << 2)
        else:
            m = (w >> 25) == 0b1111101                                    # blx <imm> -> Thumb
            imm = w[m] & 0x00FFFFFF
            imm = np.where(imm & 0x800000, imm - (1 << 24), imm)
            tgt = site[m] + 8 + imm * 4 + ((w[m] >> 24) & 1) * 2
        return [(int(s), int(t), 1) for s, t in zip(site[m], tgt)]
    n = len(data) // 2 * 2
    h = np.frombuffer(data[:n], dtype=">u2" if big else "<u2").tolist()
    i = 0
    while i < len(h):
        op = h[i] >> 11
        site = base + 2 * i
        if mips:
            if op == 0b11110:                                             # EXTEND prefix
                i += 2
                continue
            if op == 0b00011 and i + 1 < len(h):                          # jal / jalx
                if h[i] >> 10 & 1:                                        # jalx -> MIPS32
                    imm = (h[i] & 0x1F) << 21 | (h[i] >> 5 & 0x1F) << 16 | h[i + 1]
                    out.append((site, ((site + 4) & 0xF0000000) | imm << 2, 0))
                i += 2
                continue
        elif op in (0b11101, 0b11110, 0b11111) and i + 1 < len(h):        # 32-bit Thumb
            if op == 0b11110 and h[i + 1] >> 11 == 0b11101:               # blx -> ARM
                off = (h[i] & 0x7FF) << 12 | (h[i + 1] & 0x7FF) << 1
                off = off - (1 << 23) if off & (1 << 22) else off
                out.append((site, (site + 4 + off) & ~3, 0))
            i += 2
            continue
        i += 1
    return out


class _Lifter:
    def __init__(self, spec: ArchSpec):
        self.spec = spec
        # Fresh contexts per lifter (= per file), and separate ones for window
        # classification and for lifting: classification decodes every offset,
        # data included, and any stray mode switch it decodes would otherwise
        # flip whole address ranges for the sweep. See new_context().
        self.modes = spec.modes or ((None, None, 0, spec.step),)
        self.mode_ctx = [(self._fresh(i), m[3]) for i, m in enumerate(self.modes)]   # classification
        self.sweep_ctx = [self._fresh(i) for i in range(len(self.modes))]           # lifting
        self.ctx = self.sweep_ctx[0]
        regs = self.ctx.registers
        self.sys_reg = regs[spec.syscall_reg] if spec.syscall_reg in regs else None
        self.zero = {("register", regs[z].offset, regs[z].size): 0 for z in spec.zero_regs if z in regs}
        self.table = syscall_table(spec.syscall_abi) if spec.syscall_abi else {}

    def _fresh(self, i: int) -> pypcode.Context:
        lang, var, val, _ = self.modes[i]
        return new_context(lang or self.spec.language, var, val)

    def _is_syscall(self, ctx, data: bytes, off: int, addr: int) -> bool:
        try:
            dx = ctx.disassemble(data[off:off + 16], addr, max_instructions=1)
        except DECODE_ERRORS:
            return False
        if not dx.instructions:
            return False
        ins = dx.instructions[0]
        mnem = ins.mnem.lower().split(".")[0]
        body = ins.body.lower()
        if any(mnem == m and sub in body for m, sub in self.spec.indirect_syscalls):
            return True
        if mnem not in self.spec.syscall_mnemonics:
            return False
        if mnem == "int":
            return "0x80" in body
        return True

    def _sysnum(self, state: dict) -> int | None:
        if self.sys_reg is None:
            return None
        best = None
        for (sp, off, size), v in state.items():
            if sp == "register" and off == self.sys_reg.offset and (best is None or size >= best[0]):
                best = (size, v)
        return None if best is None else best[1]

    WINDOW = 512          # bytes per window
    MAX_BAD = 0.25        # a window where over 25% fails to decode is data, not code

    def lift(self, data: bytes, base: int, max_insn: int, res: LiftResult) -> None:
        """Lift a code region. Chips that mix instruction modes are first split
        into runs of windows, each lifted in the mode that decodes it."""
        W = self.WINDOW
        views = [neutralise_mode_switches(data, self.spec.name, i) for i in range(len(self.modes))]
        modes = [self._window_mode([v[i:i + W] for v in views], base + i) for i in range(0, len(data), W)]
        i = 0
        while i < len(modes):
            j = i
            while j < len(modes) and modes[j] == modes[i]:
                j += 1
            chunk = data[i * W: j * W]
            if modes[i] is None:  # data, not code
                res.dropped_bytes += len(chunk)
            else:
                switches = mode_switch_targets(chunk, self.spec.name, modes[i], base + i * W)
                chunk = views[modes[i]][i * W: j * W]
                res.mode_bytes[modes[i]] = res.mode_bytes.get(modes[i], 0) + len(chunk)
                res.code_ranges.append((base + i * W, base + i * W + len(chunk)))
                self._sweep(modes[i], chunk, base + i * W, max_insn, res, switches)
            i = j

    def _fail_rate(self, ctx, step: int, chunk: bytes, addr: int) -> float:
        bad = n = 0
        for off in range(0, max(len(chunk) - step + 1, 1), step):
            n += 1
            try:
                ctx.translate(chunk[off:off + 8], addr + off, max_instructions=1)
            except DECODE_ERRORS:
                bad += 1
        return bad / n

    def _window_mode(self, chunks: list[bytes], addr: int) -> int | None:
        """Main mode unless it clearly fails and an alternative clearly works.
        `chunks` = the window as seen by each mode (mode switches neutralised).
        None = the window is data (mostly printable text, or nothing decodes)."""
        chunk = chunks[0]
        n = max(len(chunk), 1)
        if sum(1 for b in chunk if 32 <= b < 127) / n > 0.85:  # text
            return None
        if chunk.count(0) / n > 0.90:                          # padding / zeroed tables
            return None
        if len(self.modes) == 1:  # one instruction set: only the data checks apply
            return 0
        rates = [self._fail_rate(ctx, step, c, addr) for (ctx, step), c in zip(self.mode_ctx, chunks)]
        # Compare the modes directly. A fixed "main mode is good enough" cut-off
        # fails on big-endian MIPS, where MIPS16 code often happens to look like
        # valid MIPS32 (~5-10% failures) yet lifts as nonsense.
        best = min(range(len(rates)), key=rates.__getitem__)
        if best != 0 and rates[0] > 0.03 and rates[best] <= 0.05 and rates[best] < rates[0] / 3:
            return best
        return 0 if rates[0] <= self.MAX_BAD else None

    def _sweep(self, mode: int, data: bytes, base: int, max_insn: int, res: LiftResult,
               switches: list[tuple[int, int, int]] = ()) -> None:
        """Linear sweep. Results are buffered per window and windows that are
        mostly undecodable (data mixed into code: tables, strings, headers)
        are discarded, so junk never reaches the features."""
        W = self.WINDOW
        toks: dict[int, list[str]] = {}
        ops: dict[int, dict[str, int]] = {}
        sysc: dict[int, list[str]] = {}
        unk: dict[int, list[int]] = {}
        bad: dict[int, int] = {}

        ctx, step = self.sweep_ctx[mode], self.modes[mode][3]
        refreshed = False
        off = 0
        state = dict(self.zero)
        while off < len(data) and res.n_insn < max_insn:
            tx = None
            # a long run first; if it fails somewhere inside, retry this spot alone
            for n in (min(256, max_insn - res.n_insn), 1):
                try:
                    tx = ctx.translate(data[off:], base + off, max_instructions=n)
                    break
                except DECODE_ERRORS:
                    tx = None
            if tx is None or not tx.ops:
                bad[off // W] = bad.get(off // W, 0) + step
                res.bad_bytes += step
                off += step
                state = dict(self.zero)
                continue
            end = off
            cur_addr = base + off
            progressed = 0
            stale = False
            for op in tx.ops:
                if op.opcode == OP.IMARK:
                    # SLEIGH follows mode switches (MIPS jalx, ARM bx) inside one
                    # translation and starts decoding the other instruction set.
                    # Stop at the first instruction that breaks this mode's
                    # alignment; the window classifier decides the mode instead.
                    rel = op.inputs[0].offset - base
                    if rel % step or any(i.size % step for i in op.inputs):
                        end = max(off + step, -(-rel // step) * step)
                        stale = progressed == 0
                        break
                    progressed += 1
                    res.n_insn += 1
                    cur_addr = op.inputs[0].offset
                    last = op.inputs[-1]
                    end = max(end, last.offset + last.size - base)
                    continue
                w = (cur_addr - base) // W
                name = op.opcode.name
                oc = ops.setdefault(w, {})
                oc[name] = oc.get(name, 0) + 1
                tok = normalise(op)
                maybe_sys = op.opcode == OP.CALLOTHER or (op.opcode == OP.CALLIND and self.spec.indirect_syscalls)
                if maybe_sys and self._is_syscall(ctx, data, cur_addr - base, cur_addr):
                    num = self._sysnum(state)
                    sysname = self.table.get(num) if num is not None else None
                    if sysname:
                        sysc.setdefault(w, []).append(sysname)
                        tok = f"SYSCALL:{sysname}"
                    else:
                        unk.setdefault(w, []).append(cur_addr)
                        tok = "SYSCALL:?"
                    state = dict(self.zero)  # the kernel clobbers the result register
                if tok:
                    toks.setdefault(w, []).append(tok)
                if op.opcode == OP.CALL and op.inputs[0].space.name == "ram":
                    num = self._sysnum(state)
                    if num is not None:
                        res._calls.append((op.inputs[0].offset, num))
                if op.output is not None:
                    _write(state, op.output, _eval(op, state))
                if op.opcode in CONTROL_FLOW:
                    toks.setdefault(w, []).append("|")
                    state = dict(self.zero)
            if stale:
                # Wrong-size instruction right at the start: this context has
                # recorded a mode switch covering this address. Retry once with a
                # clean context; if that still fails, count the bytes as bad.
                if not refreshed:
                    ctx = self.sweep_ctx[mode] = self._fresh(mode)
                    refreshed = True
                    continue
                bad[off // W] = bad.get(off // W, 0) + step
                res.bad_bytes += step
                off += step
                continue
            refreshed = False
            if end <= off:
                end = off + step
            off = end

        n_windows = (len(data) + W - 1) // W
        kept: set[int] = set()
        for w in range(n_windows):
            size = min(W, len(data) - w * W)
            if bad.get(w, 0) / size > self.MAX_BAD:
                res.dropped_bytes += size
                continue
            lo = base + w * W
            if res.mode_ranges and res.mode_ranges[-1][1] == lo and res.mode_ranges[-1][2] == mode:
                res.mode_ranges[-1] = (res.mode_ranges[-1][0], lo + size, mode)
            else:
                res.mode_ranges.append((lo, lo + size, mode))
            kept.add(w)
            res.tokens.extend(toks.get(w, ()))
            res.syscalls.extend(sysc.get(w, ()))
            res.unknown_syscall_sites += len(unk.get(w, ()))
            res._unknown_sites.extend(unk.get(w, ()))
            for k, v in ops.get(w, {}).items():
                res.opcode_counts[k] = res.opcode_counts.get(k, 0) + v
                res.n_ops += v
        res._switches.extend((t, m) for site, t, m in switches if (site - base) // W in kept)


def lift_bytes(spec: ArchSpec, data: bytes, base: int, max_insn: int = 400_000) -> LiftResult:
    res = LiftResult()
    lifter = _Lifter(spec)
    lifter.lift(data, base, max_insn, res)
    res.resolve_stubs(lifter.table)
    return res


def code_start(binary, lo: int, size: int) -> int:
    """Earliest address known to be code inside [lo, lo+size): the entry point,
    init/fini routines or an exported function. Headers, symbol and string
    tables sit before it in a section-stripped binary."""
    import lief

    hi = lo + size
    anchors = [binary.entrypoint]
    for tag in ("INIT", "FINI"):
        try:
            e = binary.get(getattr(lief.ELF.DynamicEntry.TAG, tag))
            if e is not None:
                anchors.append(e.value)
        except Exception:
            pass
    anchors += [f.address for f in binary.exported_functions if f.address]
    inside = [a & ~1 for a in anchors if lo <= (a & ~1) < hi]
    return min(inside) if inside else lo


def lift_sample(sample, max_insn: int = 400_000) -> LiftResult:
    """Lift every executable section of an ingested Sample."""
    res = LiftResult()
    lifter = _Lifter(sample.arch)
    for name, vaddr, size in sample.exec_sections:
        if name == "<segment>":  # no section headers: skip headers and tables before the code
            start = code_start(sample.binary, vaddr, size)
            size -= start - vaddr
            vaddr = start
        data = bytes(sample.binary.get_content_from_virtual_address(vaddr, size))
        lifter.lift(data, vaddr, max_insn, res)
    res.resolve_stubs(lifter.table)
    res._symbol_modes = symbol_modes(sample.binary, sample.arch.name)
    return res


def symbol_modes(binary, chip: str) -> list[tuple[int, int]]:
    """(address, mode) for every defined function symbol that records its mode."""
    import lief

    if chip not in ("mips", "mipsel", "arm", "armeb"):
        return []
    seen: dict[int, int] = {}
    for s in list(binary.symtab_symbols) + list(binary.dynamic_symbols):
        if s.type != lief.ELF.Symbol.TYPE.FUNC or not s.value or s.shndx == 0:
            continue
        alt = bool(s.value & 1) or (chip.startswith("mips") and (s.other & 0xF0) == 0xF0)
        seen.setdefault(s.value & ~1, int(alt))
    return sorted(seen.items())


def lift_function(sample, name: str) -> LiftResult:
    """Lift one named function (needs symbols). Used by the Rosetta view."""
    sym = next((s for s in sample.binary.symtab_symbols if s.name == name and s.size), None)
    if sym is None:
        raise KeyError(name)
    addr = sym.value & ~1  # clear the ARM Thumb bit
    data = bytes(sample.binary.get_content_from_virtual_address(addr, sym.size))
    return lift_bytes(sample.arch, data, addr)
