"""Follow input into SQL through .NET IL: a text field, an Intent extra or a
URI parameter that ends up inside a query's text (INP-001).

Each method is walked once per round, in file order, with a stack of value
cells. A cell is the set of labels its value carries: ("in", source) for
input, ("arg", method, i) for the method's own argument. Loading a local
pushes the local's cell itself, so StringBuilder.Append on it is seen by every
later use. Fields, returned labels and the arguments that reach a query are
shared by all methods, and rounds repeat until none of them grows; that is
what follows helpers and the state machines `async` methods compile to.

Not followed: loops back to an earlier line, calls into another assembly and
values bound in XAML.
"""

import re
import struct
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from .cil import (
    _BAD,
    _CALL,
    _CALLVIRT,
    _LDSTR,
    _NEWOBJ,
    _OPERANDS,
    _RET,
    Assembly,
    _decode,
    instructions,
)

Label = Tuple                       # ("in", source) or ("arg", method, i)
Cell = Set[Label]
_ROUNDS = 10

# ------------------------------------------------------- sources and sinks

_TEXT_TYPES = {
    "InputView", "Entry", "Editor", "SearchBar",            # Forms, MAUI
    "TextView", "EditText",                                 # Mono.Android
    "UITextField", "UITextView", "UISearchBar"}             # Xamarin.iOS
_SOURCES = {(t, "get_Text") for t in _TEXT_TYPES} | {
    ("Intent", "GetStringExtra"), ("Bundle", "GetString"),
    ("BaseBundle", "GetString"), ("Uri", "GetQueryParameter"),
    ("Uri", "get_LastPathSegment"), ("Uri", "get_Query")}

_RUN = re.compile(r"(?:Execute|ExecuteScalar|Query|QueryScalars|FindWithQuery|"
                  r"DeferredQuery|QueryFirst|QueryFirstOrDefault|QuerySingle|"
                  r"QuerySingleOrDefault|QueryMultiple)(?:Async)?$|"
                  r"CreateCommand$")
_COMMAND = re.compile(r"(?:Sqlite|SQLite|Sql|MySql|Npgsql|Db|IDb)Command$")
_SINKS = {                          # type -> the methods that take SQL
    "SQLiteConnection": _RUN, "SQLiteAsyncConnection": _RUN,
    "ISQLiteConnection": _RUN, "ISQLiteAsyncConnection": _RUN,
    "SqlMapper": _RUN,              # Dapper
    "SQLiteDatabase": re.compile(r"(?:ExecSQL|RawQuery|CompileStatement)$"),
    "RelationalDatabaseFacadeExtensions":
        re.compile(r"ExecuteSqlRaw(?:Async)?$"),
    "RelationalQueryableExtensions": re.compile(r"FromSqlRaw$"),
}
_BUILDERS = {"StringBuilder", "DefaultInterpolatedStringHandler"}


def _is_sink(owner: str, name: str) -> bool:
    if owner in _SINKS:
        return bool(_SINKS[owner].match(name))
    return name in (".ctor", "set_CommandText") and \
        bool(_COMMAND.match(owner))


def _shown(owner: str, name: str) -> str:
    if name == ".ctor":
        return "new " + owner
    return "%s.%s" % (owner, name[4:] if name[:4] in ("get_", "set_")
                      else name)


# --------------------------------------------------------------- signatures

_STRING, _VOID = 0x0E, 0x01
# numbers, bool and char: they carry nothing an attacker can write SQL with
_PLAIN = {*range(0x02, 0x0E), 0x18, 0x19}


def _number(sig: bytes, at: int) -> Tuple[int, int]:
    """A compressed integer (II.23.2) and the position after it."""
    first = sig[at]
    if first < 0x80:
        return first, at + 1
    size = 2 if first < 0xC0 else 4
    return int.from_bytes(sig[at:at + size], "big") & \
        (0x3FFF if size == 2 else 0x1FFFFFFF), at + size


def _type(sig: bytes, at: int) -> Tuple[int, int]:
    """(element type, position after it) of the type at `at` (II.23.2.12)."""
    kind = sig[at]
    at += 1
    if kind in (0x1F, 0x20):                    # custom modifier, then type
        return _type(sig, _number(sig, at)[1])
    if kind in (0x0F, 0x10, 0x1D, 0x45):        # pointer, ref, T[], pinned
        return kind, _type(sig, at)[1]
    if kind in (0x11, 0x12, 0x13, 0x1E):        # struct, class, T, T of method
        return kind, _number(sig, at)[1]
    if kind == 0x14:                            # T[,]
        at = _type(sig, at)[1]
        _rank, at = _number(sig, at)
        for _ in range(2):
            count, at = _number(sig, at)
            for _ in range(count):
                at = _number(sig, at)[1]
    elif kind == 0x15:                          # G<T, ...>
        at = _type(sig, at)[1]
        count, at = _number(sig, at)
        for _ in range(count):
            at = _type(sig, at)[1]
    elif kind == 0x1B:                          # function pointer
        at = _signature(sig, at)[3]
    return kind, at


def _signature(sig: bytes, at: int = 0) -> Tuple[bool, int, List[int], int]:
    """(has `this`, return type, parameter types, position after it)."""
    flags = sig[at]
    at += 1
    if flags & 0x10:                            # generic
        at = _number(sig, at)[1]
    count, at = _number(sig, at)
    result, at = _type(sig, at)
    params = []
    for _ in range(count):
        if sig[at] == 0x41:                     # start of the varargs
            at += 1
        kind, at = _type(sig, at)
        params.append(kind)
    return bool(flags & 0x20), result, params, at


class _Callee(NamedTuple):
    method: int                     # MethodDef row, 0 when in another assembly
    owner: str
    name: str
    this: bool
    result: int
    params: List[int]


# --------------------------------------------------------------------- walk

# (popped, pushed) of the opcodes the walk does not treat itself; the rest
# of the one-byte ones leave the stack as it is
_EFFECT = {op: eff for eff, ops in {
    (0, 1): [0x14, *range(0x15, 0x24), 0x7F, 0xD0, 0xFE00, 0xFE06, 0xFE1C],
    (1, 0): [0x26, 0x2C, 0x2D, 0x39, 0x3A, 0x45, 0xFE11, 0xFE15],
    (2, 0): [*range(0x2E, 0x38), *range(0x3B, 0x45), 0x70, 0xDF],
    (1, 1): [0x65, 0x66, *range(0x67, 0x6F), 0x76, *range(0x82, 0x8C), 0x8D,
             0x8E, *range(0xB3, 0xBB), 0xC2, 0xC3, 0xC6, *range(0xD1, 0xD6),
             0xE0, 0xFE07, 0xFE0F, 0xFE1D],
    (2, 1): [*range(0x58, 0x65), *range(0xD6, 0xDC), *range(0xFE01, 0xFE06)],
    (3, 0): [0xFE17, 0xFE18]}.items() for op in ops}
_SHORT = {*range(0x2B, 0x38), 0xDE}
_JUMPS = _SHORT | {*range(0x38, 0x45), 0xDD}
_ENDS = {0x27, 0x2A, 0x2B, 0x38, 0x7A, 0xDC, 0xDD, 0xDE, 0xFE11, 0xFE1A}
_LOAD_ARG = {0x02: 0, 0x03: 1, 0x04: 2, 0x05: 3}
_LOAD_LOC = {0x06: 0, 0x07: 1, 0x08: 2, 0x09: 3}
_STORE_LOC = {0x0A: 0, 0x0B: 1, 0x0C: 2, 0x0D: 3}
_DUP, _LDFLD, _LDSFLD, _STFLD, _STSFLD = 0x25, (0x7B, 0x7C), 0x7E, 0x7D, 0x80
_LDELEM = {0x8F, *range(0x90, 0x9B), 0xA3}
_STELEM = {*range(0x9B, 0xA3), 0xA4}
_STIND = {*range(0x51, 0x58), 0x81}


class _State:
    """The stack and the variables at one point; joining two unites them."""

    def __init__(self, stack: List[Cell], variables: Dict) -> None:
        self.stack, self.vars = stack, variables

    def copy(self) -> "_State":
        return _State(list(self.stack), dict(self.vars))

    def join(self, other: "_State") -> None:
        self.stack = [a if a is b else a | b
                      for a, b in zip(self.stack, other.stack)]
        for key, cell in other.vars.items():
            mine = self.vars.get(key)
            if mine is None:
                self.vars[key] = cell
            elif mine is not cell:
                self.vars[key] = mine | cell

    def pop(self) -> Cell:
        # empty after a leave or in a handler: the exception, say
        return self.stack.pop() if self.stack else set()


class _Flow:

    def __init__(self, asm: Assembly) -> None:
        self.asm = asm
        self.callees: Dict[int, Optional[_Callee]] = {}
        self.overrides = _overrides(asm)
        self.fields: Dict[int, Cell] = {}
        self.returns: Dict[int, Cell] = {}
        # (method, argument) -> the (method, query call) it reaches
        self.reach: Dict[Tuple[int, int], Set[Tuple[int, str]]] = {}
        self.found: Dict[Tuple[int, str], Set[str]] = {}

    def callee(self, token: int) -> Optional[_Callee]:
        if token not in self.callees:
            try:
                self.callees[token] = self._callee(token)
            except _BAD:
                self.callees[token] = None
        return self.callees[token]

    def _callee(self, token: int) -> Optional[_Callee]:
        tables = self.asm.tables
        owner, name = self.asm.called(token)
        table, row = token >> 24, token & 0xFFFFFF
        if table == 0x2B:
            found, row = _decode(tables.row(0x2B, row)[0], "MethodDefOrRef")
            table = found if found is not None else 0
        if table not in (0x06, 0x0A):
            return None
        at = tables.row(table, row)[4 if table == 0x06 else 2]
        this, result, params, _end = _signature(self.asm.blob(at))
        return _Callee(row if table == 0x06 else 0, owner, name, this, result,
                       params)

    def size(self) -> int:
        return sum(len(s) for group in (self.fields, self.returns, self.reach,
                                        self.found) for s in group.values())

    # ---- one method

    def walk(self, method: int, code: List, targets: Dict[int, List[int]],
             this: bool, params: List[int]) -> None:
        state = _State([], {})
        shift = 1 if this else 0
        for i, kind in enumerate(params):
            if kind not in _PLAIN:
                state.vars["a", i + shift] = {("arg", method, i + shift)}
        waiting: Dict[int, _State] = {}
        live, literal = True, None
        for at, op, arg in code:
            joined = waiting.pop(at, None)
            if joined:
                if live:
                    joined.join(state)
                state, live = joined, True
            elif not live:          # a handler: the variables may hold anything
                state, live = _State([], dict(state.vars)), True
            self.step(method, state, op, arg, literal)
            literal = arg if op == _LDSTR else None
            for target in targets.get(at, ()):
                if target > at:
                    if target in waiting:
                        waiting[target].join(state)
                    else:
                        waiting[target] = state.copy()
            live = op not in _ENDS

    def step(self, method: int, state: _State, op: int, arg: int,
             literal: Optional[int]) -> None:
        stack, pop = state.stack, state.pop
        if op in _EFFECT:
            popped, pushed = _EFFECT[op]
            for _ in range(popped):
                pop()
            if pushed:
                stack.append(set())
        elif op == _LDSTR:
            stack.append(set())
        elif op in _LOAD_LOC or op in (0x11, 0x12, 0xFE0C, 0xFE0D):
            stack.append(state.vars.setdefault(
                ("l", _LOAD_LOC.get(op, arg)), set()))
        elif op in _STORE_LOC or op in (0x13, 0xFE0E):
            state.vars["l", _STORE_LOC.get(op, arg)] = pop()
        elif op in _LOAD_ARG or op in (0x0E, 0x0F, 0xFE09, 0xFE0A):
            stack.append(state.vars.setdefault(
                ("a", _LOAD_ARG.get(op, arg)), set()))
        elif op in (0x10, 0xFE0B):
            state.vars["a", arg] = pop()
        elif op == _DUP:
            top = pop()
            stack.extend((top, top))
        elif op in _LDFLD:
            pop()
            stack.append(self.fields.setdefault(arg, set()))
        elif op == _LDSFLD:
            stack.append(self.fields.setdefault(arg, set()))
        elif op in (_STFLD, _STSFLD):
            value = pop()
            if op == _STFLD:
                pop()
            self.fields.setdefault(arg, set()).update(value)
        elif op in _LDELEM:
            pop()                   # the index; an array is one cell
        elif op in _STELEM or op in _STIND:
            value = pop()
            if op in _STELEM:
                pop()
            pop().update(value)
        elif op in (_CALL, _CALLVIRT, _NEWOBJ):
            self.call(method, state, op, arg, literal)
        elif op == 0x29:            # calli: its arguments are not known
            stack.clear()
        elif op == _RET:
            if stack:
                self.returns.setdefault(method, set()).update(pop())
        # the rest (casts, boxing, ldind, prefixes) keeps the cell on top; a
        # jump's stack goes to its target

    def call(self, method: int, state: _State, op: int, token: int,
             literal: Optional[int]) -> None:
        to = self.callee(token)
        if to is None:
            state.stack.clear()
            return
        args = [state.pop() for _ in to.params][::-1]
        this: Cell = set()
        if op == _NEWOBJ or to.this:
            this = set() if op == _NEWOBJ else state.pop()
            args.insert(0, this)
        out: Cell = set()
        if to.method:
            for target in (to.method, *self.overrides.get(to.method, ())):
                for label in list(self.returns.get(target, ())):
                    if label[:2] != ("arg", target):
                        out.add(label)
                    elif label[2] < len(args):
                        out |= args[label[2]]
                for i, cell in enumerate(args):
                    for where in list(self.reach.get((target, i), ())):
                        self.hit(cell, where)
        elif (to.owner, to.name) in _SOURCES:
            out = {("in", _shown(to.owner, to.name))}
        elif _is_sink(to.owner, to.name):
            if _STRING in to.params:
                at = to.params.index(_STRING) + len(args) - len(to.params)
                self.hit(args[at], (method, _shown(to.owner, to.name)))
        elif to.owner in _BUILDERS or to.owner == "String" or \
                to.name == "ToString":
            quotes = to.name == "Replace" and literal is not None and \
                self.asm.user_string(literal) == "''"
            if not quotes and to.result not in _PLAIN:
                out = set().union(*args)
            if to.owner in _BUILDERS and to.name in (
                    ".ctor", "Append", "AppendLine", "AppendFormat",
                    "AppendFormatted", "AppendJoin", "Insert"):
                this.update(*args)
                out = this
        if op == _NEWOBJ:
            state.stack.append(this)
        elif to.result != _VOID:
            state.stack.append(out)

    def hit(self, cell: Cell, where: Tuple[int, str]) -> None:
        """A value with these labels is part of the SQL run at `where`."""
        for label in cell:
            if label[0] == "in":
                self.found.setdefault(where, set()).add(label[1])
            else:
                self.reach.setdefault(label[1:], set()).add(where)


def _overrides(asm: Assembly) -> Dict[int, List[int]]:
    """The methods a call to an interface's or base class's method may run:
    same name and signature, in a type that names the other as its parent."""
    tables = asm.tables
    types, total = tables.count.get(0x02, 0), tables.count.get(0x06, 0)
    parents = []                    # (type, its interface or base) rows
    for i in range(1, tables.count.get(0x09, 0) + 1):
        child, coded = tables.row(0x09, i)
        parents.append((child, coded))
    methods: Dict[int, Dict[Tuple[int, bytes], int]] = {}
    for t in range(1, types + 1):
        row = tables.row(0x02, t)
        parents.append((t, row[3]))
        end = tables.row(0x02, t + 1)[5] if t < types else total + 1
        own = methods[t] = {}
        for m in range(row[5], min(end, total + 1)):
            cells = tables.row(0x06, m)
            if cells[2] & 0x40:     # virtual, as every interface method is
                own[cells[3], asm.blob(cells[4])] = m
    out: Dict[int, List[int]] = {}
    for child, coded in parents:
        kind, parent = _decode(coded, "TypeDefOrRef")
        if kind != 0x02:            # declared in another assembly
            continue
        for key, m in methods.get(parent, {}).items():
            if key in methods.get(child, {}):
                out.setdefault(m, []).append(methods[child][key])
    return out


def _targets(code: bytes, listing: List) -> Dict[int, List[int]]:
    """Where each branch may go, by the branch's offset."""
    out = {}
    for at, op, arg in listing:
        if op in _JUMPS:
            size = _OPERANDS[op]
            bits = 8 * size
            step = arg - (1 << bits) if arg >> (bits - 1) else arg
            out[at] = [at + 1 + size + step]
        elif op == 0x45:            # switch: a count, then that many offsets
            base = at + 5 + 4 * arg
            out[at] = [base + int.from_bytes(code[i:i + 4], "little",
                                             signed=True)
                       for i in range(at + 5, base, 4)]
    return out


def _runs_sql(asm: Assembly) -> bool:
    """Whether the assembly refers to any method that takes SQL."""
    for row in range(1, asm.tables.count.get(0x0A, 0) + 1):
        try:
            if _is_sink(*asm.called(0x0A000000 | row)):
                return True
        except _BAD:
            continue
    return False


_MACHINE = re.compile(r"^<(\w+)>")


def _names(asm: Assembly) -> Dict[int, str]:
    """Method names, with the code of `async` methods and lambdas named after
    the method it was written in."""
    outer = {}
    for row in range(1, asm.tables.count.get(0x29, 0) + 1):
        inner, enclosing = asm.tables.row(0x29, row)
        outer[inner] = enclosing
    out = {}
    count = asm.tables.count.get(0x02, 0)
    names = dict(asm.methods())
    for t in range(1, count + 1):
        row = asm.tables.row(0x02, t)
        end = asm.tables.row(0x02, t + 1)[5] if t < count else \
            asm.tables.count.get(0x06, 0) + 1
        kind, top = asm._string(row[1]), t
        while kind.startswith("<") and top in outer:
            top = outer[top]
            up = asm.tables.row(0x02, top)
            if not asm._string(up[1]).startswith("<"):
                break
        for m in range(row[5], end):
            name = names.get(m, "")
            if top != t:
                own = asm._string(asm.tables.row(0x06, m)[3])
                inside = _MACHINE.match(own) or _MACHINE.match(kind)
                up = asm.tables.row(0x02, top)
                name = ".".join(x for x in (
                    asm._string(up[2]), asm._string(up[1]),
                    inside.group(1) if inside else own) if x)
            out[m] = name
    return out


def sql_from_input(asm: Assembly) -> List[Tuple[str, str]]:
    """(method, what) for each query whose SQL text holds input. Raises
    ValueError when the metadata tables are damaged."""
    try:
        return _sql_from_input(asm)
    except (struct.error, IndexError, OverflowError) as exc:
        raise ValueError("metadata tables are not readable") from exc


def _sql_from_input(asm: Assembly) -> List[Tuple[str, str]]:
    if not _runs_sql(asm):
        return []
    flow = _Flow(asm)
    bodies = []
    for method, _name in asm.methods():
        try:
            code = asm.code(method)
            if not code:
                continue
            listing = list(instructions(code))
            this, _result, params, _end = _signature(
                asm.blob(asm.tables.row(0x06, method)[4]))
            bodies.append((method, listing, _targets(code, listing), this,
                           params))
        except _BAD:
            continue                # one odd body does not hide the others
    before = -1
    for _ in range(_ROUNDS):
        for body in bodies:
            flow.walk(*body)
        size = flow.size()
        if size == before:
            break
        before = size
    names = _names(asm) if flow.found else {}
    return [(names.get(method, ""), "%s with %s in the SQL" % (
        call, " and ".join(sorted(sources))))
        for (method, call), sources in sorted(flow.found.items())]
