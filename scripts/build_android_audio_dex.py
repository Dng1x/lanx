#!/usr/bin/env python3
"""Build and verify the standalone DEX 035 helper used by the Android PAL.

Run with python scripts/build_android_audio_dex.py. No Java toolchain is needed.
Instructions and branch PCs are in 16-bit code units. File offsets and offsets
within encoded_catch_handler_list are in bytes. Only single-word arguments
(int and references) and invoke-35c with up to four arguments are needed here.
"""

import hashlib
from pathlib import Path
import struct
import zlib


DEST = Path(__file__).resolve().parents[1] / "crates/lanx-pal/assets/lanx_audio_capture.dex"
MAGIC = b"dex\n035\0"
HEADER_SIZE = 0x70
ENDIAN = 0x12345678
NO_INDEX = 0xFFFFFFFF
MAP, TYPE_LIST, CLASS_DATA, CODE, STRING_DATA = 0x1000, 0x1001, 0x2000, 0x2001, 0x2002
PUBLIC, STATIC, CONSTRUCTOR = 1, 8, 0x10000

CAPTURE = "LLanxAudioCapture;"
FAKE = "LLanxFakeContext;"
CONTEXT = "Landroid/content/Context;"
WRAPPER = "Landroid/content/ContextWrapper;"
SOURCE = "Landroid/content/AttributionSource;"
SOURCE_BUILDER = "Landroid/content/AttributionSource$Builder;"
ATTRS = "Landroid/media/AudioAttributes;"
AB = "Landroid/media/AudioAttributes$Builder;"
FORMAT = "Landroid/media/AudioFormat;"
FB = "Landroid/media/AudioFormat$Builder;"
RECORD = "Landroid/media/AudioRecord;"
RB = "Landroid/media/AudioRecord$Builder;"
FD = "Ljava/io/FileDescriptor;"
OUTPUT = "Ljava/io/FileOutputStream;"
PRINT = "Ljava/io/PrintStream;"
CLASS = "Ljava/lang/Class;"
INTEGER = "Ljava/lang/Integer;"
OBJECT = "Ljava/lang/Object;"
STRING = "Ljava/lang/String;"
SYSTEM = "Ljava/lang/System;"
THROWABLE = "Ljava/lang/Throwable;"
METHOD = "Ljava/lang/reflect/Method;"
SHELL = "com.android.shell"
CLASSES = {CAPTURE: OBJECT, FAKE: WRAPPER}

# Opcodes used by call() and branch().
VIRTUAL, DIRECT, INVOKE_STATIC = 0x6E, 0x70, 0x71
GOTO, IF_EQ, IF_LT, IF_GE, IF_EQZ, IF_LEZ = 0x29, 0x32, 0x34, 0x35, 0x38, 0x3D


def check(condition, message):
    if not condition:
        raise ValueError(message)


def pack(fmt, *values):
    return struct.pack("<" + fmt, *values)


def uleb(value):
    check(0 <= value <= NO_INDEX, "not a uint32")
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def mutf8(text):
    # Modified UTF-8 encodes supplementary characters as two UTF-16 surrogates.
    units = struct.iter_unpack("<H", text.encode("utf-16le", "surrogatepass"))
    return b"".join(chr(u).encode("utf-8", "surrogatepass") if u else b"\xc0\x80"
                    for (u,) in units)


def shorty(result, args):
    return "".join("L" if t.startswith(("L", "[")) else t for t in (result, *args))


class Code:
    """Assemble a method, leaving pool indices and branch targets symbolic."""

    def __init__(self, owner, name, result, registers, args=(), flags=PUBLIC):
        self.method = owner, name, (result, args)
        self.flags = flags
        self.registers = registers
        self.ins = len(args) + int(not flags & STATIC)
        self.outs = 0
        self.words = []
        self.refs = []
        self.labels = {}
        self.branches = []
        self.tries = []

    def ref(self, opcode, pool, key):
        self.refs.append((len(self.words) + 1, pool, key))
        self.words.extend((opcode, 0))

    def const(self, reg, value):
        if -32768 <= value <= 32767:
            self.words.extend((0x13 | reg << 8, value & 0xFFFF))  # const/16
        else:
            self.words.extend((0x14 | reg << 8, value & 0xFFFF, value >> 16))

    def string(self, reg, text):
        self.ref(0x1A | reg << 8, "string", text)

    def sget(self, reg, owner, name, typ):
        self.ref((0x60 if typ == "I" else 0x62) | reg << 8, "field", (owner, name, typ))

    def array(self, dest, length, typ):
        self.ref(0x23 | dest << 8 | length << 12, "type", "[" + typ)

    def put_object(self, value, array, index):
        self.words.extend((0x4D | value << 8, array | index << 8))

    def new(self, reg, typ, args=(), regs=()):
        self.ref(0x22 | reg << 8, "type", typ)
        self.call(DIRECT, typ, "<init>", "V", args, (reg, *regs))

    def call(self, opcode, owner, name, result, args, regs, dest=None):
        check(len(regs) <= 4 and all(0 <= r < 16 for r in regs), "invoke-35c overflow")
        self.outs = max(self.outs, len(regs))
        self.ref(opcode | len(regs) << 12, "method", (owner, name, (result, args)))
        self.words.append(sum(reg << (4 * i) for i, reg in enumerate(regs)))
        if dest is not None:
            check(result != "V", "void invoke with result")
            self.words.append((0x0A if result == "I" else 0x0C) | dest << 8)

    def label(self, name):
        check(name not in self.labels, "duplicate label")
        self.labels[name] = len(self.words)

    def branch(self, opcode, target, a=0, b=0):
        self.branches.append((len(self.words), target))
        self.words.extend((opcode | a << 8 | b << 12, 0))

    def catch(self, start, end, handler, reg):
        self.tries.append((start, end, handler))
        self.label(handler)
        self.words.append(0x0D | reg << 8)  # move-exception

    def ret(self, reg=0):
        result = self.method[2][0]
        opcode = {"V": 0x0E, "I": 0x0F}.get(result, 0x11)
        self.words.append(opcode | reg << 8)

    def encode(self, pools):
        words = self.words.copy()
        for pos, pool, key in self.refs:
            words[pos] = pools[pool][key]
        for pc, label in self.branches:
            delta = self.labels[label] - pc
            check(-32768 <= delta < 32768 and delta != 0, "invalid branch")
            words[pc + 1] = delta & 0xFFFF

        data = bytearray(pack("4H2I", self.registers, self.ins, self.outs,
                              len(self.tries), 0, len(words)))
        data += pack(f"{len(words)}H", *words)
        if self.tries:
            if len(words) % 2:
                data += b"\0\0"
            handlers = bytearray(uleb(len(self.tries)))
            for start, end, handler in self.tries:
                first = self.labels[start]
                data += pack("IHH", first, self.labels[end] - first, len(handlers))
                # One typed catch (signed LEB128 +1), with no catch-all.
                handlers += b"\x01" + uleb(pools["type"][THROWABLE]) + uleb(self.labels[handler])
            data += handlers
        return data


def fake_context():
    # The receiver occupies the last register of each instance method.
    c = Code(FAKE, "<init>", "V", 2, flags=PUBLIC | CONSTRUCTOR)
    c.const(0, 0)
    c.call(DIRECT, WRAPPER, "<init>", "V", (CONTEXT,), (1, 0))
    c.ret()
    yield c

    for name in ("getPackageName", "getOpPackageName"):
        c = Code(FAKE, name, STRING, 2)
        c.string(0, SHELL)
        c.ret(0)
        yield c

    for name, result in (("getAttributionTag", STRING), ("getDeviceId", "I")):
        c = Code(FAKE, name, result, 2)
        c.const(0, 0)  # null / DEVICE_ID_DEFAULT
        c.ret(0)
        yield c

    c = Code(FAKE, "getAttributionSource", SOURCE, 3)
    c.call(INVOKE_STATIC, "Landroid/os/Process;", "myUid", "I", (), (), 0)
    c.new(1, SOURCE_BUILDER, ("I",), (0,))
    c.string(0, SHELL)
    c.call(VIRTUAL, SOURCE_BUILDER, "setPackageName", SOURCE_BUILDER, (STRING,), (1, 0), 1)
    c.call(VIRTUAL, SOURCE_BUILDER, "build", SOURCE, (), (1,), 0)
    c.ret(0)
    yield c

    c = Code(FAKE, "getApplicationContext", CONTEXT, 1)
    c.ret(0)
    yield c


def capture_main():
    # v0 = nullable record, v1 = pending Throwable, v2 = exit code.
    # v3..v9 are scratch registers, v10 is the unused String[] argument.
    c = Code(CAPTURE, "main", "V", 11, ("[" + STRING,), PUBLIC | STATIC)
    for reg in (0, 1, 2):
        c.const(reg, 0)

    c.label("looper")
    c.call(INVOKE_STATIC, "Landroid/os/Looper;", "prepareMainLooper", "V", (), ())
    c.label("prepared")
    c.branch(GOTO, "setup")
    c.catch("looper", "prepared", "already_prepared", 3)

    c.label("setup")
    # AudioAttributes.Builder.class.getMethod(..., Integer.TYPE).invoke(ab, 8)
    c.new(3, AB)
    c.ref(0x1C | 4 << 8, "type", AB)  # const-class v4
    c.string(5, "setInternalCapturePreset")
    c.const(6, 1)
    c.const(7, 0)
    c.array(8, 6, CLASS)
    c.sget(9, INTEGER, "TYPE", CLASS)
    c.put_object(9, 8, 7)
    c.call(VIRTUAL, CLASS, "getMethod", METHOD, (STRING, "[" + CLASS), (4, 5, 8), 4)
    c.array(8, 6, OBJECT)
    c.const(9, 8)  # MediaRecorder.AudioSource.REMOTE_SUBMIX
    c.call(INVOKE_STATIC, INTEGER, "valueOf", INTEGER, ("I",), (9,), 9)
    c.put_object(9, 8, 7)
    c.call(VIRTUAL, METHOD, "invoke", OBJECT, (OBJECT, "[" + OBJECT), (4, 3, 8))
    c.call(VIRTUAL, AB, "build", ATTRS, (), (3,), 3)

    c.new(4, FB)
    for reg, setter, value in ((5, "setEncoding", 2), (6, "setSampleRate", 48000),
                               (7, "setChannelMask", 12)):
        c.const(reg, value)
        c.call(VIRTUAL, FB, setter, FB, ("I",), (4, reg), 4)
    c.call(VIRTUAL, FB, "build", FORMAT, (), (4,), 4)
    c.call(INVOKE_STATIC, RECORD, "getMinBufferSize", "I", ("I", "I", "I"), (6, 7, 5), 8)
    c.const(9, 7680)
    c.branch(IF_GE, "builder", 8, 9)
    c.const(8, 7680)  # at least 40 ms of stereo PCM

    c.label("builder")
    c.new(5, RB)
    c.sget(6, "Landroid/os/Build$VERSION;", "SDK_INT", "I")
    c.const(7, 31)
    c.branch(IF_LT, "attributes", 6, 7)
    c.new(6, FAKE)
    c.call(VIRTUAL, RB, "setContext", RB, (CONTEXT,), (5, 6))
    c.label("attributes")
    c.call(VIRTUAL, RB, "setAudioAttributes", RB, (ATTRS,), (5, 3))
    c.call(VIRTUAL, RB, "setAudioFormat", RB, (FORMAT,), (5, 4))
    c.call(VIRTUAL, RB, "setBufferSizeInBytes", RB, ("I",), (5, 8))
    c.call(VIRTUAL, RB, "build", RECORD, (), (5,), 0)

    c.sget(3, SYSTEM, "err", PRINT)
    c.call(VIRTUAL, RECORD, "getState", "I", (), (0,), 4)
    c.const(5, 1)
    c.branch(IF_EQ, "start", 4, 5)
    c.string(4, "LANX_AUDIO_ERR: AudioRecord not initialized")
    c.call(VIRTUAL, PRINT, "println", "V", (STRING,), (3, 4))
    c.const(2, 2)
    c.branch(GOTO, "cleanup")

    c.label("start")
    c.call(VIRTUAL, RECORD, "startRecording", "V", (), (0,))
    c.string(4, "LANX_AUDIO_READY")
    c.call(VIRTUAL, PRINT, "println", "V", (STRING,), (3, 4))
    c.call(VIRTUAL, PRINT, "flush", "V", (), (3,))
    c.sget(4, FD, "out", FD)
    c.new(3, OUTPUT, (FD,), (4,))
    c.const(5, 0)
    c.const(6, 960)
    c.array(4, 6, "B")
    c.label("read")
    c.call(VIRTUAL, RECORD, "read", "I", ("[B", "I", "I"), (0, 4, 5, 6), 7)
    c.branch(IF_LEZ, "cleanup", 7)
    c.call(VIRTUAL, OUTPUT, "write", "V", ("[B", "I", "I"), (3, 4, 5, 7))
    c.branch(GOTO, "read")
    c.label("end")
    c.catch("setup", "end", "failed", 1)

    # Shared finally path, including a broken stdout pipe. Each cleanup call
    # has its own handler so an exception in stop cannot prevent release.
    c.label("cleanup")
    c.branch(IF_EQZ, "report", 0)
    for name, next_label in (("stop", "release"), ("release", "report")):
        c.label(name)
        c.call(VIRTUAL, RECORD, name, "V", (), (0,))
        c.label(name + "_end")
        c.branch(GOTO, next_label)
        c.catch(name, name + "_end", name + "_failed", 3)

    c.label("report")
    c.branch(IF_EQZ, "status", 1)
    c.sget(3, SYSTEM, "err", PRINT)
    c.call(VIRTUAL, THROWABLE, "printStackTrace", "V", (PRINT,), (1, 3))
    c.const(2, 1)
    c.label("status")
    c.branch(IF_EQZ, "return", 2)
    c.call(INVOKE_STATIC, SYSTEM, "exit", "V", ("I",), (2,))
    c.label("return")
    c.ret()
    return c


def index(keys):
    return {key: i for i, key in enumerate(keys)}


def make_pools(bodies):
    # Include both declared methods and external references. Sorting is by
    # final unsigned indices, independent of Python's hash seed.
    methods = {body.method for body in bodies}
    fields = set()
    types = set(CLASSES) | set(CLASSES.values()) | {THROWABLE}
    strings = set()
    symbols = {"method": methods, "field": fields, "type": types, "string": strings}
    for body in bodies:
        for _, pool, key in body.refs:
            symbols[pool].add(key)
    for owner, name, typ in fields:
        types.update((owner, typ))
        strings.add(name)
    protos = set()
    for owner, name, proto in methods:
        result, args = proto
        protos.add(proto)
        types.update((owner, result, *args))
        strings.update((name, shorty(result, args)))

    s = index(sorted(strings | types, key=mutf8))
    t = index(sorted(types, key=s.get))
    p = index(sorted(protos, key=lambda x: (t[x[0]], tuple(t[a] for a in x[1]))))
    f = index(sorted(fields, key=lambda x: (t[x[0]], s[x[1]], t[x[2]])))
    m = index(sorted(methods, key=lambda x: (t[x[0]], s[x[1]], p[x[2]])))
    return {"string": s, "type": t, "proto": p, "field": f, "method": m}


def build():
    bodies = [capture_main(), *fake_context()]
    pools = make_pools(bodies)
    s, t, p, f, m = (pools[name] for name in ("string", "type", "proto", "field", "method"))
    bodies.sort(key=lambda body: m[body.method])
    classes = sorted(CLASSES, key=t.get)
    data = bytearray(HEADER_SIZE)
    sections = [(0, 1, 0)]

    def align():
        data.extend(bytes(-len(data) % 4))

    def section(kind, count):
        sections.append((kind, count, len(data)))
        return len(data)

    # Reserve space for fixed-width IDs. Fill in offsets once the corresponding
    # variable-length items have been laid out, with each map kind contiguous.
    tables = (s, t, p, f, m, classes)
    offsets = []
    for kind, (table, width) in enumerate(zip(tables, [4, 4, 12, 8, 8, 32]), 1):
        offsets.append(section(kind, len(table)))
        data.extend(bytes(width * len(table)))
    strings, types, protos, fields, methods, defs = offsets
    data_off = section(STRING_DATA, len(s))
    for text, i in s.items():
        struct.pack_into("<I", data, strings + 4 * i, len(data))
        data += uleb(len(text.encode("utf-16le")) // 2) + mutf8(text) + b"\0"
    for typ, i in t.items():
        struct.pack_into("<I", data, types + 4 * i, s[typ])

    align()
    lists = {args: 0 for _, args in p if args}
    section(TYPE_LIST, len(lists))
    for args in lists:
        align()
        lists[args] = len(data)
        data += pack(f"I{len(args)}H", len(args), *(t[a] for a in args))
    for (result, args), i in p.items():
        struct.pack_into("<III", data, protos + 12 * i, s[shorty(result, args)],
                         t[result], lists.get(args, 0))
    for (owner, name, typ), i in f.items():
        struct.pack_into("<HHI", data, fields + 8 * i, t[owner], t[typ], s[name])
    for (owner, name, proto), i in m.items():
        struct.pack_into("<HHI", data, methods + 8 * i, t[owner], p[proto], s[name])

    align()
    section(CODE, len(bodies))
    code_off = {}
    for body in bodies:
        align()
        code_off[body.method] = len(data)
        data += body.encode(pools)

    section(CLASS_DATA, len(classes))
    for i, owner in enumerate(classes):
        struct.pack_into("<8I", data, defs + 32 * i, t[owner], PUBLIC, t[CLASSES[owner]],
                         0, NO_INDEX, 0, len(data), 0)
        direct, virtual = [], []
        for body in bodies:
            if body.method[0] == owner:
                group = direct if body.flags & (STATIC | CONSTRUCTOR) else virtual
                group.append(body)
        data += b"\0\0" + uleb(len(direct)) + uleb(len(virtual))  # no declared fields
        for group in (direct, virtual):
            previous = 0  # deltas restart for each list
            for body in group:
                current = m[body.method]
                data += uleb(current - previous) + uleb(body.flags) + uleb(code_off[body.method])
                previous = current

    align()
    map_off = section(MAP, 1)
    data += pack("I", len(sections))
    for kind, count, offset in sections:
        data += pack("HHII", kind, 0, count, offset)

    data[:8] = MAGIC
    struct.pack_into("<6I", data, 32, len(data), HEADER_SIZE, ENDIAN, 0, 0, map_off)
    for i, table in enumerate(tables):
        struct.pack_into("<II", data, 56 + i * 8, len(table), offsets[i])
    struct.pack_into("<II", data, 104, len(data) - data_off, data_off)
    data[12:32] = hashlib.sha1(data[32:]).digest()
    struct.pack_into("<I", data, 8, zlib.adler32(data[12:]))
    return data


class Reader:
    """Read the file independently of the assembler's symbols and fixups."""

    def __init__(self, data, pos=0):
        self.data = data
        self.pos = pos

    def read(self, fmt):
        result = struct.unpack_from("<" + fmt, self.data, self.pos)
        self.pos += struct.calcsize("<" + fmt)
        return result

    def align(self):
        padding = -self.pos % 4
        check(self.read(f"{padding}s")[0] == bytes(padding), "nonzero alignment padding")

    def uleb(self):
        start = self.pos
        value = 0
        for shift in range(0, 35, 7):
            byte, = self.read("B")
            value |= (byte & 127) << shift
            if byte < 128:
                check(uleb(value) == self.data[start:self.pos], "noncanonical ULEB128")
                return value
        raise ValueError("unterminated ULEB128")

    def string(self):
        length = self.uleb()
        end = self.data.index(0, self.pos)
        raw = self.data[self.pos:end]
        self.pos = end + 1
        units = raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
        check(len(units) == length and all(ord(c) < 65536 for c in units), "UTF-16 length")
        check(mutf8(units) == raw, "invalid MUTF-8")
        return units


def ordered(values, name):
    check(all(a < b for a, b in zip(values, values[1:])), "unsorted or duplicate " + name)


def verify_code(r, method, flags, strings, types, fields, methods):
    """Decode the subset emitted here, including each invoke, branch and handler."""
    name, result, args = methods[method]
    regs, ins, outs, tries, debug, size = r.read("4H2I")
    check(ins == len(args) + int(not flags & STATIC) and ins <= regs, "bad ins_size")
    check(debug == 0 and size > 0, "invalid code header")
    words = r.read(f"{size}H")
    starts, targets, handlers, results = set(), set(), set(), set()
    pc = max_out = 0
    previous_result = None
    while pc < size:
        starts.add(pc)
        op, a = words[pc] & 255, words[pc] >> 8
        used = [a]
        width = 1
        invoke_result = None
        if op in (0x0A, 0x0C):
            check(previous_result not in (None, "V") and (op == 0x0A) == (previous_result == "I"),
                  "move-result does not match invoke")
            results.add(pc)
        elif op == 0x0D:
            handlers.add(pc)
        elif op in (0x0E, 0x0F, 0x11):
            check(op == {"V": 0x0E, "I": 0x0F}.get(result, 0x11), "invalid return")
            if op == 0x0E:
                check(a == 0, "bad return-void")
                used = []
        elif op in (0x13, 0x14):
            width = 2 if op == 0x13 else 3
        elif op in (0x1A, 0x1C, 0x22, 0x23, 0x60, 0x62):
            width = 2
            idx = words[pc + 1]
            if op == 0x1A:
                check(idx < len(strings), "invalid string reference")
            elif op in (0x60, 0x62):
                check((op == 0x60) == (fields[idx] == "I"), "invalid sget type")
            else:
                check(idx < len(types), "invalid type reference")
                if op == 0x23:
                    check(types[idx].startswith("["), "invalid array type")
                    used = [a & 15, a >> 4]
        elif op == 0x4D:
            width = 2
            used += [words[pc + 1] & 255, words[pc + 1] >> 8]
        elif op in (GOTO, IF_EQ, IF_LT, IF_GE, IF_EQZ, IF_LEZ):
            width = 2
            if op == GOTO:
                check(a == 0, "invalid goto/16")
                used = []
            elif op in (IF_EQ, IF_LT, IF_GE):
                used = [a & 15, a >> 4]
            delta = words[pc + 1]
            check(delta != 0, "zero branch offset")
            targets.add(pc + (delta if delta < 32768 else delta - 65536))
        elif op in (VIRTUAL, DIRECT, INVOKE_STATIC):
            width = 3
            callee, invoke_result, params = methods[words[pc + 1]]
            count = a >> 4
            check(count == len(params) + int(op != INVOKE_STATIC), "bad invoke arity")
            check((op == DIRECT) == (callee == "<init>"), "invalid constructor call")
            check(count <= 4 and not a & 15, "bad invoke-35c encoding")
            packed = words[pc + 2]
            check(packed >> (count * 4) == 0, "extra invoke registers")
            used = [(packed >> (4 * i)) & 15 for i in range(count)]
            max_out = max(max_out, count)
        else:
            raise ValueError(f"{name} at {pc}: unknown opcode {op:#x}")
        check(all(v < regs for v in used), f"{name} at {pc}: register out of bounds")
        previous_result = invoke_result
        pc += width

    check(pc == size and op in (0x0E, 0x0F, 0x11), "truncated code or fallthrough")
    check(outs == max_out, "bad outs_size")
    expected = {"main": 11, "getApplicationContext": 1, "getAttributionSource": 3}
    check(regs == expected.get(name, 2), "unexpected registers_size")
    check(targets <= starts - handlers - results, "branch into invalid instruction")
    check(tries == (4 if name == "main" else 0), "unexpected tries_size")
    if not tries:
        check(not handlers, "stray move-exception")
        return
    if size % 2:
        check(r.read("H") == (0,), "invalid try padding")
    regions = [r.read("IHH") for _ in range(tries)]
    base = r.pos
    count = r.uleb()
    offsets, entries = set(), set()
    for _ in range(count):
        offsets.add(r.pos - base)
        check(r.read("b") == (1,), "expected one typed catch")
        check(types[r.uleb()] == THROWABLE, "bad catch type")
        handler = r.uleb()
        check(handler in handlers, "invalid exception target")
        entries.add(handler)
    check(entries == handlers and len(entries) == count, "unmatched exception handler")
    end = 0
    for start, length, offset in regions:
        check(start >= end and length and start in starts, "invalid or overlapping try")
        end = start + length
        check(end == size or end in starts, "try end is not an instruction boundary")
        check(offset in offsets, "invalid handler offset")
        offsets.remove(offset)
    check(not offsets, "unused catch handler")


def verify(data):
    check(data[:8] == MAGIC, "bad DEX magic")
    check(struct.unpack_from("<I", data, 8)[0] == zlib.adler32(data[12:]), "Adler-32")
    check(data[12:32] == hashlib.sha1(data[32:]).digest(), "SHA-1")
    r = Reader(data, 32)
    check(r.read("5I") == (len(data), HEADER_SIZE, ENDIAN, 0, 0), "invalid DEX header")
    map_off, = r.read("I")
    tables = [r.read("II") for _ in range(6)]
    data_size, data_off = r.read("II")
    check(data_off + data_size == len(data) and data_size % 4 == 0, "invalid data section")

    # Reconstruct the map from actual references and consumed byte counts.
    sections = [(0, 0, 1, 0)]
    ids = []
    for kind, ((count, off), fmt) in enumerate(zip(tables, ("I", "I", "III", "HHI", "HHI", "8I")), 1):
        check(count and off == r.pos and off % 4 == 0, "invalid ID section")
        sections.append((kind, 0, count, off))
        ids.append([r.read(fmt) for _ in range(count)])
    string_ids, type_ids, proto_ids, field_ids, method_ids, defs = ids
    check(r.pos == data_off, "bad data_off")
    sections.append((STRING_DATA, 0, len(string_ids), r.pos))
    strings = []
    for off, in string_ids:
        check(off == r.pos, "bad string_data offset")
        strings.append(r.string())
    ordered([mutf8(s) for s in strings], "string_ids")
    ordered(type_ids, "type_ids")
    types = [strings[i] for i, in type_ids]
    check(all(t in ("I", "V") or t.startswith(("L", "[")) for t in types), "bad descriptor")

    lists = {0: ()}
    list_offsets = sorted({off for _, _, off in proto_ids if off})
    r.align()
    sections.append((TYPE_LIST, 0, len(list_offsets), r.pos))
    for off in list_offsets:
        r.align()
        check(off == r.pos, "bad type_list offset")
        count, = r.read("I")
        args = r.read(f"{count}H")
        check(args and all(types[i] != "V" for i in args), "invalid parameters")
        lists[off] = args
    ordered([(ret, lists[off]) for _, ret, off in proto_ids], "proto_ids")
    protos = []
    for desc, ret, off in proto_ids:
        proto = types[ret], tuple(types[i] for i in lists[off])
        check(strings[desc] == shorty(*proto), "invalid shorty")
        protos.append(proto)

    for table, name in ((field_ids, "field_ids"), (method_ids, "method_ids")):
        ordered([(owner, key, typ) for owner, typ, key in table], name)
        for owner, _, key in table:
            check(types[owner].startswith("L") and key < len(strings), "invalid member")
    fields = [types[typ] for _, typ, _ in field_ids]
    methods = [(strings[key], *protos[proto]) for _, proto, key in method_ids]
    ordered([entry[0] for entry in defs], "class_defs")
    check({types[d[0]] for d in defs} == set(CLASSES), "unexpected DEX classes")

    # Follow class_data_off first to get each code item's signature. Then
    # walk the code section in file order and prove the sections meet exactly.
    classes = Reader(data, defs[0][6])
    code = {}
    for owner, flags, parent, interfaces, src, annotations, off, values in defs:
        check(CLASSES[types[owner]] == types[parent] and flags == PUBLIC, "class hierarchy")
        check(not (interfaces or annotations or values) and src == NO_INDEX, "class metadata")
        check(off == classes.pos, "bad class_data offset")
        counts = [classes.uleb() for _ in range(4)]
        check(counts == ([0, 0, 1, 0] if types[owner] == CAPTURE else [0, 0, 1, 6]),
              "invalid class_data counts")
        for direct, count in ((True, counts[2]), (False, counts[3])):
            idx = 0
            for i in range(count):
                delta = classes.uleb()
                check(i == 0 or delta > 0, "duplicate encoded_method")
                idx += delta
                access, pc = classes.uleb(), classes.uleb()
                check(method_ids[idx][0] == owner and pc not in code, "invalid encoded_method")
                name = methods[idx][0]
                expected = PUBLIC | {"<init>": CONSTRUCTOR, "main": STATIC}.get(name, 0)
                check(access == expected and direct == (expected != PUBLIC), "bad method flags")
                code[pc] = idx, access

    r.align()
    sections.append((CODE, 0, len(code), r.pos))
    for off, (idx, flags) in sorted(code.items()):
        r.align()
        check(off == r.pos, "unaligned or misplaced code_item")
        verify_code(r, idx, flags, strings, types, fields, methods)
    check(r.pos == defs[0][6], "code and class_data boundaries")
    sections.append((CLASS_DATA, 0, len(defs), r.pos))
    classes.align()
    check(map_off == classes.pos, "unaligned or misplaced map_list")
    sections.append((MAP, 0, 1, map_off))
    check(classes.read("I") == (len(sections),), "map length")
    check([classes.read("HHII") for _ in sections] == sections, "map contents")
    check(classes.pos == len(data), "trailing data")


if __name__ == "__main__":
    dex = build()
    DEST.parent.mkdir(parents=True, exist_ok=True)
    DEST.write_bytes(dex)
    verify(DEST.read_bytes())
    print(f"Verified {DEST.name} ({len(dex)} bytes, SHA-1 {dex[12:32].hex()})")
