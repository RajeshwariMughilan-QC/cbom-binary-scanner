// Ghidra post-script: the facts parameter rules are applied to (params/apply.py). Knows no crypto.
//
//   analyzeHeadless ... -postScript CryptoFacts.java <out.jsonl> [<callers>] [<struct types>]
//
// <callers> is a regex over function names, or `@crypto-callers` (the scanner's choice): only
// functions that call Go's crypto API or build a watched struct are decompiled -- the decisions
// an application makes -- not the crypto packages' own internals, and not the whole program.
//
// One JSON line per call:
//   {"caller": "main.main", "callee": "crypto/rsa.GenerateKey", "address": "004d03f0",
//    "args": [[...], [{"int": 3072}]]}
// and one per function that fills in a watched struct type (default crypto/tls.Config):
//   {"caller": "main.main", "struct": "crypto/tls.Config", "address": "...",
//    "fields": {"MinVersion": [{"int": 771}], "CipherSuites": [{"int": 49200}, {"int": 52393}]}}
//
// An argument's values come from the decompiler's P-code, never from guessing:
//   int  a constant                       str  a C or Go string at a constant address
//   len  a Go slice's length              fn   the function whose result the value is
//   sym  the named global or function a value points to or is read from
//   data the bytes a constant pointer points to in read-only data (a C list: dossier 0022)
//   mem  the constants the caller wrote into a stack local it passes the address of
// Multi-word Go values (slices, strings, interfaces) arrive as a PIECE of registers; their parts
// are read at their fixed offsets (slice: pointer 0, length 8; interface: itab 0, data 8). A value
// that is the enclosing function's own parameter is followed into every caller, MAX_DEPTH levels.
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.lang.ConstantPool;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.ExternalReference;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import java.io.FileWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class CryptoFacts extends GhidraScript {
    static final int MAX_DEPTH = 3, MAX_CALLERS = 64, MAX_VALUES = 32, DECOMPILE_SECONDS = 120;
    DecompInterface ifc;
    ConstantPool cpool;
    Memory memory;
    final Map<Function, HighFunction> cache = new HashMap<>();

    HighFunction high(Function f) {
        if (cache.containsKey(f)) return cache.get(f);
        DecompileResults r = ifc.decompileFunction(f, DECOMPILE_SECONDS, monitor);
        HighFunction h = (r != null && r.decompileCompleted()) ? r.getHighFunction() : null;
        cache.put(f, h);
        return h;
    }

    static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }

    static String val(String kind, String text) { return "{\"" + kind + "\": \"" + esc(text) + "\"}"; }
    static String num(String kind, long v) { return "{\"" + kind + "\": " + v + "}"; }

    // ---- reading the program -------------------------------------------------------------

    Address addressOf(long offset) {
        try {
            Address a = toAddr(offset);
            return a != null && memory.contains(a) ? a : null;
        } catch (Exception e) {
            return null;
        }
    }

    String cString(Address a) {
        if (a == null) return null;
        Data d = getDataAt(a);
        if (d != null && d.hasStringValue() && d.getValue() != null) return d.getValue().toString();
        try {
            byte[] buf = new byte[200];
            int n = memory.getBytes(a, buf);
            int len = 0;
            while (len < n && buf[len] >= 0x20 && buf[len] < 0x7f) len++;
            if (len >= 2 && len < n && buf[len] == 0) return new String(buf, 0, len, StandardCharsets.US_ASCII);
            // A Windows wide literal (L"AES"): printable ASCII in UTF-16LE, ending in a 0 unit.
            int units = 0;
            while (2 * units + 1 < n && buf[2 * units] >= 0x20 && buf[2 * units] < 0x7f && buf[2 * units + 1] == 0) units++;
            if (units >= 2 && 2 * units + 1 < n && buf[2 * units] == 0 && buf[2 * units + 1] == 0)
                return new String(buf, 0, 2 * units, StandardCharsets.UTF_16LE);
        } catch (MemoryAccessException | RuntimeException e) {
            // not readable: no string here
        }
        return null;
    }

    /** A name a user or the loader gave this address (not Ghidra's DAT_/PTR_ placeholders). */
    String symbolName(Address a) {
        if (a == null) return null;
        Symbol s = getSymbolAt(a);
        return s != null && s.getSource() != SourceType.DEFAULT ? s.getName() : null;
    }

    void addAddress(Address a, Set<String> out) {
        String name = symbolName(a);
        if (name == null) name = functionPointedTo(a);  // a func value: a static closure holding the code pointer
        if (name != null) out.add(val("sym", name));
        String s = cString(a);
        if (s != null) out.add(val("str", s));
    }

    /** The bytes a constant pointer points to in read-only data -- a `static const int[]` list
     *  given to the call (mbedTLS's cipher-suite and group lists, dossier 0022) -- MEM_SPAN at
     *  most: {"data": "2bc00000...", "be": 0}. Not for strings, code or writable data (a value
     *  there may change before the call). */
    void addData(Address a, Set<String> out) {
        if (a == null || cString(a) != null) return;
        MemoryBlock b = memory.getBlock(a);
        if (b == null || !b.isInitialized() || b.isExecute() || b.isWrite()) return;
        byte[] buf = new byte[(int) Math.min(MEM_SPAN, b.getEnd().subtract(a) + 1)];
        try {
            memory.getBytes(a, buf);
        } catch (MemoryAccessException e) {
            return;
        }
        StringBuilder hex = new StringBuilder();
        for (byte x : buf) hex.append(String.format("%02x", x & 0xff));
        out.add("{\"data\": \"" + hex + "\", \"be\": " + (currentProgram.getLanguage().isBigEndian() ? 1 : 0) + "}");
    }

    /** The function whose entry the pointer-sized word at `a` holds, if any. */
    String functionPointedTo(Address a) {
        if (a == null) return null;
        try {
            int size = currentProgram.getDefaultPointerSize();
            long target = size == 8 ? memory.getLong(a) : memory.getInt(a) & 0xffffffffL;
            Address t = addressOf(target);
            Function f = t == null ? null : getFunctionAt(t);
            return f != null ? f.getName() : null;
        } catch (MemoryAccessException | RuntimeException e) {
            return null;
        }
    }

    ConstantPool.Record cpRecord(PcodeOp op) {
        if (cpool == null || op == null || op.getOpcode() != PcodeOp.CPOOLREF) return null;
        long[] refs = new long[op.getNumInputs() - 1];
        for (int i = 1; i < op.getNumInputs(); i++) refs[i - 1] = op.getInput(i).getOffset();
        try { return cpool.getRecord(refs); } catch (Exception e) { return null; }
    }

    /** C++ (dossier 0031): a callee inside a namespace or class gets `"qname"` (its qualified
     *  name, `Botan::Cipher_Mode::create` -- `callee` alone is `create`, shared by many classes)
     *  and `"sig"` (the demangled prototype, which tells overloads apart and gives the parameter
     *  types the word layout comes from). Empty for C, whose functions are global. */
    String qualified(PcodeOp call) {
        if (call.getOpcode() != PcodeOp.CALL) return "";
        Function f = getFunctionAt(call.getInput(0).getAddress());
        if (f == null) return "";
        if (f.isThunk()) { Function t = f.getThunkedFunction(true); if (t != null) f = t; }
        String q = qname(f);
        if (q == null) return "";
        return ", \"qname\": \"" + esc(q) + "\", \"sig\": \"" + esc(f.getPrototypeString(false, false)) + "\"";
    }

    String calleeName(PcodeOp call) {
        if (call.getOpcode() == PcodeOp.CALL) {
            Function f = getFunctionAt(call.getInput(0).getAddress());
            // `call [IAT slot]` is a CALL to the slot's address: the import the slot holds.
            if (f == null) return importAt(call.getInput(0).getAddress());
            if (f.isThunk()) { Function t = f.getThunkedFunction(true); if (t != null) f = t; }
            return f.getName();
        }
        PcodeOp target = call.getInput(0).getDef();
        ConstantPool.Record r = cpRecord(target);
        if (r != null) return r.token;
        // A native call through a pointer slot (PE import table, GOT): the slot's import name.
        // The slot is read in place (`CALLIND [ram:IAT]`) or through a LOAD of its address.
        Address slot = null;
        if (call.getInput(0).isAddress()) slot = call.getInput(0).getAddress();
        else if (target != null && target.getOpcode() == PcodeOp.LOAD) {
            Long at = constantAddress(target.getInput(1));
            slot = at == null ? null : addressOf(at);
        }
        return importAt(slot);
    }

    /** The import a pointer slot holds (its external reference), else the slot's own name. */
    String importAt(Address slot) {
        if (slot == null) return null;
        for (Reference ref : getReferencesFrom(slot))
            if (ref.isExternalReference()) {
                Symbol s = getSymbolAt(ref.getToAddress());
                if (s != null) return s.getName();
            }
        return symbolName(slot);
    }

    static String typeName(Varnode v) {
        HighVariable h = v.getHigh();
        return h != null && h.getDataType() != null ? h.getDataType().getName() : "";
    }

    // ---- values ----------------------------------------------------------------------------

    /** The parts of a multi-word value built by PIECE, by byte offset (little end first). */
    static void components(Varnode v, int base, SortedMap<Integer, Varnode> out, int depth) {
        PcodeOp def = v.getDef();
        if (depth < 4 && def != null && def.getOpcode() == PcodeOp.PIECE) {
            Varnode hi = def.getInput(0), lo = def.getInput(1);
            components(lo, base, out, depth + 1);
            components(hi, base + lo.getSize(), out, depth + 1);
        } else {
            out.put(base, v);
        }
    }

    void resolve(Varnode v, int depth, Set<String> out, Set<Varnode> seen) {
        if (v == null || !seen.add(v) || out.size() > MAX_VALUES) return;
        if (v.isConstant()) {
            long c = v.getOffset();
            int size = v.getSize();
            out.add(num("int", size > 0 && size < 8 ? (c << (64 - 8 * size)) >> (64 - 8 * size) : c));
            if (size >= 4) {
                addAddress(addressOf(c), out);
                addData(addressOf(c), out);
            }
            return;
        }
        if (v.isAddress()) {  // a global read in place: its name
            addAddress(v.getAddress(), out);
            return;
        }
        PcodeOp def = v.getDef();
        if (def == null) {
            HighVariable hv = v.getHigh();
            if (hv instanceof HighParam && depth > 0) fromCallers(hv.getHighFunction().getFunction(), ((HighParam) hv).getSlot(), depth - 1, out);
            return;
        }
        if (def.getOpcode() == PcodeOp.PIECE && v.getSize() > 8) {
            composite(v, depth, out, seen);
            return;
        }
        switch (def.getOpcode()) {
            case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.SUBPIECE, PcodeOp.INDIRECT ->
                resolve(def.getInput(0), depth, out, seen);
            case PcodeOp.MULTIEQUAL -> { for (Varnode in : def.getInputs()) resolve(in, depth, out, seen); }
            case PcodeOp.PTRSUB -> {
                Varnode base = def.getInput(0), off = def.getInput(1);
                if (base.isConstant() && base.getOffset() == 0 && off.isConstant()) {
                    addAddress(addressOf(off.getOffset()), out);
                    addData(addressOf(off.getOffset()), out);
                }
            }
            case PcodeOp.LOAD -> {  // the value of a global: named by the global
                Varnode ptr = def.getInput(1);
                Long at = constantAddress(ptr);
                if (at != null) addAddress(addressOf(at), out);
            }
            case PcodeOp.CPOOLREF -> {
                ConstantPool.Record r = cpRecord(def);
                if (r == null) return;
                if (r.tag == ConstantPool.STRING_LITERAL && r.byteData != null) out.add(val("str", new String(r.byteData, StandardCharsets.UTF_8)));
                else if (r.tag == ConstantPool.PRIMITIVE) out.add(num("int", r.value));
                else if (r.token != null && r.tag == ConstantPool.POINTER_FIELD) out.add(val("sym", r.token));
            }
            case PcodeOp.CALL, PcodeOp.CALLIND -> {
                String n = calleeName(def);
                if (n != null) out.add(val("fn", n));
            }
            default -> { }
        }
    }

    /** A Go slice, string or interface: the parts that carry meaning. */
    void composite(Varnode v, int depth, Set<String> out, Set<Varnode> seen) {
        SortedMap<Integer, Varnode> parts = new TreeMap<>();
        components(v, 0, parts, 0);
        String type = typeName(v);
        if (type.startsWith("[]") || type.equals("string")) {
            Varnode len = parts.get(8);
            if (len != null) {
                Set<String> lens = new LinkedHashSet<>();
                resolve(len, depth, lens, new HashSet<>(seen));
                for (String s : lens) if (s.startsWith("{\"int\"")) out.add(s.replace("{\"int\"", "{\"len\""));
            }
            Varnode ptr = parts.get(0);
            if (ptr != null) resolve(ptr, depth, out, seen);
        } else {  // an interface: what the data word is, and the itab (names the concrete type)
            for (Varnode part : parts.values()) resolve(part, depth, out, seen);
        }
    }

    static Long constantAddress(Varnode v) {
        if (v.isConstant()) return v.getOffset();
        PcodeOp d = v.getDef();
        if (d == null) return null;
        if (d.getOpcode() == PcodeOp.PTRSUB && d.getInput(0).isConstant() && d.getInput(0).getOffset() == 0 && d.getInput(1).isConstant())
            return d.getInput(1).getOffset();
        if (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST) return constantAddress(d.getInput(0));
        return null;
    }

    void fromCallers(Function f, int slot, int depth, Set<String> out) {
        int seen = 0;
        for (Reference ref : getReferencesTo(f.getEntryPoint())) {
            if (!ref.getReferenceType().isCall() || ++seen > MAX_CALLERS) continue;
            Function caller = getFunctionContaining(ref.getFromAddress());
            HighFunction h = caller == null ? null : high(caller);
            if (h == null) continue;
            Iterator<PcodeOpAST> it = h.getPcodeOps(ref.getFromAddress());
            while (it.hasNext()) {
                PcodeOpAST op = it.next();
                if (op.getOpcode() == PcodeOp.CALL && op.getNumInputs() > slot + 1)
                    resolve(op.getInput(slot + 1), depth, out, new HashSet<>());
            }
        }
    }

    // ---- memory a call is given a pointer to -----------------------------------------------

    static final int MEM_SPAN = 256;

    static long signExtend(long v, int bytes) {
        return bytes >= 8 ? v : (v << (64 - 8 * bytes)) >> (64 - 8 * bytes);
    }

    boolean isStackBase(Varnode b) {
        if (b == null || !b.isRegister()) return false;
        ghidra.program.model.lang.Register sp = currentProgram.getCompilerSpec().getStackPointer();
        return sp != null && b.getAddress().equals(sp.getAddress());
    }

    /** The stack offset a pointer value is, through copies: `&local_58` is PTRSUB(SP, -0x58). */
    Long stackOffset(Varnode v) {
        for (int i = 0; i < 6 && v != null; i++) {
            if (v.getAddress().isStackAddress()) return null;  // the variable, not its address
            PcodeOp d = v.getDef();
            if (d == null) return null;
            int op = d.getOpcode();
            if ((op == PcodeOp.PTRSUB || op == PcodeOp.INT_ADD) && d.getInput(1).isConstant() && isStackBase(d.getInput(0)))
                return signExtend(d.getInput(1).getOffset(), d.getInput(1).getSize());
            if (op == PcodeOp.COPY || op == PcodeOp.CAST) v = d.getInput(0);
            else return null;
        }
        return null;
    }

    /** The bytes of a value loaded from read-only data at a constant address, in memory order
     *  (16 at most): a compiler's constant pool. GCC merges `conf.max_tls_version = 0x304;
     *  conf.min_tls_version = 0x303` into one 8-byte load from .rodata and one store (dossier
     *  0022); vector stores fill a struct from a 16-byte constant. Null for anything else. */
    byte[] readOnlyBytes(Varnode val) {
        Address a = null;
        if (val.isAddress()) a = val.getAddress();
        else if (val.getDef() != null && val.getDef().getOpcode() == PcodeOp.LOAD) {
            Long at = constantAddress(val.getDef().getInput(1));
            a = at == null ? null : addressOf(at);
        }
        MemoryBlock b = a == null ? null : memory.getBlock(a);
        if (b == null || !b.isInitialized() || b.isWrite() || b.isExecute() || val.getSize() > 16) return null;
        byte[] buf = new byte[val.getSize()];
        try {
            memory.getBytes(a, buf);
        } catch (MemoryAccessException e) {
            return null;
        }
        return buf;
    }

    /** The value of a 16-byte-at-most varnode built only from constants and read-only data, or
     *  null. The decompiler models a vector store over a struct as one wide value:
     *  `psa_key_attributes_t a = INIT; a.alg = GCM` at -O2 becomes `PIECE(0, ram[.rodata]) << 32`
     *  stored at offset 4 (dossier 0022). Folds copies, pieces, shifts, OR / XOR / ADD, zero
     *  extension; nothing else. */
    java.math.BigInteger constantValue(Varnode v, int depth) {
        if (v == null || v.getSize() > 16 || depth > 8) return null;
        java.math.BigInteger mask = java.math.BigInteger.ONE.shiftLeft(8 * v.getSize()).subtract(java.math.BigInteger.ONE);
        if (v.isConstant()) return java.math.BigInteger.valueOf(v.getOffset()).and(mask);
        byte[] bytes = readOnlyBytes(v);
        if (bytes != null) {
            byte[] be = currentProgram.getLanguage().isBigEndian() ? bytes : reversed(bytes);
            return new java.math.BigInteger(1, be);
        }
        PcodeOp d = v.getDef();
        if (d == null) return null;
        int op = d.getOpcode();
        if (op == PcodeOp.COPY || op == PcodeOp.CAST || op == PcodeOp.INT_ZEXT) return constantValue(d.getInput(0), depth + 1);
        java.math.BigInteger a = constantValue(d.getInput(0), depth + 1);
        java.math.BigInteger b = d.getNumInputs() > 1 ? constantValue(d.getInput(1), depth + 1) : null;
        if (a == null || b == null) return null;
        java.math.BigInteger r;
        if (op == PcodeOp.PIECE) r = a.shiftLeft(8 * d.getInput(1).getSize()).or(b);
        else if (op == PcodeOp.SUBPIECE) r = a.shiftRight(8 * b.intValue());
        else if (op == PcodeOp.INT_LEFT && b.intValue() < 128) r = a.shiftLeft(b.intValue());
        else if (op == PcodeOp.INT_RIGHT && b.intValue() < 128) r = a.shiftRight(b.intValue());
        else if (op == PcodeOp.INT_OR) r = a.or(b);
        else if (op == PcodeOp.INT_XOR) r = a.xor(b);
        else if (op == PcodeOp.INT_ADD) r = a.add(b);
        else return null;
        return r.and(mask);
    }

    static byte[] reversed(byte[] b) {
        byte[] r = new byte[b.length];
        for (int i = 0; i < b.length; i++) r[i] = b[b.length - 1 - i];
        return r;
    }

    /** A pointer to a stack local (a struct, or one DWORD) given to a call: the constants this
     *  function writes into that memory before the call, as [offset, size, value] from the
     *  pointer, with the program's pointer size so a reader can pick the struct's layout:
     *  {"mem": [[0, 4, 4], [48, 4, 2048]], "ptr": 8}. Only constants; nothing is guessed. */
    void stackMemory(HighFunction h, PcodeOp call, Varnode arg, Set<String> out) {
        Long base = stackOffset(arg);
        if (base == null) return;
        Address at = call.getSeqnum().getTarget();
        List<String> cells = new ArrayList<>();
        Iterator<PcodeOpAST> it = h.getPcodeOps();
        while (it.hasNext()) {
            PcodeOpAST op = it.next();
            if (op.getSeqnum().getTarget().compareTo(at) >= 0) continue;
            Varnode o = op.getOutput();
            Long off = null;
            Varnode val = null;
            int code = op.getOpcode();
            if (o != null && o.getAddress().isStackAddress() && code != PcodeOp.INDIRECT && code != PcodeOp.MULTIEQUAL) {
                off = signExtend(o.getAddress().getOffset(), o.getAddress().getAddressSpace().getSize() / 8);
                val = code == PcodeOp.COPY ? op.getInput(0) : o;  // else the value the op computes
            } else if (op.getOpcode() == PcodeOp.STORE) {
                off = stackOffset(op.getInput(1));
                val = op.getInput(2);
            }
            if (off == null || val == null) continue;
            long rel = off - base;
            if (rel < 0 || rel + val.getSize() > MEM_SPAN) continue;
            if (val.isConstant() && val.getSize() <= 8) {
                cells.add("[" + rel + ", " + val.getSize() + ", " + val.getOffset() + "]");
                continue;
            }
            java.math.BigInteger value = constantValue(val, 0);
            byte[] bytes = value == null ? null : new byte[val.getSize()];  // memory order
            for (int i = 0; bytes != null && i < bytes.length; i++) {
                int shift = currentProgram.getLanguage().isBigEndian() ? bytes.length - 1 - i : i;
                bytes[i] = value.shiftRight(8 * shift).byteValue();
            }
            for (int i = 0; bytes != null && i < bytes.length; i += 8) {
                long number = 0;
                int width = Math.min(8, bytes.length - i);
                for (int k = 0; k < width; k++) number |= (bytes[i + k] & 0xffL) << (8 * k);
                cells.add("[" + (rel + i) + ", " + width + ", " + Long.toUnsignedString(number) + "]");
            }
        }
        if (!cells.isEmpty())
            out.add("{\"mem\": [" + String.join(", ", cells) + "], \"ptr\": " + currentProgram.getDefaultPointerSize() + "}");
    }

    // ---- struct literals -----------------------------------------------------------------

    /** (base pointer, byte offset) of a STORE's address: PTRSUB/INT_ADD chains over a typed base. */
    static Object[] fieldAddress(Varnode v) {
        long offset = 0;
        for (int i = 0; i < 8 && v != null; i++) {
            PcodeOp d = v.getDef();
            if (d == null) break;
            int op = d.getOpcode();
            if ((op == PcodeOp.PTRSUB || op == PcodeOp.INT_ADD) && d.getInput(1).isConstant()) {
                offset += d.getInput(1).getOffset();
                v = d.getInput(0);
            } else if (op == PcodeOp.COPY || op == PcodeOp.CAST) {
                v = d.getInput(0);
            } else break;
        }
        return new Object[] {v, offset};
    }

    static DataType pointee(Varnode v) {
        HighVariable h = v == null ? null : v.getHigh();
        DataType t = h == null ? null : h.getDataType();
        while (t instanceof TypeDef td) t = td.getBaseDataType();
        return t instanceof Pointer p ? p.getDataType() : null;
    }

    /** The newobject CALL a pointer value came from, through copies and phi merges. */
    static PcodeOp allocation(Varnode v, int depth) {
        if (v == null || depth > 6) return null;
        PcodeOp d = v.getDef();
        if (d == null) return null;
        if (d.getOpcode() == PcodeOp.CALL) return d;
        if (d.getOpcode() == PcodeOp.COPY || d.getOpcode() == PcodeOp.CAST || d.getOpcode() == PcodeOp.INDIRECT
                || d.getOpcode() == PcodeOp.PTRSUB || d.getOpcode() == PcodeOp.PTRADD)  // array -> first element
            return allocation(d.getInput(0), depth + 1);
        if (d.getOpcode() == PcodeOp.MULTIEQUAL)
            for (Varnode in : d.getInputs()) { PcodeOp a = allocation(in, depth + 1); if (a != null) return a; }
        return null;
    }

    void structs(Function f, HighFunction h, Set<String> watched, FileWriter w) throws Exception {
        // Stores into memory a newobject returned: the backing arrays of slice fields.
        Map<PcodeOp, SortedMap<Long, Varnode>> arrays = new HashMap<>();
        Map<String, Map<String, Set<String>>> found = new LinkedHashMap<>();
        Map<String, String> where = new HashMap<>();
        List<PcodeOpAST> stores = new ArrayList<>();
        Iterator<PcodeOpAST> it = h.getPcodeOps();
        while (it.hasNext()) { PcodeOpAST op = it.next(); if (op.getOpcode() == PcodeOp.STORE) stores.add(op); }
        for (PcodeOpAST op : stores) {
            Object[] fa = fieldAddress(op.getInput(1));
            PcodeOp alloc = allocation((Varnode) fa[0], 0);
            if (alloc != null) arrays.computeIfAbsent(alloc, k -> new TreeMap<>()).put((Long) fa[1], op.getInput(2));
        }
        for (PcodeOpAST op : stores) {
            Object[] fa = fieldAddress(op.getInput(1));
            DataType t = pointee((Varnode) fa[0]);
            if (!(t instanceof Structure st) || !watched.contains(st.getName())) continue;
            long off = (Long) fa[1];
            DataTypeComponent c = st.getComponentContaining((int) off);
            if (c == null || c.getFieldName() == null) continue;
            Map<String, Set<String>> fields = found.computeIfAbsent(st.getName(), k -> new LinkedHashMap<>());
            where.putIfAbsent(st.getName(), op.getSeqnum().getTarget().toString());
            Set<String> values = fields.computeIfAbsent(c.getFieldName(), k -> new LinkedHashSet<>());
            long inner = off - c.getOffset();
            DataType ft = c.getDataType();
            boolean slice = ft.getName().startsWith("[]");
            if (slice && inner == 0) elements(op.getInput(2), arrays, values);   // the data pointer
            else if (!slice) resolve(op.getInput(2), 0, values, new HashSet<>());
        }
        for (Map.Entry<String, Map<String, Set<String>>> e : found.entrySet()) {
            StringBuilder b = new StringBuilder("{\"caller\": \"" + esc(f.getName()) + "\", \"struct\": \"" + esc(e.getKey())
                + "\", \"address\": \"" + where.get(e.getKey()) + "\", \"fields\": {");
            boolean first = true;
            for (Map.Entry<String, Set<String>> fe : e.getValue().entrySet()) {
                if (fe.getValue().isEmpty()) continue;
                b.append(first ? "" : ", ").append("\"").append(esc(fe.getKey())).append("\": [").append(String.join(", ", fe.getValue())).append("]");
                first = false;
            }
            w.write(b.append("}}\n").toString());
        }
    }

    /** The elements of a slice's backing array: stored into a fresh object, or static data. */
    void elements(Varnode dataPtr, Map<PcodeOp, SortedMap<Long, Varnode>> arrays, Set<String> out) {
        DataType at = pointee(dataPtr);
        int elem = at instanceof Array arr ? arr.getElementLength() : 2;
        PcodeOp alloc = allocation(dataPtr, 0);
        if (alloc != null && arrays.containsKey(alloc)) {
            for (Map.Entry<Long, Varnode> e : arrays.get(alloc).entrySet()) {
                Varnode v = e.getValue();
                if (!v.isConstant()) continue;
                long c = v.getOffset();
                for (int i = 0; i < v.getSize() / elem; i++)  // one store may write several elements
                    out.add(num("int", (c >>> (8 * elem * i)) & ((1L << (8 * elem)) - 1)));
            }
            return;
        }
        Long at0 = constantAddress(dataPtr);
        Address a = at0 == null ? null : addressOf(at0);
        int count = at instanceof Array arr ? arr.getNumElements() : 0;
        for (int i = 0; a != null && i < count; i++) {
            try {
                long v = elem == 2 ? memory.getShort(a.add((long) i * elem)) & 0xffff : memory.getInt(a.add((long) i * elem)) & 0xffffffffL;
                out.add(num("int", v));
            } catch (MemoryAccessException e) {
                return;
            }
        }
    }

    // ---- driver ----------------------------------------------------------------------------

    // Code referenced only by address is not made a function by auto-analysis (main in a stripped
    // -O2 ELF, reached from _start by LEA RDI). Every such target in executable memory becomes one.
    int createReferencedFunctions() {
        String proc = currentProgram.getLanguage().getProcessor().toString();
        if (proc.equals("JVM") || proc.equals("Dalvik")) return 0;
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();
        Set<Address> targets = new TreeSet<>();
        for (Instruction ins : listing.getInstructions(true)) {
            for (Reference r : ins.getReferencesFrom()) {
                Address to = r.getToAddress();
                MemoryBlock b = memory.getBlock(to);
                if (to.isMemoryAddress() && b != null && b.isExecute() && fm.getFunctionContaining(to) == null) targets.add(to);
            }
        }
        int created = 0;
        for (Address to : targets) {
            if (fm.getFunctionContaining(to) != null) continue;
            if (listing.getInstructionAt(to) == null && !disassemble(to)) continue;
            if (createFunction(to, null) != null) created++;
        }
        return created;
    }

    static final java.util.regex.Pattern CRYPTO_API =
        java.util.regex.Pattern.compile("^(crypto(/(?!internal/)[\\w/]+)?|golang\\.org/x/crypto/[\\w/]+"
            + "|github\\.com/golang-jwt/jwt(/v\\d+)?|github\\.com/dgrijalva/jwt-go(/v\\d+)?)\\..*");
    // JWT libraries choose the signing algorithm (dossier 0019 catch-up): their callers are the
    // application, their own code is not.
    static final java.util.regex.Pattern CRYPTO_IMPL =
        java.util.regex.Pattern.compile("^(crypto[./]|golang\\.org/x/crypto/|vendor/golang\\.org/x/crypto/"
            + "|github\\.com/golang-jwt/|github\\.com/dgrijalva/jwt-go).*");

    /** Functions that call crypto API or reference a watched struct's type descriptor. */
    Set<Function> cryptoCallers(Set<String> watched) {
        FunctionManager fm = currentProgram.getFunctionManager();
        Set<Function> out = new HashSet<>();
        List<Address> targets = new ArrayList<>();
        for (Function g : fm.getFunctions(true)) if (CRYPTO_API.matcher(g.getName()).matches()) targets.add(g.getEntryPoint());
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false))
            for (String w : watched) if (s.getName().startsWith(w + "___") || s.getName().equals("type:" + w)) targets.add(s.getAddress());
        for (Address t : targets) {
            for (Reference r : getReferencesTo(t)) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                if (f != null && !f.isThunk() && !CRYPTO_IMPL.matcher(f.getName()).matches()) out.add(f);
            }
        }
        return out;
    }

    /** A native symbol in its C spelling: no ELF version or 32-bit stdcall `@16`, no Mach-O `_`,
     *  PE `__imp_` or both (`__imp__CryptGenKey@16`). */
    static String cName(String name, Set<String> api) {
        String n = name.indexOf('@') > 0 ? name.substring(0, name.indexOf('@')) : name;
        for (String prefix : new String[] {"__imp__", "__imp_", "_"})
            if (n.startsWith(prefix) && api.contains(n.substring(prefix.length()))) return n.substring(prefix.length());
        return n;
    }

    /** One of the API names: by its C spelling, or -- C++ (dossier 0031) -- its qualified name. */
    static boolean named(Function f, Set<String> api) {
        String q = qname(f);
        return api.contains(cName(f.getName(), api)) || (q != null && api.contains(q));
    }

    /** `Botan::Cipher_Mode::create` for a function in a namespace or class (an import's library
     *  namespace dropped); null for a plain C function. */
    static String qname(Function f) {
        Namespace ns = f.getParentNamespace();
        if (ns == null || ns.isGlobal()) return null;
        String q = f.getName(true);
        if (f.isExternal() && q.contains("::")) q = q.substring(q.indexOf("::") + 2);
        return q.contains("::") ? q : null;
    }

    /** `@callers-of-file:<path>` (C and other native code): functions that call one of the API
     *  names listed in the file, one per line -- through a PLT thunk, an import-table slot or
     *  directly. A function that is itself one of the names (the library's own code) is not a
     *  caller of interest. The list is a file because a regex of it would not survive the
     *  Windows launcher's argument handling. */
    Set<Function> callersOf(Set<String> api) {
        FunctionManager fm = currentProgram.getFunctionManager();
        List<Address> targets = new ArrayList<>();
        for (Function g : fm.getFunctions(true)) {
            // A wrapper compiled to one jump (`return EC_KEY_new_by_curve_name(nid)` at -O2) is a
            // thunk of the API: its callers make the call, with their own arguments.
            Function t = g.isThunk() ? g.getThunkedFunction(true) : null;
            if (named(g, api) || (t != null && named(t, api))) targets.add(g.getEntryPoint());
        }
        for (Function g : fm.getExternalFunctions()) if (named(g, api)) targets.add(g.getEntryPoint());
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(false))
            if (api.contains(cName(s.getName(), api))) targets.add(s.getAddress());
        // Import-table slots keep a placeholder label (PTR_CryptGenKey_1400081c8); their external
        // reference names the import. A slot is a target; an instruction calling out directly is
        // in a caller.
        Set<Function> out = new HashSet<>();
        ghidra.program.model.symbol.ReferenceIterator ext = currentProgram.getReferenceManager().getExternalReferences();
        while (ext.hasNext()) {
            Reference r = ext.next();
            if (!(r instanceof ExternalReference er) || er.getExternalLocation() == null) continue;
            if (!api.contains(cName(er.getExternalLocation().getLabel(), api))) continue;
            Function f = fm.getFunctionContaining(r.getFromAddress());
            if (f == null) targets.add(r.getFromAddress());
            else if (!f.isThunk() && !api.contains(cName(f.getName(), api))) out.add(f);
        }
        for (Address t : targets) {
            for (Reference r : getReferencesTo(t)) {
                Function f = fm.getFunctionContaining(r.getFromAddress());
                if (f != null && !f.isThunk() && !api.contains(cName(f.getName(), api))) out.add(f);
            }
        }
        return out;
    }

    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        String only = a.length > 1 && !a[1].isEmpty() ? a[1] : null;
        // Struct types: comma-separated, and Windows' analyzeHeadless.bat splits an argument at its
        // commas, so every argument from the third on is read.
        Set<String> watched = new HashSet<>();
        for (int i = 2; i < a.length; i++) for (String t : a[i].split(",")) if (!t.isBlank()) watched.add(t.trim());
        if (watched.isEmpty()) watched.add("crypto/tls.Config");
        memory = currentProgram.getMemory();
        ifc = new DecompInterface();
        ifc.toggleCCode(false);
        ifc.openProgram(currentProgram);
        try { cpool = currentProgram.getCompilerSpec().getPcodeInjectLibrary().getConstantPool(currentProgram); }
        catch (Exception e) { cpool = null; }
        int calls = 0, failed = 0, functions = 0;
        int created = createReferencedFunctions();
        Set<Function> selected = null;
        if ("@crypto-callers".equals(only)) selected = cryptoCallers(watched);
        else if (only != null && only.startsWith("@callers-of-file:")) {
            Set<String> api = new HashSet<>();
            for (String line : java.nio.file.Files.readAllLines(java.nio.file.Path.of(only.substring(17)), StandardCharsets.UTF_8))
                if (!line.isBlank()) api.add(line.strip());
            selected = callersOf(api);
        }
        try (FileWriter w = new FileWriter(a[0], StandardCharsets.UTF_8, true)) {
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                if (f.isExternal() || f.isThunk()) continue;
                if (selected != null ? !selected.contains(f) : only != null && !f.getName().matches(only)) continue;
                functions++;
                HighFunction h = high(f);
                if (h == null) { failed++; continue; }
                Iterator<PcodeOpAST> it = h.getPcodeOps();
                while (it.hasNext()) {
                    PcodeOpAST op = it.next();
                    if (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND) continue;
                    String callee = calleeName(op);
                    if (callee == null) continue;
                    StringBuilder line = new StringBuilder("{\"caller\": \"" + esc(f.getName()) + "\", \"callee\": \"" + esc(callee)
                        + "\"" + qualified(op) + ", \"address\": \"" + op.getSeqnum().getTarget()
                        + "\", \"ptr\": " + currentProgram.getDefaultPointerSize() + ", \"args\": [");
                    for (int i = 1; i < op.getNumInputs(); i++) {
                        Set<String> vals = new LinkedHashSet<>();
                        resolve(op.getInput(i), MAX_DEPTH, vals, new HashSet<>());
                        stackMemory(h, op, op.getInput(i), vals);
                        line.append(i > 1 ? ", " : "").append("[").append(String.join(", ", vals)).append("]");
                    }
                    w.write(line.append("]}\n").toString());
                    calls++;
                }
                structs(f, h, watched, w);
            }
        }
        println("CRYPTOFACTS program=" + currentProgram.getName() + " functions=" + functions + " created=" + created
            + " decompile_failed=" + failed + " calls=" + calls);
    }
}
