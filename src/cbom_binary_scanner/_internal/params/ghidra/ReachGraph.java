// Call graph for call-site reachability (dossier 0027): runs after CryptoFacts.java in the same
// headless session, so the auto-analysis is paid once.
//
//   analyzeHeadless ... -postScript CryptoFacts.java ... -postScript ReachGraph.java <out.json> [<roots.txt>]
//
// Output: {"functions": [name, ...], "edges": [[from, to], ...], "roots": [index, ...],
//          "imports": {index: [external name, ...]}}
// Functions are named as CryptoFacts.java names callers (Function.getName()); functions sharing
// a name are one node (conservative: their edges are merged).
//
// Edges from a function: every flow reference into a function (calls, jumps, resolved switch
// targets); every other reference to a function's entry (its address taken); and, for every
// reference to data, the code pointers inside the object there (a vtable, a Go itab or funcval,
// an OpenSSL method table, a C table of structs), one more object deep (the reachability study's
// tables2 mode). The object's extent: a structure or array Ghidra typed, else up to the next
// boundary -- the next symbol or the next address any code references -- capped at 64 KiB (the
// study measured no misses on C and Rust with 4 KiB; a larger cap only over-reaches). Ghidra
// types the members of an untyped C table one pointer at a time, so its own extent alone missed
// a function in the second field (crypto-bench/studies/nativereach n02, 2026-11-10). A thunk
// reaches the function it stands for.
//
// Roots: what the binary's headers make the loader start (<roots.txt>, written by the scanner,
// params/binary_roots.py: `entry=` file offsets of the entry point and TLS callbacks, `export=`
// names) and the functions the initialisation / finalisation tables point to (.init_array,
// .fini_array, .preinit_array, .ctors, .dtors; PE .CRT$X*; Mach-O __mod_init_func). Without
// <roots.txt>, Ghidra's external entry points -- which for an unstripped ELF executable include
// every global function, so they only over-reach. Language roots (Go's main.main and package
// inits) are added by the scanner (params/native_reach.py).
//@category CBOM

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

import java.io.*;
import java.util.*;

public class ReachGraph extends GhidraScript {

    private final Map<String, Integer> index = new LinkedHashMap<>();
    private final Set<Long> edges = new HashSet<>();
    private final StringBuilder edgeText = new StringBuilder();
    private final Map<Integer, TreeSet<String>> imports = new TreeMap<>();

    private int node(Function f) {
        return index.computeIfAbsent(f.getName(), k -> index.size());
    }

    private void edge(int from, Function to) {
        if (to == null) return;
        if (to.isThunk()) {
            Function real = to.getThunkedFunction(true);
            if (real != null && real.isExternal()) {
                imports.computeIfAbsent(from, k -> new TreeSet<>()).add(real.getName());
                return;
            }
            if (real != null) to = real;
        }
        if (to.isExternal()) {
            imports.computeIfAbsent(from, k -> new TreeSet<>()).add(to.getName());
            return;
        }
        int t = node(to);
        if (t == from) return;
        long key = ((long) from << 32) | t;
        if (edges.add(key)) {
            if (edgeText.length() > 0) edgeText.append(',');
            edgeText.append('[').append(from).append(',').append(t).append(']');
        }
    }

    private final TreeSet<Address> boundaries = new TreeSet<>();
    private static final long CAP = 64 * 1024;

    private Address extentEnd(Address lo) {
        Data data = currentProgram.getListing().getDataContaining(lo);
        if (data != null && (data.isStructure() || data.isArray()) && data.getLength() > 8) {
            return data.getMaxAddress();
        }
        MemoryBlock block = currentProgram.getMemory().getBlock(lo);
        Address end = block != null ? block.getEnd() : lo;
        Address next = boundaries.higher(lo);
        if (next != null && next.compareTo(end) <= 0) end = next.previous();
        try {
            Address capped = lo.addNoWrap(CAP - 1);
            if (capped.compareTo(end) < 0) end = capped;
        } catch (AddressOverflowException e) {
            // keep the block end
        }
        return end;
    }

    // What one data object points to: functions, and further data. Computed once per object
    // start (a large table is scanned once, not once per function that references it).
    private final Map<Address, List<Function>> codeMemo = new HashMap<>();
    private final Map<Address, List<Address>> dataMemo = new HashMap<>();

    private void scan(Address lo) {
        if (codeMemo.containsKey(lo)) return;
        List<Function> code = new ArrayList<>();
        List<Address> data = new ArrayList<>();
        Address hi = extentEnd(lo);
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        ReferenceManager refs = currentProgram.getReferenceManager();
        // Ghidra's own references from the object ...
        AddressIterator it = refs.getReferenceSourceIterator(new AddressSet(lo, hi), true);
        List<Address> targets = new ArrayList<>();
        while (it.hasNext()) {
            for (Reference ref : refs.getReferencesFrom(it.next())) targets.add(ref.getToAddress());
        }
        // ... and every pointer-sized value at an aligned offset in it: relocated pointers in
        // untyped data carry no reference (the native study read them the same way; nativereach
        // n02's table of structs, 2026-11-10).
        int size = currentProgram.getDefaultPointerSize();
        Memory memory = currentProgram.getMemory();
        AddressSpace space = lo.getAddressSpace();
        long first = (lo.getOffset() + size - 1) / size * size;
        for (long off = first; off + size - 1 <= hi.getOffset(); off += size) {
            try {
                long value = size == 8 ? memory.getLong(space.getAddress(off)) : memory.getInt(space.getAddress(off)) & 0xFFFFFFFFL;
                if (value != 0) targets.add(space.getAddress(value));
            } catch (Exception e) {
                // unreadable byte or not an address: not a pointer
            }
        }
        for (Address to : targets) {
            if (!to.isMemoryAddress() || !memory.contains(to)) continue;
            Function f = fm.getFunctionAt(to);
            if (f != null) code.add(f);
            else if (listing.getInstructionAt(to) == null) data.add(to);
        }
        codeMemo.put(lo, code);
        dataMemo.put(lo, data);
    }

    private void dataPointers(int from, Address target, int depth, Set<Address> seen) {
        if (!seen.add(target)) return;
        scan(target);
        for (Function f : codeMemo.get(target)) edge(from, f);
        if (depth < 2) {
            for (Address next : dataMemo.get(target)) dataPointers(from, next, depth + 1, seen);
        }
    }

    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        FunctionManager fm = currentProgram.getFunctionManager();
        ReferenceManager refs = currentProgram.getReferenceManager();
        Listing listing = currentProgram.getListing();

        // Boundaries of data objects: every symbol in non-executable memory, and every non-code
        // address any function references.
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            if (block.isExecute() || !block.isInitialized()) continue;
            SymbolIterator syms = currentProgram.getSymbolTable().getSymbolIterator(block.getStart(), true);
            while (syms.hasNext()) {
                Symbol s = syms.next();
                if (s.getAddress().compareTo(block.getEnd()) > 0) break;
                boundaries.add(s.getAddress());
            }
        }
        for (Function f : fm.getFunctions(true)) {
            AddressIterator it = refs.getReferenceSourceIterator(f.getBody(), true);
            while (it.hasNext()) {
                for (Reference ref : refs.getReferencesFrom(it.next())) {
                    Address to = ref.getToAddress();
                    if (to.isMemoryAddress() && !ref.getReferenceType().isFlow() && listing.getInstructionAt(to) == null) {
                        boundaries.add(to);
                    }
                }
            }
        }

        for (Function f : fm.getFunctions(true)) {
            if (monitor.isCancelled()) break;
            int from = node(f);
            if (f.isThunk()) {
                edge(from, f.getThunkedFunction(true));
                continue;
            }
            Set<Address> seen = new HashSet<>();
            AddressIterator it = refs.getReferenceSourceIterator(f.getBody(), true);
            while (it.hasNext()) {
                for (Reference ref : refs.getReferencesFrom(it.next())) {
                    Address to = ref.getToAddress();
                    if (to.isExternalAddress()) {
                        Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(to);
                        if (s != null) imports.computeIfAbsent(from, k -> new TreeSet<>()).add(s.getName());
                        continue;
                    }
                    if (!to.isMemoryAddress()) continue;
                    Function target = ref.getReferenceType().isFlow() ? fm.getFunctionContaining(to) : fm.getFunctionAt(to);
                    if (target != null) {
                        edge(from, target);
                    } else if (!ref.getReferenceType().isFlow() && listing.getInstructionAt(to) == null) {
                        dataPointers(from, to, 1, seen);
                    }
                }
            }
        }

        TreeSet<Integer> roots = new TreeSet<>();
        String[] args = getScriptArgs();
        File spec = args.length > 1 ? new File(args[1]) : null;
        if (spec != null && spec.isFile()) {
            for (String line : java.nio.file.Files.readAllLines(spec.toPath())) {
                if (line.startsWith("entry=") && line.length() > 6) {
                    for (String part : line.substring(6).split(",")) {
                        for (Address a : currentProgram.getMemory().locateAddressesForFileOffset(Long.parseLong(part.trim()))) {
                            Function f = fm.getFunctionContaining(a);
                            if (f != null) roots.add(node(f));
                        }
                    }
                } else if (line.startsWith("export=")) {
                    for (Symbol s : currentProgram.getSymbolTable().getSymbols(line.substring(7))) {
                        Function f = fm.getFunctionAt(s.getAddress());
                        if (f != null && !f.isExternal()) roots.add(node(f));
                    }
                }
            }
        } else {
            AddressIterator entries = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            while (entries.hasNext()) {
                Function f = fm.getFunctionAt(entries.next());
                if (f != null) roots.add(node(f));
            }
        }
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            String name = block.getName();
            boolean table = name.equals(".init_array") || name.equals(".fini_array")
                || name.equals(".preinit_array") || name.equals(".ctors") || name.equals(".dtors")
                || name.startsWith(".CRT$X") || name.contains("__mod_init_func")
                || name.contains("__init_offsets");
            if (!table || !block.isInitialized()) continue;
            AddressIterator it = refs.getReferenceSourceIterator(new AddressSet(block.getStart(), block.getEnd()), true);
            while (it.hasNext()) {
                for (Reference ref : refs.getReferencesFrom(it.next())) {
                    Function f = fm.getFunctionAt(ref.getToAddress());
                    if (f != null) roots.add(node(f));
                }
            }
        }

        StringBuilder sb = new StringBuilder("{\"functions\":[");
        boolean first = true;
        for (String name : index.keySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(name.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
        }
        sb.append("],\"edges\":[").append(edgeText).append("],\"roots\":[");
        first = true;
        for (int r : roots) {
            if (!first) sb.append(',');
            first = false;
            sb.append(r);
        }
        sb.append("],\"imports\":{");
        first = true;
        for (Map.Entry<Integer, TreeSet<String>> e : imports.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            sb.append('"').append(e.getKey()).append("\":[");
            boolean f2 = true;
            for (String n : e.getValue()) {
                if (!f2) sb.append(',');
                f2 = false;
                sb.append('"').append(n.replace("\\", "\\\\").replace("\"", "\\\"")).append('"');
            }
            sb.append(']');
        }
        sb.append("}}");
        try (Writer w = new BufferedWriter(new FileWriter(out))) {
            w.write(sb.toString());
        }
        println("REACHGRAPH functions=" + index.size() + " edges=" + edges.size() + " roots=" + roots.size());
    }
}
