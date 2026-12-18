// AuditFacts.java - deterministic fact export for the audit fact warehouse (A2).
//
// Exports relations, not code: call edges, data/string/import references,
// entry roots, and the imports table, as TSVs the operator loads into SQLite
// (facts.py). The design follows the REWiki fact-warehouse pattern and
// reverify's semantic layer (MIT) - extract facts deterministically into a
// queryable store, let the agent query the store instead of eyeballing the
// binary, and label Ghidra-derived graph facts as derived, never as
// byte-verified. Reimplemented here; no code copied from either.
//
// This script is read-only against the program and is meant to run as a
// post-script over an EXISTING analyzed project:
//   analyzeHeadless <projdir> <proj> -scriptPath ... -process <name>
//                   -noanalysis -postScript AuditFacts.java <outdir>
// That mode is the point: a binary whose analysis already finished (the title
// included) needs a facts pass over the saved project, not a second
// multi-hour analysis. It also works after -import, for binaries analyzed
// from scratch later.
//
// Honesty tiers, kept in the data itself:
//  - kind=direct/thunk/import edges come from Ghidra's recovered references.
//    They're as good as Ghidra's function recovery, which is good but not
//    proof: a missed function means missed edges.
//  - kind=indirect edges have no target. A computed call site is a fact; what
//    it reaches at runtime is not, and this script doesn't guess. Vtable and
//    callback pointers show up in refs.tsv as kind=function, so "only
//    reachable through a data pointer" stays visible instead of vanishing.
//  - Tail calls through computed jumps aren't edges (only thunk jumps are,
//    via kind=thunk_target). Jump/fallthrough flow stays out entirely;
//    intra-function flow would bury the relations that matter.
//
// Addresses use Ghidra's Address.toString() exactly, matching
// AuditDecompileAll.java and the ledger's functions.address, so joins work
// without normalization games. Fields are backslash-escaped (\t \n \r \\)
// and string values are capped; facts.py unescapes on load.
//
// Args: outdir
// @category Audit
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

public class AuditFacts extends GhidraScript {
  static final int STRING_CAP = 240;
  static final Pattern TLS_CB = Pattern.compile("(?i)tls[_\\.]?callbacks?");
  static final Pattern DLLMAIN = Pattern.compile("(?i)^(dllmain|dllentrypoint|_dllmaincrtstartup|dllmaincrtstartup)$");

  static String esc(String s) {
    if (s == null) return "";
    StringBuilder b = new StringBuilder(s.length());
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '\\': b.append("\\\\"); break;
        case '\t': b.append("\\t"); break;
        case '\n': b.append("\\n"); break;
        case '\r': b.append("\\r"); break;
        default:
          // Control chars become visible escapes; a hidden byte in a string
          // is evidence, and TSV shouldn't be where it disappears.
          if (c < 0x20 || c == 0x7f) b.append(String.format("\\x%02x", (int) c));
          else b.append(c);
      }
    }
    return b.toString();
  }
  static String a(Address x) { return x == null ? "" : x.toString(); }
  static PrintWriter writer(File f) throws Exception {
    return new PrintWriter(new BufferedWriter(
        new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8), 1 << 20));
  }
  static void row(PrintWriter w, String... cols) {
    for (int i = 0; i < cols.length; i++) { if (i > 0) w.print('\t'); w.print(esc(cols[i])); }
    w.println();
  }

  // One import, resolved once so edges/refs/imports all spell it the same way.
  static class Imp { String library = "", name = "", iat = "", external = "", thunk = ""; }

  @Override public void run() throws Exception {
    long t0 = System.currentTimeMillis();
    File outdir = new File(getScriptArgs()[0]);
    outdir.mkdirs();
    FunctionManager fm = currentProgram.getFunctionManager();
    ReferenceManager rm = currentProgram.getReferenceManager();
    SymbolTable st = currentProgram.getSymbolTable();
    Listing listing = currentProgram.getListing();
    Memory mem = currentProgram.getMemory();

    // ---- functions and thunks -------------------------------------------
    Map<String, Function> fnAt = new HashMap<>();
    List<Function> thunks = new ArrayList<>();
    long fnInternal = 0, fnExternal = 0;
    for (Function f : fm.getFunctions(true)) {
      fnAt.put(a(f.getEntryPoint()), f);
      if (f.isExternal()) fnExternal++;
      else if (f.isThunk()) thunks.add(f);
      else fnInternal++;
    }

    // ---- imports ---------------------------------------------------------
    // Keyed every way a reference might reach one: IAT slot address and
    // EXTERNAL space address. Thunk address is filled in from the thunk list.
    List<Imp> imports = new ArrayList<>();
    Map<String, Imp> impByAddr = new HashMap<>();
    ExternalManager em = currentProgram.getExternalManager();
    for (String lib : em.getExternalLibraryNames()) {
      ExternalLocationIterator it = em.getExternalLocations(lib);
      while (it.hasNext()) {
        ExternalLocation el = it.next();
        Imp im = new Imp();
        im.library = el.getLibraryName() == null ? lib : el.getLibraryName();
        im.name = el.getLabel();
        if (im.name == null || im.name.isEmpty()) im.name = el.getOriginalImportedName();
        if ((im.name == null || im.name.isEmpty()) && el.getSymbol() != null) im.name = el.getSymbol().getName();
        if (im.name == null) im.name = "";
        // ExternalLocation.getAddress() is not a PE import slot. Accept only a
        // unique data pointer in the PE's declared import address table.
        if (el.getExternalSpaceAddress() != null && currentProgram.getExecutableFormat().startsWith("Portable Executable")) {
          Set<String> slots = new HashSet<>();
          try {
            Address base = currentProgram.getImageBase();
            Address opt = base.add(Integer.toUnsignedLong(mem.getInt(base.add(60))) + 24);
            int magic = Short.toUnsignedInt(mem.getShort(opt));
            int width = magic == 0x20b ? 8 : 4;
            int dirs = width == 8 ? 112 : 96;
            if ((magic == 0x20b || magic == 0x10b) && mem.getInt(opt.add(dirs-4)) > 12) {
              Address entry = opt.add(dirs + 12*8);
              long begin = Integer.toUnsignedLong(mem.getInt(entry));
              long size = Integer.toUnsignedLong(mem.getInt(entry.add(4)));
              ReferenceIterator incoming = rm.getReferencesTo(el.getExternalSpaceAddress());
              while (incoming.hasNext()) {
                Reference ref = incoming.next();
                Address site = ref.getFromAddress();
                if (!site.getAddressSpace().equals(base.getAddressSpace()) || ref.getReferenceType() != RefType.DATA) continue;
                long off = site.subtract(base) - begin;
                if (begin > 0 && off >= 0 && off+width <= size && off%width == 0 && mem.contains(site))
                  slots.add(a(site));
              }
            }
          } catch (MemoryAccessException | AddressOutOfBoundsException ex) {
            slots.clear();
          }
          if (slots.size() == 1) im.iat = slots.iterator().next();
        }
        im.external = a(el.getExternalSpaceAddress());
        imports.add(im);
        if (!im.iat.isEmpty()) impByAddr.put(im.iat, im);
        if (!im.external.isEmpty()) impByAddr.put(im.external, im);
      }
    }
    // Thunk -> what it really reaches (import usually, internal fn sometimes)
    Map<String, Imp> thunkImport = new HashMap<>();
    Map<String, Function> thunkTarget = new HashMap<>();
    for (Function th : thunks) {
      Function tgt = th.getThunkedFunction(true);
      if (tgt == null) continue;
      thunkTarget.put(a(th.getEntryPoint()), tgt);
      Imp im = impByAddr.get(a(tgt.getEntryPoint()));
      if (im == null && tgt.isExternal()) {   // external fn with no ExternalLocation row
        im = new Imp(); im.name = tgt.getName(); im.external = a(tgt.getEntryPoint());
        imports.add(im); impByAddr.put(im.external, im);
      }
      if (im != null) { thunkImport.put(a(th.getEntryPoint()), im); if (im.thunk.isEmpty()) im.thunk = a(th.getEntryPoint()); }
    }
    imports.sort(Comparator.comparing((Imp i) -> i.library.toLowerCase())
                           .thenComparing(i -> i.name.toLowerCase()));

    // ---- strings ----------------------------------------------------------
    // Defined string data only. A string Ghidra never defined isn't here, and
    // neither is a stack-built one; the packet should say so rather than
    // letting an empty result read as "no such string in the binary."
    Map<String, String[]> strings = new LinkedHashMap<>();  // addr -> {value,length,truncated}
    DataIterator dit = listing.getDefinedData(true);
    while (dit.hasNext()) {
      Data d = dit.next();
      String tn = d.getDataType() == null ? "" : d.getDataType().getName().toLowerCase();
      if (!tn.contains("string") && !tn.contains("unicode")) continue;
      Object v = d.getValue();
      if (!(v instanceof String)) continue;
      String s = (String) v;
      int len = s.length();
      boolean trunc = len > STRING_CAP;
      strings.put(a(d.getAddress()), new String[]{
          trunc ? s.substring(0, STRING_CAP) : s, Integer.toString(len), trunc ? "1" : "0"});
    }

    // ---- roots -------------------------------------------------------------
    // External entry points cover entry + exports; a symbol sweep adds
    // DllMain and TLS callbacks, which aren't always marked as entry points.
    // A tls_callbacks table gets its pointers read (statically, from the
    // saved program) because the callbacks themselves are the roots.
    TreeMap<String, String[]> roots = new TreeMap<>();   // kind|addr -> {kind,addr,name}
    AddressIterator eep = st.getExternalEntryPointIterator();
    while (eep.hasNext()) {
      Address addr = eep.next();
      Symbol sym = st.getPrimarySymbol(addr);
      Function f = fm.getFunctionAt(addr);
      String name = sym != null ? sym.getName() : (f != null ? f.getName() : "");
      String kind = classifyRoot(name, "export");
      roots.put(kind + "|" + a(addr), new String[]{kind, a(addr), name});
    }
    SymbolIterator sit = st.getAllSymbols(true);
    while (sit.hasNext()) {
      Symbol sym = sit.next();
      String name = sym.getName();
      Address addr = sym.getAddress();
      if (addr == null || !addr.isMemoryAddress()) continue;
      if (DLLMAIN.matcher(name).matches() || name.equals("entry")) {
        String kind = name.equals("entry") ? "entry" : "dllmain";
        roots.put(kind + "|" + a(addr), new String[]{kind, a(addr), name});
      } else if (TLS_CB.matcher(name).find() && fm.getFunctionAt(addr) != null) {
        // Ghidra's PE loader names the callbacks themselves (tls_callback_0...).
        roots.put("tls_callback|" + a(addr), new String[]{"tls_callback", a(addr), name});
      } else if (name.matches("(?i)^_?tls_callbacks$|^addressofcallbacks$")) {
        // Callback table, exact names only. A loose match here is a real bug,
        // measured 2026-12-17: PTR_tls_callback_0_... in ActivationClient.dll
        // is an ordinary .rdata pointer, and walking it as a table invented
        // 39 callbacks that don't exist. Require the null terminator too -
        // a table that never ends isn't a table.
        int ptr = currentProgram.getDefaultPointerSize();
        List<String[]> found = new ArrayList<>();
        boolean terminated = false;
        for (int i = 0; i < 64; i++) {
          long v;
          try { v = ptr == 8 ? mem.getLong(addr.add((long) i * ptr))
                             : mem.getInt(addr.add((long) i * ptr)) & 0xffffffffL; }
          catch (Exception e) { break; }
          if (v == 0) { terminated = true; break; }
          Address cb = addr.getAddressSpace().getAddress(v);
          if (fm.getFunctionAt(cb) == null) break;
          found.add(new String[]{"tls_callback", a(cb), name + "[" + i + "]"});
        }
        if (terminated) for (String[] r : found) roots.put(r[0] + "|" + r[1], r);
      }
    }

    // ---- references: edges + refs + string refs in one pass ----------------
    long nEdges = 0, nIndirect = 0, nThunkEdges = 0, nRefs = 0, nStringRefs = 0;
    long nSkippedFlow = 0, nSkippedOther = 0;
    Set<String> callSites = new HashSet<>();
    try (PrintWriter edges = writer(new File(outdir, "edges.tsv"));
         PrintWriter refs = writer(new File(outdir, "refs.tsv"));
         PrintWriter srefs = writer(new File(outdir, "string_refs.tsv"))) {
      row(edges, "from_func","site","op","to_addr","to_name","to_import","to_library","kind","ref_type");
      row(refs,  "from_func","site","op","to_addr","to_name","to_import","to_library","kind","ref_type");
      row(srefs, "from_func","site","string_addr","value");

      ReferenceIterator rit = rm.getReferenceIterator(currentProgram.getMinAddress());
      while (rit.hasNext()) {
        Reference r = rit.next();
        Address from = r.getFromAddress(), to = r.getToAddress();
        RefType rt = r.getReferenceType();
        if (from == null || to == null || !from.isMemoryAddress()) { nSkippedOther++; continue; }
        if (rt == RefType.THUNK) { nSkippedOther++; continue; }  // re-emitted as thunk_target below
        if (rt.isFlow() && !rt.isCall()) { nSkippedFlow++; continue; }
        if (!to.isMemoryAddress() && !to.isExternalAddress()) { nSkippedOther++; continue; }
        Function cf = fm.getFunctionContaining(from);
        String fromFunc = cf == null ? "" : a(cf.getEntryPoint());
        String op = Integer.toString(r.getOperandIndex());

        if (rt.isCall()) {
          callSites.add(a(from));
          Imp im = impByAddr.get(a(to));
          Function tf = fnAt.get(a(to));
          String kind, toName = "", toImport = "", toLib = "";
          if (tf != null && tf.isThunk()) {
            kind = "thunk"; toName = tf.getName();
            Imp ti = thunkImport.get(a(to));
            if (ti != null) { toImport = ti.name; toLib = ti.library; }
          } else if (im != null || (tf != null && tf.isExternal()) || to.isExternalAddress()) {
            // call [IAT slot], or a call Ghidra resolved straight to the external
            kind = "import";
            if (im != null) { toImport = im.name; toLib = im.library; toName = im.name; }
            else if (tf != null) { toImport = tf.getName(); toName = tf.getName(); }
          } else if (tf != null) {
            kind = "direct"; toName = tf.getName();
          } else {
            // Call reference whose target isn't a recovered function entry.
            // Keep the address and say so; dropping it would fake closure.
            kind = "unresolved";
            Function cont = fm.getFunctionContaining(to);
            if (cont != null) toName = cont.getName();
          }
          row(edges, fromFunc, a(from), op, a(to), toName, toImport, toLib, kind, rt.getName());
          nEdges++;
        } else {
          Imp im = impByAddr.get(a(to));
          Function tf = fnAt.get(a(to));
          String[] str = strings.get(a(to));
          String kind, toName = "", toImport = "", toLib = "";
          if (str != null) kind = "string";
          else if (im != null || to.isExternalAddress()) {
            kind = "import";
            if (im != null) { toImport = im.name; toLib = im.library; toName = im.name; }
            else if (tf != null) { toImport = tf.getName(); toName = tf.getName(); }
          } else if (tf != null) { kind = "function"; toName = tf.getName(); }
          else {
            kind = "data";
            Symbol sym = st.getPrimarySymbol(to);
            if (sym != null) toName = sym.getName();
          }
          row(refs, fromFunc, a(from), op, a(to), toName, toImport, toLib, kind, rt.getName());
          nRefs++;
          if (str != null) { row(srefs, fromFunc, a(from), a(to), str[0]); nStringRefs++; }
        }
      }

      // Thunk targets as explicit edges, so a path query can walk
      // caller -> thunk -> import without special-casing thunks.
      List<String> thunkAddrs = new ArrayList<>(thunkTarget.keySet());
      Collections.sort(thunkAddrs);
      for (String th : thunkAddrs) {
        Function tgt = thunkTarget.get(th);
        Imp im = thunkImport.get(th);
        row(edges, th, th, "-1", a(tgt.getEntryPoint()), tgt.getName(),
            im == null ? "" : im.name, im == null ? "" : im.library, "thunk_target", "THUNK");
        nThunkEdges++;
      }

      // Computed calls Ghidra couldn't resolve: the site is a fact, the
      // target isn't. One row per site, no invented destination.
      InstructionIterator iit = listing.getInstructions(true);
      while (iit.hasNext()) {
        Instruction ins = iit.next();
        FlowType ft = ins.getFlowType();
        if (!ft.isCall() || !ft.isComputed()) continue;
        if (callSites.contains(a(ins.getAddress()))) continue;
        Function cf = fm.getFunctionContaining(ins.getAddress());
        row(edges, cf == null ? "" : a(cf.getEntryPoint()), a(ins.getAddress()), "-1",
            "", "", "", "", "indirect", ft.getName());
        nIndirect++;
      }
    }

    try (PrintWriter w = writer(new File(outdir, "strings.tsv"))) {
      row(w, "address","value","length","truncated");
      for (Map.Entry<String, String[]> e : strings.entrySet())
        row(w, e.getKey(), e.getValue()[0], e.getValue()[1], e.getValue()[2]);
    }
    try (PrintWriter w = writer(new File(outdir, "imports.tsv"))) {
      row(w, "library","name","iat_addr","external_addr","thunk_addr");
      for (Imp im : imports) row(w, im.library, im.name, im.iat, im.external, im.thunk);
    }
    try (PrintWriter w = writer(new File(outdir, "roots.tsv"))) {
      row(w, "kind","address","name");
      for (String[] r : roots.values()) row(w, r[0], r[1], r[2]);
    }

    double secs = (System.currentTimeMillis() - t0) / 1000.0;
    String json = "{"
      + "\"script\":\"AuditFacts.java\",\"script_version\":1"
      + ",\"program\":" + q(currentProgram.getName())
      + ",\"language\":" + q(currentProgram.getLanguageID().getIdAsString())
      + ",\"image_base\":" + q(a(currentProgram.getImageBase()))
      + ",\"functions_internal\":" + fnInternal
      + ",\"functions_thunk\":" + thunks.size()
      + ",\"functions_external\":" + fnExternal
      + ",\"instructions\":" + listing.getNumInstructions()
      + ",\"edges_call\":" + nEdges + ",\"edges_thunk_target\":" + nThunkEdges
      + ",\"edges_indirect\":" + nIndirect
      + ",\"refs\":" + nRefs + ",\"string_refs\":" + nStringRefs
      + ",\"strings\":" + strings.size() + ",\"imports\":" + imports.size()
      + ",\"roots\":" + roots.size()
      + ",\"skipped_flow_refs\":" + nSkippedFlow + ",\"skipped_other_refs\":" + nSkippedOther
      + ",\"string_cap\":" + STRING_CAP
      + ",\"script_seconds\":" + secs
      + ",\"tier\":\"derived from Ghidra recovery; indirect targets unknown by construction\""
      + "}";
    try (PrintWriter w = writer(new File(outdir, "facts.json"))) { w.println(json); }
    println("AuditFacts edges=" + (nEdges + nThunkEdges + nIndirect) + " refs=" + nRefs
            + " strings=" + strings.size() + " imports=" + imports.size()
            + " roots=" + roots.size() + " seconds=" + secs);
  }

  static String classifyRoot(String name, String dflt) {
    if (name.equals("entry") || name.equals("_entry") || name.equals("_start")) return "entry";
    if (DLLMAIN.matcher(name).matches()) return "dllmain";
    if (TLS_CB.matcher(name).find()) return "tls_callback";
    return dflt;
  }
  static String q(String s) {
    return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ") + "\"";
  }
}
