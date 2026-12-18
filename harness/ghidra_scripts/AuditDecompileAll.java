// AuditDecompileAll.java - decompile EVERY recovered function to local audit
// evidence, one file per function, plus an index the operator scores.
// This is not a source tree: no build system, no headers, no reconstruction,
// just pseudocode evidence on this PC for Qwen's security review.
// Args: outdir
// @category Audit
//
// Resume rule (fixed 2026-12-17, hazard flagged by Astra/Codex): an existing
// file is only reused after it validates - header names this address, body
// present, file ends cleanly. A validated failure marker stays a failure.
// Anything else (interrupted write, wrong header, empty body) gets
// decompiled again. New files land via temp-file-plus-move, so a crash
// mid-write can't leave a convincing half-file behind in the first place.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class AuditDecompileAll extends GhidraScript {

  // === REUSE VALIDATION (test-extractable: no Ghidra types below this line)
  static final int REUSE_INVALID = 0, REUSE_SUCCESS = 1, REUSE_FAILURE = 2;

  static int validateExisting(File out, String addr) {
    byte[] raw;
    try { raw = Files.readAllBytes(out.toPath()); }
    catch (IOException e) { return REUSE_INVALID; }
    if (raw.length == 0 || raw[raw.length - 1] != (byte) '\n') return REUSE_INVALID;
    // Latin-1 keeps bytes 1:1; we're checking shape, not decoding text.
    String s = new String(raw, java.nio.charset.StandardCharsets.ISO_8859_1);
    int nl = s.indexOf('\n');
    if (nl < 0) return REUSE_INVALID;
    String head = s.substring(0, nl);
    if (!head.startsWith("=== FUNCTION " + addr + " ")) return REUSE_INVALID;
    String rest = s.substring(nl + 1);
    while (rest.startsWith("CALLER ")) {
      int n = rest.indexOf('\n');
      if (n < 0) return REUSE_INVALID;
      rest = rest.substring(n + 1);
    }
    String body = rest.stripLeading();
    if (body.startsWith("DECOMPILE_FAILED:")) return REUSE_FAILURE;
    if (body.isEmpty()) return REUSE_INVALID;
    return REUSE_SUCCESS;
  }

  static void moveIntoPlace(File tmp, File out) throws IOException {
    try {
      Files.move(tmp.toPath(), out.toPath(),
                 StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    } catch (AtomicMoveNotSupportedException e) {
      Files.move(tmp.toPath(), out.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }
  }
  // === END REUSE VALIDATION

  @Override public void run() throws Exception {
    String outdir = getScriptArgs()[0];
    File fdir = new File(outdir, "functions"); fdir.mkdirs();
    // A stale completion marker must not vouch for this run's partial index.
    Files.deleteIfExists(new File(outdir, "decompile-all.json").toPath());
    DecompInterface di = new DecompInterface();
    di.openProgram(currentProgram);
    FunctionManager fm = currentProgram.getFunctionManager();
    ReferenceManager rm = currentProgram.getReferenceManager();
    long done=0, failed=0, skipped=0, reused=0, repaired=0;
    try (PrintWriter idx = new PrintWriter(new FileWriter(new File(outdir,"index.tsv")))) {
      idx.println("address\tname\tbytes\tcallers\tdata_refs\tchars\tfailed");
      for (Function f : fm.getFunctions(true)) {
        if (f.isThunk() || f.isExternal()) { skipped++; continue; }
        int callers=0, datarefs=0;
        List<String> callerLines=new ArrayList<>();
        ReferenceIterator it = rm.getReferencesTo(f.getEntryPoint());
        while (it.hasNext()) {
          Reference r=it.next();
          if (r.getReferenceType().isCall()) { callers++;
            if (callerLines.size()<40) { Function cf=fm.getFunctionContaining(r.getFromAddress());
              callerLines.add(r.getFromAddress()+" in "+(cf==null?"<none>":cf.getEntryPoint().toString())); } }
          else datarefs++;
        }
        File out = new File(fdir, f.getEntryPoint()+".txt");
        int fail=0;
        int reuse = out.exists() ? validateExisting(out, f.getEntryPoint().toString()) : REUSE_INVALID;
        if (reuse == REUSE_SUCCESS) { reused++; }
        else if (reuse == REUSE_FAILURE) { reused++; fail=1; }
        else {
          if (out.exists()) repaired++;
          String body;
          DecompileResults r = di.decompileFunction(f, 60, monitor);
          if (r!=null && r.getDecompiledFunction()!=null) body=r.getDecompiledFunction().getC();
          else { body="DECOMPILE_FAILED: "+(r==null?"no result":r.getErrorMessage())+"\n"; fail=1; }
          File tmp = new File(fdir, f.getEntryPoint()+".txt.tmp");
          try (PrintWriter w=new PrintWriter(new FileWriter(tmp))) {
            w.println("=== FUNCTION "+f.getEntryPoint()+" "+f.getName()+" bytes="+f.getBody().getNumAddresses()
                      +" callers="+callers+" data_refs="+datarefs);
            for (String cl: callerLines) w.println("CALLER "+cl);
            w.println(body);
          }
          moveIntoPlace(tmp, out);
        }
        if (fail==1) failed++; else done++;
        idx.println(f.getEntryPoint()+"\t"+f.getName().replace("\t"," ")+"\t"+f.getBody().getNumAddresses()
                    +"\t"+callers+"\t"+datarefs+"\t"+out.length()+"\t"+fail);
        if ((done+failed)%2000==0) { idx.flush(); println("decompiled "+done+" failed "+failed); }
      }
    }
    try (PrintWriter w=new PrintWriter(new FileWriter(new File(outdir,"decompile-all.json")))) {
      w.print("{\"decompiled\":"+done+",\"failed\":"+failed+",\"thunks_or_external_skipped\":"+skipped
              +",\"reused_valid\":"+reused+",\"repaired_invalid\":"+repaired+"}");
    }
    di.dispose();
    println("AuditDecompileAll done="+done+" failed="+failed+" skipped="+skipped
            +" reused="+reused+" repaired="+repaired);
  }
}
