// AuditDecompile.java - decompile named functions only. Args: outfile addr1,addr2,...
// Output stays on this PC under <audit_root>/evidence. Qwen is the only reader.
// @category Audit
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class AuditDecompile extends GhidraScript {
  @Override public void run() throws Exception {
    String[] a = getScriptArgs();
    String out = a[0]; String[] addrs = a[1].split(",");
    DecompInterface di = new DecompInterface();
    di.openProgram(currentProgram);
    FunctionManager fm = currentProgram.getFunctionManager();
    ReferenceManager rm = currentProgram.getReferenceManager();
    try (PrintWriter w = new PrintWriter(new FileWriter(out))) {
      for (String s : addrs) {
        Address addr = currentProgram.getAddressFactory().getAddress(s.trim());
        Function f = addr==null?null:fm.getFunctionContaining(addr);
        if (f==null) { w.println("=== "+s+" NO_FUNCTION (Ghidra recovered no function here; that is a gap, not clean)"); continue; }
        List<String> callers=new ArrayList<>(), datarefs=new ArrayList<>();
        ReferenceIterator it = rm.getReferencesTo(f.getEntryPoint());
        while (it.hasNext() && callers.size()+datarefs.size()<80) {
          Reference r=it.next();
          Function cf=fm.getFunctionContaining(r.getFromAddress());
          String line=r.getFromAddress()+" in "+(cf==null?"<no function>":cf.getEntryPoint()+" "+cf.getName())+" ["+r.getReferenceType()+"]";
          if (r.getReferenceType().isCall()) callers.add(line); else datarefs.add(line);
        }
        w.println("=== FUNCTION "+f.getEntryPoint()+" "+f.getName()+" bytes="+f.getBody().getNumAddresses());
        w.println("CALLERS ("+callers.size()+"):"); for(String c:callers) w.println("  "+c);
        w.println("DATA_REFS ("+datarefs.size()+") [address stored somewhere = possible indirect call]:");
        for(String c:datarefs) w.println("  "+c);
        DecompileResults r = di.decompileFunction(f, 120, monitor);
        if (r!=null && r.getDecompiledFunction()!=null) w.println(r.getDecompiledFunction().getC());
        else w.println("DECOMPILE_FAILED: "+(r==null?"no result":r.getErrorMessage()));
        w.println();
      }
    }
    di.dispose();
    println("AuditDecompile wrote "+out);
  }
}
