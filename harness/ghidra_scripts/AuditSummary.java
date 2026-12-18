// AuditSummary.java - headless summary for the binary audit.
// Writes JSON: blocks, function recovery, sensitive imports with call sites.
// It does not decompile; Qwen asks for named functions separately.
// @category Audit
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import java.io.*;
import java.util.*;

public class AuditSummary extends GhidraScript {
  static final String[] SENS = {"WinHttp","InternetOpen","InternetConnect","HttpSend","URLDownload",
    "WSAConnect","WSASend","connect","CryptUnprotect","CreateProcess","ShellExecute","FindFirstFile",
    "FindNextFile","GetClipboard","SetClipboard","RegSetValue","CreateService","ReadProcessMemory",
    "WriteProcessMemory","VirtualAllocEx","CreateRemoteThread","SetWindowsHookEx","GetAsyncKeyState",
    "MiniDump","LoadLibrary","GetProcAddress","SHGetKnownFolder","GetUserName","GetComputerName",
    "NtWriteVirtualMemory","SetTimer","CreateThread","CreateFileW","CreateFileA","DeleteFile","tar"};
  static String q(String s){ return "\""+s.replace("\\","\\\\").replace("\"","\\\"").replace("\n"," ")+"\""; }
  @Override public void run() throws Exception {
    String[] a = getScriptArgs();
    String out = a.length>0 ? a[0] : "audit-summary.json";
    FunctionManager fm = currentProgram.getFunctionManager();
    long fns=0, thunks=0, fnBytes=0;
    List<String> sens = new ArrayList<>();
    ReferenceManager rm = currentProgram.getReferenceManager();
    for (Function f : fm.getFunctions(true)) {
      fns++; if (f.isThunk()) thunks++;
      fnBytes += f.getBody().getNumAddresses();
      String name = f.getName();
      boolean hit=false;
      for (String s: SENS) if (name.toLowerCase().contains(s.toLowerCase())) { hit=true; break; }
      if (!hit) continue;
      List<String> sites = new ArrayList<>();
      ReferenceIterator it = rm.getReferencesTo(f.getEntryPoint());
      int n=0;
      while (it.hasNext() && n<60) {
        Reference r = it.next(); n++;
        Function cf = fm.getFunctionContaining(r.getFromAddress());
        sites.add("{\"site\":"+q(r.getFromAddress().toString())+",\"in_function\":"+
          (cf==null?"null":q(cf.getEntryPoint().toString()))+",\"function_name\":"+
          (cf==null?"null":q(cf.getName()))+",\"type\":"+q(r.getReferenceType().toString())+"}");
      }
      sens.add("{\"import\":"+q(name)+",\"thunk\":"+q(f.getEntryPoint().toString())+
               ",\"call_site_count_shown\":"+sites.size()+",\"call_sites\":["+String.join(",",sites)+"]}");
    }
    // PE imports often live as external/IAT symbols rather than thunk functions
    java.util.Set<String> seenSym=new java.util.HashSet<>();
    SymbolIterator sit = currentProgram.getSymbolTable().getAllSymbols(true);
    while (sit.hasNext()) {
      Symbol sym = sit.next(); String name = sym.getName();
      boolean hit=false;
      for (String x: SENS) if (name.toLowerCase().contains(x.toLowerCase())) { hit=true; break; }
      if (!hit || !seenSym.add(name+"@"+sym.getAddress())) continue;
      List<String> sites=new ArrayList<>();
      ReferenceIterator it2 = rm.getReferencesTo(sym.getAddress());
      int n2=0;
      while (it2.hasNext() && n2<60) {
        Reference r=it2.next(); n2++;
        Function cf=fm.getFunctionContaining(r.getFromAddress());
        sites.add("{\"site\":"+q(r.getFromAddress().toString())+",\"in_function\":"+
          (cf==null?"null":q(cf.getEntryPoint().toString()))+",\"function_name\":"+
          (cf==null?"null":q(cf.getName()))+",\"type\":"+q(r.getReferenceType().toString())+"}");
      }
      if (!sites.isEmpty())
        sens.add("{\"import\":"+q(name)+",\"thunk\":"+q(sym.getAddress().toString())+
                 ",\"call_site_count_shown\":"+sites.size()+",\"call_sites\":["+String.join(",",sites)+"]}");
    }
    List<String> blocks=new ArrayList<>();
    long execBytes=0;
    for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
      if (b.isExecute()) execBytes += b.getSize();
      blocks.add("{\"name\":"+q(b.getName())+",\"start\":"+q(b.getStart().toString())+
        ",\"size\":"+b.getSize()+",\"exec\":"+b.isExecute()+",\"write\":"+b.isWrite()+
        ",\"initialized\":"+b.isInitialized()+"}");
    }
    // undefined bytes in executable blocks = recovery gap, honestly reported
    long instrBytes=0;
    for (MemoryBlock b : currentProgram.getMemory().getBlocks()) {
      if (!b.isExecute()) continue;
      InstructionIterator ii = currentProgram.getListing().getInstructions(new AddressSet(b.getStart(), b.getEnd()), true);
      while (ii.hasNext()) instrBytes += ii.next().getLength();
    }
    long undef = Math.max(0, execBytes - instrBytes);
    String json = "{\"program\":"+q(currentProgram.getName())+
      ",\"language\":"+q(currentProgram.getLanguage().getLanguageID().toString())+
      ",\"image_base\":"+q(currentProgram.getImageBase().toString())+
      ",\"functions\":"+fns+",\"thunks\":"+thunks+",\"function_bytes\":"+fnBytes+
      ",\"executable_bytes\":"+execBytes+",\"undefined_exec_bytes\":"+undef+
      ",\"blocks\":["+String.join(",",blocks)+"]"+
      ",\"sensitive_imports\":["+String.join(",",sens)+"]}";
    try (PrintWriter w=new PrintWriter(new FileWriter(out))) { w.print(json); }
    println("AuditSummary wrote "+out+" functions="+fns+" undefExec="+undef);
  }
}
