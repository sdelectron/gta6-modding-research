# PE metadata from bytes only: sections, imports, exports, TLS, overlay.
import struct, re, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scanner import entropy_win
class PE:
    def __init__(self,data):
        self.d=data; self.sections=[]; self.dirs=[]
        self.peoff=struct.unpack_from("<I",data,60)[0]
        assert data[self.peoff:self.peoff+4]==b"PE\0\0"
        self.machine,self.nsec,self.ts=struct.unpack_from("<HHI",data,self.peoff+4)
        self.optsize,=struct.unpack_from("<H",data,self.peoff+20)
        self.chars,=struct.unpack_from("<H",data,self.peoff+22)
        opt=self.peoff+24; self.optmagic,=struct.unpack_from("<H",data,opt)
        self.is64=self.optmagic==0x20b
        self.entry,=struct.unpack_from("<I",data,opt+16)
        if self.is64:
            self.imagebase,=struct.unpack_from("<Q",data,opt+24)
            ndirs,=struct.unpack_from("<I",data,opt+108); doff=opt+112
        else:
            self.imagebase,=struct.unpack_from("<I",data,opt+28)
            ndirs,=struct.unpack_from("<I",data,opt+92); doff=opt+96
        self.subsystem,=struct.unpack_from("<H",data,opt+68)
        for i in range(min(ndirs,16)):
            self.dirs.append(struct.unpack_from("<II",data,doff+i*8))
        soff=opt+self.optsize
        for i in range(self.nsec):
            o=soff+i*40
            name=data[o:o+8].rstrip(b"\0").decode('ascii','replace')
            vsize,vaddr,rawsize,rawptr=struct.unpack_from("<IIII",data,o+8)
            chars,=struct.unpack_from("<I",data,o+36)
            raw=data[rawptr:rawptr+rawsize]
            self.sections.append({"name":name,"vsize":vsize,"vaddr":hex(vaddr),"rawsize":rawsize,
              "rawptr":rawptr,"chars":hex(chars),
              "entropy":round(entropy_win(raw[:4*1024*1024]),3) if raw else 0,
              "exec":bool(chars&0x20000000),"write":bool(chars&0x80000000)})
    def rva2off(self,rva):
        for s in self.sections:
            va=int(s["vaddr"],16)
            if va<=rva<va+max(s["vsize"],s["rawsize"]): return s["rawptr"]+(rva-va)
        return None
    def cstr(self,off):
        if off is None or off>=len(self.d): return ""
        e=self.d.find(b"\0",off); return self.d[off:e if e!=-1 else off+200].decode('ascii','replace')
    def imports(self,delay=False):
        idx=13 if delay else 1
        if idx>=len(self.dirs) or not self.dirs[idx][0]: return {}
        off=self.rva2off(self.dirs[idx][0]); result={}
        if off is None: return {"_err":"bad rva"}
        for _ in range(512):
            if delay:
                if off+32>len(self.d): break
                attrs,name_rva,_,_,int_rva=struct.unpack_from("<IIIII",self.d,off); off+=32
                if not name_rva: break
                oft=ft=int_rva
                if not (attrs&1): name_rva-=self.imagebase; oft-=self.imagebase; ft=oft
            else:
                if off+20>len(self.d): break
                oft,_,_,name_rva,ft=struct.unpack_from("<IIIII",self.d,off); off+=20
                if not name_rva and not oft and not ft: break
            dll=self.cstr(self.rva2off(name_rva)); funcs=[]
            toff=self.rva2off(oft or ft) if (oft or ft) else None
            if toff is not None:
                step=8 if self.is64 else 4; mask=1<<63 if self.is64 else 1<<31
                for i in range(4096):
                    if toff+step>len(self.d): break
                    val=int.from_bytes(self.d[toff:toff+step],'little'); toff+=step
                    if not val: break
                    if val&mask: funcs.append(f"ord{val&0xffff}")
                    else:
                        fo=self.rva2off(val&0x7fffffff)
                        funcs.append(self.cstr(fo+2) if fo is not None else "?")
            result[dll]=funcs
        return result
    def exports(self):
        if not self.dirs or not self.dirs[0][0]: return []
        off=self.rva2off(self.dirs[0][0])
        if off is None: return []
        try:
            _,_,_,name_rva,base,nfunc,nnames,_,names_rva,_=struct.unpack_from("<IIHHIIIIII",self.d,off)
            noff=self.rva2off(names_rva)
            return [self.cstr(self.rva2off(struct.unpack_from("<I",self.d,noff+i*4)[0]))
                    for i in range(min(nnames,500))]
        except Exception as e: return [f"ERR {e}"]
    def tls_callbacks(self):
        if len(self.dirs)<=9 or not self.dirs[9][0]: return []
        off=self.rva2off(self.dirs[9][0])
        if off is None: return ["bad tls rva"]
        try:
            if self.is64:
                cb_va,=struct.unpack_from("<Q",self.d,off+24); step=8
            else:
                cb_va,=struct.unpack_from("<I",self.d,off+12); step=4
            coff=self.rva2off(cb_va-self.imagebase)
            if coff is None: return []
            out=[]
            for i in range(64):
                v=int.from_bytes(self.d[coff+i*step:coff+(i+1)*step],'little')
                if not v: break
                out.append(hex(v))
            return out
        except Exception as e: return [f"ERR {e}"]

SENSITIVE=re.compile(r"(WinHttp|InternetOpen|HttpSend|URLDownload|WSA|socket|connect|CryptUnprotect|"
  r"CreateProcess|ShellExecute|FindFirstFile|FindNextFile|GetClipboard|SetClipboard|RegSetValue|"
  r"CreateService|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|"
  r"SetWindowsHookEx|GetAsyncKeyState|MiniDump|LoadLibrary|GetProcAddress|CreateFile|DeleteFile|"
  r"SHGetKnownFolder|GetUserName|GetComputerName|BitBlt|NtWrite|VirtualProtect|SetTimer|CreateThread)",re.I)

def pe_metadata(path, strings=False):
    size=os.path.getsize(path)
    data=open(path,'rb').read() if size<=400*1024*1024 else open(path,'rb').read(400*1024*1024)
    pe=PE(data); imp=pe.imports()
    end=max([s["rawptr"]+s["rawsize"] for s in pe.sections]+[0])
    cert=pe.dirs[4] if len(pe.dirs)>4 else (0,0)
    out={"size":size,"machine":hex(pe.machine),"is_dll":bool(pe.chars&0x2000),
      "entry_rva":hex(pe.entry),"entry_va":hex(pe.imagebase+pe.entry),"imagebase":hex(pe.imagebase),
      "subsystem":pe.subsystem,"timestamp_raw":pe.ts,"sections":pe.sections,
      "overlay_bytes":max(0,size-end-(cert[1] if cert[0] else 0)),"cert_table":cert,
      "has_clr":bool(len(pe.dirs)>14 and pe.dirs[14][0]),
      "tls_callbacks":pe.tls_callbacks(),
      "import_dlls":{d:len(f) for d,f in imp.items()},
      "sensitive_imports":{d:[f for f in fs if SENSITIVE.search(f)] for d,fs in imp.items() if any(SENSITIVE.search(f) for f in fs)},
      "delay_import_dlls":{d:len(f) for d,f in pe.imports(delay=True).items()},
      "exports":pe.exports()[:200]}
    if strings:
        strs=[m.group().decode('ascii','ignore') for m in re.finditer(rb"[\x20-\x7e]{5,}",data)]
        strs+=[m.group().decode('utf-16le','ignore') for m in re.finditer(rb"(?:[\x20-\x7e]\x00){5,}",data)]
        pat=re.compile(r"(https?://|Downloads|Login Data|logins\.json|key4\.db|bitwarden|\.csv|webhook|"
          r"CurrentVersion\\Run|schtasks|tar\.exe|powershell|upload|multipart|\*\.zip|\*\.csv|\*\.txt)",re.I)
        out["indicator_strings"]=sorted({s for s in strs if pat.search(s) and len(s)<=300})[:200]
        out["string_count"]=len(strs)
    return out
