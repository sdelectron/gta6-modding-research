# llama.cpp server profiles. The numbers below are what one 16 GB card earned
# in benchmarking (48k context at -ngl 44: perfect recall on a ~36k-token
# packet; -ngl 50 spilled VRAM and generation fell to 2.8 t/s, so that config
# isn't offered). Measure your own card before trusting them.
import subprocess, time, urllib.request, os, sys
import sys as _s; _s.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from audit_common import AUDIT_ROOT,CONFIG,MODEL as ALIAS
EXE=CONFIG.get("llama_server","llama-server")
MODEL=CONFIG.get("model_path","model.gguf")
PROFILES={"audit48k":["-ngl","44","-c","49152"],"small-24k":["-ngl","50","-c","24576"]}
def healthy():
    try:
        with urllib.request.urlopen("http://127.0.0.1:8099/health",timeout=5) as r: return r.status==200
    except Exception: return False
def wait_up(t=300):
    t0=time.time()
    while time.time()-t0<t:
        if healthy(): return round(time.time()-t0,1)
        time.sleep(3)
    return None
def stop():
    subprocess.run(["taskkill","/IM","llama-server.exe","/F"],capture_output=True); time.sleep(4)
def start(profile):
    if profile not in PROFILES: raise SystemExit(f"unknown profile {profile}")
    os.makedirs(os.path.join(AUDIT_ROOT,"logs"),exist_ok=True)
    lf=open(os.path.join(AUDIT_ROOT,"logs",f"llama-{profile}.log"),"wb")
    subprocess.Popen([EXE,"-m",MODEL,"--host","127.0.0.1","--port","8099"]+PROFILES[profile]+
        ["-fa","on","--cache-type-k","q8_0","--cache-type-v","q8_0","--parallel","1","-t","8",
         "--reasoning-budget","0","--alias",ALIAS],
        stdout=lf,stderr=subprocess.STDOUT,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP|0x00000008)  # detached
    return wait_up()
def switch(profile):
    stop(); s=start(profile)
    print(f"profile {profile}: {'up in '+str(s)+'s' if s else 'FAILED TO COME UP'}",flush=True)
    return s
if __name__=="__main__":
    print(switch(sys.argv[1]) if len(sys.argv)>1 else healthy())
