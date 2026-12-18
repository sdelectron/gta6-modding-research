"""Extract Tidegrid events only and check end-of-lane evidence in a ViceHook log."""
from pathlib import Path
import argparse
import re
import json

EVENT=re.compile(r"^\[[0-9:.]+\] ViceMenu: (?:Lua tidegrid: |Lua mod [Tt]idegrid |Tidegrid |Probe |Left free roam\. Build |Build stopped at |Retention failed\.|Spawn failed at tile )")
LOAD=re.compile(r"Loaded (\d+) tiles, ([.\d]+) m lane")
RETAIN=re.compile(r"retained (\d+) props")
DROP=re.compile(r"Drop ([.\d-]+) to ([.\d-]+), settled samples (\d+)")
RESULT=re.compile(r"Probe PASS \| ([.\d-]+) m \| wheels (\d+)/(\d+)")


def summarize(lines,plan):
    length=(plan["finish"][1]-plan["start"][1])*5.5
    count=len(plan["tiles"])
    configured=retained=settled=passed=False
    events=[]
    for line in lines:
        if not EVENT.match(line):
            continue
        events.append(line.rstrip())
        if m:=LOAD.search(line):
            configured=int(m[1])==count and float(m[2])==length
            retained=settled=passed=False
        if "Build started" in line:
            retained=settled=passed=False
        if m:=RETAIN.search(line):
            retained=configured and int(m[1])==count
            settled=passed=False
        if m:=DROP.search(line):
            settled=retained and float(m[1])-float(m[2])>=.5 and abs(float(m[2])-11.45)<=.55 and int(m[3])>=4
            passed=False
        if m:=RESULT.search(line):
            passed=settled and length-1<=float(m[1])<=length+6 and int(m[2])==int(m[3])>=8
    return events,dict(plan_dimensions_match=configured,retained=retained,drop=settled,drive=passed)


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log",type=Path)
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    plan=json.loads((Path(__file__).resolve().parents[1]/"tidegrid"/"plan.json").read_text())
    with args.log.open(encoding="utf-8",errors="replace") as fp:
        events,summary=summarize(fp,plan)
    print(json.dumps(summary))
    if args.output:
        with args.output.open("x",encoding="utf-8") as fp:
            fp.write("\n".join(events)+"\n\n"+json.dumps(summary,indent=2)+"\n")
    if not summary["drive"]:
        raise SystemExit(1)
