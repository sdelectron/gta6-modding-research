"""Offline tests of the real plan and Lua program. Fake natives cannot prove in-game physics."""
import json
from pathlib import Path
import tempfile
import unittest

from streets import ROOT, compile_plan, demo, raster, tm
from trial_report import summarize
from lupa.lua54 import LuaRuntime

MOD=ROOT/"tidegrid"
SCRIPT=(MOD/"main.lua").read_text()
PLAN=json.loads((MOD/"plan.json").read_text())

MOCK="""
actions,logs,stored={}, {}, {}
now,placed,frozen,launches=0,0,0,0
me={p={x=101,y=202,z=3},key=1}
local function say(text) logs[#logs+1]=text end
vh={
 native=function(k,e,b)
    local name=string.match(k,"::(.+)$")
    if name=="PLAYER_PED_ID" then return me
    elseif name=="IS_GAMEPLAY_CAM_RENDERING" or name=="IS_SCREEN_FADED_IN" then return true
    elseif name=="GET_ENTITY_COORDS" then return {x=e.p.x,y=e.p.y,z=e.p.z}
    elseif name=="GET_ENTITY_HEADING" then return .8
    elseif name=="DOES_ENTITY_EXIST" then return not e.lost
    elseif name=="IS_PED_ON_FOOT" then return true
    elseif name=="IS_ENTITY_DEAD" or name=="IS_LOAD_SCENE_ACTIVE" then return false
    elseif name=="IS_ENTITY_IN_AIR" then return e==car and stuck
    elseif name=="SET_ENTITY_COORDS_NO_OFFSET" then e.p={x=b.x,y=b.y,z=b.z}
    elseif name=="FREEZE_ENTITY_POSITION" then
       assert(e~=me)
       if e==car then assert(not b) else frozen=frozen+1 end
    elseif name=="SET_FOCUS_POS_AND_VEL" then focus=true
    elseif name=="CLEAR_FOCUS" then focus=false
    elseif name=="ACTIVATE_PHYSICS" then assert(e==car) if fail then error("fault") end
    elseif name=="GET_ENTITY_SPEED" or name=="GET_INTERIOR_FROM_ENTITY" then return 0
    elseif name=="SET_VEHICLE_FORWARD_SPEED" then
      assert(e==car) launches=launches+1 e.speed=b
    elseif name=="GET_PED_IN_VEHICLE_SEAT" then if occupied then return me end
    elseif name=="IS_VEHICLE_ON_ALL_WHEELS" then return not (slip and e.speed and e.speed>0)
    elseif name=="SET_ENTITY_VELOCITY" then e.speed=0
    elseif name=="SET_ENTITY_HEADING" then e.yaw=b
    elseif name=="REQUEST_COLLISION_AT_COORD" or
      name=="SET_VEHICLE_HANDBRAKE" then return
    else error(k) end
 end,
 store={
    get=function(k) return stored[k] end,
    set=function(k,v) stored[k]=v end,
    delete=function(k) stored[k]=nil end
 },
 log=say, notify=say, session=function() return 717 end,
 flow_state=function() return {ticking=not mission, busy=pause and placed==6 and now<9000} end,
 page=function() return {
    info=function() end, action=function(_,k,f) actions[k]=f end
 } end,
 hotkey=function(k,f) actions[k]=f end,
 on=function(k,f) actions[k]=f end,
 read_file=function(k) if k=="probe-until.txt" then return ticket end return "plan" end,
 write_file=function(k,v) assert(k=="probe-until.txt") ticket=v end,
 json={decode=function(t) assert(t=="plan") return plan end},
 spawn_object=function(k,p)
    placed=placed+1
    if placed==refuse then return nil end
    latest={key=k,p=p}
    return latest
 end,
 spawn_vehicle=function(k,p,h) car={key=k,p=p} return car end,
 model_key=function(e) return e.key end,
 find_model=function(k) if k=="banshee" then return 2 end return 3 end,
 ticks=function() return now end,
 wait=function(t)
    now=now+t
    if lost and latest then latest.lost=true end
    if car and not stuck then
       car.p.z=fall and 6 or 11.41
       car.p.y=car.p.y+(car.speed or 0)*t/1000
       if drift and car.speed and car.speed>0 then
           car.p.x=car.p.x+(-.045-car.yaw)*car.speed*t/1000
       end
    end
 end,
 after=function(t,f) f() end,
 every=function(t,f) heartbeat=f end
}
"""

def runtime(plan=None,setup=""):
    lua=LuaRuntime()
    lua.execute(MOCK)
    lua.globals().plan=lua.table_from(PLAN if plan is None else plan,recursive=True)
    lua.execute(setup)
    lua.execute(SCRIPT)
    return lua


class Converter(unittest.TestCase):
    def test_roundtrip(self):
        glb=ROOT/"test-scenes"/"basins.glb"
        self.assertEqual(json.loads(json.dumps(compile_plan(glb))),PLAN)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"demo.glb"
            demo(path)
            self.assertEqual(compile_plan(path)["tiles"],compile_plan(glb)["tiles"])
        expected={(i,j) for i in range(-7,8) for j in range(-8,9)
                  if abs(i)>=5 or abs(j)<=1 or abs(j)>=7}
        self.assertEqual(set(map(tuple,PLAN["tiles"])),expected)
        self.assertEqual(PLAN["start"],[-6,-7])
        self.assertEqual(PLAN["finish"],[-6,7])

    def test_slab(self):
        glb=ROOT/"test-scenes"/"road.glb"
        with self.assertRaisesRegex(ValueError,"flat"):
            compile_plan(glb)
        self.assertEqual(len(compile_plan(glb,top=True)["tiles"]),21)

    def test_disconnected_and_oversize(self):
        def rect(x,w):
            return tm.Trimesh([[x-w,0,-23],[x+w,0,-23],[x+w,0,23],[x-w,0,23]],
                              [[0,1,2],[0,2,3]],process=False)
        with self.assertRaisesRegex(ValueError,"disconnected"):
            raster(tm.util.concatenate([rect(15,4),rect(-15,4)]))
        with self.assertRaisesRegex(ValueError,"tiles"):
            raster(rect(0,44))


BUILD='actions["Build only"]()'
TEST='actions["Build and test with empty car"]()'
VISIT='actions["Visit from outdoors"]()'

class Runtime(unittest.TestCase):
    def test_bad_plan(self):
        for tiles in (PLAN["tiles"]+[PLAN["tiles"][0]], PLAN["tiles"][1:],
                      PLAN["tiles"]+[[24,24]], [[0,0]]*181, [[0,0.1]]*15):
            lua=runtime(dict(PLAN,tiles=tiles))
            self.assertFalse(lua.eval('actions["Build only"]'))
            self.assertEqual(lua.globals().placed,0)

    def test_idle_then_drive(self):
        lua=runtime()
        self.assertEqual(lua.globals().placed,0)
        lua.execute(TEST)
        lua.execute(TEST)
        g=lua.globals()
        self.assertEqual((g.placed,g.frozen,g.launches,g.me.p.x),(165,165,1,101))
        self.assertIn("Probe PASS"," ".join(g.logs.values()))

    def test_failure_evidence(self):
        for reason in ("stuck","fall","slip","occupied","lost","mission","fail"):
            with self.subTest(reason=reason):
                lua=runtime(setup=reason+"=true")
                lua.execute(TEST)
                g=lua.globals()
                self.assertNotIn("Probe PASS"," ".join(g.logs.values()))
                self.assertEqual(g.me.p.x,101)
                self.assertEqual(g.launches,int(reason=="slip"))
                self.assertFalse(g.focus)

    def test_partial_build(self):
        lua=runtime(setup="refuse=15")
        for action in (BUILD,VISIT,TEST):
            lua.execute(action)
        self.assertEqual(lua.globals().placed,15)
        self.assertEqual(lua.globals().me.p.x,101)

    def test_fall_and_manual_return(self):
        lua=runtime()
        lua.execute(BUILD)
        g=lua.globals()
        for action in ("me.p.z=7 heartbeat()","actions.PAGEDOWN()"):
            lua.execute(VISIT)
            self.assertEqual(g.me.p.x,-5513.8)
            lua.execute(action)
            self.assertEqual((g.me.p.x,g.me.p.y,g.me.p.z),(101,202,3))

    def test_reload(self):
        lua=runtime()
        lua.execute(BUILD)
        lua.execute(VISIT)
        lua.execute(SCRIPT)
        lua.execute("actions.PAGEDOWN()")
        lua.execute(BUILD)
        self.assertEqual(lua.globals().placed,165)
        self.assertEqual(lua.globals().me.p.x,101)

    def test_report(self):
        lua=runtime()
        lua.execute(TEST)
        lines=["[00:00:00.000] ViceMenu: Lua tidegrid: "+x for x in lua.globals().logs.values()]
        self.assertTrue(summarize(lines,PLAN)[1]["drive"])
        for word in ("Drop","retained","Probe PASS"):
            self.assertFalse(summarize([s for s in lines if word not in s],PLAN)[1]["drive"])
        self.assertFalse(summarize(lines+[lines[0]],PLAN)[1]["drive"])
        self.assertEqual(summarize(["[00:00:00.000] ViceMenu: Lua another: sample"],PLAN)[0],[])

    def test_resume(self):
        for lost,count in (("true",6),("false",165)):
            lua=runtime(setup="pause=true lost="+lost)
            lua.execute(BUILD)
            self.assertEqual(lua.globals().placed,count)

    def test_drift(self):
        lua=runtime(setup="drift=true")
        lua.execute(TEST)
        events=" ".join(lua.globals().logs.values())
        self.assertIn("Probe PASS",events)
        self.assertNotIn("Heading corrections 0",events)
        self.assertEqual(lua.globals().launches,1)


if __name__=="__main__":
    unittest.main(verbosity=2)
