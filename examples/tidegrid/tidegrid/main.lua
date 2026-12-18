-- Offline story-mode test. Unattended probe only ever moves a newly created car.
local n, log, notify = vh.native, vh.log, vh.notify
local function vec(x,y,z) return {x=x,y=y,z=z} end
local function alive(e) return e and n("ENTITY::DOES_ENTITY_EXIST",e) end
local function pos(e) return n("ENTITY::GET_ENTITY_COORDS",e,true) end
local function place(e,p)
    n("ENTITY::SET_ENTITY_COORDS_NO_OFFSET",e,p,false,false,false,0.0)
end
local function move(e,p,h)
    n("STREAMING::REQUEST_COLLISION_AT_COORD",p)
    n("ENTITY::SET_ENTITY_VELOCITY",e,vec(0,0,0))
    n("ENTITY::SET_ENTITY_HEADING",e,h)
    place(e,p)
end
local function freeRoam()
    local s=vh.flow_state()
    local me=n("PLAYER::PLAYER_PED_ID")
    return s and s.ticking and not s.busy and alive(me)
        and not n("ENTITY::IS_ENTITY_DEAD",me) and not n("STREAMING::IS_LOAD_SCENE_ACTIVE")
end
local function ride()
    local me=n("PLAYER::PLAYER_PED_ID")
    if not alive(me) then return end
    if n("PED::IS_PED_ON_FOOT",me) then return me,false end
    local car=n("PED::GET_VEHICLE_PED_IS_USING",me,false)
    if alive(car) and vh.model_key(car)==vh.find_model("banshee")
       and n("VEHICLE::GET_PED_IN_VEHICLE_SEAT",car,-1)==me then return car,true end
end

local plan=vh.json.decode(vh.read_file("plan.json") or "")
local function validPair(t)
    if type(t)~="table" or #t~=2 then return false end
    for _,x in ipairs(t) do
        if type(x)~="number" or math.abs(x)>32 or x%1~=0 then return false end
    end
    return true
end
local function index(x,y) return x*100+y end
local function validate(p)
    if type(p)~="table" or p.version~=1 or type(p.tiles)~="table"
        or #p.tiles<15 or #p.tiles>180 or not validPair(p.start) or not validPair(p.finish)
        or p.start[1]~=p.finish[1] or p.finish[2]-p.start[2]<2 then return false end
    local cells={}
    for _,pair in ipairs(p.tiles) do
        if not validPair(pair) then return false end
        local k=index(pair[1],pair[2])
        if cells[k] then return false end
        cells[k]=true
    end
    for y=p.start[2]-1,p.finish[2]+1 do
        for x=p.start[1]-1,p.start[1]+1 do
            if not cells[index(x,y)] then return false end
        end
    end
    local q={index(p.start[1],p.start[2])}
    cells[q[1]]=nil
    local j=1
    while j<=#q do
        for _,d in ipairs({-100,100,-1,1}) do
            local k=q[j]+d
            if cells[k] then cells[k]=nil q[#q+1]=k end
        end
        j=j+1
    end
    return #q==#p.tiles
end
local page=vh.page("Tidegrid")
if not validate(plan) then
    page:info("Invalid plan. No objects created.")
    log("Invalid plan")
    return
end
local site="southDeck"
local function target(pair,dz)
    return vec(-5500+pair[1]*2.30,7000+pair[2]*5.50,8+(dz or 0))
end
local start,finish=target(plan.start,5),target(plan.finish,5)
local props,ready,busy,attempted={},false,false,false
local model,probeCar
local function verify(partial)
    if not partial and #props~=#plan.tiles then return false end
    for i,e in ipairs(props) do
        if not alive(e) or vh.model_key(e)~=model then return false end
        local p,q=pos(e),target(plan.tiles[i])
        if math.abs(p.x-q.x)>.15 or math.abs(p.y-q.y)>.15 or math.abs(p.z-q.z)>.15 then return false end
    end
    return true
end
local function build()
    if ready then return verify() end
    if vh.store.get(site)==vh.session() then
        notify("Build already attempted. Restart game before rebuilding.")
        return false
    end
    model=vh.find_model("prop_am_container_01a")
    if not model then notify("Container unavailable") return false end
    vh.store.set(site,vh.session())
    log("Build started "..#plan.tiles)
    for i,pair in ipairs(plan.tiles) do
        if not freeRoam() then
            log("Build paused at "..i)
            local deadline=vh.ticks()+30000
            local stable=0
            while stable<4 and vh.ticks()<deadline do
                vh.wait(500)
                if freeRoam() then stable=stable+1 else stable=0 end
            end
            if stable<4 or not verify(true) then notify("Build stopped at "..i) return false end
            log("Build resumed at "..i)
        end
        local p=target(pair)
        local e=vh.spawn_object(model,p)
        if not alive(e) then notify("Spawn failed at tile "..i) return false end
        n("ENTITY::FREEZE_ENTITY_POSITION",e,true)
        n("ENTITY::SET_ENTITY_HEADING",e,0.0)
        place(e,p)
        props[i]=e
        if i%30==0 then log("Placed "..i) end
        vh.wait(60)
    end
    ready=verify()
    if not ready then notify("Retention failed. Visit disabled.") return false end
    notify("Tidegrid retained "..#props.." props. Collision untested.")
    return true
end

-- The probe must settle, then traverse the measured lane without repositioning.
local function wheels(e,p)
    return math.abs(p.z-11.45)<.55 and n("VEHICLE::IS_VEHICLE_ON_ALL_WHEELS",e)
        and not n("ENTITY::IS_ENTITY_IN_AIR",e)
end
local focusing=false
local function restore()
    if focusing then
        n("STREAMING::CLEAR_FOCUS")
        focusing=false
        log("Focus restored")
    end
end
vh.on("mods_reloading",restore)
local function probe()
    if attempted then notify("Probe already attempted this session") return end
    local carKey=vh.find_model("banshee")
    if not carKey or not freeRoam() then notify("Probe unavailable") return end
    attempted=true
    focusing=true
    n("STREAMING::SET_FOCUS_POS_AND_VEL",start,vec(0,0,0))
    n("STREAMING::REQUEST_COLLISION_AT_COORD",start)
    vh.wait(1500)
    local e=vh.spawn_vehicle(carKey,start,0.0)
    if not alive(e) then notify("Probe car spawn failed") return end
    probeCar=e
    local function own()
        return alive(e) and vh.model_key(e)==carKey and not n("VEHICLE::GET_PED_IN_VEHICLE_SEAT",e,-1)
    end
    if not own() then return end
    move(e,start,0.0)
    n("ENTITY::FREEZE_ENTITY_POSITION",e,false)
    n("PHYSICS::ACTIVATE_PHYSICS",e)
    local top=pos(e).z
    local settled=0
    local timeout=vh.ticks()+9000
    for i=1,50 do
        vh.wait(100)
        if not own() or not freeRoam() then notify("Probe interrupted") return end
        local p=pos(e)
        if p.z<9 or vh.ticks()>timeout then break end
        if wheels(e,p) then settled=settled+1 else settled=0 end
        if settled>=4 then break end
    end
    local a=pos(e)
    log(string.format("Drop %.2f to %.2f, settled samples %d",top,a.z,settled))
    if settled<4 or top-a.z<.5 or math.abs(a.y-start.y)>1 or math.abs(a.x-start.x)>1 then
        notify("Probe did not settle. No drive.")
        return
    end
    n("ENTITY::SET_ENTITY_HEADING",e,0.0)
    n("VEHICLE::SET_VEHICLE_HANDBRAKE",e,false)
    n("VEHICLE::SET_VEHICLE_FORWARD_SPEED",e,20.0,false)
    local hits,total,passed,last=0,0,false,a
    local corrections,adjusted=0,0
    local untilTime=vh.ticks()+40000
    while vh.ticks()<untilTime do
        vh.wait(50)
        if not own() then notify("Drive interrupted") return end
        if not freeRoam() then break end
        local p=pos(e)
        total=total+1
        if wheels(e,p) then hits=hits+1 end
        local gap=p.y-last.y
        last=p
        if total%5==0 or p.y>=finish.y or math.abs(p.x-start.x)>2.5 then
            log(string.format("Probe x=%.2f y=%.2f z=%.2f wheels=%d/%d",p.x,p.y,p.z,hits,total))
        end
        if math.abs(p.x-start.x)>2.5 or p.z<10.8 or gap>5 or gap<-.5 then break end
        if p.y>=finish.y then
            passed=total>=8 and hits==total and verify()
            break
        end
        -- Stabilize yaw only when grounded. Never set Z or reposition the car in transit.
        local drift=p.x-start.x
        if hits==total and math.abs(drift)>.15 and p.y-adjusted>=4 then
            local steer=math.max(-.10,math.min(.10,drift*.08))
            n("ENTITY::SET_ENTITY_HEADING",e,steer)
            corrections=corrections+1
            adjusted=p.y
        end
    end
    n("ENTITY::SET_ENTITY_VELOCITY",e,vec(0,0,0))
    n("VEHICLE::SET_VEHICLE_HANDBRAKE",e,true)
    log("Heading corrections "..corrections)
    notify(string.format("Probe %s | %.1f m | wheels %d/%d",passed and "PASS" or "inconclusive",last.y-a.y,hits,total))
end
local function run(withProbe)
    if busy or vh.store.get("trip") then return end
    if not freeRoam() then notify("Wait for free roam") return end
    busy=true
    vh.after(0,function()
        if build() and withProbe then
            local ok,reason=pcall(probe)
            restore()
            if not ok then log("Probe error "..tostring(reason)) end
        end
        busy=false
    end)
end

-- A visit is always explicit. Keep a return point through Lua reloads.
local function home()
    local h=vh.store.get("trip")
    if h and h.session==vh.session() then return h end
end
if vh.store.get("trip") and not home() then vh.store.delete("trip") end
local function back()
    local h=home()
    if not h then return end
    local e=ride()
    if not e then notify("Return on foot or in the Banshee") return end
    move(e,vec(h.x,h.y,h.z),h.heading)
    vh.store.delete("trip")
    notify("Tidegrid return requested")
end
local function visit()
    if busy or home() or not freeRoam() or not ready or not verify() then
        notify("Visit unavailable. Check free roam and retained props.")
        return
    end
    local e=ride()
    if not e or n("ENTITY::GET_ENTITY_SPEED",e)>0.5 or n("ENTITY::IS_ENTITY_IN_AIR",e)
        or n("INTERIOR::GET_INTERIOR_FROM_ENTITY",e)~=0 then
        notify("Stop outdoors on foot or driving a Banshee")
        return
    end
    if alive(probeCar) then
        local p=pos(probeCar)
        if math.abs(p.y-start.y)<6 and math.abs(p.x-start.x)<3 and p.z>8 then
            notify("Probe car blocking start. Restart and use Build only.")
            return
        end
    end
    local p=pos(e)
    vh.store.set("trip",{session=vh.session(),x=p.x,y=p.y,z=p.z,heading=n("ENTITY::GET_ENTITY_HEADING",e)})
    move(e,start,0.0)
    notify("Page Down returns. Stay on the deck.")
end
page:info("Offline only. Restart the game to clear the props.")
page:action("Build only",function() run(false) end)
page:action("Build and test with empty car",function() run(true) end)
page:action("Visit from outdoors",visit)
page:action("Return",back)
vh.hotkey("PAGEDOWN",back)
vh.every(100,function()
    if not home() then return end
    local e=ride()
    if e and pos(e).z<9 then back() end
end)
log(string.format("Loaded %d tiles, %.1f m lane",#plan.tiles,finish.y-start.y))
