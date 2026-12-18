"""Convert an authored, level GLB road surface to a ViceMenu JSON prop plan."""
from pathlib import Path
import argparse
import hashlib
import json


ROOT = Path(__file__).resolve().parents[1]
import numpy as np
import trimesh as tm

# Placement pitch, not measurements of a model's collision hull.
DX, DY, CAP = 2.3, 5.5, 180


def demo(path):
    # Two north-south avenues and three cross streets, leaving two open basins.
    rects = [(-7,-5,-8,8),(5,7,-8,8),(-4,4,-8,-7),(-4,4,-1,1),(-4,4,7,8)]
    verts, faces = [], []
    for x0,x1,y0,y1 in rects:
        k = len(verts)
        verts.extend([(DX*(x+a), 0, -DY*(y+b)) for x,y,a,b in
                      [(x0,y0,-.5,-.5),(x1,y0,.5,-.5),(x1,y1,.5,.5),(x0,y1,-.5,.5)]])
        faces.extend([(k,k+1,k+2),(k,k+2,k+3)])
    scene = tm.Scene()
    scene.add_geometry(tm.Trimesh(verts, faces, process=False), node_name="road", geom_name="road")
    scene.export(str(path), include_normals=False)


def raster(mesh):
    # Y-up glTF to Z-up test coordinates. A cell needs its centre and four
    # inset corners inside the union. Reject oversized input before sampling.
    v = np.asarray(mesh.vertices)[:,[0,2,1]] * [1,-1,1]
    if not np.isfinite(v).all() or not len(mesh.faces) or np.ptp(v[:,2]) > .01:
        raise ValueError("Use one flat surface, within 1 cm in height")
    uv = v[:,:2] / [DX,DY]
    if abs(uv).max() > 32 or len(mesh.faces)>5000:
        raise ValueError("Recenter or split the surface first")
    samples = np.array([[0,0],[-.45,-.45],[.45,-.45],[.45,.45],[-.45,.45]])
    masks = {}
    for face in mesh.faces:
        tri = uv[face]
        a,b,c = tri
        if abs(np.linalg.det([b-a,c-a])) < 1e-9:
            continue
        lo,hi = np.floor(tri.min(0)).astype(int), np.ceil(tri.max(0)).astype(int)
        for i in range(lo[0],hi[0]+1):
            for j in range(lo[1],hi[1]+1):
                if (i,j) in masks and masks[i,j].all():
                    continue
                q = samples+[i,j]
                edges = np.roll(tri,-1,axis=0)-tri
                rel = q[:,None,:]-tri
                cross = rel[:,:,1]*edges[:,0]-rel[:,:,0]*edges[:,1]
                inside = (cross>=-1e-6).all(1) | (cross<=1e-6).all(1)
                if inside.any():
                    masks.setdefault((i,j),np.zeros(5,dtype=bool))[:] |= inside
    cells = {k for k,m in masks.items() if m.all()}
    if not 1<=len(cells)<=CAP:
        raise ValueError(f"{len(cells)} tiles, expected 1..{CAP}")
    reached=set()
    todo=[min(cells)]
    while todo:
        cell=todo.pop()
        if cell in reached or cell not in cells:
            continue
        reached.add(cell)
        x,y=cell
        todo.extend([(x-1,y),(x+1,y),(x,y-1),(x,y+1)])
    if reached != cells:
        raise ValueError("Footprint contains disconnected islands")
    return cells


def compile_plan(path, node="road", top=False):
    if path.suffix.lower() != ".glb":
        raise ValueError("Select a GLB file")
    scene = tm.load_scene(str(path),process=False)
    transform,geom = scene.graph[node]
    mesh = scene.geometry[geom].copy()
    mesh.apply_transform(transform)
    if top:
        # Explicit opt-in for a horizontal slab. Never flatten a ramp.
        heights = mesh.triangles[:,:,1]
        keep = np.all(abs(heights-heights.max()) < 1e-5,axis=1)
        if not keep.any():
            raise ValueError("No horizontal top faces")
        mesh.update_faces(keep)
        mesh.remove_unreferenced_vertices()
    cells = raster(mesh)
    # Pick the longest 3-wide straight lane and keep a margin at each end.
    lanes=[]
    for x,y in sorted(cells):
        end=y
        while all((i,end) in cells for i in [x-1,x,x+1]):
            end+=1
        lanes.append((end-y,-abs(x),-x,-y))
    length,_,mx,my=max(lanes)
    if length<5:
        raise ValueError("No 3 by 5 tile landing lane")
    start=(-mx,-my+1)
    ordered=sorted(cells,key=lambda p: (abs(p[0]-start[0]),p[1],p[0]))
    return dict(version=1,source_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                tiles=ordered,start=start,finish=(-mx,-my+length-2))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("glb",type=Path)
    parser.add_argument("--demo",action="store_true",help="Create a new synthetic test mesh first")
    parser.add_argument("--node",default="road")
    parser.add_argument("--top",action="store_true",help="Use only horizontal faces at maximum height")
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    if args.demo:
        if args.glb.exists():
            parser.error("Demo creation requires a new file")
        demo(args.glb)
    plan=compile_plan(args.glb,args.node,args.top)
    with args.output.open("x",encoding="utf-8") as fp:
        json.dump(plan,fp,separators=(",",":"))
    print(len(plan["tiles"]),"tiles. Test lane",plan["start"],"to",plan["finish"])
