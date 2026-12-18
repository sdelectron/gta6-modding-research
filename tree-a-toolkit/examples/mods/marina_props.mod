# Synthetic invented format-2 prop mod (zero game assets, made-up
# coordinates and model names). Prop placements use planner-side world
# coordinates, and the tiles are the space this mod claims exclusively, so
# another mod claiming one of them shows up as a conflict.
format 2
id marina_props
priority 60
script marina_props.main post-init
tile 1240 -340
tile 1241 -340
tile 1241 -339
prop lamp_1 street_lamp 1240.5 -340.25 3.0 90
prop lamp_2 street_lamp 1258.0 -340.25 3.0 90
prop crate_stack crate.wooden 1244.75 -336.5 2.5 12.5
file marina_props/files/marina_layout.txt mods/marina_props/marina_layout.txt d3bdc540cde744e5a60147a98c9f071bdcf58f6e7b5b50b39693629d7ce8d60f
