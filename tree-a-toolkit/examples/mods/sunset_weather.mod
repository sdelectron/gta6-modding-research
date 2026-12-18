# Synthetic invented format-2 mod (zero game assets). The digest below is
# the real SHA-256 of sunset_weather/files/sunset_cycles.meta, and
# `validate-mod` hashes the file to check it.
format 2
id sunset_weather
priority 50
script weather_preset.v1 post-init sunset_weather/scripts/weather_preset.lua
script stream_overlay.v1 streaming
config weather.sky_tint string:warm_amber
config weather.intensity float:1.25
config weather.cycles int:4
config weather.enabled bool:true
file sunset_weather/files/sunset_cycles.meta mods/sunset_weather/sunset_cycles.meta 30e3a623cdc2b93bd97f821f68c2bd49e09c343e5285a42b5aa0c46ac6ed8bb6
stream virtual/weather/sunset_cycles.meta meta 30e3a623cdc2b93bd97f821f68c2bd49e09c343e5285a42b5aa0c46ac6ed8bb6 sunset_weather/files/sunset_cycles.meta
