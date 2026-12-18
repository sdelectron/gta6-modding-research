# Council viewer

Read-only transcript viewer for multi-model rounds: independent plans first,
cross-examination by name, then synthesis, watched live as files land. Standard
library only, no writes to the council folder, no POST/PUT/DELETE handlers. It
renders every `.md` under `COUNCIL_DIR` recursively, grouped by round and
labelled by author, and refreshes when a file appears or changes.

    COUNCIL_DIR=./council COUNCIL_PORT=8765 python3 council_viewer.py

Author names are a table at the top of the file — edit it for your fleet. A new
frontend only needs `GET /api/transcript` and `GET /api/version`. There's no
password, so it binds localhost by default; set `COUNCIL_TAILSCALE_IP` to your
own Tailscale address if you want your devices to reach it. Tested against a
synthetic two-post council: transcript API and page both serve correctly.
