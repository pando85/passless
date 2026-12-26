#!/bin/sh
# In the place of `npx` in the slots of smoke.sh, so it runs inside of a session, as the MCP server does. It writes down
# what it can read of the launcher (process 1), for slots.js, and starts the real one.
for file in status cmdline net/tcp; do
	if cat "/proc/1/$file" >/dev/null 2>&1; then echo "$file: read"; else echo "$file: refused"; fi
done >/tmp/look-at-launcher
exec /usr/local/bin/npx.image "$@"
