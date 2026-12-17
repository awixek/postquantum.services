#!/bin/sh
# Runs the TLS probe on localhost only, then the Next.js server on Render's $PORT.
# If the probe dies the site keeps working; the scanner falls back to "not_verified".
if [ -n "$PQ_PROBE_TOKEN" ]; then
  PORT=8081 PROBE_TOKEN="$PQ_PROBE_TOKEN" pqprobe &
fi
exec node server.js
