# pqprobe

Small Go service that observes the TLS key-exchange group a public host negotiates when offered `X25519MLKEM768`.
Used by postquantum.services to replace the `not_verified` placeholder.

- `POST /probe` with `Authorization: Bearer $PROBE_TOKEN` and body `{"host":"example.com"}`
- `GET /healthz`

Env: `PROBE_TOKEN` (required, 24+ chars), `PORT` (default 8080).

Security: only validated public IPs are dialed (re-checked at connect time), bearer-token auth, 8 concurrent probes max, 8 s deadline, 1 KB body limit.
Lives in the `probe/` folder of the site repo. Render: root directory `probe`, runtime Docker. Run `go test ./...` in this folder before deploying (Go 1.25+; image uses 1.27).
