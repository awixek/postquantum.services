# Scanner security requirements

The scanner is not implemented in Phase 01. Before enabling public scans, implement:

- Accept hostnames only; reject URL schemes, paths, credentials and malformed labels.
- Resolve DNS and reject loopback, private, link-local, multicast, reserved and otherwise non-public IP ranges.
- Re-check the resolved address at connection time to reduce DNS-rebinding risk.
- Connect only to the validated destination address while preserving the intended TLS server name.
- Restrict ports to the intended HTTPS port.
- Apply strict connection, handshake and total request timeouts.
- Limit concurrent scans, request frequency, response size and resource use.
- Do not follow redirects to unvalidated destinations.
- Do not expose raw internal errors or network details to users.
- Log abuse signals without retaining unnecessary personal data.
- Clearly state that a public TLS probe is not a full CBOM, internal network audit or compliance certification.
