# Device admission follow-up — 2026-11-09

Both cores passed nine live scenarios each across two independent agent processes: TCP and VLESS-carried UDP admission, descending IP order, same-IP references, 16 concurrent cross-node clients, active ban/quota/expiry cutoff with an unrelated witness, limit reduction retaining oldest source, opaque-relay guard, and panel HTTP outage cutoff/recovery.

`go test -race ./...` and `go vet ./...` passed. The panel suites passed 40 tests / 346 assertions and 10 integration tests / 61 assertions using real MariaDB/Redis. Detailed report: `../xboardplus/DEVICE_LIMIT_FIX_VERIFICATION.md`.

Test artifact SHA256: `eb77bd97d2c4f77ab1bc5df65ca1442fa195efd5b39397f7aa9f6feb9364902e`. All temporary services stopped after acceptance, queues drained and disposable fixture identities/configuration restored.

The policy counts concurrent source IPs. NAT can combine hardware devices. Use `node.device_identity: opaque_relay` when a relay hides origin addresses; limited identities are rejected. Upgrade panel and all exit agents together. Native QUIC transports, every TLS/REALITY/VMess combination, production load and multi-country relay performance are not covered by these localhost tests.
