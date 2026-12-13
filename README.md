# XboardNodePlus

Modified node source with sing-box and Xray cores, REST/WebSocket synchronization and machine mode.

Build: `go build -o xboardnodeplus ./cmd/xboard-node`
CLI: `go build -o xpctl ./cmd/xbctl`
Tests: `go test ./...`; race checks: `go test -race ./...`; static checks: `go vet ./...`

Copy config.yml.example into a private config.yml and configure your own panel URL, token and node ID. No live credentials are supplied. Run `./xboardnodeplus -c config.yml` on the target host. Health checks bind to loopback.

This is a development fork. The full unit suite passes locally, including kernel packages. Live panel/node traffic verification on a Linux host remains required. Original MPL-2.0 provenance is documented in NOTICE.md. No upstream release downloader is included; builds are local.
