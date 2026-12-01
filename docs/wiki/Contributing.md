# Contributing

Setup: `go vet ./... && go test -race ./...`. Architecture: webhook parsers and the poller produce `event.Event`; the router matches subscriptions, de-duplicates and queues deliveries to notifiers. See `CLAUDE.md` for the layout. Releases follow `RELEASING.md` (signed tag, draft release, publish). Report vulnerabilities privately: see [Security](Security).
