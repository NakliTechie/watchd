## Summary
<!-- What does this PR add or change? -->

## Detection / Capability Impact
- [ ] Updated `docs/WATCHER_PATTERNS.md` (if adding/changing rules or IOCs)
- [ ] Updated `CHANGELOG.md` (for notable capabilities or fixes)
- [ ] Zero external Go dependencies preserved (`go.mod` stdlib-only)

## Verification
- [ ] `go vet ./...` passes
- [ ] `go test -v -race ./...` passes (including 50,000-IP `< 50 MB` memory cap test)
- [ ] Static Linux `amd64` & `arm64` binaries build cleanly (`make build-linux-amd64 build-linux-arm64`)
- [ ] `./dist/sec-watcher-* validate -config configs/config.example.json -rules configs/rules.d` passes
