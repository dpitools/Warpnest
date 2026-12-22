# Contributing

Bug reports and pull requests are welcome. Before opening an issue, include the
Warpnest version or commit, operating system, selected engine, steps to
reproduce, and sanitized logs. Never include device keys, credentials, private
keys, or relay secrets.

For code changes:

1. Run `gofmt` on changed Go files.
2. Run `go test ./...`.
3. Run `go build ./...`.
4. Describe which engine and platform you verified. Distinguish local tests
   from live, provider-dependent measurements.

Do not claim an engine or transport works generally based only on a local
network test.
