.PHONY: test e2e

# The race detector slows the code several times over, so the test that holds a time limit runs without it.
test:
	go vet ./...
	go test ./...
	go test -race -skip TestACraftedPathIsReadQuickly ./...

# The module in Caddy's own image, built the way the README says.
e2e:
	bash scripts/e2e.sh
