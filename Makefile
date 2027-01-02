.PHONY: build check test itest proof bench openapi

VERSION ?= 0.0.0

build:
	go build ./...
	go build -ldflags "-X github.com/iRavenIO/odin/pkg/version.Release=$(VERSION)" -o bin/forseti ./cmd/forseti

check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi
	go vet ./...
	go vet -tags=integration,proof,bench ./...
	staticcheck ./...
	staticcheck -tags=integration,proof,bench ./...

test:
	go test ./...

itest:
	go test -v -timeout 30m -tags=integration ./...

# Every way in which an answer can be missing or wrong, with the real programs, against the development stack.
proof:
	test/proof/proof.sh

# What Forseti costs on this machine. It compares nothing with a bound. BENCH=library leaves out what needs the stack.
bench:
	test/bench/bench.sh $(BENCH)

openapi:
	go test -run OpenAPI ./...
