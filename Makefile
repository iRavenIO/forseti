.PHONY: build check test itest proof openapi

VERSION ?= 0.0.0

build:
	go build ./...
	go build -ldflags "-X github.com/iRavenIO/odin/pkg/version.Release=$(VERSION)" -o bin/forseti ./cmd/forseti

check:
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "not formatted:"; echo "$$out"; exit 1; fi
	go vet ./...
	go vet -tags=integration,proof ./...
	staticcheck ./...
	staticcheck -tags=integration,proof ./...

test:
	go test ./...

itest:
	go test -v -timeout 30m -tags=integration ./...

# Every way in which an answer can be missing or wrong, with the real programs, against the development stack.
proof:
	test/proof/proof.sh

openapi:
	go test -run OpenAPI ./...
