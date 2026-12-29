APP := sec-watcher
VERSION := 1.0.0
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all test vet build-linux-amd64 build-linux-arm64 build-darwin clean

all: test build-linux-amd64 build-linux-arm64

vet:
	go vet ./...

test:
	go test -v -race ./...

build-linux-amd64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-linux-amd64 ./cmd/sec-watcher

build-linux-arm64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-linux-arm64 ./cmd/sec-watcher

build-darwin:
	mkdir -p dist
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-darwin ./cmd/sec-watcher

clean:
	rm -rf dist bin
