APP := watchd
VERSION := 1.4.1
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all test vet release-stress build-linux-amd64 build-linux-arm64 build-darwin clean

all: test build-linux-amd64 build-linux-arm64

vet:
	go vet ./...

test:
	go test -v -race ./...

release-stress:
	bash scripts/release_stress.sh

build-linux-amd64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-linux-amd64 ./cmd/watchd

build-linux-arm64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-linux-arm64 ./cmd/watchd

build-darwin:
	mkdir -p dist
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o dist/$(APP)-darwin ./cmd/watchd

clean:
	rm -rf dist bin
