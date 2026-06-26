GO ?= go
BINARY ?= tlsdbg

.PHONY: test build ca demo version clean

test:
	$(GO) test ./...

build:
	$(GO) build -o bin/$(BINARY) ./cmd/tlsdbg

ca:
	$(GO) run ./cmd/tlsdbg ca init --dir .tlsdbg

demo:
	$(GO) run ./cmd/tlsdbg demo --listen 127.0.0.1:8080

version:
	$(GO) run ./cmd/tlsdbg version

clean:
	rm -rf bin .tlsdbg capture.ndjson capture.har

