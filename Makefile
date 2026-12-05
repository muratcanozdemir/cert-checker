.PHONY: build test lint vuln update-rootstore snapshot
CRS := https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store

build:
	CGO_ENABLED=0 go build -trimpath -o bin/cert-checker ./cmd/cert-checker

test:
	go test -race -coverprofile=coverage.out ./...

lint:
	golangci-lint run

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

update-rootstore:
	set -e; for f in root_store.certs root_store.textproto; do \
	  curl -fsS "$(CRS)/$$f?format=TEXT" -o internal/rootstore/$$f.b64; \
	  base64 -d internal/rootstore/$$f.b64 > internal/rootstore/$$f; \
	  rm internal/rootstore/$$f.b64; \
	done
	go test ./internal/rootstore

snapshot:
	goreleaser release --snapshot --clean

.PHONY: docs
docs:
	go run ./internal/docgen -out dist/docs
