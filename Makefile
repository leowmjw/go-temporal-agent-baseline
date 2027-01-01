.PHONY: build build-guest build-host test doctor clean

build: build-guest build-host

build-guest:
	@mkdir -p bin
	@GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/guest-agent ./cmd/guest-agent

build-host:
	@mkdir -p bin
	@GOOS=darwin GOARCH=arm64 go build -trimpath -o bin/sandboxd ./cmd/sandboxd
	@if [ "$$(uname -s)" = "Darwin" ] && [ "$$(uname -m)" = "arm64" ]; then \
		codesign --entitlements vz.entitlements --force -s - bin/sandboxd; \
	fi

test:
	@go test -v -race -count=1 ./...

doctor:
	@mise run doctor

clean:
	@rm -rf bin/
