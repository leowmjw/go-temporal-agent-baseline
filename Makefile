run:
	@go run *.go

test:
	@~/go/bin/gotest -v -race ./...

