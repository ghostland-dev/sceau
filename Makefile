.PHONY: test vet fmt build example integration image dist fuzz

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

build:
	CGO_ENABLED=0 go build -trimpath -o sceau ./cmd/sceau

example:
	cd examples/roundtrip && go build -o /dev/null .

integration: build
	sh examples/pipeline.sh

image:
	docker build -t sceau .

dist:
	sh scripts/dist.sh

fuzz:
	go test -fuzz=FuzzDecrypt -fuzztime=20s
