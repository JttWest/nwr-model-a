# -buildvcs=false: this checkout may live inside another VCS (it was
# developed nested in a Sapling monorepo), where Go's VCS stamping refuses
# to guess. It changes nothing else.
GOFLAGS := -buildvcs=false

.PHONY: build test race vet fmt bench clean

build:
	go build $(GOFLAGS) -o privdb ./cmd/privdb

test:
	go test $(GOFLAGS) ./...

race:
	go test $(GOFLAGS) -race ./...

vet:
	go vet $(GOFLAGS) ./...

fmt:
	gofmt -w .

bench: build
	./privdb bench

clean:
	rm -f privdb
