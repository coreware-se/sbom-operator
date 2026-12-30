TEMPDIR = ./.tmp
LINTCMD = $(TEMPDIR)/golangci-lint run --timeout 5m
GOSECCMD = $(TEMPDIR)/gosec ./...

all: build

build: fmt vet
	goreleaser build --clean --single-target --snapshot

build-all: fmt vet
	goreleaser build --clean --snapshot

node-agent-build:
	mkdir -p $(TEMPDIR)/node-agent/linux_amd64 $(TEMPDIR)/node-agent/linux_arm64
	cp deploy/node-agent/Dockerfile.dockerignore $(TEMPDIR)/node-agent/linux_amd64/.dockerignore
	cp deploy/node-agent/Dockerfile.dockerignore $(TEMPDIR)/node-agent/linux_arm64/.dockerignore
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o $(TEMPDIR)/node-agent/linux_amd64/sbom-node-agent ./cmd/sbom-node-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o $(TEMPDIR)/node-agent/linux_amd64/sbom-node-proxy ./cmd/sbom-node-proxy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o $(TEMPDIR)/node-agent/linux_arm64/sbom-node-agent ./cmd/sbom-node-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o $(TEMPDIR)/node-agent/linux_arm64/sbom-node-proxy ./cmd/sbom-node-proxy

# Run against the configured Kubernetes cluster in ~/.kube/config
run: fmt vet
	go run ./main.go

# Run go fmt against code
fmt:
	go fmt ./...

# Run go vet against code
vet:
	go vet ./...

test:
	bash hack/run-tests.sh

lint:
	$(LINTCMD)

lintsec:
	$(GOSECCMD)

$(TEMPDIR):
	mkdir -p $(TEMPDIR)

.PHONY: bootstrap-tools node-agent-build
bootstrap-tools: $(TEMPDIR)
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/master/install.sh | sh -s -- -d -b $(TEMPDIR)/ v2.11.3
	curl -sfL https://raw.githubusercontent.com/securego/gosec/master/install.sh | sh -s -- -d -b $(TEMPDIR)/ v2.24.7
