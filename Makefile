GO ?= go
ENVTEST_K8S ?= 1.34.x
SETUP_ENVTEST ?= $(shell $(GO) env GOPATH)/bin/setup-envtest
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -X github.com/andronaft/kube-belay/internal/cli.Version=$(VERSION)

.PHONY: build test e2e-envtest e2e-scenarios test-all vet envtest-assets e2e-kind demo envcluster try snapshot verify-release check-links clean

build: ## build bin/kube-belay
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/kube-belay ./cmd/kube-belay

vet:
	$(GO) vet ./...
	$(GO) vet -tags belaydemo ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l .; echo "gofmt needed"; exit 1)

test: ## unit tests and proxy tests with a fake API server (no cluster)
	$(GO) test -race ./internal/... ./cmd/...

envtest-assets: ## download kube-apiserver, etcd and kubectl for envtest
	@test -x $(SETUP_ENVTEST) || $(GO) install sigs.k8s.io/controller-runtime/tools/setup-envtest@latest
	@$(SETUP_ENVTEST) use $(ENVTEST_K8S) -p path

e2e-envtest: ## real kube-apiserver + etcd + kubectl, no Docker needed
	KUBEBUILDER_ASSETS="$$($(MAKE) -s envtest-assets)" $(GO) test -count=1 -v ./test/envtest/

test-all: vet test e2e-envtest

try: build ## try kube-belay in 2 minutes: local API server, demo namespace, serve with the built-in rules (no Docker)
	$(GO) build -o bin/envcluster ./test/envcluster
	bash test/try.sh

envcluster: ## a local envtest API server (no kubelet); admin kubeconfig in ~/.local/state/kube-belay/try
	KUBEBUILDER_ASSETS="$$($(MAKE) -s envtest-assets)" $(GO) run ./test/envcluster

e2e-kind: ## the scripted demo on kind, then the said-vs-did scenarios (needs Docker + kind)
	bash test/e2e/run.sh
	bash test/e2e/scenarios.sh

e2e-scenarios: ## the said-vs-did scenarios on envtest (the halves that need controllers are skipped)
	KUBEBUILDER_ASSETS="$$($(MAKE) -s envtest-assets)" $(GO) test -count=1 -v ./test/e2e/scenarios/

demo: ## the same, slower, for watching or recording; needs Docker + kind
	@echo "This demo needs a kind cluster (Docker). The agent is demo/agent.sh, a script;"
	@echo "the approver is demo/answers.txt, read by a demo-only build. Both are scripted."
	PAUSE=2 bash test/e2e/run.sh

snapshot: ## a local goreleaser snapshot build in dist/ (nothing is published, nothing signed); skipped without goreleaser
	@if command -v goreleaser >/dev/null 2>&1; then \
		skip=sign; command -v syft >/dev/null 2>&1 || skip=sign,sbom; \
		goreleaser release --snapshot --clean --skip=$$skip; \
	else \
		echo "make snapshot: goreleaser is not installed, skipped (see https://goreleaser.com/install/; nothing is installed for you)"; \
	fi

verify-release: ## check a published release and rebuild it bit for bit: make verify-release TAG=v0.2.0 (docs/verify.md)
	@test -n "$(TAG)" || (echo "usage: make verify-release TAG=v0.2.0"; exit 2)
	bash scripts/verify-release.sh $(TAG)

check-links: ## every relative link and #anchor in the .md files resolves
	python3 -I scripts/check-links.py

clean:
	rm -rf bin dist envtest.kubeconfig
