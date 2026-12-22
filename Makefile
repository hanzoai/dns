# Makefile for building Hanzo DNS
GITCOMMIT?=$(shell git describe --dirty --always)
BINARY:=dns
SYSTEM:=
CHECKS:=check
BUILDOPTS?=-v
# metrics: activate luxfi/metric's collecting registry (the default is a no-op
# stub gated behind //go:build metrics); Hanzo DNS's /metrics needs it.
GOTAGS?=grpcnotrace metrics
GOPATH?=$(HOME)/go
MAKEPWD:=$(dir $(realpath $(firstword $(MAKEFILE_LIST))))
CGO_ENABLED?=0
GOLANG_VERSION ?= $(shell cat .go-version)
STRIP_FLAGS?=-s -w
LDFLAGS?=-ldflags="$(STRIP_FLAGS) -X github.com/hanzoai/dns/coremain.GitCommit=$(GITCOMMIT)"

export GOSUMDB = sum.golang.org
export GOTOOLCHAIN = go$(GOLANG_VERSION)

.PHONY: all
all: dns

.PHONY: dns
dns: $(CHECKS)
	CGO_ENABLED=$(CGO_ENABLED) $(SYSTEM) go build $(BUILDOPTS) -tags="$(GOTAGS)" $(LDFLAGS) -o $(BINARY)

.PHONY: check
check: core/plugin/zplugin.go core/dnsserver/zdirectives.go

core/plugin/zplugin.go core/dnsserver/zdirectives.go: plugin.cfg
	go generate dns.go
	go get

.PHONY: gen
gen:
	go generate dns.go
	go get

.PHONY: pb
pb:
	$(MAKE) -C pb

.PHONY: clean
clean:
	go clean
	rm -f dns
