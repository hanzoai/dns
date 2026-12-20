ARG GO_IMAGE=ghcr.io/hanzoai/mirror/golang:1.27.1-alpine@sha256:cf6fca6641884b8433441b2b0652976f975e1d0fdd26d177eaaf8596087f3125

# The binary is compiled here, for the platform being built: the image is a pure function of
# the commit, and a build needs no prepared input beside the source.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS compile
ARG TARGETOS TARGETARCH
# git: luxfi/crypto is not on the public module proxy, so Go resolves it from its repository.
# github.com refuses that without a credential; the forge mirrors luxfi and the build door hands
# every build GIT_AUTH_TOKEN for it. The module path stays github.com/luxfi/*, a name and not an
# address, and go.sum pins the hash, so a forge serving other bytes fails the build.
RUN apk add --no-cache git
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=secret,id=GIT_AUTH_TOKEN \
    if [ -s /run/secrets/GIT_AUTH_TOKEN ]; then \
      git config --global url."https://x:$(cat /run/secrets/GIT_AUTH_TOKEN)@git.hanzo.ai/luxfi/".insteadOf "https://github.com/luxfi/"; \
    fi && \
    go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -tags "grpcnotrace metrics" -trimpath -ldflags="-s -w" -o /coredns .

# The binary and what a static Go program reads: CA bundle, zoneinfo, and the 65532 account.
# The binary carries no file capability. The pod binds :53 as 65532 through the
# net.ipv4.ip_unprivileged_port_start sysctl, and a binary with a file capability does not
# start once the pod drops every capability. There is no shell and no package manager.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=compile /coredns /coredns
USER 65532:65532
WORKDIR /
EXPOSE 53 53/udp
ENTRYPOINT ["/coredns"]
