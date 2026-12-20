ARG GO_IMAGE=ghcr.io/hanzoai/mirror/golang:1.27.1-alpine@sha256:cf6fca6641884b8433441b2b0652976f975e1d0fdd26d177eaaf8596087f3125

# The binary is compiled here, for the platform being built: the image is a pure function of
# the commit, and a build needs no prepared input beside the source.
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS compile
ARG TARGETOS TARGETARCH
# git: luxfi/crypto is not on the public module proxy, so Go resolves it from its repository,
# which github.com refuses without a credential and the forge serves openly; go.sum pins the hash.
RUN apk add --no-cache git \
    && git config --global url."https://git.hanzo.ai/luxfi/".insteadOf "https://github.com/luxfi/"
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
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
