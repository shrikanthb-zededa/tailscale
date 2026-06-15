# Build of the WebSocket-transport fork: control-plane ts2021 over WebSocket
# (control/controlhttp/client_websocket.go, always compiled on !js) plus the
# DERP-over-WebSocket client (enabled by the ts_debug_websockets build tag).
# Produces a drop-in replacement for tailscale/tailscale with containerboot as
# entrypoint, so it works with the same TS_* env vars.

FROM golang:1.26-alpine AS build-env

WORKDIR /go/src/tailscale

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION_LONG="1.96.5-ws"
ENV VERSION_LONG=$VERSION_LONG
ARG VERSION_SHORT="1.96.5-ws"
ENV VERSION_SHORT=$VERSION_SHORT
ARG VERSION_GIT_HASH=""
ENV VERSION_GIT_HASH=$VERSION_GIT_HASH
ARG TARGETARCH

# -tags ts_debug_websockets compiles in the DERP-over-WebSocket client
# (derp/derphttp/websocket.go); enable it at runtime with TS_DEBUG_DERP_WS_CLIENT=1.
RUN GOARCH=$TARGETARCH go install -tags ts_debug_websockets -ldflags="\
      -X tailscale.com/version.longStamp=$VERSION_LONG \
      -X tailscale.com/version.shortStamp=$VERSION_SHORT \
      -X tailscale.com/version.gitCommitStamp=$VERSION_GIT_HASH" \
      -v ./cmd/tailscale ./cmd/tailscaled ./cmd/containerboot

FROM alpine:3.22
RUN apk add --no-cache ca-certificates iptables iproute2 ip6tables
RUN rm /usr/sbin/iptables && ln -s /usr/sbin/iptables-legacy /usr/sbin/iptables
RUN rm /usr/sbin/ip6tables && ln -s /usr/sbin/ip6tables-legacy /usr/sbin/ip6tables

COPY --from=build-env /go/bin/* /usr/local/bin/
RUN mkdir /tailscale && ln -s /usr/local/bin/containerboot /tailscale/run.sh

# Match the official image: containerboot is the entrypoint and reads TS_* env.
ENTRYPOINT ["/usr/local/bin/containerboot"]
