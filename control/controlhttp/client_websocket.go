// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !js

// This file adds a WebSocket transport for the ts2021 control connection on
// native (non-js) builds. The default native transport (client.go,
// tryURLUpgrade) does an HTTP POST /ts2021 with a non-standard
// "Upgrade: tailscale-control-protocol" header and hijacks the connection.
// Many middleboxes (notably the Cloudflare proxy / Cloudflare Tunnel) only
// honor "Upgrade: websocket" on GET and strip the custom upgrade, so that
// transport cannot reach a control server behind such a proxy.
//
// The control server (and headscale via tailscale's controlhttpserver) already
// accepts the same ts2021 Noise stack over a standard WebSocket — this is the
// transport the wasm/js client uses (client_js.go). This file wires that same
// WebSocket transport into native builds, either forced via TS_CONTROL_WEBSOCKET
// or as an automatic fallback when the native upgrade is rejected at the
// application layer (see dialURL in client.go).
//
// The Noise handshake init is sent in BOTH an HTTP header and the URL query:
// the header is preferred by newer servers (and keeps the init out of logged
// URLs), while the query stays compatible with servers that read it from the
// query on the WebSocket path (e.g. headscale's acceptWebsocket, r.Form.Get).

package controlhttp

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"

	"github.com/coder/websocket"
	"tailscale.com/control/controlbase"
	"tailscale.com/control/controlhttp/controlhttpcommon"
	"tailscale.com/envknob"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/netx"
	"tailscale.com/net/tlsdial"
	"tailscale.com/net/wsconn"
)

// forceControlWebsocket, when set via TS_CONTROL_WEBSOCKET=1, makes the control
// client skip the native /ts2021 POST-upgrade entirely and connect over a
// standard WebSocket. Use it for fleets whose control server is known to sit
// behind a middlebox that strips the custom upgrade header (e.g. Cloudflare).
var forceControlWebsocket = envknob.RegisterBool("TS_CONTROL_WEBSOCKET")

// dialWebsocket runs the full deferred-handshake dial over a WebSocket
// transport. It mirrors dialURL but uses tryWebsocketUpgrade as the transport.
// init/cont from controlbase.ClientDeferred are single-use, so this generates a
// fresh pair (do not reuse one from a prior native attempt).
func (a *Dialer) dialWebsocket(ctx context.Context, u *url.URL, optAddr netip.Addr, optACEHost string) (*ClientConn, error) {
	init, cont, err := controlbase.ClientDeferred(a.MachineKey, a.ControlKey, a.ProtocolVersion)
	if err != nil {
		return nil, err
	}
	netConn, err := a.tryWebsocketUpgrade(ctx, u, optAddr, init)
	if err != nil {
		return nil, err
	}
	cbConn, err := cont(ctx, netConn)
	if err != nil {
		netConn.Close()
		return nil, err
	}
	return &ClientConn{Conn: cbConn}, nil
}

// tryWebsocketUpgrade connects to u over a standard WebSocket and returns the
// underlying net.Conn carrying the Noise stream. It reuses the same DNS cache,
// proxy, and TLS behavior (including demoting cert errors to logs — the Noise
// layer provides the real security) as the native tryURLUpgrade path.
func (a *Dialer) tryWebsocketUpgrade(ctx context.Context, u *url.URL, optAddr netip.Addr, init []byte) (net.Conn, error) {
	// Resolver: a static result if we were handed an address, else DNS cache.
	var dns *dnscache.Resolver
	if optAddr.IsValid() {
		dns = &dnscache.Resolver{
			SingleHostStaticResult: []netip.Addr{optAddr},
			SingleHost:             u.Hostname(),
			Logf:                   a.Logf, // not a.logf; propagate nil-ness
		}
	} else {
		dns = a.resolver()
	}

	var dialer netx.DialFunc
	if a.Dialer != nil {
		dialer = a.Dialer
	} else {
		dialer = stdDialer.DialContext
	}

	tr := http.DefaultTransport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	tr.Proxy = a.getProxyFunc()
	tr.DialContext = dnscache.Dialer(dialer, dns)

	// Disable HTTP/2: the WebSocket upgrade is an HTTP/1.1 mechanism.
	tr.TLSClientConfig.NextProtos = []string{}
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.TLSClientConfig = tlsdial.Config(a.HealthTracker, tr.TLSClientConfig)
	verify := tr.TLSClientConfig.VerifyConnection
	// Demote cert verification errors to log lines: security comes from the
	// Noise handshake atop this connection, identically to tryURLUpgrade.
	tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if verify != nil {
			if err := verify(cs); err != nil && a.Logf != nil && !a.omitCertErrorLogging {
				a.Logf("warning: TLS cert verification for %q failed: %v", a.Hostname, err)
			}
		}
		return nil
	}
	tr.DialTLSContext = dnscache.TLSDialer(dialer, dns, tr.TLSClientConfig)
	tr.DisableCompression = true

	wsURL := *u
	if u.Scheme == "http" {
		wsURL.Scheme = "ws"
	} else {
		wsURL.Scheme = "wss"
	}
	wsURL.Path = serverUpgradePath
	initB64 := base64.StdEncoding.EncodeToString(init)
	// Carry the Noise handshake init in BOTH an HTTP header and the query string.
	// Native clients (unlike browsers) can set request headers, so newer servers
	// can read it from the header and keep the init out of URLs (which proxies
	// like Cloudflare log). The query is kept for compatibility with servers that
	// only read it from the query on the WebSocket path (e.g. headscale's
	// acceptWebsocket, which uses r.Form.Get). Sending both is harmless.
	q := wsURL.Query()
	q.Set(controlhttpcommon.HandshakeHeaderName, initB64)
	wsURL.RawQuery = q.Encode()

	wsConn, _, err := websocket.Dial(ctx, wsURL.String(), &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: tr},
		Subprotocols: []string{controlhttpcommon.UpgradeHeaderValue},
		HTTPHeader: http.Header{
			controlhttpcommon.HandshakeHeaderName: []string{initB64},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("control websocket dial: %w", err)
	}
	return wsconn.NetConn(context.Background(), wsConn, websocket.MessageBinary, wsURL.String()), nil
}
