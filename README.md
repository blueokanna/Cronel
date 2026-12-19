# Cronel

[简体中文](README-zh.md)

Cronel publishes services behind NAT through a server you operate. The agent initiates the connection. The server accepts visitors on the TCP or UDP ports you configure, or selects a route by HTTP host and path or TLS SNI.

For a private TCP service shared between two machines, the peer commands provide a second topology. Each peer pins the other's certificate. They can connect directly over QUIC or open outbound TCP connections to a shared relay.

| Network conditions | Deployment | Required reachability |
| --- | --- | --- |
| Visitors need a stable address | `cronel-server` and `cronel` | Agent to server, visitors to the published port |
| UDP availability varies by location | QUIC or KCP with `fallbackProtocol` | UDP and a TLS/TCP or WSS endpoint at the same host and port |
| Two peers can exchange UDP | `cronel rendezvous` and two `cronel peer` processes | UDP to the broker and between peers |
| Symmetric NAT or UDP filtering prevents a direct path | `relay = "only"` | Outbound TCP from each peer to the broker |

## Install from source

Use Rust 1.95 or later. The crate builds as a protocol library by default. Enable `cli` explicitly to install the client and server executables.

```sh
cargo install --path . --locked --features cli --bin cronel --bin cronel-server
```

| Feature | Scope |
| --- | --- |
| Default | Protocol frames, authentication primitives and codecs |
| `runtime` | Async client, configuration, transports and routing |
| `http` | Bounded HTTPS requests through Courierust |
| `cli` | Client, server, peer and rendezvous commands |
| `cloudflare-edge` | Embedded connector for Cloudflare named tunnels |
| `p2p` | Additional libp2p commands for pinned peer identities |
| `app` | Flutter Rust Bridge API, profile editing and ACME DNS-01 issuance |
| `docs` | Bilingual documentation generator |
| `full` | All public features, including CLI, app bindings and optional integrations |

## Embed the client in Rust

The default `cronel::proto` API works without Tokio. `Message::encode_frame_into` appends to a reusable buffer. `Message::decode_frame` advances a byte slice only after a successful decode. `Ok(None)` means more bytes are needed. At EOF, any remaining bytes indicate a truncated frame.

To run tunnels inside an application, enable `runtime`. The following manifest assumes a sibling checkout named `Cronel`.

```toml
[dependencies]
cronel = { path = "../Cronel", features = ["runtime"] }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal"] }
```

```rust
use cronel::client::{ClientConfig, ClientHandle};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let path = PathBuf::from("cronel.toml");
    let config = ClientConfig::load(&path)?;
    let client = ClientHandle::new();
    client.start(config, path)?;
    let signal = tokio::signal::ctrl_c().await;
    client.stop().await;
    signal?;
    Ok(())
}
```

`start` validates the profile and schedules the service. Login completes asynchronously. Observe `status()` and `last_error()` for connection progress. Clones share the service. Call `stop().await` to finish shutdown before reusing the handle.

## First tunnel on loopback

Start an HTTP service on `127.0.0.1:8000`. Save the following as `cronel-server.toml`.

```toml
listen = "127.0.0.1:9527"
proxyAddr = "127.0.0.1"
```

Save the agent profile as `cronel.toml`.

```toml
server = "127.0.0.1:9527"

[transport.tls]
enable = false

[[tunnels]]
name = "local-http"
protocol = "tcp"
service = "127.0.0.1:8000"
remotePort = 9000
```

Start the server and agent in separate terminals. The last command should return the response from port 8000.

```sh
cronel-server -c cronel-server.toml
cronel verify -c cronel.toml
cronel -c cronel.toml
curl http://127.0.0.1:9000/
```

This profile disables authentication and encryption for a loopback check. Keep both addresses on loopback. `listen` controls the agent endpoint. `proxyAddr` controls visitor ports and gateways. The dashboard has its own bind address and credentials.

For UDP, set `protocol = "udp"` in the tunnel. The top-level `udpPacketSize` limits datagrams received from visitors on the server and replies received from the local service on the agent. Each side defaults to 1,500 bytes. Larger datagrams are dropped whole. Queues are bounded and may drop packets under load. A visitor keeps the same local UDP socket until both directions have been idle for 30 seconds or the session ends.

The UDP writer stages complete frames in 128 KiB chunks, plus up to one frame, and flushes once per batch. With 32 datagrams of 65,507 bytes, the regression test measured retained encoding capacity of 256 KiB for binary and 341 KiB for JSON, down from 4.0 MiB and 5.3 MiB respectively. The test compares the emitted bytes against the previous batching path. [Measurement command](benches/tcp_tunnel.md#udp-encoding-buffer)

## Remote deployment and transport fallback

Provide the same high-entropy `CRONEL_TOKEN` to both processes, for example a secret generated with `openssl rand -hex 32`. An empty token disables token authentication. Use a server certificate whose subject alternative names include the name checked by the agent. Client and server certificate paths resolve relative to the profile.

On the server, replace the example address with an address assigned to the host. The published port stays on loopback for a local reverse proxy. To accept remote visitors directly, bind `proxyAddr` to the intended interface and restrict access at the firewall.

```toml
listen = "192.0.2.10:9527"
proxyAddr = "127.0.0.1"
quicPort = 9527

[auth]
token = "{{env.CRONEL_TOKEN}}"

[transport.tls]
force = true
certFile = "server.pem"
keyFile = "server.key"
```

On the agent, retain the `[[tunnels]]` entries from the loopback profile and replace the connection settings above them.

```toml
server = "tunnel.example.com:9527"

[auth]
token = "{{env.CRONEL_TOKEN}}"

[transport]
protocol = "quic"
fallbackProtocol = "tcp"

[transport.tls]
enable = true
serverName = "tunnel.example.com"
trustedCaFile = "ca.pem"
```

- Open TCP and UDP on port 9527. For KCP, change `quicPort` to `kcpPort` and select `protocol = "kcp"`. QUIC and KCP require separate UDP ports if both are enabled.
- The agent gives the primary transport up to five seconds. A timeout or eligible network error permits one fallback attempt within the 15-second connection and login deadline. A certificate error or rejected login ends the attempt. Reconnects start with the primary transport. Omit `fallbackProtocol` to disable fallback.
- QUIC uses its own streams. For TCP, KCP and WebSocket transports, keep `tcpMux` consistent on the server and agent. Fallback applies to the control transport and its associated data connections. It does not migrate open streams.
- If a service waits for EOF before sending its reply, use QUIC or set `tcpMux = true` on both ends. Yamux supports half-closing individual streams. With multiplexing disabled, closing the TLS write side can also end the read side before the reply arrives.
- Omit the agent's `trustedCaFile` for a publicly trusted server certificate. To require mutual TLS, set the server's `trustedCaFile` to the client CA and supply `certFile` and `keyFile` on the agent. Use TLS 1.3 for mutual authentication.
- `fallbackProtocol = "wss"` requires a TLS-terminating WebSocket proxy at the TCP endpoint. Forward the upgrade to Cronel's `wsPath`, which defaults to `/~!cronel`. Cronel verifies the edge and origin separately. `wsTrustedCaFile` applies to the edge, `transport.tls.trustedCaFile` to the origin.

Use `cronel reload -c cronel.toml` to apply an edited profile. Changing the transport reconnects the session. Assign a distinct `CRONEL_CONTROL_SOCKET` to each agent running under the same account. On Unix, `CRONEL_STATE_DIR` sets the fallback state directory.

## DNS policy

By default the agent uses the operating system resolver, including its hosts file, search suffixes, VPN and split-DNS policy. IP literals and `localhost` require no DNS query. To forward selected DNS suffixes with Recurse-X, set both variables before starting the process.

| Variable | Value |
| --- | --- |
| `CRONEL_DNS_ZONES` | Comma-separated DNS suffixes, such as `corp.example,svc.example.net` |
| `CRONEL_DNS_UPSTREAMS` | Up to eight upstreams, such as `tls://192.0.2.53#dns.example.net` or `https://192.0.2.53/dns-query#dns.example.net`. Plain UDP and TCP also accept IP endpoints such as `udp://192.0.2.53:53`. |
| `CRONEL_DNS_CA_FILE` | Optional PEM trust bundle for encrypted upstreams. The default uses system trust anchors. |

The addresses above are reserved for documentation. Use reachable resolver IPs. Encrypted upstreams require an explicit TLS name. Use either encrypted or plaintext upstreams in a single process. Matching uses whole DNS labels and ignores case and the trailing root dot. Single-label names, `.local` and `.localhost` stay on the OS path. A routed lookup that times out or returns no addresses fails on that route. It makes no OS or direct root query. Restart the process to change DNS policy.

The same resolver handles agent control connections, tunnel backends, SOCKS5 targets, Cloudflare origins and HTTPS requests made with `runtime`. Recurse-X caches A and AAAA results, and can retry truncated UDP responses over TCP. Its TLS and HTTPS forwarding use Courierust. DNS transport encryption authenticates the configured resolver. DNSSEC validation is outside this feature set.

## Peer forwarding through strict NAT

The broker accepts exactly two distinct leaf certificate fingerprints. Issue separate certificates for the broker, publisher and consumer. Use a dedicated CA and PEM-encoded identities. Peer certificates must support client authentication, and the publisher must also support server authentication. The broker and publisher certificates must cover the DNS names in the profiles.

Compute each peer's SHA-256 fingerprint over the leaf certificate in DER form. This command writes a 64-digit hexadecimal value after `=`. Copy just that value into the appropriate environment variable.

```sh
openssl x509 -in publish.pem -outform DER -out publish.der
openssl dgst -sha256 publish.der
openssl x509 -in consume.pem -outform DER -out consume.der
openssl dgst -sha256 consume.der
```

Set `PUBLISH_SHA256` and `CONSUME_SHA256` on the broker. Save this profile as `broker.toml`, substituting the broker's local bind address.

```toml
bind = "192.0.2.10:7443"
relay = "only"
peer_sha256 = ["{{env.PUBLISH_SHA256}}", "{{env.CONSUME_SHA256}}"]

[tls]
cert = "broker.pem"
key = "broker.key"
ca = "ca.pem"
```

On the publisher, set `CONSUME_SHA256` and save `publish.toml`. `local` is the existing service. Use the broker's reachable IP address for `rendezvous`.

```toml
role = "publish"
relay = "only"
bind = "0.0.0.0:0"
rendezvous = "192.0.2.10:7443"
rendezvous_name = "broker.example.com"
peer_name = "consume.example.com"
peer_sha256 = "{{env.CONSUME_SHA256}}"
local = "127.0.0.1:8000"

[tls]
cert = "publish.pem"
key = "publish.key"
ca = "ca.pem"
```

On the consumer, set `PUBLISH_SHA256` and save `consume.toml`. `local` is the listener for local applications.

```toml
role = "consume"
relay = "only"
bind = "0.0.0.0:0"
rendezvous = "192.0.2.10:7443"
rendezvous_name = "broker.example.com"
peer_name = "publish.example.com"
peer_sha256 = "{{env.PUBLISH_SHA256}}"
local = "127.0.0.1:9000"

[tls]
cert = "consume.pem"
key = "consume.key"
ca = "ca.pem"
```

Run each command on its corresponding host. Peer and broker certificate paths are relative to the working directory. Use absolute paths for services started by a process manager.

```sh
cronel rendezvous -c broker.toml
cronel peer -c publish.toml
cronel peer -c consume.toml
```

The consumer can now connect to `127.0.0.1:9000`. Both `local` addresses must be loopback addresses with nonzero ports.

| `relay` | Broker | Peers |
| --- | --- | --- |
| `off` (default) | UDP introduction only | Direct QUIC |
| `auto` | UDP and TCP on the same port | Try direct QUIC, then the relay if the path fails |
| `only` | TCP only | Outbound TCP, no UDP socket |

The broker pairs complementary roles after mutual TLS authentication. The peers then establish a second mutually authenticated TLS session, verify the pinned certificates and multiplex TCP connections with Yamux. The relay sees connection metadata and ciphertext. Relay availability and throughput depend on the broker and both outbound paths. Rotate the pins when replacing leaf certificates.

### IPv6-led IPv4 hole punching

With dual-stack connectivity, the peers can establish a direct IPv6 QUIC session first and use it to coordinate a second direct session over IPv4. Retain the profiles above and replace the top-level transport addresses and relay mode. The broker needs reachable UDP addresses on both families. Use your own addresses in place of the documentation addresses.

Set the broker's transport addresses as follows.

```toml
bind = "[2001:db8::10]:7443"
bind_v4 = "192.0.2.10:7443"
relay = "auto"
```

Use the same transport settings on both peers.

```toml
bind = "[::]:0"
rendezvous = "[2001:db8::10]:7443"
bind_v4 = "0.0.0.0:0"
rendezvous_v4 = "192.0.2.10:7443"
relay = "auto"
```

Both peers must enable the upgrade. The IPv4 socket obtains a separate broker-observed mapping. Before it carries data, the IPv4 session must pass the certificate pins and prove it belongs to the authenticated IPv6 session. New TCP connections prefer the verified IPv4 path. Open streams stay on their original paths. If IPv4 is unavailable or closes, new connections use the still-live IPv6 session. In `auto` mode the TCP relay listens on the primary broker address. IPv4 direct connectivity still depends on the IPv4 NAT and firewall policy.

## Existing networks and providers

### Tailscale and ZeroTier

Join the network with its native client first. Select one of the following server invocations. Replace the ZeroTier network ID with your 16-digit hexadecimal ID.

```sh
cronel-server -c cronel-server.toml --tailscale
cronel-server -c cronel-server.toml --zerotier 0123456789abcdef
```

Cronel queries the installed CLI at startup and binds control and visitor sockets to the selected address. A failed lookup stops startup. `--overlay-ipv6` requests IPv6 and `--overlay-agent FILE` selects the native executable. The dashboard binding remains independent. Point the agent at the overlay address or a resolvable name. Membership, routing and network ACLs remain with the native client. Restart the server after an address change.

### Cloudflare Access

For an Access-protected WebSocket endpoint, configure a service token and a policy that accepts it. Set `server` to the public WSS authority, for example `edge.example.com:443`. Keep the shared Cronel authentication settings. Replace the agent's transport tables with the following.

```toml
[transport]
protocol = "wss"
wsPath = "/~!cronel"

[transport.cloudflareAccess]
clientId = "{{env.CF_ACCESS_CLIENT_ID}}"
clientSecret = "{{env.CF_ACCESS_CLIENT_SECRET}}"

[transport.tls]
enable = true
serverName = "tunnel.example.com"
trustedCaFile = "ca.pem"
```

The edge terminates WSS. Cronel authenticates the origin inside the upgraded stream. Access credentials and `wsHeaderEnv` require WSS as the primary transport.

### Cloudflare Tunnel

Install the CLI with `--features cli,cloudflare-edge`. This mode runs a named tunnel using a separate agent profile and local ingress document. It requires no Cronel server. Keep the connector token readable only by the service account.

```toml
[cloudflare]
tokenFile = "tunnel-token.txt"
ingressFile = "ingress.json"
protocol = "auto"
connections = 1
```

```json
{
  "ingress": [
    {"hostname": "service.example.com", "service": "http://127.0.0.1:8000"},
    {"service": "http_status:404"}
  ]
}
```

Both paths resolve relative to the profile. Rules match in order and end with a catch-all. Configure DNS and Access policy in Cloudflare. The connector supports `auto`, `quic` and `http2` with one connection. It does not apply remote ingress updates, validate Access JWTs at the origin or route WARP private networks. Registration status can lag during retries.

### frp

The provider command invokes the installed `frpc` against an `frps` server. Supply its native configuration. Use `--agent FILE` to select a specific executable.

```sh
cronel provider frpc --verify -c frpc.toml
cronel provider frpc -c frpc.toml
```

## Performance comparison

![Cronel and Orbien loopback TCP p50, p95, p99 and upload throughput](benches/tcp-loopback.svg)

| Build | RTT p50 (µs) | RTT p95 (µs) | RTT p99 (µs) | Upload (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| Cronel 0.0.1 baseline | 174.2 | 262.1 | 357.9 | 456.8 |
| Cronel 0.0.1 adaptive buffers | 167.9 | 256.2 | 340.9 | 566.8 |
| Orbien 3.10.0 | 166.1 | 249.9 | 341.2 | 500.8 |
| frp 0.72.1 | — | — | — | — |

The table uses four rotated rounds on a Windows 11 host with a Core i7-11850H. Tests ran on IPv4 loopback with TCP multiplexing enabled and TLS disabled. Each build ran 12,000 timed 64-byte echoes and four 512 MiB uploads. The adaptive build raised median upload throughput by 24.1% in this run. A separate five-round run showed a 6.7% upload gain and higher p99, from 1,101.9 to 1,483.8 µs. Windows Defender blocked the source-built `frpc`, leaving its row unmeasured. [Method and build versions](benches/tcp_tunnel.md) · [Timed runs and memory data](benches/tcp-optimization-2026-12-19.json)

In a separate three-round test with 64 established idle tunnels, the median increase in combined server and agent private commit dropped from 4.23 MiB to 1.15 MiB. The forwarding buffers allocate on demand, grow from 4 KiB to 32 KiB as they fill, and are released after EOF.

| Scope | Cronel | frp 0.72.1 | Orbien 3.10.0 |
| --- | --- | --- | --- |
| UDP-based transport | KCP, QUIC | KCP, QUIC | KCP, QUIC |
| Published services | TCP, UDP, HTTP host/path, HTTPS SNI, authenticated SOCKS5 CONNECT | TCP, UDP, HTTP, HTTPS and plugins | TCP, UDP, HTTP, HTTPS, SOCKS5 |
| Documented client surfaces | CLI, Rust API, Flutter native bridge | CLI and configuration files | CLI and a native desktop client |

The latency and throughput tests use one active connection at a time. WAN latency, packet loss, encrypted throughput and other platforms require separate runs. [frp documentation](https://github.com/fatedier/frp/tree/v0.72.1) · [Orbien documentation](https://github.com/orbien-org/orbien/tree/v3.10.0)

## Library and release checks

`cargo build --lib` builds the Rust library. For Flutter Rust Bridge 2.13.0, enable `app` and request the native artifacts explicitly. Use the first command for the host or the second for Android ARM64 with cargo-ndk and the Android NDK installed.

```sh
cargo rustc --locked --release --features app --lib --crate-type cdylib,staticlib
cargo ndk --target arm64-v8a --platform 24 rustc --locked --release --features app --lib --crate-type cdylib,staticlib
```

This checkout contains the Rust bridge. The Flutter application, Dart dependencies and platform runners are maintained separately.

Runtime profiles accept TOML and `.json`. JSON is decoded by NextJSON. TOML uses `toml_edit` for syntax and comment-preserving native editing, then maps into the same NextJSON schema. The native editor's structured editing functions operate on TOML. YAML is unsupported. RustBinary encodes the compact wire format. Cronel implements Base64 and Base64url locally. Courierust handles HTTP/1.1, WebSocket framing and stream TLS. Quinn uses its Rustls backend for QUIC. The optional `libcfd` and `libp2p` stacks bring additional HTTP, TLS, serialization and Base64 dependencies. Certificate and release requests honor `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`. Use an HTTPS proxy when sending proxy credentials.

```sh
cargo test --locked --no-default-features --lib
cargo test --locked --all-features --all-targets
cargo test --locked --doc --features runtime
cargo bench --locked --bench frames
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets
cargo package --locked --allow-dirty
```

The `frames` benchmark reports median binary encoding time per frame over nine samples, using batches of 64 frames in a reused buffer. It excludes socket I/O and encryption.

The test suite uses loopback connections for forwarding, transport fallback and origin routing. Tests that query external DNS or create a public Quick Tunnel are opt-in. Packaging verifies the local archive without publishing it. Review the package contents and use a clean checkout for release.

Licensed under [Apache-2.0](LICENSE).
