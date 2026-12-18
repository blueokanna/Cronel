# Cronel

[简体中文](README-zh.md)

Cronel is a self-hosted reverse tunnel for services behind NAT or firewalls. An agent connects to a server you operate and registers explicitly configured routes. Published TCP and UDP ports and HTTP or HTTPS gateways can share the same control connection. The CLI also supports direct TCP forwarding between authenticated peers.

## Build

The crate requires Rust 1.95 or later. The checkout uses the stable toolchain and installs extra targets on demand for cross-compilation. Run this command from the checkout to install the client and server.

```sh
cargo install --path . --locked --bin cronel --bin cronel-server
```

| Cargo feature | Purpose |
| --- | --- |
| `cli` | Client, server, and direct QUIC peer commands |
| `p2p` | Opt-in forwarding between pinned libp2p identities |
| `app` | Rust library for the Flutter client and ACME DNS-01 certificate issuance |
| `cloudflare-edge` | Embedded Cloudflare Tunnel connector with local ingress rules |
| `docs` | Local documentation generator |

## Run a local tunnel

Run a service on `127.0.0.1:8000`. Save the server profile as `cronel-server.toml`:

```toml
listen = "127.0.0.1:9527"
proxyAddr = "127.0.0.1"
```

Save the agent profile as `cronel.toml`:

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

```sh
cronel-server -c cronel-server.toml
cronel verify -c cronel.toml
cronel -c cronel.toml
```

Start the server and agent in separate terminals. The service is then forwarded through `127.0.0.1:9000`. This configuration uses cleartext control traffic on loopback. For remote deployment, configure an authentication token on both ends and use a verified TLS endpoint. Bind published ports to the interfaces that should accept visitors.

`cronel reload -c cronel.toml` applies a profile through the local control endpoint. Set `CRONEL_CONTROL_SOCKET` when running multiple agents under the same user. On Unix, `CRONEL_STATE_DIR` controls the default socket directory.

## Interoperability

| System | Integration |
| --- | --- |
| Cloudflare Access | A Cronel agent can send an Access service token with its WSS connection to a Cronel server behind Cloudflare. Origin TLS remains independently configurable. |
| Cloudflare Tunnel | `cloudflare-edge` uses one embedded connector over QUIC or HTTP/2, with local JSON ingress rules. See the configuration below. |
| Tailscale and ZeroTier | Use an address reachable through an already joined overlay for the server endpoint or local service. The installed overlay client handles enrollment and routing. |
| frp | `cronel provider frpc -c frpc.toml` runs the installed `frpc` with its native configuration. The endpoint must be an `frps` server. |

For the embedded connector, rebuild with `--features cloudflare-edge` and supply a named tunnel token file and an ingress document:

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

Paths are relative to the profile. Keep the token file accessible only to the service account. Cloudflare controls public hostname routing and Access policy. Cronel applies the local JSON document to origin selection. This connector currently depends on `libcfd`. Dashboard-driven origin updates, multi-connection registration, and WARP private-network routing are unavailable. The connector reports successful registrations. The current adapter cannot report connection loss during its retry loop. The opt-in live test requests a temporary Quick Tunnel.

## Flutter client

The application lives in `app/` and builds the Rust library from the checkout through its native asset hook. Use a Flutter SDK that provides Dart 3.13 or later and the native build tools for the target platform.

```sh
cd app
flutter pub get
flutter analyze
flutter test
flutter run -d windows
```

## Verification and packaging

```sh
cargo test --locked --no-default-features --lib
cargo test --locked --all-features --all-targets
cargo package --locked --allow-dirty
```

The Rust package includes the CLI, library, protocol test vectors, and both language editions of this README. Flutter platform projects are distributed separately from the crate. NextJSON and RustBinary encode Cronel protocol frames. TOML remains the profile format. The current dependency graph still includes third-party TLS and serialization components through some transports and features.

When migrating an existing deployment, update the agent and server together. The default WebSocket path is `/~!cronel`. Update any explicitly configured reverse-proxy routes and service units. The CLI, local control endpoint, and peer negotiation identifiers use the Cronel name.

Licensed under [Apache-2.0](LICENSE).
