# Cronel

[English](README.md)

Cronel 将 NAT 后方的服务发布到自建服务器。客户端主动建立出站连接，服务端在指定的 TCP 或 UDP 端口接收访问，也可以根据 HTTP 主机名、路径或 TLS SNI 选择转发目标。

如果只有两台机器需要共享一项 TCP 服务，可以使用对等模式。双方预先固定对方的证书指纹，通过 QUIC 直连，或各自向同一台中继服务器建立出站 TCP 连接。

| 网络条件 | 部署方式 | 连通性要求 |
| --- | --- | --- |
| 访问方需要固定入口 | `cronel-server` 与 `cronel` | 客户端可达服务端，访问方可达发布端口 |
| 客户端所在网络的 UDP 可用性不稳定 | QUIC 或 KCP 配合 `fallbackProtocol` | 同一主机和端口提供 UDP 以及 TLS/TCP 或 WSS 入口 |
| 两个对等端可互发 UDP 数据包 | 一个 `cronel rendezvous` 和两个 `cronel peer` 进程 | 双方可通过 UDP 访问协调服务器并相互通信 |
| 对称 NAT 或 UDP 过滤阻断直连 | `relay = "only"` | 双方均可通过 TCP 主动连接中继服务器 |

## 从源码安装

需要 Rust 1.95 或更高版本。crate 默认仅构建协议库。安装客户端和服务端时需显式启用 `cli`。

```sh
cargo install --path . --locked --features cli --bin cronel --bin cronel-server
```

| Cargo 功能 | 范围 |
| --- | --- |
| 默认 | 协议帧、认证原语及编解码器 |
| `runtime` | 异步客户端、配置、传输与路由 |
| `http` | 通过 Courierust 发起带资源限制的 HTTPS 请求 |
| `cli` | 客户端、服务端、对等端及协调服务器命令 |
| `cloudflare-edge` | Cloudflare 命名隧道的内置连接器 |
| `p2p` | 使用固定对等身份的 libp2p 命令 |
| `app` | Flutter Rust Bridge 接口、配置编辑与 ACME DNS-01 证书签发 |
| `docs` | 中英文文档生成器 |
| `full` | 启用全部公开功能，包含 CLI、应用桥接和可选集成 |

## 在 Rust 应用中嵌入客户端

默认的 `cronel::proto` 接口无需 Tokio。`Message::encode_frame_into` 将帧追加到可复用的缓冲区。`Message::decode_frame` 仅在解码成功后推进输入切片。返回 `Ok(None)` 表示还需读取数据。若已到达流末尾且仍有剩余字节，说明最后一帧不完整。

在应用内运行隧道时启用 `runtime`。以下依赖配置假设 `Cronel` 源码目录与应用目录同级。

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

`start` 校验配置并调度服务，登录在后台完成。可通过 `status()` 和 `last_error()` 跟踪连接状态。克隆的句柄共享同一个服务。复用句柄前，调用 `stop().await` 等待服务停止。

## 在本机验证第一条隧道

在 `127.0.0.1:8000` 启动一个 HTTP 服务。将以下服务端配置保存为 `cronel-server.toml`。

```toml
listen = "127.0.0.1:9527"
proxyAddr = "127.0.0.1"
```

将客户端配置保存为 `cronel.toml`。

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

在不同终端启动服务端和客户端。最后一条命令应返回本机 8000 端口的 HTTP 响应。

```sh
cronel-server -c cronel-server.toml
cronel verify -c cronel.toml
cronel -c cronel.toml
curl http://127.0.0.1:9000/
```

该配置关闭了认证和加密，仅用于回环测试。请保持两个地址均为回环地址。`listen` 控制客户端接入地址，`proxyAddr` 控制对外发布的端口及网关。管理面板单独配置监听地址和凭据。

转发 UDP 时，在隧道中设置 `protocol = "udp"`。顶层配置 `udpPacketSize` 在服务端限制访问方发来的报文，在客户端限制本地服务返回的报文，两端均默认为 1,500 字节。超限报文整包丢弃。转发队列有容量上限，过载时可能丢包。每个访问方复用独立的本地 UDP 套接字，双向均空闲 30 秒或会话结束时释放。

UDP 写入端按完整帧分段编码，暂存长度达到 128 KiB 后提交，每批只刷新一次。对 32 个 65,507 字节报文，回归测试测得二进制和 JSON 编码缓冲的保留容量分别为 256 KiB 和 341 KiB，原批处理方式分别为 4.0 MiB 和 5.3 MiB。测试逐字节比对两种写入方式的输出。[复测命令](benches/tcp_tunnel.md#udp-encoding-buffer)

## 远程部署与传输回退

为两端进程设置相同的高强度随机令牌 `CRONEL_TOKEN`，可用 `openssl rand -hex 32` 生成。令牌为空时会关闭令牌认证。服务端证书的主题备用名称（SAN）必须覆盖客户端校验的名称。服务端和客户端的证书相对路径以各自配置文件所在目录为基准。

将服务端配置中的示例 IP 替换为本机实际地址。以下配置将发布端口留在回环接口，便于同机反向代理接入。如果访问方需要直接连接，请将 `proxyAddr` 绑定到指定接口，并在防火墙中限制来源。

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

客户端保留本机测试配置中的 `[[tunnels]]`，将其上方的连接配置替换为以下内容。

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

- 在 9527 端口同时放行 TCP 和 UDP。使用 KCP 时，将 `quicPort` 改为 `kcpPort`，并设置 `protocol = "kcp"`。同时启用 QUIC 和 KCP 时，两者必须使用不同的 UDP 端口。
- 客户端最多等待主传输 5 秒。遇到超时或可识别的网络不可达错误时，允许回退一次。连接与登录共用 15 秒时限。证书校验失败或登录遭拒时，本次连接结束。重连仍优先尝试主传输。省略 `fallbackProtocol` 即可关闭回退。
- QUIC 使用原生多路流。TCP、KCP 和 WebSocket 模式下，两端的 `tcpMux` 设置应保持一致。回退后，控制连接及其数据连接使用同一种传输。已建立的数据流不会迁移。
- 如果服务收到 EOF 后才发送响应，请使用 QUIC，或在两端设置 `tcpMux = true`。Yamux 支持单条流的写半关闭。未启用多路复用时，关闭 TLS 写端可能同时终止读取，导致响应丢失。
- 服务端证书受系统信任时，客户端可省略 `trustedCaFile`。启用双向 TLS 时，在服务端用 `trustedCaFile` 指定客户端 CA，并在客户端设置 `certFile` 和 `keyFile`。双向认证使用 TLS 1.3。
- 设置 `fallbackProtocol = "wss"` 时，TCP 入口需要支持 TLS 终止和 WebSocket 升级的反向代理。将升级请求转发到 Cronel 的 `wsPath`，默认值为 `/~!cronel`。`wsTrustedCaFile` 指定边缘代理的 CA，`transport.tls.trustedCaFile` 指定源站的 CA，两层独立校验。

使用 `cronel reload -c cronel.toml` 应用配置变更。调整连接参数会触发重连。同一账户运行多个客户端时，为各进程设置独立的 `CRONEL_CONTROL_SOCKET`。Unix 系统可通过 `CRONEL_STATE_DIR` 指定备用状态目录。

## DNS 路由

默认使用操作系统解析器，保留 hosts、搜索后缀、VPN 和分流 DNS 策略。IP 字面量和 `localhost` 不发起 DNS 查询。需要由 Recurse-X 解析指定域名后缀时，在进程启动前同时配置下列前两项。

| 环境变量 | 取值 |
| --- | --- |
| `CRONEL_DNS_ZONES` | 逗号分隔的域名后缀，例如 `corp.example,svc.example.net` |
| `CRONEL_DNS_UPSTREAMS` | 最多八个上游。加密示例为 `tls://192.0.2.53#dns.example.net` 或 `https://192.0.2.53/dns-query#dns.example.net`。明文 UDP/TCP 同样接受 IP 端点，例如 `udp://192.0.2.53:53`。 |
| `CRONEL_DNS_CA_FILE` | 加密上游可选的 PEM 信任根文件，默认使用系统信任根。 |

示例 IP 为文档保留地址，部署时使用实际可达的解析器 IP。加密上游须显式提供 TLS 校验名称。同一个进程的上游须统一使用加密或明文。后缀按完整 DNS 标签匹配，忽略大小写和末尾根点。单标签名称、`.local` 和 `.localhost` 继续走系统解析。命中规则的查询超时或无地址时直接失败，不改投系统解析器或根服务器。修改 DNS 路由后需重启进程。

客户端控制连接、隧道后端、SOCKS5 目标、Cloudflare 源站及启用 `runtime` 时的 HTTPS 请求共用此解析策略。Recurse-X 缓存 A 和 AAAA 结果，UDP 响应截断时可切换至 TCP。加密 DNS 通过 Courierust 验证上游身份。当前功能集不含 DNSSEC 验证。

## 严格 NAT 下的对等转发

协调服务器只接受两个不同的叶证书指纹。为协调服务器、发布端和访问端分别签发证书。建议使用专用 CA，证书和私钥采用 PEM 格式。两个对等端的证书均需支持客户端认证，发布端证书还需支持服务端认证。协调服务器和发布端的证书必须覆盖配置中用于校验的 DNS 名称。

对叶证书的 DER 内容计算 SHA-256。将输出中 `=` 后的 64 位十六进制摘要分别写入对应环境变量。

```sh
openssl x509 -in publish.pem -outform DER -out publish.der
openssl dgst -sha256 publish.der
openssl x509 -in consume.pem -outform DER -out consume.der
openssl dgst -sha256 consume.der
```

在协调服务器上设置 `PUBLISH_SHA256` 和 `CONSUME_SHA256`。将监听地址改为服务器的实际地址，配置保存为 `broker.toml`。

```toml
bind = "192.0.2.10:7443"
relay = "only"
peer_sha256 = ["{{env.PUBLISH_SHA256}}", "{{env.CONSUME_SHA256}}"]

[tls]
cert = "broker.pem"
key = "broker.key"
ca = "ca.pem"
```

在发布端设置 `CONSUME_SHA256`，将配置保存为 `publish.toml`。`local` 指向已运行的服务，`rendezvous` 填写双方均可访问的协调服务器 IP 和端口。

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

在访问端设置 `PUBLISH_SHA256`，将配置保存为 `consume.toml`。这里的 `local` 是供本机应用连接的监听地址。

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

在对应主机上分别运行以下命令。对等端和协调服务器的证书相对路径以进程工作目录为基准。由服务管理器启动时建议使用绝对路径。

```sh
cronel rendezvous -c broker.toml
cronel peer -c publish.toml
cronel peer -c consume.toml
```

访问端应用连接 `127.0.0.1:9000` 即可访问发布端的服务。两端的 `local` 均要求使用回环地址，端口不能为零。

| `relay` | 协调服务器 | 对等端 |
| --- | --- | --- |
| `off`（默认） | 通过 UDP 交换对等端地址 | QUIC 直连 |
| `auto` | 在同一端口监听 UDP 和 TCP | 优先尝试 QUIC，直连路径不可用时尝试中继 |
| `only` | 仅监听 TCP | 双方主动连接中继，不创建 UDP 套接字 |

中继服务器先完成双向 TLS 认证，再配对角色互补的两端。两个对等端在中继通道中建立第二层双向 TLS 会话，校验对方证书指纹，通过 Yamux 复用 TCP 连接。中继可见连接元数据和密文。可用性与吞吐量取决于中继服务器和双方的出站链路。更换叶证书时需要同步更新指纹。

### 通过 IPv6 引导 IPv4 打洞

在双栈网络中，双方先建立 IPv6 QUIC 直连，再通过该会话协调独立的 IPv4 直连。保留上面的配置，将顶层传输地址和中继模式替换为以下设置。协调服务器需在两个地址族上提供可达的 UDP 端点。部署时使用实际地址替换示例保留地址。

协调服务器配置如下。

```toml
bind = "[2001:db8::10]:7443"
bind_v4 = "192.0.2.10:7443"
relay = "auto"
```

两个对等端均使用以下设置。

```toml
bind = "[::]:0"
rendezvous = "[2001:db8::10]:7443"
bind_v4 = "0.0.0.0:0"
rendezvous_v4 = "192.0.2.10:7443"
relay = "auto"
```

双方均须启用升级。协调服务器观察独立 IPv4 套接字的映射。IPv4 会话通过证书指纹校验，并确认与已认证的 IPv6 会话绑定后，新建 TCP 连接才会优先走 IPv4。已有流保留在原路径上。IPv4 不可用或断开时，新连接继续使用仍存活的 IPv6 会话。`auto` 模式的 TCP 中继监听协调服务器的主地址。IPv4 能否直连取决于该地址族的 NAT 和防火墙策略。

## 接入现有网络与服务

### Tailscale 与 ZeroTier

先使用官方客户端加入目标网络，再选择一种方式启动服务端。将示例 ZeroTier 网络 ID 替换为实际的 16 位十六进制 ID。

```sh
cronel-server -c cronel-server.toml --tailscale
cronel-server -c cronel-server.toml --zerotier 0123456789abcdef
```

Cronel 启动时调用已安装的命令行客户端，查询本机地址并将控制端口、发布端口绑定到该地址。查询失败时终止启动。`--overlay-ipv6` 选择 IPv6，`--overlay-agent FILE` 指定原生可执行文件。管理面板的监听地址仍单独配置。客户端使用虚拟网络地址或可解析的主机名连接。组网、路由及访问控制由官方客户端和网络策略负责。地址变化后需要重启服务端。

### Cloudflare Access

为 WebSocket 入口配置服务令牌和允许该令牌访问的策略。客户端的 `server` 指向公网 WSS 入口，例如 `edge.example.com:443`。保留 Cronel 自身的认证配置，将传输相关配置替换为以下内容。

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

Cloudflare 边缘终止 WSS，Cronel 在升级后的连接内校验源站证书。使用 Access 凭据或 `wsHeaderEnv` 时，主传输必须是 WSS。

### Cloudflare Tunnel

安装命令行工具时使用 `--features cli,cloudflare-edge`。此模式使用独立的客户端配置和本地入口规则运行命名隧道，无需部署 Cronel 服务端。请将连接器令牌文件的读取权限限定为服务账户。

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

两个文件均相对于客户端配置文件定位。入口规则按顺序匹配，末尾必须包含兜底规则。DNS 和 Access 策略在 Cloudflare 侧配置。连接器支持 `auto`、`quic` 和 `http2`，当前仅支持单连接。暂不支持远程入口规则下发、源站 Access JWT 验证和 WARP 私网路由。重试期间，注册状态可能滞后。

### frp

以下命令调用已安装的 `frpc`，使用其原生配置连接 `frps`。可通过 `--agent FILE` 指定可执行文件。

```sh
cronel provider frpc --verify -c frpc.toml
cronel provider frpc -c frpc.toml
```

## 性能对比

![Cronel 与 Orbien 的本机 TCP p50、p95、p99 时延及上传吞吐](benches/tcp-loopback.svg)

| 构建 | RTT p50 (µs) | RTT p95 (µs) | RTT p99 (µs) | 上传 (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| Cronel 0.0.1 基线 | 174.2 | 262.1 | 357.9 | 456.8 |
| Cronel 0.0.1 自适应缓冲 | 167.9 | 256.2 | 340.9 | 566.8 |
| Orbien 3.10.0 | 166.1 | 249.9 | 341.2 | 500.8 |
| frp 0.72.1 | — | — | — | — |

表中数据来自同一台 Windows 11 主机（Core i7-11850H）的四轮交替测试，使用 IPv4 回环，启用 TCP 多路复用、关闭 TLS。每个构建共完成 12,000 次 64 字节计时回显及四次 512 MiB 上传。自适应缓冲构建的上传吞吐中位数提高 24.1%。另一次五轮实测中，上传吞吐提高 6.7%，p99 从 1,101.9 µs 升至 1,483.8 µs。Windows Defender 阻止从源码构建的 `frpc` 启动，该行暂无实测值。[方法与版本](benches/tcp_tunnel.md) · [时延、吞吐与内存原始数据](benches/tcp-optimization-2026-12-19.json)

另做三轮内存测试，保持 64 条已建立的空闲隧道，服务端和客户端合计的私有提交内存增量中位数从 4.23 MiB 降至 1.15 MiB。转发缓冲按需分配，写满后从 4 KiB 逐步扩至 32 KiB，读取到 EOF 后释放。

| 范围 | Cronel | frp 0.72.1 | Orbien 3.10.0 |
| --- | --- | --- | --- |
| 基于 UDP 的传输 | KCP、QUIC | KCP、QUIC | KCP、QUIC |
| 服务发布 | TCP、UDP、HTTP 主机名和路径、HTTPS SNI、带认证的 SOCKS5 CONNECT | TCP、UDP、HTTP、HTTPS 及插件 | TCP、UDP、HTTP、HTTPS、SOCKS5 |
| 已提供的客户端入口 | CLI、Rust API、Flutter 原生桥接 | CLI 与配置文件 | CLI 与原生桌面客户端 |

时延和吞吐测试每次只测一条已建立的活跃连接。公网时延、丢包、加密吞吐及其他平台须独立测试。[frp 文档](https://github.com/fatedier/frp/tree/v0.72.1) · [Orbien 文档](https://github.com/orbien-org/orbien/tree/v3.10.0)

## 原生库与发布检查

`cargo build --lib` 构建 Rust 库。接入 Flutter Rust Bridge 2.13.0 时，启用 `app` 并显式指定原生库类型。第一条命令面向当前主机，第二条面向 Android ARM64，需安装 cargo-ndk 和 Android NDK。

```sh
cargo rustc --locked --release --features app --lib --crate-type cdylib,staticlib
cargo ndk --target arm64-v8a --platform 24 rustc --locked --release --features app --lib --crate-type cdylib,staticlib
```

当前仓库包含 Rust 桥接代码。Flutter 应用、Dart 依赖和平台启动工程不在此 crate 中。

运行时配置支持 TOML 和 `.json`。JSON 由 NextJSON 直接解码，TOML 由 `toml_edit` 解析语法，再映射到同一套 NextJSON 配置结构。原生编辑器的结构化编辑使用 TOML，保留文件注释。当前不支持 YAML。RustBinary 用于紧凑的二进制线协议。Base64 与 Base64url 在项目内实现。Courierust 处理 HTTP/1.1、WebSocket 帧及流式 TLS。QUIC 使用 Quinn 的 Rustls 后端。可选的 `libcfd`、`libp2p` 仍会引入额外的 HTTP、TLS、序列化及 Base64 依赖。证书和版本信息请求支持 `HTTPS_PROXY`、`ALL_PROXY` 和 `NO_PROXY`。传递代理凭据时请使用 HTTPS 代理。

```sh
cargo test --locked --no-default-features --lib
cargo test --locked --all-features --all-targets
cargo test --locked --doc --features runtime
cargo bench --locked --bench frames
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets
cargo package --locked --allow-dirty
```

`frames` 基准复用缓冲区，每批编码 64 帧，取九轮采样的单帧二进制编码耗时中位数。计时范围不包含套接字 I/O 和加密。

本机测试使用回环连接验证数据转发、传输回退和源站路由。外部 DNS 和公开 Quick Tunnel 测试需单独启用。打包命令会验证本地归档，不会上传到 crates.io。正式发布前应检查归档内容，并使用干净的工作区。

采用 [Apache-2.0](LICENSE) 许可证。
