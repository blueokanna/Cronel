# Cronel

[English](README.md)

Cronel 是面向 NAT 和防火墙后方服务的自托管反向隧道。客户端连接到自行部署的服务端，并注册配置中声明的路由。TCP、UDP 发布端口和 HTTP、HTTPS 网关可以共用控制连接。命令行还支持经过身份验证的点对点 TCP 转发。

## 构建

crate 要求 Rust 1.95 或更高版本，源码目录使用 stable 工具链。交叉编译时按需安装目标。由源码安装客户端与服务端可执行以下命令。

```sh
cargo install --path . --locked --bin cronel --bin cronel-server
```

| Cargo feature | 用途 |
| --- | --- |
| `cli` | 客户端、服务端及 QUIC 直连命令 |
| `p2p` | 可选。在固定身份的 libp2p 节点之间直连转发 |
| `app` | Flutter 客户端使用的 Rust 库及 ACME DNS-01 证书签发 |
| `cloudflare-edge` | 使用本地入口规则的内嵌 Cloudflare Tunnel 连接器 |
| `docs` | 本地文档生成工具 |

## 运行本地隧道

先在 `127.0.0.1:8000` 运行一个服务。将服务端配置保存为 `cronel-server.toml`：

```toml
listen = "127.0.0.1:9527"
proxyAddr = "127.0.0.1"
```

将客户端配置保存为 `cronel.toml`：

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

在独立终端启动服务端和客户端，随后通过 `127.0.0.1:9000` 访问服务。此配置在回环接口上传输明文控制流量。部署到远程主机时，在两端配置认证令牌并验证 TLS 对端证书。将发布端口绑定到接收访客流量的接口。

`cronel reload -c cronel.toml` 通过本地控制端点应用配置。同一用户运行多个客户端时，通过 `CRONEL_CONTROL_SOCKET` 指定各自的端点。Unix 系统可以通过 `CRONEL_STATE_DIR` 修改默认套接字目录。

## 互操作

| 系统 | 接入方式 |
| --- | --- |
| Cloudflare Access | Cronel 客户端可在连接 Cloudflare 后方的 Cronel 服务端时，通过 WSS 发送 Access 服务令牌。源站 TLS 可独立配置。 |
| Cloudflare Tunnel | `cloudflare-edge` 使用内嵌连接器，经 QUIC 或 HTTP/2 建立单连接，按本地 JSON 规则选择源站。 |
| Tailscale 与 ZeroTier | 已加入虚拟网络的设备可使用其中的可达地址作为服务端或本地服务地址。网络加入及路由由已安装的组网客户端管理。 |
| frp | `cronel provider frpc -c frpc.toml` 使用原生配置启动已安装的 `frpc`。远端应运行 `frps`。 |

使用 `--features cloudflare-edge` 构建后，为命名隧道配置令牌文件和入口规则文件：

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

相对路径以配置文件所在目录为基准。应限制令牌文件的读取权限。Cloudflare 管理公开主机名及 Access 策略，Cronel 根据本地 JSON 文件选择源站。当前连接器仍依赖 `libcfd`，尚未提供控制台下发源站配置、多连接注册及 WARP 私网路由。连接器会报告注册成功，当前适配层无法在重试期间报告边缘连接断开。手动启用的实网测试会申请临时 Quick Tunnel。

## Flutter 客户端

应用位于 `app/`，原生资产构建钩子会从当前源码编译 Rust 库。使用附带 Dart 3.13 或更高版本的 Flutter SDK，并安装目标平台的原生构建工具。

```sh
cd app
flutter pub get
flutter analyze
flutter test
flutter run -d windows
```

## 验证与打包

```sh
cargo test --locked --no-default-features --lib
cargo test --locked --all-features --all-targets
cargo package --locked --allow-dirty
```

Rust 发布包包含命令行程序、库、协议测试向量及中英文 README。Flutter 平台工程单独分发。Cronel 协议帧使用 NextJSON 和 RustBinary 编解码，配置文件继续采用 TOML。当前依赖图中的部分传输和功能仍会引入第三方 TLS 与序列化组件。

迁移现有部署时，请同步升级客户端和服务端。默认 WebSocket 路径为 `/~!cronel`，反向代理规则和服务单元中的显式引用也需要更新。命令行、本地控制端点和节点协商标识均采用 Cronel 名称。

项目采用 [Apache-2.0](LICENSE) 许可证。
