# Loopback TCP tunnel benchmark

`tcp_tunnel.py` uses the Python 3.11+ standard library. Bring the product executables and select any subset with `--cronel-bin`, `--frp-bin`, or `--orbien-bin`. Each option takes a directory containing the server and agent. On Windows the filenames end in `.exe`.

## Builds

| Product | Version and provenance |
| --- | --- |
| Cronel | Build the current source with `cargo build --release --locked --features cli --bin cronel --bin cronel-server`. Record the source revision and indicate local changes with `--cronel-revision`. Use `--cronel-version` if the package version differs from `0.0.1`. |
| frp | Use source from v0.72.1 at `e5b06c767f624883bfde83313ff244100d73630b` and Go 1.26 or later. The harness checks both executables with `--version`. [Release](https://github.com/fatedier/frp/releases/tag/v0.72.1) · [Upstream build flags](https://github.com/fatedier/frp/blob/e5b06c767f624883bfde83313ff244100d73630b/Makefile) |
| Orbien | Use v3.10.0 at `e1680857f1e0744b52821848b5d547833f6a6c42`. The Windows AMD64 run used the two release archives below. The Orbien CLI does not expose `--version`. [Release and asset digests](https://api.github.com/repos/orbien-org/orbien/releases/tags/v3.10.0) · [Server config](https://github.com/orbien-org/orbien/blob/v3.10.0/conf/orbien-server-full.toml) · [Agent config](https://github.com/orbien-org/orbien/blob/v3.10.0/conf/orbien-full.toml) |

The upstream headless frp build commands below run from the pinned source tree in PowerShell. Keep the resulting `frps.exe` and `frpc.exe` together in the directory passed to the harness.

```powershell
$env:CGO_ENABLED = '0'
New-Item -ItemType Directory -Force bin | Out-Null
go build -mod=readonly -trimpath -ldflags '-s -w' -tags 'frps,noweb' -o bin\frps.exe .\cmd\frps
go build -mod=readonly -trimpath -ldflags '-s -w' -tags 'frpc,noweb' -o bin\frpc.exe .\cmd\frpc
```

On Linux, run the headless build from the same pinned frp source tree. Use the Cronel and Orbien executables for the same Linux host and architecture.

```sh
mkdir -p bin
CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags '-s -w' -tags 'frps,noweb' -o bin/frps ./cmd/frps
CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags '-s -w' -tags 'frpc,noweb' -o bin/frpc ./cmd/frpc
```

Verify the official Orbien archives with `Get-FileHash -Algorithm SHA256` and extract `orbien.exe` and `orbien-server.exe` to the same directory. [Windows release assets](https://github.com/orbien-org/orbien/releases/tag/v3.10.0)

| Windows AMD64 archive | Published SHA-256 |
| --- | --- |
| `orbien_3.10.0_windows_amd64.tar.gz` | `4042cd5fbfd3a89ae73bc167b8863dae32789e4fa328992a2fe283e710efe47e` |
| `orbien-server_3.10.0_windows_amd64.tar.gz` | `f0f4fbf8519363e2b3075ca683e44e2221eebe98ed04260a6e01aa6f798c2727` |

From the Cronel workspace root, for example with Orbien extracted under `target\orbien-bin`, run the following command.

```powershell
python benches\tcp_tunnel.py --cronel-bin target\release --cronel-revision (git rev-parse HEAD) `
  --orbien-bin target\orbien-bin --output target\tcp-tunnel-results.json
```

Add a worktree label to the commit when measuring uncommitted changes. Add `--frp-bin` with the built binaries' directory on a host that permits running them. Run `--help` for workload sizes and startup timeout. The JSON includes executable hashes, per-round data, and errors. An unavailable or failed product is reported separately and makes the command exit nonzero. Other selected products can still complete their rounds.

## Method

- The load generator connects to the published visitor port. Traffic passes through the tunnel server and agent to a Python echo/upload backend. All addresses are `127.0.0.1`. The generated profiles use TCP with TLS off and TCP multiplexing on at both ends. Use `--mux off` for a separate run. frp uses wire protocol v1 with proxy encryption and compression off. Connection pooling outside the multiplexed path follows product behavior. The harness creates per-round configs under `target`, uses dedicated local control endpoints, and cleans up its processes and scratch directories.
- In each round, a 64-byte echo on one established visitor connection provides 200 warmup requests and 2,000 timed RTT samples. Each response is checked byte for byte. The summary pools the timed samples and reports nearest-rank percentiles in microseconds.
- Upload throughput uses a separate established visitor connection. After a 16 MiB warmup on its own connection, the probe sends 256 MiB and times until the backend confirms it received the requested byte count. The summary is the median of five per-round rates in MiB/s. Product order rotates by round and a fresh tunnel pair starts for each round.
- The timed measurements cover one active visitor connection on a single host. Loopback scheduling, the shared host's load and Python I/O are part of the measurement.
- On Windows, add `--idle-connections 256` to measure memory after each round's timed traffic. The harness records private committed bytes and working set bytes for the server and agent after a 250 ms settle period. It then establishes the requested number of visitor connections, verifies each reaches the backend, holds them idle and samples again after 250 ms. Subtract the first snapshot from the second for the per-round increase. The readings cover the two tunnel processes and exclude the Python harness and kernel socket buffers.

## UDP encoding buffer

```sh
cargo test --locked --features runtime --lib udp_batch_bounds_staging_memory_and_preserves_the_wire -- --nocapture
```

The test encodes 32 datagrams of 65,507 bytes with each wire codec. It checks that chunked and contiguous writes produce identical bytes and prints the retained capacity of the encoding buffer. The test excludes queue payload storage, socket buffers and process memory.

## TCP forwarding optimization on December 19, 2026

The [recorded runs](tcp-optimization-2026-12-19.json) use Cronel 0.0.1 snapshots based on `75967508ac6df3ed1cc0b0ac18ea2d24f4a9f06a`, built with Rust 1.100.1 in release mode with `--locked --features cli`. The baseline and adaptive snapshots differ in the bidirectional copy implementation and Yamux frame sizing. The report includes binary hashes and source fingerprints. The source fingerprint hashes sorted lines of POSIX-style relative paths and lowercase SHA-256 hashes for Rust files under `src`, `Cargo.toml`, `Cargo.lock` and `rust-toolchain.toml`, ending each line with LF. Orbien ran from its verified Windows release binaries.

The chart uses `confirmation-mux`, with four rotated rounds per build, 3,000 timed echoes per round and 512 MiB uploads. The recorded rotation includes an experimental smaller Yamux frame variant. `adaptive-mux` records a separate five-round run in which the adaptive build's p99 increased. `adaptive-no-mux` covers raw TCP without multiplexing and `adaptive-memory` measures 64 idle tunnels. Higher idle connection counts were attempted and encountered intermittent backend dial timeouts in the baseline and an experimental build.

To rerun the same timed workload with an independent Cronel baseline build, pass both binary directories and identify their source snapshots.

```powershell
python benches\tcp_tunnel.py --cronel-bin target\release --cronel-revision $candidateRevision `
  --cronel-baseline-bin target\baseline\release --cronel-baseline-revision $baselineRevision `
  --orbien-bin target\orbien-bin --rounds 4 --samples 3000 --upload-mib 512 `
  --output target\tcp-optimization-results.json
```

| Build | Median private commit increase (MiB) | Median working set increase (MiB) |
| --- | ---: | ---: |
| Cronel baseline | 4.23 | 4.16 |
| Cronel adaptive | 1.15 | 1.69 |
| Orbien 3.10.0 | 64.66 | 64.01 |

Each memory value is the median across three per-round differences after adding the server and agent counters. The additional visitor connections were idle after confirming backend readiness. [Memory samples](tcp-optimization-2026-12-19.json)

## Initial Windows comparison on December 19, 2026

The [recorded JSON report](tcp-loopback-2026-12-19.json) contains the five default rounds (started at 05:46:38 UTC) on Windows build 26300, on a Core i7-11850H with 8 cores and 16 logical processors and Python 3.15.2. Cronel was built with Rust 1.100.1 and `--release --locked --features cli` from a local snapshot of the worktree based on `75967508ac6df3ed1cc0b0ac18ea2d24f4a9f06a`. Its source fingerprint was `d0ffb989d11b6556ab4fcbd7df971208aba76f7411034692f736da8aa4a14d23`. This is the SHA-256 of sorted relative-path and file-hash lines for `src`, `Cargo.toml`, `Cargo.lock`, and `rust-toolchain.toml`, with Windows separators, uppercase file hashes, and LF between lines. Orbien used the checksum-verified Windows AMD64 release executables above. [Cronel package manifest](../Cargo.toml)

| Product | RTT p50 (µs) | RTT p95 (µs) | RTT p99 (µs) | Median upload (MiB/s) |
| --- | ---: | ---: | ---: | ---: |
| Cronel 0.0.1 | 204.3 | 356.8 | 729.5 | 318.992 |
| Orbien 3.10.0 | 196.9 | 328.4 | 672.1 | 364.034 |

The frp v0.72.1 source build succeeded using Go 1.27.4. Windows returned `Access is denied` when starting `frpc.exe`, and Microsoft Defender event 1116 identified the source-built executable as `PUA:Win32/FRProxy`. `wsl.exe --list --quiet` reported that WSL required enabling the optional Windows component. [Pinned frp release](https://github.com/fatedier/frp/releases/tag/v0.72.1)
