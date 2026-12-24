# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- **HEP disk buffering and replay** ([#431](https://github.com/sipcapture/heplify/pull/431)). With disk buffering enabled, a successful failover no longer leaves a duplicate on disk. If all transports fail, the sender buffers the packet once (previously up to three times). On reconnect, the sender drains the full backlog, including messages beyond the previous 1,000-message limit.
- **`-dim` / `discard_methods` also drops responses** ([#426](https://github.com/sipcapture/heplify/pull/426)): responses whose CSeq method is discarded (200, 408, 481, …) are dropped together with their requests. Method names are matched case-sensitively, as for requests.
- **RTCP BPF header check and protocol `filter` templates ([#422](https://github.com/sipcapture/heplify/issues/422))**: in 2.x, `SIPRTCP` mode built the RTCP capture filter from the port range alone (`udp and portrange 1024-65535`), so every RTP packet reached user space and inflated CPU and `rtcp_fail`. The kernel filter again matches only RTCP headers (version 2, payload type 200–207, including XR) for IPv4 and IPv6, covering the types `ParseRTCP` decodes. Per-protocol `filter` templates with `$minport`/`$maxport` substitution are applied again and replace the automatic `<proto> and portrange` expression for that protocol (config-file templates that were ignored now take effect as documented). An `RTP` protocol entry is now used only when the socket's `capture_mode` includes `RTP`: the packaged `heplify.json` (`SIP`, `RTCP`, `DIAMETER`) had an `RTP` entry on 1024–65535, which kept every RTP packet flowing to user space. That entry is now removed (see Deprecated).
- **RTP no longer counted as `rtcp_fail`**: RTP that still reaches the RTCP handler (custom `bpf_filter`, a port-range-only `filter`, legacy `RTP` entries) is dropped before RTCP parsing and counted as `rtp`, using the RFC 5761 demultiplexing rule (second byte 192–223 is RTCP). RTCP multiplexed on the RTP port (rtcp-mux) is still decoded.

### Changed

- **Protocol `filter` templates take effect ([#422](https://github.com/sipcapture/heplify/issues/422))**: every non-empty `filter` in the `protocol` list is now part of the capture filter; before, all of them were ignored and only `min_port`/`max_port` and `protocol` were used. Review the templates in your config before upgrading. With the packaged `heplify.json`:
  - `SIP` now drops UDP packets shorter than 128 bytes and TCP/SCTP packets shorter than 42 bytes (both measured on the whole frame), also matches SCTP on 5060–5090, and passes every IPv4 non-first fragment and every IPv6 packet with a fragment header, on any port, for reassembly.
  - `DIAMETER` matches TCP/SCTP port 3868 from the template, whatever `min_port`/`max_port` say.
  - `RTCP` checks the RTCP version and payload type in the kernel, for IPv4 and IPv6.
- **Upgrading with an edited `/etc/heplify/heplify.json`**: the rpm, and the deb unless you take the package maintainer's version at the dpkg prompt, keep a locally edited config, so it keeps the 2.1.2 templates, which are now applied. The 2.1.2 `RTCP` template is IPv4-only, so RTCP over IPv6 is no longer captured, and it stops at payload type 204, which drops XR (207). Compare with the new default, saved next to it as `heplify.json.dpkg-dist` (deb) or `heplify.json.rpmnew` (rpm), and copy the `RTCP` `filter` line, or set it to `""` to use the built-in RTCP check. Remove the `RTP` entry (see Deprecated).

### Deprecated

- **`RTP` protocol and `SIPRTP` capture mode**: heplify never forwards RTP media; only RTCP is extracted from the media path. The protocol name `RTP` is now an alias for `RTCP`, and `-m SIPRTP` is handled as `SIPRTCP`; both log a warning at startup. The `RTP` entry is removed from `examples/heplify.json`. Rename `RTP` entries to `RTCP`.

## [2.1.2] - 2026-11-25

### Fixed

- **Static Linux amd64 builds ([#411](https://github.com/sipcapture/heplify/issues/411))**: the 2.1.1 release binary and `.rpm` were built on GitHub's Ubuntu 26.04 runner, which is the amd64v3 image. gcc there defaults to `-march=x86-64-v3` and the static libc needs BMI2, so the binary raised `Illegal instruction` (`bzhi`) before reading its config on older CPUs and on virtual machines that do not expose x86-64-v3. Static amd64 builds now run on `ubuntu-24.04`, compile C and cgo for the x86-64 baseline, and the build rejects a binary whose ELF note requires a higher microarchitecture. The IPv4 fragment fix from 2.1.1 is unchanged.

## [2.1.1] - 2026-11-18

### Fixed

- **IPv4 defragmentation ([#411](https://github.com/sipcapture/heplify/issues/411))**: a fragmented UDP datagram whose last fragment carried fewer than 8 bytes (e.g. a SIP INVITE 1–7 bytes over the MTU) was silently dropped and never sent as HEP. The gopacket `ip4defrag` package is now kept in `src/decoder/ip4defrag` with the 8-byte minimum applied only to fragments that have the More Fragments flag set, as RFC 791 allows. Fragments the defragmenter rejects are now logged at debug level.

### Changed

- **Release workflow**: the Homebrew job opens a pull request (`homebrew/bump-<version>`) instead of pushing to the protected default branch, where the 2.1.0 push was rejected. Needs "Allow GitHub Actions to create and approve pull requests" in the repository settings.

## [2.1.0] - 2026-11-06

### Added

- **Package tests ([#380](https://github.com/sipcapture/heplify/issues/380))**: the `Package check` workflow now also installs, upgrades (from the latest release), reinstalls, removes and purges the deb/rpm in clean Debian, Ubuntu and Rocky containers, and runs the packaged service on the runner VM to check the `homer` user, its capabilities and that a SIP packet on `lo` arrives as HEP3 (`scripts/test_package.sh`).
- **Dependabot ([#376](https://github.com/sipcapture/heplify/issues/376))**: weekly version updates for Go modules (minor/patch grouped), GitHub Actions and the Docker base image. All GitHub Actions are now pinned by commit SHA (with the version in a comment), which Dependabot keeps up to date.
- **Package checks ([#381](https://github.com/sipcapture/heplify/issues/381))**: new `Package check` workflow and `scripts/check_package.sh` that build the deb/rpm like the release and run static checks on them (contents/modes/owners against an expected list, `lintian`, `rpmlint`, `systemd-analyze verify` on the unit, `shellcheck` on the maintainer scripts). Known lintian/rpmlint findings are listed in `scripts/package/`.
- `-version` and the `Starting heplify` log line show the libpcap version and whether the binary is statically or dynamically linked (#386).
- Docs: how each artifact (release binaries, deb/rpm, Docker, macOS, Windows) is built and linked, and the NSS limitation of the static Linux binaries (#385, #386).
- Bug report issue template that asks for the `heplify -version` output.

### Changed

- **Service user is `homer:homer`**: the Docker image and the systemd unit now run as `homer:homer`, the user of the other HOMER components, instead of `heplify` / a dynamic user. Mounted output directories must be writable by `homer`.
- **Packaging ([#366](https://github.com/sipcapture/heplify/issues/366))**: the deb/rpm packages now create the `homer` system user (or reuse an existing one) and ship `postinstall`/`preremove`/`postremove` scripts (creates `/var/lib/heplify`, daemon-reload, restart on upgrade, stop and disable on removal, state directory cleanup on purge). The systemd unit runs as `homer:homer` with only `CAP_NET_RAW`/`CAP_NET_ADMIN`/`CAP_NET_BIND_SERVICE`, sandboxing options, `StateDirectory=heplify` as working directory and `After=network-online.target`; `/etc/heplify/heplify.json` is now mode 0640 (`root:homer`). Configurations that write outside `/var/lib/heplify` need a `ReadWritePaths=` drop-in. The unit is now installed to `/usr/lib/systemd/system/heplify.service` (was `/etc/systemd/system/`, which is reserved for local administration); upgrading removes the old file, so move any local edits to a drop-in (`systemctl edit heplify`) beforehand.
- **Docker ([#368](https://github.com/sipcapture/heplify/issues/368))**: the image is now based on Debian 13 (trixie) by default (`--build-arg DEBIAN_RELEASE=bookworm` or any other release still works) and runs as `homer:homer` with `CAP_NET_RAW`/`CAP_NET_BIND_SERVICE` as file capabilities (both in Docker's default set); promiscuous mode needs `--user root --cap-add NET_ADMIN`. Added `.dockerignore`, BuildKit cache mounts, OCI labels and a CI job building the image for trixie and bookworm. `docker/docker-compose.yml` is replaced by `docker/compose.yaml`, which now works from a fresh clone (the missing `./config/` mounts and the obsolete `version:` key are gone); use `docker compose -f docker/compose.yaml up`.
- **Debian package ([#383](https://github.com/sipcapture/heplify/issues/383))**: the `.deb` now ships a dynamically linked binary built on Debian 12 (`scripts/build_deb_binary.sh`) that uses the system libpcap and libc, with `Depends: libc6 (>= 2.34), libpcap0.8 (>= 1.5.1)`, instead of the static binary with a bundled libpcap. libpcap fixes now come with `apt upgrade`, and the host's NSS/resolver is used. It requires Debian 12+ or Ubuntu 22.04+ (older systems can use the static binary from the release page). The rpm and the release binaries are unchanged (static).
- **Release workflow ([#374](https://github.com/sipcapture/heplify/issues/374))**: resolve and validate the version once (the tag no longer reaches shell scripts through `${{ }}` interpolation), tag the Docker image `latest` only for stable versions, honor the `release` input of `workflow_dispatch`, drop the redundant `release: published` trigger, use least-privilege job permissions, publish a `SHA256SUMS` file with the release assets, and pass the architecture to nfpm through `ARCH` (`nfpm.yaml`: `arch: "${ARCH}"`) instead of patching the file with `sed`.

### Fixed

- **Packaging ([#364](https://github.com/sipcapture/heplify/issues/364))**: install the binary to `/usr/bin/heplify` in the deb/rpm packages (was `/usr/local/bin`) and update the shipped systemd unit and init script; fix the file paths in `.goreleaser.yml` and ship the service files there too; make `/etc/init.d/heplify` executable.
- **Homebrew formula ([#370](https://github.com/sipcapture/heplify/issues/370), [#378](https://github.com/sipcapture/heplify/issues/378))**: bump `Formula/heplify.rb` from 2.0.17 to 2.0.28, fail clearly on unsupported platforms (`depends_on arch: :arm64` / `:macos`), add a `livecheck` block, and add `scripts/update_formula.sh` to bump the URL and sha256 from a release. The release workflow now runs it after each stable release and pushes the result to the default branch (`github-actions[bot]`; never on forks, pre-releases or older versions).
- **Pcap replay (`-rf`)** no longer starts a live capture on `any` when fanout workers are configured.
- **Shutdown crash**: stopping AF_PACKET capture no longer segfaults (the ring was unmapped while a worker was reading it); capture goroutines are stopped and awaited first.
- **Pcap replay** flushes TCP streams and IP fragments on packet time and at EOF, so the last messages of a capture are sent; `-eof-exit` shuts down through the normal path instead of `os.Exit`.
- **SIP headers** are parsed per line, case-insensitively and only in the header section: `CONTENT-LENGTH` is found, and `c:` no longer matches inside `Contact`.
- **Compound RTCP**: the first packet is parsed within its own length, so report blocks are not read from the next packet.
- **`payload_zip`**: the buffer drain now compresses too, and drain and send worker no longer interleave writes on one connection. A warning is logged when it is used on a stream transport.

### Security

- **RTCP XR hang**: an XR block length of `0xFFFF` wrapped to 0 and looped forever on one UDP packet.
- **TCP SIP panic**: a huge `Content-Length` overflowed `int` and panicked on slicing; lengths above 1 MiB are now dropped.
- **WebSocket panic**: a 63-bit frame length overflowed the bounds check and panicked in `make`.
- **Diameter panic**: an unpadded last AVP sliced past the end of the message.
- **HEP collector panic**: fixed-size chunks with a wrong body length (for example 6 bytes, empty body) indexed past the body; vendor chunks are now skipped.
- **HEP length wrap**: packets over 65535 bytes had their 16-bit length fields wrap, so on TCP/TLS the rest of the payload was read as new HEP packets. The payload is now truncated to fit.
- **Lua deadlock**: any script calling `GetHEP*`, `SetHEPField`, `GetRawMessage`, `SetRawMessage` or `HashTable` from `onPacket` deadlocked capture on the first packet. Packet binding and the script call are now atomic, so fanout workers no longer see each other's packets.
- **TCP stream memory**: each reassembled stream buffers at most 1 MiB (SIP, Diameter, HTTP upgrade); WebSocket frames, including ping/pong/close, are consumed one frame at a time instead of dropping the whole buffer.
- **Panic safety**: panics while handling one packet (capture, syslog, collector) are recovered, logged and counted in `heplify_packet_panics_total` instead of killing the process.
- **Collector access control**: `collector_settings.allowed_cidrs` and `auth_token` restrict who may send HEP; new `proto: "tls"`. A warning is logged when the collector is open to anyone.
- **Collector limits**: bounded worker pool (`workers`, queue of 10000), `max_connections`, per-connection `read_timeout_sec`, HTTP/2 body limit (64 KiB) and server timeouts; `Stop()` closes live connections. Re-encoded packets keep the TCP flag, IP TOS and MOS chunks.
- **API server**: read/write/idle timeouts, TLS 1.2 minimum, constant-time password check on hashes, warning for Basic Auth over plain HTTP.
- **HEP transport**: dial and write deadlines, so a stalled collector can no longer block capture; `ca_file`, `cert_file`/`key_file` (mutual TLS) and `server_name` for `tls` and `grpc-flight`; warning when `node_pw` is sent in clear text.
- **Memory limits**: IPv4/IPv6 reassembly holds at most 8192 datagrams and 128 KiB per datagram; overlapping IPv6 fragments drop the datagram (RFC 5722). The dedup cache keys on a 64-bit hash instead of the full payload. RTCP correlation caches hold at most 200k entries; one SDP caches at most 32 media.
- **Files**: buffer and pcap files are created `0600` with `O_NOFOLLOW`, directories `0750`. The buffer drain no longer loses messages appended while it runs. Rotated pcap names are unique, so fanout workers no longer overwrite each other's files.
- **Lua sandbox**: scripts get `base`, `table`, `string`, `math` and the time functions of `os` only; `script_settings.unsafe` restores the full library. Every call is limited by `script_settings.timeout_ms` (default 100 ms); `HashTable` is capped at 100k keys.
- **Tunnel spoofing**: `socket[].tunnel_allowed_sources` drops VXLAN/GRE/ERSPAN/IP-in-IP traffic from unknown outer sources.
- **Logs**: `Authorization` and `Proxy-Authorization` values are masked in payload debug logs; `Logp` strips control characters.
- **Deployment**: the systemd unit runs as a dynamic user with only `CAP_NET_RAW`, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` and a sandbox; the Docker image runs as user `heplify` with file capabilities. **Note:** promiscuous mode in Docker now needs `--user root --cap-add NET_ADMIN`, and mounted output directories must be writable by the `heplify` user.

### CI

- Builds move to Go 1.26 (latest patch): Go 1.25 is out of support and its last release, 1.25.14, still has open `net/http`, `crypto/tls`, `crypto/x509` and `html/template` vulnerabilities. `golang.org/x/net` is updated to v0.60.0 and `klauspost/compress` to v1.20.2 for known vulnerabilities. New `govulncheck` and `gosec` jobs, fuzz smoke tests on every PR, a nightly fuzz workflow and Dependabot.

## [2.0.28] - 2026-09-04

### Fixed

- **TCP SIP capture timestamps ([#357](https://github.com/sipcapture/heplify/issues/357))**: preserve each segment's capture timestamp when one TCP reassembly callback contains multiple segments.
- **SDP `a=rtcp:` panic ([#360](https://github.com/sipcapture/heplify/issues/360))**: skip truncated `a=rtcp:<port> IN IPx` lines in `ExtractCID()` instead of slicing past the end of the line.

## [2.0.27] - 2026-08-10

### Fixed

- Docker image build: use `golang:1.25` so `go.mod` (`go 1.25.0`) succeeds (`go mod download` failed on 1.24).

## [2.0.26] - 2026-08-10

### Added

- **Diameter capture**: TCP/SCTP Diameter → HEP `proto_type=56` with Session-Id correlation (`-m DIAMETER` / `SIPDIAMETER` / `SIPRTCPDIAMETER`). See [docs/DIAMETER.md](docs/DIAMETER.md).

## [2.0.22] - 2026-05-19

### Added

- Log `hep_bytes`, `wire_bytes`, and `hep_payload_bytes` when HEP UDP send fails with `message too long` (`EMSGSIZE`).
- CLI flag `-print-out-bad-message` / config `debug_settings.print_out_bad_message` to dump HEP/SIP payload hex (and printable SIP text) on that error.
- Periodic discard of stale incomplete IP fragment flows every minute (restores legacy heplify v1 behaviour; reduces memory growth from never-completed fragments).

### Changed

- Incomplete IP fragment flows are never emitted as HEP; the flush only drops stale state.

## [2.0.17] - 2026-04-28

### Changed

- Bump embedded version to 2.0.17. Refresh `sha256` in `Formula/heplify.rb` after the `heplify_darwin_arm64` artifact for this tag is on GitHub Releases.

## [2.0.16] - 2026-04-28

### Changed

- Bump embedded version to 2.0.16. Refresh `sha256` in `Formula/heplify.rb` once the GitHub release artifact `heplify_darwin_arm64` for this tag is published.

## [2.0.8] - 2026-04-01

### Fixed
- **TCP SIP mid-stream resync**: SIP messages on TCP connections that were
  already established before heplify started (no SYN captured) were silently
  dropped. The assembler now falls through to process `r.Bytes` even when
  `r.Skip != 0`, allowing immediate resynchronisation at the first SIP message
  boundary instead of waiting for the connection to close and reopen.
- **TCP SIP timestamp propagation**: consecutive SIP messages delivered inside
  the same TCP segment all receive the correct capture timestamp. Previously
  `s.ts` was cleared to zero after the first message, making subsequent
  messages in the same buffer appear with epoch time (`cap_ts=01:00:00`).
- **AF_PACKET fanout duplication**: the default `-fw 4` fanout worker count
  combined with a default fanout ID of `0` caused every packet to be received
  by all four workers independently (4× duplication). `Start()` now
  auto-assigns a stable non-zero fanout group ID derived from the process PID
  when `fanout_workers > 1` and no explicit `-fg` value is provided.

### Changed
- **TCP assembler flush interval**: reduced from every 1 s with a −30 s
  window to every 200 ms with a −1 s window. Half-open streams (no SYN) are
  now delivered within ≤1.2 s of the first captured segment instead of up to
  30 s.

### Added
- **Capture timestamp in debug logs**: `Received packet from interface` now
  includes `cap_ts=HH:MM:SS.ffffff` (kernel capture time). `Handling SIP
  packet` now includes `cap_ts` and `lag_ms` (time from capture to SIP
  processing) to help diagnose pipeline latency.

## [1.0.0] - 2026-03-19

### Added
- Initial release of heplify
- Packet sniffing via AF_PACKET (TPACKETv3) and libpcap
- HEP v3 encapsulation and forwarding to HOMER / heplify-server
- HEP collector mode — receive and relay HEP from other agents (UDP/TCP)
- Lua scripting engine for custom packet filtering and processing
- Prometheus metrics exporter
- JSON-based configuration compatible with hepagent.go
- Command-line interface compatible with legacy heplify flags
- SIP, RTCP, RTP, DNS capture modes
- TCP reassembly and SIP-over-TCP support
- VLAN and ERSPAN support
- Packet deduplication
- BPF filter support
- PCAP read/write with rotation and gzip compression
- HEP buffer (disk-backed) on transport failure
- Multi-target HEP transport with automatic reconnect
- TLS transport with optional certificate verification skip
- AF_PACKET fanout (multi-worker) support

[Unreleased]: https://github.com/sipcapture/heplify/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/sipcapture/heplify/releases/tag/v1.0.0
