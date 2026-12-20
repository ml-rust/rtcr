# rtcr

Pure-Rust, zero-dependency, sans-I/O WebRTC protocol library (`ml-rust/rtcr`).

## Features

- **Sans-I/O session core**: `RtcSession` drives signaling, ICE, SRTP/SRTCP, SCTP DataChannels, and congestion control with no async runtime dependency. Works identically in sync, Tokio, `io_uring`, or WASM hosts.
- **SDP offer/answer (RFC 4566 / RFC 8829)**: Parser and serializer supporting media sections, `a=mid`, `a=bundle`, `a=rtpmap`, `a=fmtp`, `a=sctp-port`, `a=fingerprint`, `a=setup`, and `a=candidate`.
- **STUN & ICE (RFC 5389 / RFC 8445)**: `Binding` requests/responses, IPv4/IPv6 `XOR-MAPPED-ADDRESS`, `USERNAME`, `PRIORITY`, `ICE-CONTROLLING`/`ICE-CONTROLLED`, `USE-CANDIDATE`, HMAC-SHA1 `MESSAGE-INTEGRITY`, CRC-32 `FINGERPRINT`, candidate pair state machine, nomination, and consent freshness timers.
- **RTP / RTCP & GCC congestion control (RFC 3550 / RFC 4585)**: RTP encoding/decoding with RFC 8285 1-byte header extensions (TWCC), RTCP SR/RR/NACK/PLI/FIR/TWCC feedback, and a delay-gradient + loss-based `BandwidthEstimator`.
- **SRTP / SRTCP (RFC 3711)**: `AES_CM_128_HMAC_SHA1_80` key derivation, authenticated encryption/decryption, and 64-bit sliding-window replay protection.
- **SCTP & DCEP DataChannels (RFC 4960 / RFC 8832)**: Chunk framing with CRC-32C checksum checking, 4-way association handshake with HMAC-authenticated state cookies, `DATA_CHANNEL_OPEN`/`ACK`, and reliable ordered message delivery.
- **Zero-copy media routing**: Explicit `MediaTrackKind`, `EncodedMediaPacket`, and `PacketRoute` types for integration with `vidr` and `voxr`.

> **v0.1 Security Note:** DTLS handshake and transport encryption for SCTP are delegated to the caller. `RtcSession` expects pre-shared SRTP master keys and salts in `SessionConfig`.

## Sans-I/O Usage Loop

```rust,no_run
use std::time::Instant;
use rtcr::{IncomingPacket, RtcOutput, RtcSession};

fn step(session: &mut RtcSession, incoming: Option<IncomingPacket>, now: Instant) {
    if let Some(pkt) = incoming {
        let _ = session.handle_input(pkt, now);
    }
    session.handle_timeout(now);
    while let Some(output) = session.poll_output() {
        match output {
            RtcOutput::Transmit { local, remote, payload } => {
                let _ = (local, remote, payload);
            }
            RtcOutput::DataChannelMessage { stream_id, is_text, payload } => {
                let _ = (stream_id, is_text, payload);
            }
            RtcOutput::MediaPacket(media) => {
                let _ = media;
            }
            _ => {}
        }
    }
}
```

## Build & Test

Copy `.cargo/config.toml.example` to `.cargo/config.toml`, then run:

```bash
cargo fmt --all
cargo clippy --offline --all-targets -- -D warnings
cargo test --offline
RUSTDOCFLAGS="-D warnings" cargo doc --offline --no-deps
```

## License

Apache-2.0
