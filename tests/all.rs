//! Consolidated integration test suite for `rtcr`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use rtcr::{
    BandwidthEstimator, BandwidthState, CandidateType, DtlsFingerprint, DtlsSetupRole,
    EncodedMediaPacket, Fir, Fmtp, IceAgent, IceCandidate, IceEvent, IceRole, IncomingPacket,
    MediaDescription, MediaDirection, MediaKind, MediaTrackKind, Nack, PacketRoute, Pli,
    ReceiverReport, ReceptionReport, RtcError, RtcOutput, RtcSession, RtcpPacket, RtpMap,
    RtpPacket, SackChunk, SctpAssociation, SctpChunk, SctpPacket, SctpState, SenderReport,
    SessionConfig, SessionDescription, SessionState, SrtpContext, StunAttribute, StunClass,
    StunMessage, TwccFeedback, TwccPacketStatus, candidate_priority, pair_priority,
};

fn host_candidate(foundation: &str, ip: IpAddr, port: u16, local_pref: u16) -> IceCandidate {
    IceCandidate {
        foundation: foundation.to_owned(),
        component: 1,
        transport: "udp".to_owned(),
        priority: candidate_priority(CandidateType::Host, local_pref, 1),
        address: ip,
        port,
        typ: CandidateType::Host,
        related_address: None,
        related_port: None,
    }
}

#[test]
fn sdp_offer_answer_round_trip() {
    let mut offer = SessionDescription::new(42);
    offer.bundle_mids = vec!["0".to_owned(), "1".to_owned(), "2".to_owned()];
    offer.ice_ufrag = Some("offerUfrag".to_owned());
    offer.ice_pwd = Some("offerPassword1234567890".to_owned());
    offer.fingerprint = Some(DtlsFingerprint::new(
        "sha-256",
        "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
    ));
    offer.setup = Some(DtlsSetupRole::ActPass);

    let mut audio = MediaDescription::new(MediaKind::Audio, 9, "UDP/TLS/RTP/SAVPF");
    audio.formats = vec!["111".to_owned()];
    audio.mid = Some("0".to_owned());
    audio.direction = Some(MediaDirection::SendRecv);
    audio.rtcp_mux = true;
    audio.rtpmaps.push(RtpMap {
        payload_type: 111,
        encoding: "opus".to_owned(),
        clock_rate: 48_000,
        params: Some("2".to_owned()),
    });
    audio.fmtps.push(Fmtp {
        payload_type: 111,
        parameters: "minptime=10;useinbandfec=1".to_owned(),
    });
    audio.candidates.push(host_candidate(
        "1",
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
        50000,
        65535,
    ));

    let mut video = MediaDescription::new(MediaKind::Video, 9, "UDP/TLS/RTP/SAVPF");
    video.formats = vec!["96".to_owned()];
    video.mid = Some("1".to_owned());
    video.direction = Some(MediaDirection::SendOnly);
    video.rtcp_mux = true;
    video.rtpmaps.push(RtpMap {
        payload_type: 96,
        encoding: "VP8".to_owned(),
        clock_rate: 90_000,
        params: None,
    });

    let mut app = MediaDescription::new(MediaKind::Application, 9, "UDP/DTLS/SCTP");
    app.formats = vec!["webrtc-datachannel".to_owned()];
    app.mid = Some("2".to_owned());
    app.sctp_port = Some(5000);

    offer.media = vec![audio, video, app];

    let text = offer.to_sdp_string();
    let parsed = SessionDescription::parse(&text).expect("valid SDP should parse");
    assert_eq!(parsed, offer);
    assert_eq!(parsed.bundle_mids, vec!["0", "1", "2"]);
    assert_eq!(parsed.media[2].sctp_port, Some(5000));
    assert_eq!(parsed.all_candidates().len(), 1);
}

#[test]
fn stun_binding_xor_mapped_integrity_and_fingerprint() {
    let tx_id = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let key = b"super-secret-ice-password";
    let addr_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)), 49152);
    let addr_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
        51234,
    );

    let mut req = StunMessage::binding_request(tx_id);
    req.push_attr(StunAttribute::Username("peerB:peerA".to_owned()));
    req.push_attr(StunAttribute::Priority(1_853_824_767));
    req.push_attr(StunAttribute::IceControlling(0x0102_0304_0506_0708));
    req.push_attr(StunAttribute::UseCandidate);
    req.push_attr(StunAttribute::XorMappedAddress(addr_v4));

    let wire = req
        .encode_with_integrity_and_fingerprint(key)
        .expect("stun encode");
    assert!(StunMessage::is_stun(&wire));
    StunMessage::verify_fingerprint(&wire).expect("fingerprint valid");
    StunMessage::verify_integrity(&wire, key).expect("integrity valid");

    let decoded = StunMessage::decode(&wire).expect("stun decode");
    assert_eq!(decoded.class(), StunClass::Request);
    assert_eq!(decoded.username(), Some("peerB:peerA"));
    assert_eq!(decoded.priority(), Some(1_853_824_767));
    assert!(decoded.has_use_candidate());
    assert_eq!(decoded.xor_mapped_address(), Some(addr_v4));

    // IPv6 XOR-MAPPED-ADDRESS round-trip
    let mut resp = StunMessage::binding_response(tx_id);
    resp.push_attr(StunAttribute::XorMappedAddress(addr_v6));
    let wire_v6 = resp
        .encode_with_integrity_and_fingerprint(key)
        .expect("v6 stun encode");
    StunMessage::verify_fingerprint(&wire_v6).expect("v6 fingerprint valid");
    StunMessage::verify_integrity(&wire_v6, key).expect("v6 integrity valid");
    let decoded_v6 = StunMessage::decode(&wire_v6).expect("v6 stun decode");
    assert_eq!(decoded_v6.xor_mapped_address(), Some(addr_v6));

    // Tampered byte must fail both fingerprint and integrity checks
    let mut tampered = wire.clone();
    tampered[25] ^= 0xFF;
    assert_eq!(
        StunMessage::verify_fingerprint(&tampered),
        Err(RtcError::StunFingerprintMismatch)
    );
    assert_eq!(
        StunMessage::verify_integrity(&tampered, key),
        Err(RtcError::StunIntegrityMismatch)
    );
}

#[test]
fn ice_prioritization_checks_and_nomination() {
    let now = Instant::now();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);

    let host_prio = candidate_priority(CandidateType::Host, 65535, 1);
    let srflx_prio = candidate_priority(CandidateType::Srflx, 65535, 1);
    assert!(host_prio > srflx_prio);
    assert!(pair_priority(host_prio, host_prio) > pair_priority(srflx_prio, srflx_prio));

    let mut a = IceAgent::new(IceRole::Controlling, "uA", "pwdAAAAAAAAAAAAAAAAAAA", 10);
    let mut b = IceAgent::new(IceRole::Controlled, "uB", "pwdBBBBBBBBBBBBBBBBBBB", 20);
    a.set_remote_credentials("uB", "pwdBBBBBBBBBBBBBBBBBBB");
    b.set_remote_credentials("uA", "pwdAAAAAAAAAAAAAAAAAAA");

    a.add_local_candidate(host_candidate("1", addr_a.ip(), addr_a.port(), 65535));
    a.add_remote_candidate(host_candidate("1", addr_b.ip(), addr_b.port(), 65535));
    b.add_local_candidate(host_candidate("1", addr_b.ip(), addr_b.port(), 65535));
    b.add_remote_candidate(host_candidate("1", addr_a.ip(), addr_a.port(), 65535));

    a.start(now);
    b.start(now);
    a.handle_timeout(now);

    for _ in 0..8 {
        while let Some(tx) = a.poll_transmit() {
            b.handle_stun(&tx.payload, tx.remote, tx.local, now)
                .expect("b handles stun");
        }
        while let Some(tx) = b.poll_transmit() {
            a.handle_stun(&tx.payload, tx.remote, tx.local, now)
                .expect("a handles stun");
        }
    }

    assert!(matches!(
        a.poll_event(),
        Some(IceEvent::PairNominated { .. })
    ));
    assert!(matches!(
        b.poll_event(),
        Some(IceEvent::PairNominated { .. })
    ));
    assert!(a.nominated_pair().is_some());
    assert!(b.nominated_pair().is_some());
}

#[test]
fn srtp_round_trip_tamper_and_replay_rejection() {
    let key = [0x11u8; 16];
    let salt = [0x22u8; 14];
    let mut sender = SrtpContext::new(key, salt);
    let mut receiver = SrtpContext::new(key, salt);

    let mut rtp = RtpPacket::new(96, 100, 90_000, 0x1234_5678, b"hello-video-frame".to_vec());
    rtp.marker = true;
    rtp.set_twcc_seq(3, 7);
    let raw = rtp.encode().expect("rtp encode");

    let protected = sender.protect_rtp(&raw).expect("srtp protect");
    assert_ne!(&protected[..raw.len()], raw.as_slice());

    let unprotected = receiver.unprotect_rtp(&protected).expect("srtp unprotect");
    assert_eq!(unprotected, raw);

    // Replay duplicate rejected
    assert_eq!(
        receiver.unprotect_rtp(&protected),
        Err(RtcError::SrtpReplayDetected)
    );

    // Tampered auth tag rejected
    let rtp2 = RtpPacket::new(96, 101, 93_000, 0x1234_5678, b"second-frame".to_vec());
    let mut protected2 = sender
        .protect_rtp(&rtp2.encode().expect("rtp2 encode"))
        .expect("srtp protect 2");
    let last = protected2.len() - 1;
    protected2[last] ^= 0x01;
    assert_eq!(
        receiver.unprotect_rtp(&protected2),
        Err(RtcError::SrtpAuthFailed)
    );

    // SRTCP round-trip
    let pli = RtcpPacket::Pli(Pli {
        sender_ssrc: 1,
        media_ssrc: 2,
    })
    .encode()
    .expect("rtcp encode");
    let srtcp = sender.protect_rtcp(&pli).expect("srtcp protect");
    let plain_rtcp = receiver.unprotect_rtcp(&srtcp).expect("srtcp unprotect");
    assert_eq!(plain_rtcp, pli);
    assert_eq!(
        receiver.unprotect_rtcp(&srtcp),
        Err(RtcError::SrtpReplayDetected)
    );
}

#[test]
fn rtp_rtcp_and_gcc_bandwidth_estimator() {
    // RTP with TWCC extension
    let mut rtp = RtpPacket::new(96, 42, 180_000, 0xDEAD_BEEF, vec![1, 2, 3, 4]);
    rtp.csrcs = vec![0x1111_2222];
    rtp.set_twcc_seq(3, 99);
    let rtp_decoded = RtpPacket::decode(&rtp.encode().expect("rtp encode")).expect("rtp decode");
    assert_eq!(rtp_decoded, rtp);
    assert_eq!(rtp_decoded.twcc_seq(3), Some(99));

    // RTCP SR, RR, NACK, PLI, FIR, TWCC round-trip
    let packets = vec![
        RtcpPacket::SenderReport(SenderReport {
            ssrc: 10,
            ntp_time: 0x1122_3344_5566_7788,
            rtp_time: 90_000,
            packet_count: 100,
            octet_count: 50_000,
            reports: vec![ReceptionReport {
                ssrc: 20,
                fraction_lost: 5,
                cumulative_lost: 3,
                highest_seq: 1000,
                jitter: 12,
                last_sr: 0xABCD,
                delay_since_last_sr: 64,
            }],
        }),
        RtcpPacket::ReceiverReport(ReceiverReport {
            ssrc: 20,
            reports: Vec::new(),
        }),
        RtcpPacket::Nack(Nack {
            sender_ssrc: 20,
            media_ssrc: 10,
            lost_seqs: vec![100, 102, 105, 200],
        }),
        RtcpPacket::Pli(Pli {
            sender_ssrc: 20,
            media_ssrc: 10,
        }),
        RtcpPacket::Fir(Fir {
            sender_ssrc: 20,
            media_ssrc: 10,
            sequence_number: 7,
        }),
        RtcpPacket::TwccFeedback(TwccFeedback {
            sender_ssrc: 20,
            media_ssrc: 10,
            base_seq: 10,
            reference_time_64ms: 42,
            fb_pkt_count: 1,
            packets: vec![
                TwccPacketStatus {
                    seq: 10,
                    receive_delta_us: Some(500),
                },
                TwccPacketStatus {
                    seq: 11,
                    receive_delta_us: None,
                },
                TwccPacketStatus {
                    seq: 12,
                    receive_delta_us: Some(-250),
                },
            ],
        }),
    ];

    for pkt in packets {
        let encoded = pkt.encode().expect("rtcp encode");
        let decoded = RtcpPacket::decode(&encoded).expect("rtcp decode");
        assert_eq!(decoded, pkt);
    }

    // GCC BandwidthEstimator backs off on rising delay/loss and probes on clean delivery
    let mut bwe = BandwidthEstimator::new(1_000_000, 100_000, 10_000_000);
    let base = bwe.estimate().target_bps;
    let mut est = bwe.estimate();
    for _ in 0..5 {
        est = bwe.on_delay_delta(20.0);
    }
    assert_eq!(est.state, BandwidthState::Overusing);
    assert!(est.target_bps < base);

    let after_loss = bwe.on_loss_report(0.25);
    assert!(after_loss.target_bps < est.target_bps);

    let mut clean = bwe.estimate();
    for _ in 0..10 {
        bwe.on_delay_delta(-2.0);
        clean = bwe.on_loss_report(0.0);
    }
    assert_eq!(clean.state, BandwidthState::Underusing);
    assert!(clean.target_bps > after_loss.target_bps);
}

#[test]
fn sctp_crc32c_rejects_corruption() {
    let pkt = SctpPacket {
        src_port: 5000,
        dst_port: 5000,
        verification_tag: 0x1234,
        chunks: vec![SctpChunk::Sack(SackChunk {
            cum_tsn_ack: 10,
            a_rwnd: 65536,
        })],
    };
    let mut wire = pkt.encode().expect("sctp encode");
    let decoded = SctpPacket::decode(&wire).expect("valid sctp");
    assert_eq!(decoded, pkt);

    wire[15] ^= 0x80;
    assert_eq!(
        SctpPacket::decode(&wire),
        Err(RtcError::SctpChecksumMismatch)
    );
}

fn pump_loopback(a: &mut RtcSession, b: &mut RtcSession, now: Instant) -> Vec<(bool, RtcOutput)> {
    let mut events = Vec::new();
    for _ in 0..16 {
        let mut moved = false;
        while let Some(out) = a.poll_output() {
            moved = true;
            match out {
                RtcOutput::Transmit {
                    local,
                    remote,
                    payload,
                } => {
                    b.handle_input(
                        IncomingPacket {
                            local: remote,
                            remote: local,
                            payload,
                        },
                        now,
                    )
                    .expect("b handle input");
                }
                other => events.push((true, other)),
            }
        }
        while let Some(out) = b.poll_output() {
            moved = true;
            match out {
                RtcOutput::Transmit {
                    local,
                    remote,
                    payload,
                } => {
                    a.handle_input(
                        IncomingPacket {
                            local: remote,
                            remote: local,
                            payload,
                        },
                        now,
                    )
                    .expect("a handle input");
                }
                other => events.push((false, other)),
            }
        }
        if !moved {
            break;
        }
    }
    events
}

#[test]
fn loopback_session_handshake_datachannel_and_encrypted_media() {
    let now = Instant::now();
    let addr_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41000);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41001);

    let key_ab = [0xAAu8; 16];
    let salt_ab = [0xBBu8; 14];
    let key_ba = [0xCCu8; 16];
    let salt_ba = [0xDDu8; 14];

    let mut offerer = RtcSession::new(SessionConfig {
        role: IceRole::Controlling,
        ice_ufrag: "uA".to_owned(),
        ice_pwd: "pwdAAAAAAAAAAAAAAAAAAA".to_owned(),
        tie_breaker: 1,
        sctp_port: 5000,
        sctp_tag: 0x1001,
        sctp_initial_tsn: 100,
        srtp_local_key: key_ab,
        srtp_local_salt: salt_ab,
        srtp_remote_key: key_ba,
        srtp_remote_salt: salt_ba,
        audio_payload_type: 111,
        video_payload_type: 96,
    });
    let mut answerer = RtcSession::new(SessionConfig {
        role: IceRole::Controlled,
        ice_ufrag: "uB".to_owned(),
        ice_pwd: "pwdBBBBBBBBBBBBBBBBBBB".to_owned(),
        tie_breaker: 2,
        sctp_port: 5000,
        sctp_tag: 0x2002,
        sctp_initial_tsn: 200,
        srtp_local_key: key_ba,
        srtp_local_salt: salt_ba,
        srtp_remote_key: key_ab,
        srtp_remote_salt: salt_ab,
        audio_payload_type: 111,
        video_payload_type: 96,
    });

    let cand_a = host_candidate("1", addr_a.ip(), addr_a.port(), 65535);
    let cand_b = host_candidate("1", addr_b.ip(), addr_b.port(), 65535);
    offerer.add_local_candidate(cand_a.clone());
    answerer.add_local_candidate(cand_b.clone());

    let mut sdp_a = SessionDescription::new(1);
    sdp_a.ice_ufrag = Some("uA".to_owned());
    sdp_a.ice_pwd = Some("pwdAAAAAAAAAAAAAAAAAAA".to_owned());
    let mut m_a = MediaDescription::new(MediaKind::Application, 9, "UDP/DTLS/SCTP");
    m_a.candidates.push(cand_a);
    sdp_a.media.push(m_a);

    let mut sdp_b = SessionDescription::new(2);
    sdp_b.ice_ufrag = Some("uB".to_owned());
    sdp_b.ice_pwd = Some("pwdBBBBBBBBBBBBBBBBBBB".to_owned());
    let mut m_b = MediaDescription::new(MediaKind::Application, 9, "UDP/DTLS/SCTP");
    m_b.candidates.push(cand_b);
    sdp_b.media.push(m_b);

    offerer
        .set_remote_description(&sdp_b)
        .expect("set remote b");
    answerer
        .set_remote_description(&sdp_a)
        .expect("set remote a");

    offerer.start(now);
    answerer.start(now);
    offerer.handle_timeout(now + Duration::from_millis(1));

    let _ = pump_loopback(&mut offerer, &mut answerer, now);
    assert_eq!(offerer.state(), SessionState::Connected);
    assert_eq!(answerer.state(), SessionState::Connected);
    assert_eq!(offerer.sctp_state(), SctpState::Established);
    assert_eq!(answerer.sctp_state(), SctpState::Established);

    // Open DataChannel and send bidirectional messages
    offerer
        .open_data_channel(0, "control")
        .expect("open data channel");
    let open_events = pump_loopback(&mut offerer, &mut answerer, now);
    assert!(open_events.iter().any(|(is_a, ev)| {
        *is_a
            && matches!(
                ev,
                RtcOutput::DataChannelOpen { stream_id: 0, label } if label == "control"
            )
    }));
    assert!(open_events.iter().any(|(is_a, ev)| {
        !*is_a
            && matches!(
                ev,
                RtcOutput::DataChannelOpen { stream_id: 0, label } if label == "control"
            )
    }));

    offerer
        .send_data_channel_message(0, true, b"ping".to_vec())
        .expect("send ping");
    answerer
        .send_data_channel_message(0, true, b"pong".to_vec())
        .expect("send pong");
    let msg_events = pump_loopback(&mut offerer, &mut answerer, now);
    assert!(msg_events.iter().any(|(is_a, ev)| {
        !*is_a
            && matches!(
                ev,
                RtcOutput::DataChannelMessage {
                    stream_id: 0,
                    is_text: true,
                    payload
                } if payload == b"ping"
            )
    }));
    assert!(msg_events.iter().any(|(is_a, ev)| {
        *is_a
            && matches!(
                ev,
                RtcOutput::DataChannelMessage {
                    stream_id: 0,
                    is_text: true,
                    payload
                } if payload == b"pong"
            )
    }));

    // Encrypted video packet flow (vidr-style PacketRoute accounting)
    let video = EncodedMediaPacket {
        kind: MediaTrackKind::Video,
        payload_type: 96,
        sequence_number: 1,
        timestamp: 90_000,
        ssrc: 0x1111_1111,
        route: PacketRoute::ZeroCopySlice,
        payload: b"nal-keyframe-bytes".to_vec(),
    };
    offerer.send_media_packet(&video).expect("send video");
    let media_events = pump_loopback(&mut offerer, &mut answerer, now);
    assert!(media_events.iter().any(|(is_a, ev)| {
        !*is_a
            && matches!(
                ev,
                RtcOutput::MediaPacket(p)
                    if p.kind == MediaTrackKind::Video && p.payload == b"nal-keyframe-bytes"
            )
    }));
}

#[test]
fn srtp_random_ssrc_forgery_does_not_grow_state() {
    let mut receiver = SrtpContext::new([0x33u8; 16], [0x44u8; 14]);
    assert_eq!(receiver.tracked_ssrc_count(), 0);
    for ssrc in 1u32..=25 {
        let rtp = RtpPacket::new(96, 1, 90_000, ssrc, b"forged".to_vec())
            .encode()
            .expect("rtp encode");
        let mut forged = rtp;
        forged.extend_from_slice(&[0xDE; 10]);
        assert_eq!(
            receiver.unprotect_rtp(&forged),
            Err(RtcError::SrtpAuthFailed)
        );
    }
    assert_eq!(receiver.tracked_ssrc_count(), 0);
}

#[test]
fn sctp_rejects_bad_vtag_and_unauthenticated_cookie_echo() {
    let mut assoc = SctpAssociation::new(5000, 5000, 0xABCD_1234, 1);
    let bad_vtag = SctpPacket {
        src_port: 5000,
        dst_port: 5000,
        verification_tag: 0xDEAD_BEEF,
        chunks: vec![SctpChunk::Sack(SackChunk {
            cum_tsn_ack: 1,
            a_rwnd: 65536,
        })],
    }
    .encode()
    .expect("sctp encode");
    assert!(matches!(
        assoc.handle_packet(&bad_vtag),
        Err(RtcError::InvalidSctp(_))
    ));

    let forged_cookie = SctpPacket {
        src_port: 5000,
        dst_port: 5000,
        verification_tag: 0xABCD_1234,
        chunks: vec![SctpChunk::CookieEcho(vec![0u8; 32])],
    }
    .encode()
    .expect("sctp encode");
    assert!(matches!(
        assoc.handle_packet(&forged_cookie),
        Err(RtcError::InvalidSctp(_))
    ));
    assert_eq!(assoc.state(), SctpState::Closed);
}

#[test]
fn ice_trickle_candidate_preserves_nominated_pair() {
    let now = Instant::now();
    let addr_a_low = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42000);
    let addr_a_high = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42002);
    let addr_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 42001);

    let mut a = IceAgent::new(IceRole::Controlling, "uA", "pwdAAAAAAAAAAAAAAAAAAA", 10);
    let mut b = IceAgent::new(IceRole::Controlled, "uB", "pwdBBBBBBBBBBBBBBBBBBB", 20);
    a.set_remote_credentials("uB", "pwdBBBBBBBBBBBBBBBBBBB");
    b.set_remote_credentials("uA", "pwdAAAAAAAAAAAAAAAAAAA");

    a.add_local_candidate(host_candidate("1", addr_a_low.ip(), addr_a_low.port(), 100));
    a.add_remote_candidate(host_candidate("1", addr_b.ip(), addr_b.port(), 100));
    b.add_local_candidate(host_candidate("1", addr_b.ip(), addr_b.port(), 100));
    b.add_remote_candidate(host_candidate("1", addr_a_low.ip(), addr_a_low.port(), 100));

    a.start(now);
    a.handle_timeout(now);
    for _ in 0..8 {
        while let Some(tx) = a.poll_transmit() {
            b.handle_stun(&tx.payload, tx.remote, tx.local, now)
                .expect("b handles stun");
        }
        while let Some(tx) = b.poll_transmit() {
            a.handle_stun(&tx.payload, tx.remote, tx.local, now)
                .expect("a handles stun");
        }
    }
    let before = a.nominated_pair().expect("nominated pair").clone();
    assert_eq!(before.local.port, addr_a_low.port());

    // Trickle a higher-priority candidate; nomination must stay on addr_a_low.
    a.add_local_candidate(host_candidate(
        "2",
        addr_a_high.ip(),
        addr_a_high.port(),
        65535,
    ));
    let after = a.nominated_pair().expect("still nominated");
    assert_eq!(after.local.port, addr_a_low.port());
    assert_eq!(after.remote.port, addr_b.port());
    assert!(after.nominated);
}

#[test]
fn gcc_ignores_non_finite_delay_samples() {
    let mut bwe = BandwidthEstimator::new(1_000_000, 100_000, 10_000_000);
    let baseline = bwe.estimate();
    assert_eq!(bwe.on_delay_delta(f64::NAN), baseline);
    assert_eq!(bwe.on_delay_delta(f64::INFINITY), baseline);
    assert_eq!(bwe.on_delay_delta(f64::NEG_INFINITY), baseline);
}
