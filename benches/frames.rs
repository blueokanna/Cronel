use cronel::proto::{
    Codec, Message,
    msg::{Ping, UdpPacket},
};
use std::{hint::black_box, time::Instant};

const BATCH: usize = 64;

fn measure(label: &str, message: &Message, batches: usize) {
    let frame = message.encode_frame(Codec::Binary).unwrap();
    let mut out = Vec::with_capacity(frame.len() * BATCH);
    let mut samples = [0.0; 9];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..batches {
            out.clear();
            for _ in 0..BATCH {
                black_box(message)
                    .encode_frame_into(Codec::Binary, &mut out)
                    .unwrap();
            }
            black_box(out.as_slice());
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / (batches * BATCH) as f64;
        assert_eq!(out.len(), frame.len() * BATCH);
        assert!(out.chunks_exact(frame.len()).all(|bytes| bytes == frame));
    }
    samples.sort_unstable_by(f64::total_cmp);
    println!(
        "{label:14} {:>9.2} ns/frame (median of {} batches of {} frames per sample, 9 samples)",
        samples[4], batches, BATCH
    );
}

fn main() {
    if !std::env::args().any(|arg| arg == "--bench") {
        return;
    }
    measure(
        "ping",
        &Message::Ping(Ping {
            auth_digest: "a".repeat(64),
            timestamp: 1_700_000_000,
        }),
        16_384,
    );
    let remote = "127.0.0.1:9000".parse().unwrap();
    for (size, batches) in [(64, 8192), (1400, 2048), (8192, 256), (65_507, 32)] {
        let packet = UdpPacket::new(vec![0x5a; size], Some(remote));
        measure(&format!("udp-{size}"), &Message::UdpPacket(packet), batches);
    }
}
