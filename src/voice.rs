//! Best-effort relay. Queues live only in this Core process and are never logged.
use elsewire_protocol::{VoicePacket, VoiceRequest, VoiceResult};
use server_runtime::Fault;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

type Address = [u8; 32];
const MAX_INBOXES: usize = 512;
const CAPACITY: usize = 16;

struct Queued {
    expires: Instant,
    packet: VoicePacket,
}

#[derive(Default)]
pub(super) struct Relay {
    inboxes: HashMap<Address, VecDeque<Queued>>,
    sweep: Option<Instant>,
}

pub(super) fn validate(request: &VoiceRequest, token: &[u8]) -> Result<Address, Fault> {
    let source = super::mailbox(token)?;
    match (request.destination.len(), request.packet.len()) {
        (0, 0) if !request.media => Ok(source),
        (32, 1..=1400) if request.destination != source && request.destination != [0; 32] => {
            Ok(source)
        }
        _ => Err(Fault::Invalid),
    }
}

impl Relay {
    // The caller must authorize the same token before touching either queue.
    pub(super) fn exchange(
        &mut self,
        source: Address,
        input: VoiceRequest,
        now: Instant,
    ) -> Result<VoiceResult, Fault> {
        if self
            .sweep
            .is_none_or(|last| now.duration_since(last) >= Duration::from_secs(1))
        {
            self.inboxes.retain(|_, q| {
                q.retain(|entry| entry.expires > now);
                !q.is_empty()
            });
            self.sweep = Some(now);
        }
        let destination = if input.packet.is_empty() {
            None
        } else {
            Some(Address::try_from(input.destination).map_err(|_| Fault::Invalid)?)
        };
        // A send also drains the sender. Reuse its slot even at capacity.
        let pending = self.inboxes.remove(&source);
        if let Some(dest) = destination {
            if self.inboxes.len() >= MAX_INBOXES && !self.inboxes.contains_key(&dest) {
                return Err(Fault::Limited(1));
            }
            let q = self
                .inboxes
                .entry(dest)
                .or_insert_with(|| VecDeque::with_capacity(1));
            if q.len() == CAPACITY {
                // Expired controls must not block fresh audio between sweeps.
                q.retain(|entry| entry.expires > now);
            }
            if q.len() == CAPACITY {
                // Prefer losing a stale audio frame to dropping a hangup or answer.
                if let Some(i) = q.iter().position(|v| v.packet.media) {
                    q.remove(i);
                } else if !input.media {
                    q.pop_front();
                }
            }
            if q.len() < CAPACITY {
                q.push_back(Queued {
                    expires: now + Duration::from_secs(if input.media { 2 } else { 35 }),
                    packet: VoicePacket {
                        source: source.into(),
                        // Decoding may reuse an allocation much larger than the final field.
                        packet: input.packet.into_boxed_slice().into_vec(),
                        media: input.media,
                    },
                });
            }
        }
        let mut packets = Vec::new();
        if let Some(q) = pending {
            packets.reserve_exact(q.len());
            packets.extend(q.into_iter().filter(|v| v.expires > now).map(|v| v.packet));
        }
        Ok(VoiceResult { packets })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn send(media: bool) -> VoiceRequest {
        VoiceRequest {
            destination: vec![2; 32],
            packet: vec![7; 640],
            media,
        }
    }

    #[test]
    fn address_is_derived_and_inputs_are_bounded() {
        let mut req = send(false);
        assert!(validate(&req, &[0; 31]).is_err());
        let addr = validate(&req, &[0; 32]).unwrap();
        assert_ne!(addr, validate(&req, &[1; 32]).unwrap());
        req.destination = addr.to_vec();
        assert!(validate(&req, &[0; 32]).is_err());
        req.destination = vec![0; 32];
        assert_eq!(validate(&req, &[0; 32]), Err(Fault::Invalid));
        req = send(true);
        req.packet.resize(1400, 0);
        assert_eq!(validate(&req, &[0; 32]), Ok(addr));
        req.packet.resize(1401, 0);
        assert!(validate(&req, &[0; 32]).is_err());
        req.packet.clear();
        assert!(validate(&req, &[0; 32]).is_err());
        req.destination.clear();
        assert_eq!(validate(&req, &[0; 32]), Err(Fault::Invalid));
        assert!(validate(&VoiceRequest::default(), &[0; 32]).is_ok());
    }

    #[test]
    fn queued_packets_release_excess_decoder_capacity() {
        let mut relay = Relay::default();
        let mut req = send(true);
        req.packet.reserve(320 * 1024);
        relay.exchange([1; 32], req, Instant::now()).unwrap();
        let packet = &relay.inboxes[&[2; 32]][0].packet.packet;
        assert_eq!(packet.capacity(), packet.len());
        assert_eq!(packet, &[7; 640]);
    }

    #[test]
    fn full_relay_reuses_drained_slots_and_recovers_on_expiry() {
        let mut relay = Relay::default();
        let now = Instant::now();
        let mut req = send(true);
        req.destination.fill(3);
        for i in 0..MAX_INBOXES {
            req.destination[..2].copy_from_slice(&(i as u16).to_be_bytes());
            relay.exchange([1; 32], req.clone(), now).unwrap();
        }
        assert_eq!(relay.inboxes.len(), MAX_INBOXES);
        assert_eq!(
            relay.exchange([1; 32], send(true), now),
            Err(Fault::Limited(1))
        );
        let source = req.destination.try_into().unwrap();
        let got = relay.exchange(source, send(true), now).unwrap();
        assert_eq!(got.packets.len(), 1);
        assert_eq!(relay.inboxes.len(), MAX_INBOXES);
        assert!(!relay.inboxes.contains_key(&source));
        assert_eq!(relay.inboxes[&[2; 32]][0].packet.source, source);
        relay
            .exchange([1; 32], send(false), now + Duration::from_secs(2))
            .unwrap();
        assert_eq!(relay.inboxes.len(), 1);
    }

    #[test]
    fn controls_block_media_only_while_live_even_between_sweeps() {
        let mut relay = Relay::default();
        let now = Instant::now();
        for _ in 0..CAPACITY {
            relay.exchange([1; 32], send(false), now).unwrap();
        }
        let expiry = now + Duration::from_secs(35);
        relay
            .exchange([1; 32], send(true), expiry - Duration::from_millis(1))
            .unwrap();
        assert!(relay.inboxes[&[2; 32]].iter().all(|v| !v.packet.media));
        relay.exchange([1; 32], send(true), expiry).unwrap();
        let got = relay
            .exchange([2; 32], VoiceRequest::default(), expiry)
            .unwrap();
        assert_eq!(got.packets.len(), 1);
        assert!(got.packets[0].media);
    }

    #[test]
    fn another_login_cannot_drain_a_bounded_inbox() {
        let mut relay = Relay::default();
        let now = Instant::now();
        relay.exchange([1; 32], send(false), now).unwrap();
        for _ in 0..50 {
            relay.exchange([1; 32], send(true), now).unwrap();
        }
        assert_eq!(relay.inboxes[&[2; 32]].len(), CAPACITY);
        assert!(
            relay
                .exchange([3; 32], VoiceRequest::default(), now)
                .unwrap()
                .packets
                .is_empty()
        );
        let later = now + Duration::from_secs(2);
        let got = relay
            .exchange([2; 32], VoiceRequest::default(), later)
            .unwrap();
        assert_eq!(got.packets.len(), 1);
        assert_eq!(got.packets[0].source, [1; 32]);
        assert!(!got.packets[0].media);
        assert!(relay.inboxes.is_empty());
        relay.exchange([1; 32], send(false), later).unwrap();
        assert!(
            relay
                .exchange(
                    [2; 32],
                    VoiceRequest::default(),
                    later + Duration::from_secs(35)
                )
                .unwrap()
                .packets
                .is_empty()
        );
    }
}
