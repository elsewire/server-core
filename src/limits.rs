use elsewire_protocol::request::Op;
use server_runtime::Fault;
use std::{collections::HashMap, net::IpAddr, time::Instant};

#[derive(Default)]
pub(super) struct Limits {
    clients: HashMap<IpAddr, [u32; 6]>,
    start: Option<Instant>,
}

impl Limits {
    pub(super) fn check(&mut self, ip: IpAddr, op: &Op, now: Instant) -> Result<(), Fault> {
        let (index, ceiling) = match op {
            Op::RequestCode(_) => (0, 8),
            Op::Login(_) | Op::Signup(_) => (1, 30),
            Op::Lookup(_) => (2, 120),
            Op::Send(_) => (3, 120),
            Op::Upload(part) if part.offset == 0 => (3, 120),
            Op::Upload(_) | Op::Download(_) => (5, 12000),
            _ => (4, 1800),
        };
        let mut elapsed = now.duration_since(*self.start.get_or_insert(now)).as_secs();
        if elapsed >= 60 {
            self.clients.clear();
            self.start = Some(now);
            elapsed = 0;
        }
        let delay = 60 - elapsed as u32;
        // Bound memory even under a flood of distinct addresses.
        if self.clients.len() >= 8192 && !self.clients.contains_key(&ip) {
            return Err(Fault::Limited(delay));
        }
        let count = &mut self.clients.entry(ip).or_default()[index];
        if *count >= ceiling {
            return Err(Fault::Limited(delay));
        }
        *count += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uploads_share_send_budget_but_continuations_are_independent() {
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let mut limits = Limits::default();
        for _ in 0..120 {
            limits
                .check(ip, &Op::Send(Default::default()), now)
                .unwrap();
        }
        let mut part = elsewire_protocol::Upload::default();
        assert_eq!(
            limits.check(ip, &Op::Upload(part.clone()), now),
            Err(Fault::Limited(60))
        );
        part.offset = 262144;
        limits.check(ip, &Op::Upload(part), now).unwrap();
        limits
            .check(ip, &Op::Download(Default::default()), now)
            .unwrap();
    }
    #[test]
    fn signup_budget_resets_and_is_isolated() {
        let now = Instant::now();
        let mut limits = Limits::default();
        let op = Op::RequestCode(Default::default());
        let ip = "127.0.0.1".parse().unwrap();
        for _ in 0..8 {
            limits.check(ip, &op, now).unwrap();
        }
        assert_eq!(limits.check(ip, &op, now), Err(Fault::Limited(60)));
        limits.check("::1".parse().unwrap(), &op, now).unwrap();
        limits
            .check(ip, &op, now + std::time::Duration::from_secs(60))
            .unwrap();
    }
}
