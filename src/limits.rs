use elsewire_protocol::{auth_request::Action, request::Op};
use server_runtime::Fault;
use std::{collections::HashMap, net::IpAddr, time::Instant};

#[derive(Default)]
pub(super) struct Limits {
    clients: HashMap<IpAddr, [u32; 9]>,
    start: Option<Instant>,
}

impl Limits {
    pub(super) fn check(&mut self, ip: IpAddr, op: &Op, now: Instant) -> Result<(), Fault> {
        let (index, ceiling) = match op {
            Op::RequestCode(_) => (0, 8),
            Op::Login(_) | Op::Signup(_) => (1, 30),
            Op::Auth(auth) => match auth.action.as_ref().ok_or(Fault::Invalid)? {
                Action::Security(_) | Action::Capabilities(_) => (6, 240),
                Action::Begin(_) => (7, 45),
                Action::Finish(_) | Action::VerifyTotp(_) => (1, 30),
            },
            Op::Community(room) => match room.action.as_ref().ok_or(Fault::Invalid)? {
                elsewire_protocol::community_request::Action::List(_)
                | elsewire_protocol::community_request::Action::Open(_) => (4, 1800),
                _ => (3, 120),
            },
            Op::Secret(input) => match input.action.as_ref().ok_or(Fault::Invalid)? {
                elsewire_protocol::secret_request::Action::Send(_) => (3, 120),
                elsewire_protocol::secret_request::Action::Poll(_) => (4, 1800),
            },
            Op::Voice(_) => (8, 12000),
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

    fn auth(action: Action) -> Op {
        Op::Auth(elsewire_protocol::AuthRequest {
            action: Some(action),
        })
    }

    #[test]
    fn challenges_and_status_have_independent_budgets() {
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let mut limits = Limits::default();
        let begin = auth(Action::Begin(Default::default()));
        for _ in 0..45 {
            limits.check(ip, &begin, now).unwrap();
        }
        assert_eq!(limits.check(ip, &begin, now), Err(Fault::Limited(60)));

        let capabilities = auth(Action::Capabilities(Default::default()));
        let status = auth(Action::Security(Default::default()));
        for _ in 0..120 {
            limits.check(ip, &capabilities, now).unwrap();
            limits.check(ip, &status, now).unwrap();
        }
        for op in [capabilities, status] {
            assert_eq!(limits.check(ip, &op, now), Err(Fault::Limited(60)));
        }
        limits
            .check(ip, &auth(Action::Finish(Default::default())), now)
            .unwrap();
        limits
            .check(ip, &Op::CatchUp(Default::default()), now)
            .unwrap();
    }

    #[test]
    fn auth_attempt_budget_is_shared_across_primary_methods() {
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let mut limits = Limits::default();
        let finish = auth(Action::Finish(Default::default()));
        let totp = auth(Action::VerifyTotp(Default::default()));
        let status = auth(Action::Security(Default::default()));
        for _ in 0..15 {
            limits.check(ip, &finish, now).unwrap();
            limits.check(ip, &totp, now).unwrap();
        }
        let password = Op::Login(Default::default());
        for attempt in [finish, totp, password, Op::Signup(Default::default())] {
            assert_eq!(limits.check(ip, &attempt, now), Err(Fault::Limited(60)));
        }
        limits.check(ip, &status, now).unwrap();
        assert_eq!(
            limits.check(ip, &Op::Auth(Default::default()), now),
            Err(Fault::Invalid)
        );
    }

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
        use elsewire_protocol::{SecretRequest, secret_request::Action as SecretAction};
        let secret = |action| {
            Op::Secret(SecretRequest {
                action: Some(action),
                ..Default::default()
            })
        };
        assert_eq!(
            limits.check(ip, &secret(SecretAction::Send(Default::default())), now),
            Err(Fault::Limited(60))
        );
        limits
            .check(ip, &secret(SecretAction::Poll(Default::default())), now)
            .unwrap();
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
    fn voice_exhaustion_does_not_block_chat_or_transfers() {
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let mut limits = Limits::default();
        let poll = Op::Voice(Default::default());
        for _ in 0..12000 {
            limits.check(ip, &poll, now).unwrap();
        }
        assert_eq!(limits.check(ip, &poll, now), Err(Fault::Limited(60)));
        limits
            .check(ip, &Op::CatchUp(Default::default()), now)
            .unwrap();
        limits
            .check(ip, &Op::Download(Default::default()), now)
            .unwrap();
        limits
            .check(ip, &poll, now + std::time::Duration::from_secs(60))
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

    #[test]
    fn room_mutations_share_send_budget_but_allow_refresh() {
        use elsewire_protocol::{CommunityRequest, community_request::Action as RoomAction};
        let now = Instant::now();
        let ip = "127.0.0.1".parse().unwrap();
        let mut limits = Limits::default();
        let room = |action| {
            Op::Community(CommunityRequest {
                action: Some(action),
            })
        };
        let post = room(RoomAction::Post(Default::default()));
        for _ in 0..120 {
            limits.check(ip, &post, now).unwrap();
        }
        for change in [
            Op::Send(Default::default()),
            room(RoomAction::SetMember(Default::default())),
            room(RoomAction::DeletePost(Default::default())),
            room(RoomAction::Create(Default::default())),
        ] {
            assert_eq!(limits.check(ip, &change, now), Err(Fault::Limited(60)));
        }
        limits
            .check(ip, &room(RoomAction::Open(Default::default())), now)
            .unwrap();
        limits
            .check(ip, &room(RoomAction::List(Default::default())), now)
            .unwrap();
        assert_eq!(
            limits.check(ip, &Op::Community(Default::default()), now),
            Err(Fault::Invalid)
        );
    }
}
