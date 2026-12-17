use super::input::Budget;
use server_runtime::Fault;
use std::{collections::HashMap, hash::Hash, net::IpAddr, sync::Mutex, time::Instant};

#[derive(Default)]
pub(crate) struct Admission {
    active: Concurrent<IpAddr>,
    polls: Concurrent<u64>,
    limits: Mutex<Limits>,
}

impl Admission {
    pub(super) fn request(
        &self,
        ip: IpAddr,
        budget: Budget,
        now: Instant,
    ) -> Result<impl Drop + '_, Fault> {
        let permit = self.active.enter(ip, 32, 8)?;
        let mut limits = self.limits.lock().map_err(|_| Fault::Unavailable)?;
        let retry = limits.window(now);
        let counts = entry(&mut limits.clients, ip, retry)?;
        match budget {
            Budget::Admin => charge(&mut counts[0], 60, retry)?,
            Budget::Send => charge(&mut counts[1], 240, retry)?,
            Budget::Read => charge(&mut counts[2], 1800, retry)?,
        }
        Ok(permit)
    }

    pub(super) fn verified(&self, bot: u64, peer: Option<u64>, now: Instant) -> Result<(), Fault> {
        let mut limits = self.limits.lock().map_err(|_| Fault::Unavailable)?;
        let retry = limits.window(now);
        let counts = entry(&mut limits.bots, bot, retry)?;
        if let Some(peer) = peer {
            charge(&mut counts[0], 120, retry)?;
            charge(entry(&mut limits.pairs, (bot, peer), retry)?, 60, retry)
        } else {
            charge(&mut counts[1], 600, retry)
        }
    }

    pub(super) fn long_poll(&self, bot: u64) -> Result<impl Drop + '_, Fault> {
        self.polls.enter(bot, 16, 1)
    }
}

#[derive(Default)]
struct Limits {
    start: Option<Instant>,
    clients: HashMap<IpAddr, [u32; 3]>,
    bots: HashMap<u64, [u32; 2]>,
    pairs: HashMap<(u64, u64), u32>,
}

impl Limits {
    fn window(&mut self, now: Instant) -> u32 {
        let elapsed = now.duration_since(*self.start.get_or_insert(now)).as_secs();
        if elapsed < 60 {
            return 60 - elapsed as u32;
        }
        self.clients.clear();
        self.bots.clear();
        self.pairs.clear();
        self.start = Some(now);
        60
    }
}

fn entry<K: Eq + Hash, V: Default>(
    map: &mut HashMap<K, V>,
    key: K,
    retry: u32,
) -> Result<&mut V, Fault> {
    if map.len() >= 8192 && !map.contains_key(&key) {
        return Err(Fault::Limited(retry));
    }
    Ok(map.entry(key).or_default())
}

fn charge(count: &mut u32, limit: u32, retry: u32) -> Result<(), Fault> {
    if *count >= limit {
        return Err(Fault::Limited(retry));
    }
    *count += 1;
    Ok(())
}

struct Concurrent<K>(Mutex<HashMap<K, u32>>);

impl<K> Default for Concurrent<K> {
    fn default() -> Self {
        Self(Mutex::default())
    }
}

impl<K: Eq + Hash + Copy> Concurrent<K> {
    fn enter(&self, key: K, total: u32, each: u32) -> Result<Permit<'_, K>, Fault> {
        let mut active = self.0.lock().map_err(|_| Fault::Unavailable)?;
        if active.values().sum::<u32>() >= total {
            return Err(Fault::Limited(1));
        }
        charge(active.entry(key).or_default(), each, 1)?;
        Ok(Permit { active: self, key })
    }
}

// Release on client disconnect and deadline cancellation as well as normal return.
struct Permit<'a, K: Eq + Hash> {
    active: &'a Concurrent<K>,
    key: K,
}

impl<K: Eq + Hash> Drop for Permit<'_, K> {
    fn drop(&mut self) {
        if let Ok(mut active) = self.active.0.lock()
            && let Some(count) = active.get_mut(&self.key)
        {
            *count -= 1;
            if *count == 0 {
                active.remove(&self.key);
            }
        }
    }
}
