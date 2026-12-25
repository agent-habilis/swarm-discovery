use crate::{Callback, Peer};
use acto::{AcTokioRuntime, ActoCell, ActoInput, ActoRef};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
use tokio::time::sleep;

/// Number of per-peer periods before a peer that has not been heard is dropped.
pub(crate) const GRACE_PERIODS: u32 = 3;

/// Time after which a peer that has not been heard is dropped.
///
/// The swarm sends `min(swarm_size, cutoff)` responses per cadence `tau`, so each peer's average
/// response period is `tau * max(1, swarm_size / cutoff)`. A peer is kept for `GRACE_PERIODS`
/// such periods to absorb jitter.
pub(crate) fn per_peer_grace_period(tau: Duration, cutoff: u32, swarm_size: usize) -> Duration {
    let cutoff = cutoff.max(1);
    let swarm = u32::try_from(swarm_size).unwrap_or(u32::MAX).max(cutoff);
    tau.saturating_mul(GRACE_PERIODS).saturating_mul(swarm) / cutoff
}

pub enum Input {
    Peers(BTreeMap<String, Peer>),
    GC,
    SizeSubscription(ActoRef<usize>),
}

fn gc(me: ActoRef<Input>, interval: Duration) {
    tokio::spawn(schedule_gc(me, interval));
}

async fn schedule_gc(me: ActoRef<Input>, interval: Duration) {
    sleep(interval).await;
    while !me.send(Input::GC) && !me.is_gone() {
        sleep(Duration::from_millis(10)).await;
    }
}

pub async fn updater(
    mut ctx: ActoCell<Input, AcTokioRuntime>,
    tau: Duration,
    phi: f32,
    mut callback: Callback,
) {
    let gc_interval = tau * 12345 / 9999;
    gc(ctx.me(), gc_interval);

    let mut peers = BTreeMap::new();
    #[allow(clippy::mutable_key_type)]
    let mut subscribers = BTreeSet::<ActoRef<usize>>::new();
    while let ActoInput::Message(msg) = ctx.recv().await {
        match msg {
            Input::Peers(msg) => {
                for (id, peer) in msg {
                    callback(&id, &peer);
                    if peers.insert(id, peer).is_none() {
                        for sub in &subscribers {
                            sub.send(peers.len());
                        }
                    }
                }
            }
            Input::GC => {
                gc(ctx.me(), gc_interval);
                if peers.is_empty() {
                    continue;
                }
                let now = Instant::now();
                let cutoff = (tau.as_secs_f32() * phi).ceil() as u32;
                let per_peer_grace_period = per_peer_grace_period(tau, cutoff, peers.len());
                peers.retain(|peer_id, peer| {
                    let age = now
                        .checked_duration_since(peer.last_seen)
                        .unwrap_or_default();
                    let keep = age < per_peer_grace_period;
                    if !keep {
                        callback(
                            peer_id,
                            &Peer {
                                last_seen: peer.last_seen,
                                addrs: vec![],
                                txt: Default::default(),
                            },
                        );
                    }
                    keep
                });
                for sub in &subscribers {
                    sub.send(peers.len());
                }
            }
            Input::SizeSubscription(sub) => {
                subscribers.insert(sub);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{schedule_gc, Input};
    use acto::{AcTokio, AcTokioRuntime, ActoCell, ActoHandle, ActoInput, ActoRuntime};
    use std::time::Duration;
    use tokio::{sync::mpsc, time::timeout};

    #[tokio::test]
    async fn gc_stops_after_the_receiver_is_gone() {
        let runtime = AcTokio::from_handle("gc-test", tokio::runtime::Handle::current());
        let (gc_tx, mut gc_rx) = mpsc::unbounded_channel();
        let actor = runtime.spawn_actor(
            "updater",
            move |mut ctx: ActoCell<Input, AcTokioRuntime>| async move {
                if let ActoInput::Message(Input::GC) = ctx.recv().await {
                    gc_tx.send(()).unwrap();
                }
            },
        );

        schedule_gc(actor.me.clone(), Duration::from_millis(1)).await;
        timeout(Duration::from_secs(1), gc_rx.recv())
            .await
            .expect("GC was not received")
            .expect("GC observer was dropped");
        timeout(Duration::from_secs(1), actor.handle.join())
            .await
            .expect("actor did not terminate")
            .expect("actor panicked");

        timeout(
            Duration::from_millis(100),
            schedule_gc(actor.me, Duration::from_millis(1)),
        )
        .await
        .expect("GC kept retrying after actor termination");
    }
}
