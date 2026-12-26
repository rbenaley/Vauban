//! A queue of byte frames bounded by what it holds, not by how many.
//!
//! The two ends of an MCP tunnel queue frames for a peer that may stop
//! reading. A count of frames bounds nothing useful: the same mebibyte comes
//! in six frames or in a thousand. Each frame counts its bytes and
//! [`FRAME_COST`], so a flood of empty frames is bounded too.
//!
//! The sender never waits: a frame that does not fit is refused, and the
//! caller closes the tunnel. Bytes are never dropped in silence.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::sync::mpsc;

/// What a frame costs beside its bytes.
pub const FRAME_COST: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendRefused {
    /// The queue holds as much as it may.
    Full,
    /// Nobody reads any more.
    Closed,
}

#[derive(Debug, Clone)]
pub struct Sender {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    held: Arc<AtomicUsize>,
    most: usize,
}

#[derive(Debug)]
pub struct Receiver {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    held: Arc<AtomicUsize>,
}

/// A queue holding at most `most` bytes, [`FRAME_COST`] a frame included.
/// An empty queue takes one frame whatever its size.
pub fn channel(most: usize) -> (Sender, Receiver) {
    let (tx, rx) = mpsc::unbounded_channel();
    let held = Arc::new(AtomicUsize::new(0));
    (
        Sender {
            tx,
            held: Arc::clone(&held),
            most,
        },
        Receiver { rx, held },
    )
}

fn cost(frame: &[u8]) -> usize {
    frame.len().saturating_add(FRAME_COST)
}

impl Sender {
    pub fn try_send(&self, frame: Vec<u8>) -> Result<(), SendRefused> {
        if self.tx.is_closed() {
            return Err(SendRefused::Closed);
        }
        let more = cost(&frame);
        let most = self.most;
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held == 0 || held.saturating_add(more) <= most).then(|| held.saturating_add(more))
            })
            .map_err(|_| SendRefused::Full)?;
        self.tx.send(frame).map_err(|_| SendRefused::Closed)
    }

    /// Bytes held now, frames' cost included.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }
}

impl Receiver {
    fn taken(&self, frame: Option<Vec<u8>>) -> Option<Vec<u8>> {
        if let Some(f) = &frame {
            self.held.fetch_sub(cost(f), Ordering::AcqRel);
        }
        frame
    }

    /// The next frame; `None` once every sender is gone and nothing is left.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        let frame = self.rx.recv().await;
        self.taken(frame)
    }

    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Vec<u8>>> {
        self.rx.poll_recv(cx).map(|frame| self.taken(frame))
    }

    /// The next frame if one waits.
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        let frame = self.rx.try_recv().ok();
        self.taken(frame)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn limit_a_queue_holds_its_bytes_whatever_the_frames() {
        let (tx, mut rx) = channel(10 * (FRAME_COST + 100));
        for _ in 0..10 {
            tx.try_send(vec![0; 100]).unwrap();
        }
        assert_eq!(tx.try_send(vec![0; 1]), Err(SendRefused::Full));
        assert_eq!(rx.try_recv().unwrap().len(), 100);
        tx.try_send(vec![0; 100]).unwrap();
        assert_eq!(tx.held(), 10 * (FRAME_COST + 100));
        while rx.try_recv().is_some() {}
        assert_eq!(tx.held(), 0);
        // Empty frames cost something; an empty queue takes any one frame.
        let empties = (0..)
            .take_while(|_| tx.try_send(Vec::new()).is_ok())
            .count();
        assert_eq!(empties, 10 * (FRAME_COST + 100) / FRAME_COST);
        while rx.try_recv().is_some() {}
        tx.try_send(vec![0; 1 << 20]).unwrap();
        assert_eq!(tx.try_send(Vec::new()), Err(SendRefused::Full));
    }

    #[tokio::test]
    async fn what_was_queued_is_read_after_the_sender_left() {
        let (tx, mut rx) = channel(1000);
        tx.try_send(b"last".to_vec()).unwrap();
        drop(tx);
        assert_eq!(rx.recv().await.unwrap(), b"last");
        assert_eq!(rx.recv().await, None);
        let (tx, rx) = channel(1000);
        drop(rx);
        assert_eq!(tx.try_send(b"x".to_vec()), Err(SendRefused::Closed));
    }

    #[tokio::test]
    async fn battle_senders_and_a_reader_lose_nothing_and_pass_no_bound() {
        const MOST: usize = 4096;
        let (tx, mut rx) = channel(MOST);
        let mut senders = Vec::new();
        for _ in 0..8 {
            let tx = tx.clone();
            senders.push(tokio::spawn(async move {
                let mut sent = 0usize;
                for n in 0..200usize {
                    while tx.try_send(vec![1; n % 50]).is_err() {
                        assert!(tx.held() <= MOST);
                        tokio::task::yield_now().await;
                    }
                    sent += n % 50;
                }
                sent
            }));
        }
        drop(tx);
        let mut got = 0;
        while let Some(f) = rx.recv().await {
            got += f.len();
        }
        let mut sent = 0;
        for s in senders {
            sent += s.await.unwrap();
        }
        assert_eq!(got, sent);
    }
}
