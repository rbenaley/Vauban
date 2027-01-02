//! The writer of one pipe to another service.
//!
//! The supervisor keeps both ends of every pipe open: a pipe whose reader is
//! stopped never says so, it fills, and the next write waits for ever. That
//! wait belongs to a thread of its own, never to a request. What waits behind
//! it is bounded in bytes, and past the bound a message is refused at once.
//!
//! One thread writes, so a message is never cut by another one. A batch is
//! written in one piece: nothing lands between its messages.

use crate::ipc::{IpcChannel, IpcError};
use crate::messages::Message;
use std::collections::VecDeque;
use std::os::fd::BorrowedFd;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A single write that lasts longer than this means nobody reads the pipe.
pub const STALLED_AFTER: Duration = Duration::from_secs(5);

/// What a message costs beside its long fields.
const MESSAGE_COST: usize = 512;

/// Why a batch was not queued. Nothing of it will be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PipeRefused {
    /// As much waits as may, or the reader has stopped reading.
    #[error("the other service does not read its pipe")]
    Busy,
    #[error("the pipe to the other service is closed")]
    Closed,
}

/// Whether a batch may be refused because the pipe is behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rank {
    /// Refused past the bound, and as soon as the reader has stopped.
    Ordinary,
    /// A cut, a pause or the end of a tunnel: it still enters a full queue,
    /// up to twice the bound.
    Urgent,
}

struct Batch {
    messages: Vec<Message>,
    cost: usize,
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Batch>,
    /// Cost of what waits and of what is being written.
    held: usize,
    writing_since: Option<Instant>,
    /// The writer has ended, or its owner is gone.
    closed: bool,
}

struct Inner {
    queue: Mutex<Queue>,
    changed: Condvar,
    most: usize,
    stalled_after: Duration,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The next batch, once there is one; `None` when the owner is gone and
    /// nothing is left.
    fn next(&self) -> Option<Batch> {
        let mut queue = self.lock();
        loop {
            if let Some(batch) = queue.waiting.pop_front() {
                return Some(batch);
            }
            if queue.closed {
                return None;
            }
            queue = self.changed.wait(queue).unwrap_or_else(|p| p.into_inner());
        }
    }

    fn end(&self) {
        let mut queue = self.lock();
        queue.closed = true;
        queue.waiting.clear();
        queue.held = 0;
        queue.writing_since = None;
    }
}

/// What the writer asks its owner.
pub struct Hooks {
    /// `false`: nobody waits for this batch any more, it is not written.
    /// Asked with its first message.
    pub wanted: Box<dyn Fn(&Message) -> bool + Send>,
    /// A message over the size of the pipe's protocol was not written.
    pub oversize: Box<dyn Fn(&Message) + Send>,
}

pub struct PipeWriter {
    inner: Arc<Inner>,
    channel: Arc<IpcChannel>,
}

impl PipeWriter {
    /// Start the thread `name`, which writes on `channel`. At most `most`
    /// bytes wait; an empty queue takes one batch whatever its size. When
    /// the thread does not start, the writer refuses every batch.
    pub fn start(
        name: &str,
        channel: Arc<IpcChannel>,
        most: usize,
        hooks: Hooks,
    ) -> (Self, std::io::Result<()>) {
        Self::start_with(name, channel, most, STALLED_AFTER, hooks)
    }

    fn start_with(
        name: &str,
        channel: Arc<IpcChannel>,
        most: usize,
        stalled_after: Duration,
        hooks: Hooks,
    ) -> (Self, std::io::Result<()>) {
        let inner = Arc::new(Inner {
            queue: Mutex::new(Queue::default()),
            changed: Condvar::new(),
            most,
            stalled_after,
        });
        let (of_thread, to) = (Arc::clone(&inner), Arc::clone(&channel));
        let started = std::thread::Builder::new()
            .name(name.to_string())
            .spawn(move || write_all(&of_thread, &to, &hooks))
            .map(drop);
        if started.is_err() {
            inner.end();
        }
        (Self { inner, channel }, started)
    }

    /// Queue `messages`, to be written in one piece. Never waits.
    pub fn push(&self, rank: Rank, messages: Vec<Message>) -> Result<(), PipeRefused> {
        if reader_is_gone(&self.channel) {
            return Err(PipeRefused::Closed);
        }
        let cost = messages.iter().map(cost).sum::<usize>();
        let mut queue = self.inner.lock();
        if queue.closed {
            return Err(PipeRefused::Closed);
        }
        let most = match rank {
            Rank::Ordinary if self.stalled(&queue) => return Err(PipeRefused::Busy),
            Rank::Ordinary => self.inner.most,
            Rank::Urgent => self.inner.most.saturating_mul(2),
        };
        let held = queue.held.saturating_add(cost);
        if queue.held > 0 && held > most {
            return Err(PipeRefused::Busy);
        }
        queue.held = held;
        queue.waiting.push_back(Batch { messages, cost });
        drop(queue);
        self.inner.changed.notify_one();
        Ok(())
    }

    fn stalled(&self, queue: &Queue) -> bool {
        queue
            .writing_since
            .is_some_and(|since| since.elapsed() >= self.inner.stalled_after)
    }

    /// Wait until everything queued is written, `most` at the longest: for a
    /// service that is about to end. `false`: something was still waiting.
    pub fn flush(&self, most: Duration) -> bool {
        let end = Instant::now() + most;
        while self.held() > 0 {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    /// Bytes waiting or being written.
    pub fn held(&self) -> usize {
        self.inner.lock().held
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        self.inner.lock().closed = true;
        self.inner.changed.notify_one();
    }
}

fn write_all(inner: &Inner, channel: &IpcChannel, hooks: &Hooks) {
    while let Some(batch) = inner.next() {
        let wanted = batch.messages.first().is_some_and(|m| (hooks.wanted)(m));
        for msg in batch.messages.iter().filter(|_| wanted) {
            inner.lock().writing_since = Some(Instant::now());
            if let Err(e) = write_or_drop(channel, msg, |dropped| (hooks.oversize)(dropped)) {
                tracing::warn!(error = %e, "pipe write failed; writer stopped");
                inner.end();
                return;
            }
        }
        let mut queue = inner.lock();
        queue.writing_since = None;
        queue.held = queue.held.saturating_sub(batch.cost);
    }
}

/// Send `msg`. A message over `MAX_MESSAGE_SIZE` is reported and the
/// writer keeps going. Any other error means the pipe is gone.
pub fn write_or_drop(
    channel: &IpcChannel,
    msg: &Message,
    on_oversize: impl FnOnce(&Message),
) -> Result<(), IpcError> {
    match channel.send(msg) {
        Ok(()) => Ok(()),
        Err(IpcError::MessageTooLarge { size }) => {
            tracing::warn!(size, "message too large; dropped");
            on_oversize(msg);
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// The other end of the pipe is closed (asked without waiting).
fn reader_is_gone(channel: &IpcChannel) -> bool {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
    // SAFETY: `channel` owns the descriptor and outlives this call.
    let fd = unsafe { BorrowedFd::borrow_raw(channel.write_fd()) };
    let mut fds = [PollFd::new(fd, PollFlags::POLLOUT)];
    poll(&mut fds, PollTimeout::ZERO).is_ok()
        && fds[0]
            .revents()
            .is_some_and(|r| r.intersects(PollFlags::POLLERR | PollFlags::POLLHUP))
}

fn tools_len(tools: &Option<Vec<String>>) -> usize {
    tools.iter().flatten().map(String::len).sum()
}

/// Memory a waiting message holds, from its fields that may be long.
fn cost(msg: &Message) -> usize {
    let long = match msg {
        Message::McpRelayBody { data, .. } | Message::McpTunnelData { data, .. } => data.len(),
        Message::McpRelayRequest {
            authorization,
            content_type,
            accept,
            ..
        } => authorization.as_str().len() + content_type.len() + accept.len(),
        Message::McpSessionCards { chunk, .. } => chunk.len(),
        Message::McpSessionOpen {
            tool_constraints_json,
            allowed_tools,
            justification,
            ..
        } => tool_constraints_json.len() + tools_len(allowed_tools) + justification.len(),
        Message::McpSessionUpdate {
            tool_constraints_json,
            allowed_tools,
            ..
        } => tool_constraints_json.len() + tools_len(allowed_tools),
        // Any other: what it weighs on the pipe.
        _ => crate::ipc::encoded_len(msg).min(crate::ipc::MAX_MESSAGE_SIZE),
    };
    long + MESSAGE_COST
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const LIMIT: Duration = Duration::from_secs(20);

    fn data(tunnel_id: u64, len: usize) -> Message {
        Message::McpTunnelData {
            tunnel_id,
            data: vec![7; len],
        }
    }

    fn close(tunnel_id: u64) -> Message {
        Message::McpTunnelClose {
            tunnel_id,
            reason: "x".into(),
        }
    }

    fn hooks() -> Hooks {
        Hooks {
            wanted: Box::new(|_| true),
            oversize: Box::new(|_| {}),
        }
    }

    fn writer(most: usize, stalled_after: Duration, hooks: Hooks) -> (PipeWriter, IpcChannel) {
        let (web, peer) = IpcChannel::pair().unwrap();
        let (writer, started) =
            PipeWriter::start_with("test-writer", Arc::new(web), most, stalled_after, hooks);
        started.unwrap();
        (writer, peer)
    }

    fn until(what: &str, mut yes: impl FnMut() -> bool) {
        let end = Instant::now() + LIMIT;
        while !yes() {
            assert!(Instant::now() < end, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn next(peer: &IpcChannel) -> Message {
        let mut got = None;
        until("a message comes", || {
            got = peer.try_recv().ok();
            got.is_some()
        });
        got.unwrap()
    }

    /// Fill the pipe of a reader that is stopped: the thread waits in its
    /// write, and what is pushed next waits behind it.
    fn block(writer: &PipeWriter) {
        writer
            .push(Rank::Ordinary, vec![data(0, 200 * 1024)])
            .unwrap();
        until("the write is waiting", || {
            writer.inner.lock().writing_since.is_some()
        });
    }

    /// Attack: a proxy that never reads. A push never waits, and what is
    /// kept for it stops at the bound.
    #[test]
    fn attack_a_reader_that_is_stopped_bounds_what_waits() {
        const MOST: usize = 1 << 20;
        let (writer, _peer) = writer(MOST, LIMIT, hooks());
        let mut refused = 0;
        for _ in 0..500 {
            let begun = Instant::now();
            match writer.push(Rank::Ordinary, vec![data(1, 64 * 1024)]) {
                Ok(()) => {}
                Err(e) => {
                    assert_eq!(e, PipeRefused::Busy);
                    refused += 1;
                }
            }
            assert!(begun.elapsed() < Duration::from_secs(5), "a push waits");
            assert!(writer.held() <= MOST, "{}", writer.held());
        }
        assert!(refused > 400, "{refused}");
    }

    /// Limit: exactly the bound enters, one byte more does not; a cut still
    /// does, up to twice the bound; an empty queue takes one batch of any
    /// size.
    #[test]
    fn limit_a_cut_enters_a_full_queue_up_to_twice_the_bound() {
        const MOST: usize = 400 * 1024;
        let (writer, _peer) = writer(MOST, LIMIT, hooks());
        block(&writer);
        let room = MOST - writer.held() - MESSAGE_COST;
        let push = |rank, len| writer.push(rank, vec![data(1, len)]);
        assert_eq!(push(Rank::Ordinary, room + 1), Err(PipeRefused::Busy));
        push(Rank::Ordinary, room).unwrap();
        assert_eq!(writer.held(), MOST);
        let small = writer.push(Rank::Ordinary, vec![close(1)]);
        assert_eq!(small, Err(PipeRefused::Busy));
        writer.push(Rank::Urgent, vec![close(1)]).unwrap();
        let room = 2 * MOST - writer.held() - MESSAGE_COST;
        assert_eq!(push(Rank::Urgent, room + 1), Err(PipeRefused::Busy));
        push(Rank::Urgent, room).unwrap();

        let (empty, peer) = super::tests::writer(1, LIMIT, hooks());
        empty.push(Rank::Ordinary, vec![data(9, 4096)]).unwrap();
        assert!(matches!(
            next(&peer),
            Message::McpTunnelData { tunnel_id: 9, .. }
        ));
        until("all is given back", || empty.held() == 0);
    }

    /// A reader that has stopped is known before the queue is full: ordinary
    /// messages are refused, a cut still waits for it, and once it reads
    /// again everything goes on.
    #[test]
    fn a_reader_that_stopped_is_refused_at_once_until_it_reads_again() {
        // A bound this test never reaches: only the stall can refuse.
        let (writer, peer) = writer(1 << 30, Duration::from_millis(50), hooks());
        block(&writer);
        until("the stall is seen", || {
            writer.push(Rank::Ordinary, vec![data(1, 1)]) == Err(PipeRefused::Busy)
        });
        writer.push(Rank::Urgent, vec![close(2)]).unwrap();
        while !matches!(next(&peer), Message::McpTunnelClose { tunnel_id: 2, .. }) {}
        until("the writer is free", || writer.held() == 0);
        writer.push(Rank::Ordinary, vec![close(3)]).unwrap();
        assert!(matches!(
            next(&peer),
            Message::McpTunnelClose { tunnel_id: 3, .. }
        ));
    }

    /// The writer has ended while its pipe still looks open: nothing is taken
    /// that nobody would write.
    #[test]
    fn attack_nothing_is_queued_behind_a_writer_that_ended() {
        let (writer, _peer) = writer(1 << 20, LIMIT, hooks());
        writer.inner.end();
        for rank in [Rank::Ordinary, Rank::Urgent] {
            assert_eq!(writer.push(rank, vec![close(1)]), Err(PipeRefused::Closed));
        }
        assert_eq!(writer.held(), 0);
    }

    /// A batch nobody waits for any more is dropped at its turn, and its
    /// bytes are given back.
    #[test]
    fn a_batch_nobody_wants_is_not_written() {
        let hooks = Hooks {
            wanted: Box::new(|m| !matches!(m, Message::McpTunnelData { tunnel_id: 5, .. })),
            oversize: Box::new(|_| {}),
        };
        let (writer, peer) = writer(1 << 20, LIMIT, hooks);
        writer
            .push(Rank::Ordinary, vec![data(5, 1000), close(5)])
            .unwrap();
        writer.push(Rank::Ordinary, vec![close(6)]).unwrap();
        assert!(matches!(
            next(&peer),
            Message::McpTunnelClose { tunnel_id: 6, .. }
        ));
        until("all is given back", || writer.held() == 0);
    }

    /// A closed pipe is an error at the push, and a pipe that closes while
    /// a write waits ends the writer. A thread that died with the queue in
    /// hand stops nobody.
    #[test]
    fn a_closed_pipe_refuses_and_gives_everything_back() {
        let (gone, peer) = writer(1 << 20, LIMIT, hooks());
        drop(peer);
        for rank in [Rank::Ordinary, Rank::Urgent] {
            assert_eq!(gone.push(rank, vec![close(1)]), Err(PipeRefused::Closed));
        }

        let (writer, peer) = writer(1 << 20, LIMIT, hooks());
        block(&writer);
        std::thread::scope(|s| {
            let died = s.spawn(|| {
                let _queue = writer.inner.lock();
                panic!("while it held the queue");
            });
            assert!(died.join().is_err());
        });
        writer.push(Rank::Ordinary, vec![data(1, 1000)]).unwrap();
        drop(peer);
        until("the writer ended", || writer.inner.lock().closed);
        assert_eq!(writer.held(), 0);
        let late = writer.push(Rank::Urgent, vec![close(1)]);
        assert_eq!(late, Err(PipeRefused::Closed));
    }

    /// A message over the protocol's size is told to its owner; the rest of
    /// its batch and the next ones are written.
    #[test]
    fn an_oversize_message_is_told_and_the_writer_goes_on() {
        let told = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&told);
        let hooks = Hooks {
            wanted: Box::new(|_| true),
            oversize: Box::new(move |_| {
                count.fetch_add(1, Ordering::SeqCst);
            }),
        };
        let (writer, peer) = writer(8 << 20, LIMIT, hooks);
        let big = data(1, crate::ipc::MAX_MESSAGE_SIZE + 1);
        writer.push(Rank::Ordinary, vec![big, close(4)]).unwrap();
        assert!(matches!(
            next(&peer),
            Message::McpTunnelClose { tunnel_id: 4, .. }
        ));
        assert_eq!(told.load(Ordering::SeqCst), 1);
    }

    /// The owner gone: what was accepted is still written, then the thread
    /// ends and the pipe closes.
    #[test]
    fn what_was_accepted_is_written_after_the_owner_left() {
        let (writer, peer) = writer(1 << 20, LIMIT, hooks());
        for id in 0..50 {
            writer.push(Rank::Ordinary, vec![close(id)]).unwrap();
        }
        drop(writer);
        for id in 0..50 {
            assert!(
                matches!(next(&peer), Message::McpTunnelClose { tunnel_id, .. } if tunnel_id == id)
            );
        }
        until("the pipe closes", || {
            matches!(peer.try_recv(), Err(IpcError::ConnectionClosed))
        });
    }

    /// Battle: many senders of batches larger than the pipe. Every message
    /// is read whole, a batch in one piece, and nothing stays counted.
    #[test]
    fn battle_batches_of_many_senders_are_written_in_one_piece() {
        const SENDERS: u64 = 16;
        const ROUNDS: usize = 10;
        let (writer, peer) = writer(256 << 20, LIMIT, hooks());
        std::thread::scope(|s| {
            for id in 0..SENDERS {
                let writer = &writer;
                s.spawn(move || {
                    for _ in 0..ROUNDS {
                        let batch = vec![data(id, 90_000), data(id, 1), close(id)];
                        writer.push(Rank::Ordinary, batch).unwrap();
                    }
                });
            }
            for _ in 0..SENDERS as usize * ROUNDS {
                let Message::McpTunnelData { tunnel_id, data } = next(&peer) else {
                    panic!("a batch starts with its data");
                };
                assert_eq!(data.len(), 90_000);
                assert!(
                    matches!(next(&peer), Message::McpTunnelData { tunnel_id: t, .. } if t == tunnel_id)
                );
                assert!(
                    matches!(next(&peer), Message::McpTunnelClose { tunnel_id: t, .. } if t == tunnel_id)
                );
            }
        });
        until("all is given back", || writer.held() == 0);
    }

    proptest::proptest! {
        /// The queue counts at least the bytes of every long field.
        #[test]
        fn prop_a_message_costs_at_least_what_it_holds(
            a in 0usize..5000, b in 0usize..5000, tools in 0usize..20,
        ) {
            let text = "x".repeat(a);
            let messages = [
                data(1, a),
                Message::McpRelayBody { relay_id: 1, seq: 0, last: true, data: vec![0; a] },
                Message::McpSessionCards {
                    session_id: "s".into(), part: 0, parts: 1, chunk: text.clone(),
                },
                Message::McpSessionUpdate {
                    request_id: 1,
                    session_id: "s".into(),
                    allowed_tools: Some(vec!["y".repeat(b); tools]),
                    tool_constraints_json: text,
                    envelope_max_calls: 1,
                    envelope_window_seconds: 1,
                    envelope_on_exceed: "throttle".into(),
                    expires_at: None,
                },
            ];
            for msg in &messages {
                proptest::prop_assert!(cost(msg) >= a + MESSAGE_COST);
            }
            proptest::prop_assert!(cost(&messages[3]) >= a + b * tools);
        }
    }
}
