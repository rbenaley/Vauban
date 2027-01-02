//! Supervisor-owned IPC pipe mesh.
//!
//! The supervisor must keep both ends of every live topology pipe for its
//! entire lifetime, including after a linked restart. Dropping the
//! `IpcChannel` pair after copying raw fd numbers (the 0.1.0
//! `respawn_linked_group` path) closes the supervisor copies; the kernel
//! then recycles those numbers, and the next spawn hands children stale
//! or colliding descriptors.
//!
//! [`PipeStore`] is the single owner. [`derive_service_pipes`] is the only
//! construction door for the per-service fd tables passed to `spawn_child`.

use crate::ipc::{IpcChannel, IpcError, Result};
use crate::messages::Service;
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::os::unix::io::RawFd;

/// Exit code a leaf uses to request a recoverable respawn (Privsep §6.2).
///
/// Honored even before the first heartbeat Pong, unlike any other
/// non-zero exit. Used by proxies (web IPC EOF) and vauban-web (pump
/// death / sandboxed DB loss).
pub const EXIT_CODE_RESPAWN: i32 = 100;

/// The services a pipe may lead to, in the order their exit codes follow.
const PEERS: [Service; 12] = [
    Service::Supervisor,
    Service::Web,
    Service::Auth,
    Service::Access,
    Service::Vault,
    Service::Audit,
    Service::ProxySsh,
    Service::ProxyRdp,
    Service::ProxyIacs,
    Service::ProxyMcp,
    Service::ProxyDb,
    Service::Mailer,
];

/// First of the exit codes that say with which service the pipe was lost.
const EXIT_CODE_PIPE_LOST: i32 = 110;

/// The code a service ends with when it cannot read its pipe with `peer` any
/// more: both must get a new one, so both are restarted.
#[must_use]
pub fn exit_code_for_lost_pipe(peer: Service) -> i32 {
    let place = PEERS.iter().position(|p| *p == peer).unwrap_or(0);
    EXIT_CODE_PIPE_LOST + i32::try_from(place).unwrap_or(0)
}

/// The peer an exit code names, when it is one of a lost pipe.
#[must_use]
pub fn peer_of_lost_pipe(code: i32) -> Option<Service> {
    let place = usize::try_from(code.checked_sub(EXIT_CODE_PIPE_LOST)?).ok()?;
    PEERS.get(place).copied()
}

/// The variable that describes to a child the pipe it reads on `read_fd`.
#[must_use]
pub fn pipe_env_name(read_fd: RawFd) -> String {
    format!("VAUBAN_IPC_PIPE_{read_fd}")
}

/// What [`pipe_env_name`] holds: the mark of the pipe and who is at its other
/// end.
#[must_use]
pub fn pipe_env_value(mark: u64, peer: Service) -> String {
    format!("{mark:x}:{}", exit_code_for_lost_pipe(peer))
}

/// Read [`pipe_env_value`].
#[must_use]
pub fn parse_pipe_env(value: &str) -> Option<(u64, Service)> {
    let (mark, code) = value.split_once(':')?;
    let mark = u64::from_str_radix(mark, 16).ok()?;
    Some((mark, peer_of_lost_pipe(code.parse().ok()?)?))
}

/// A mark for a new pipe: it only has to differ from what a user can write.
fn new_mark() -> u64 {
    use std::hash::BuildHasher;
    let drawn = std::collections::hash_map::RandomState::new();
    drawn.hash_one(std::process::id()) | 1
}

/// Role of one directed topology edge.
///
/// `Control` keeps the historical `VAUBAN_<PEER>_IPC_*` names. `Data`
/// is a second edge between the same pair (hop-2 bytes) and uses
/// `VAUBAN_<PEER>_DATA_IPC_*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipeKind {
    Control,
    Data,
}

impl PipeKind {
    /// Infix placed between the peer suffix and `_IPC`.
    pub const fn env_infix(self) -> &'static str {
        match self {
            PipeKind::Control => "",
            PipeKind::Data => "_DATA",
        }
    }
}

/// One directed edge: `(from, to, kind)`.
pub type TopologyEdge = (Service, Service, PipeKind);

/// Extra IPC pipes to pass to a child service (raw fd numbers only).
///
/// The numbers are valid only while the matching [`PipeStore`] still
/// owns the underlying [`IpcChannel`]s. Recipients must not close them;
/// they inherit copies at `fork`/`execv`.
///
/// Control edges stay in `outgoing` / `incoming` so existing env-var
/// loops keep the historical names. Data edges are separate so a second
/// pipe between the same peers cannot collide.
#[derive(Default, Clone, Debug)]
pub struct ServicePipes {
    /// Control pipes where this service is the "from" side (sender).
    pub outgoing: Vec<(Service, i32, i32)>,
    /// Control pipes where this service is the "to" side (receiver).
    pub incoming: Vec<(Service, i32, i32)>,
    /// Data pipes where this service is the "from" side.
    pub outgoing_data: Vec<(Service, i32, i32)>,
    /// Data pipes where this service is the "to" side.
    pub incoming_data: Vec<(Service, i32, i32)>,
    /// Of each of them: its read end, its mark, who is at the other end.
    pub marks: Vec<(i32, u64, Service)>,
}

/// Owns every live topology pipe pair for the supervisor process.
pub struct PipeStore {
    pipes: HashMap<(Service, Service, PipeKind), (IpcChannel, IpcChannel)>,
    marks: HashMap<(Service, Service, PipeKind), u64>,
}

impl PipeStore {
    /// Create one pipe pair per directed topology edge and retain both ends.
    pub fn new(topology: &[TopologyEdge]) -> Result<Self> {
        let mut pipes = HashMap::with_capacity(topology.len());
        let mut marks = HashMap::with_capacity(topology.len());
        for &(from, to, kind) in topology {
            if pipes.contains_key(&(from, to, kind)) {
                return Err(IpcError::Io(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("duplicate topology edge {from:?} -> {to:?} ({kind:?})"),
                )));
            }
            pipes.insert((from, to, kind), IpcChannel::pair()?);
            marks.insert((from, to, kind), new_mark());
        }
        Ok(Self { pipes, marks })
    }

    /// Replace the pair for an existing edge. The previous pair is dropped
    /// (its fds close) after the processes that inherited them are gone.
    pub fn replace(&mut self, from: Service, to: Service, kind: PipeKind) -> Result<()> {
        if !self.pipes.contains_key(&(from, to, kind)) {
            return Err(IpcError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no pipe {from:?} -> {to:?} ({kind:?})"),
            )));
        }
        self.pipes.insert((from, to, kind), IpcChannel::pair()?);
        self.marks.insert((from, to, kind), new_mark());
        Ok(())
    }

    /// Unique construction door for the per-service fd tables.
    pub fn derive_service_pipes(&self) -> HashMap<Service, ServicePipes> {
        let mut service_pipes: HashMap<Service, ServicePipes> = HashMap::new();
        for ((from, to, kind), (from_channel, to_channel)) in &self.pipes {
            let from_end = (*to, from_channel.read_fd(), from_channel.write_fd());
            let to_end = (*from, to_channel.read_fd(), to_channel.write_fd());
            let mark = self.marks.get(&(*from, *to, *kind)).copied().unwrap_or(0);
            let from_pipes = service_pipes.entry(*from).or_default();
            from_pipes.marks.push((from_end.1, mark, *to));
            match kind {
                PipeKind::Control => from_pipes.outgoing.push(from_end),
                PipeKind::Data => from_pipes.outgoing_data.push(from_end),
            }
            let to_pipes = service_pipes.entry(*to).or_default();
            to_pipes.marks.push((to_end.1, mark, *from));
            match kind {
                PipeKind::Control => to_pipes.incoming.push(to_end),
                PipeKind::Data => to_pipes.incoming_data.push(to_end),
            }
        }
        service_pipes
    }

    /// Number of directed edges currently stored.
    pub fn len(&self) -> usize {
        self.pipes.len()
    }

    /// Whether the store holds no edges.
    pub fn is_empty(&self) -> bool {
        self.pipes.is_empty()
    }

    /// Directed edges currently stored.
    pub fn edges(&self) -> impl Iterator<Item = TopologyEdge> + '_ {
        self.pipes.keys().copied()
    }

    /// Borrow the live pair for `from -> to` of `kind`, if present.
    pub fn get(
        &self,
        from: Service,
        to: Service,
        kind: PipeKind,
    ) -> Option<&(IpcChannel, IpcChannel)> {
        self.pipes.get(&(from, to, kind))
    }

    /// Every raw fd currently owned by the store (four per edge).
    pub fn all_raw_fds(&self) -> Vec<RawFd> {
        let mut fds = Vec::with_capacity(self.pipes.len() * 4);
        for (from_channel, to_channel) in self.pipes.values() {
            fds.push(from_channel.read_fd());
            fds.push(from_channel.write_fd());
            fds.push(to_channel.read_fd());
            fds.push(to_channel.write_fd());
        }
        fds
    }
}

/// Transitive closure of overlapping linked-restart groups.
///
/// Returns the empty set when `key` is not a member of any group
/// (caller should respawn that leaf alone). Otherwise the set always
/// contains `key` and every service reachable by walking overlapping
/// groups (web + proxy_ssh and web + proxy_rdp => all three).
pub fn linked_closure<'a>(groups: &[&'a [&'a str]], key: &str) -> BTreeSet<&'a str> {
    let mut result = BTreeSet::new();
    for group in groups {
        if group.contains(&key) {
            for member in *group {
                result.insert(*member);
            }
        }
    }
    if result.is_empty() {
        return result;
    }
    let mut changed = true;
    while changed {
        changed = false;
        for group in groups {
            if group.iter().any(|member| result.contains(member)) {
                for member in *group {
                    if result.insert(*member) {
                        changed = true;
                    }
                }
            }
        }
    }
    result
}

/// Collect every raw fd referenced by a derived table (for uniqueness checks).
pub fn derived_raw_fds(service_pipes: &HashMap<Service, ServicePipes>) -> Vec<RawFd> {
    let mut fds = Vec::new();
    for pipes in service_pipes.values() {
        for &(_, r, w) in pipes
            .outgoing
            .iter()
            .chain(pipes.incoming.iter())
            .chain(pipes.outgoing_data.iter())
            .chain(pipes.incoming_data.iter())
        {
            fds.push(r);
            fds.push(w);
        }
    }
    fds
}

/// True when `fd` is open in this process (`fcntl(F_GETFD)` succeeds).
pub fn fd_is_open(fd: RawFd) -> bool {
    use nix::fcntl::{FcntlArg, fcntl};
    use std::os::unix::io::BorrowedFd;
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    fcntl(borrowed, FcntlArg::F_GETFD).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{ControlMessage, Message};
    use nix::unistd::{dup, read};
    use std::collections::HashSet;
    use std::os::unix::io::BorrowedFd;

    fn ctl(from: Service, to: Service) -> TopologyEdge {
        (from, to, PipeKind::Control)
    }

    fn web_rdp() -> TopologyEdge {
        ctl(Service::Web, Service::ProxyRdp)
    }

    fn web_ssh() -> TopologyEdge {
        ctl(Service::Web, Service::ProxySsh)
    }

    fn mini_topology() -> Vec<TopologyEdge> {
        vec![web_rdp(), web_ssh()]
    }

    /// Both ends of a pipe are told one mark and each other's name, and a
    /// new pipe has a new mark: what its former reader left is no message.
    #[test]
    fn a_pipe_is_described_to_both_of_its_ends() {
        let mut store = PipeStore::new(&mini_topology()).expect("new");
        let marks = |store: &PipeStore| {
            let tables = store.derive_service_pipes();
            let of = |service: Service, peer: Service| {
                let (_, mark, _) = tables[&service]
                    .marks
                    .iter()
                    .find(|(_, _, other)| *other == peer)
                    .copied()
                    .expect("one pipe");
                mark
            };
            let (web, rdp) = (Service::Web, Service::ProxyRdp);
            assert_eq!(of(web, rdp), of(rdp, web));
            assert_ne!(of(web, rdp), of(web, Service::ProxySsh));
            for table in tables.values() {
                for (read_fd, mark, peer) in &table.marks {
                    assert!(pipe_env_name(*read_fd).ends_with(&format!("_{read_fd}")));
                    let told = parse_pipe_env(&pipe_env_value(*mark, *peer));
                    assert_eq!(told, Some((*mark, *peer)));
                }
            }
            of(web, rdp)
        };
        let first = marks(&store);
        assert_ne!(first, 0);
        let (from, to, kind) = web_rdp();
        store.replace(from, to, kind).expect("replace");
        assert_ne!(marks(&store), first);
    }

    #[test]
    fn an_exit_code_names_the_peer_of_a_lost_pipe() {
        let mut codes = HashSet::new();
        for peer in PEERS {
            let code = exit_code_for_lost_pipe(peer);
            assert!(codes.insert(code) && (110..=121).contains(&code));
            assert_eq!(peer_of_lost_pipe(code), Some(peer));
        }
        for other in [i32::MIN, 0, 1, EXIT_CODE_RESPAWN, 109, 122, 137] {
            assert_eq!(peer_of_lost_pipe(other), None, "{other}");
        }
        for bad in ["", "12", "x:111", "1:", "1:5", "1:111:2"] {
            assert_eq!(parse_pipe_env(bad), None, "{bad}");
        }
    }

    #[test]
    fn new_creates_one_pair_per_edge() {
        let store = PipeStore::new(&mini_topology()).expect("new");
        assert!(!store.is_empty());
        assert_eq!(store.len(), 2);
        assert!(
            store
                .get(Service::Web, Service::ProxyRdp, PipeKind::Control)
                .is_some()
        );
        assert!(
            store
                .get(Service::Web, Service::ProxySsh, PipeKind::Control)
                .is_some()
        );
        assert!(
            store
                .get(Service::Web, Service::Auth, PipeKind::Control)
                .is_none()
        );
    }

    #[test]
    fn control_and_data_between_the_same_peers_are_distinct() {
        let edges = [
            (Service::Web, Service::ProxyMcp, PipeKind::Control),
            (Service::Web, Service::ProxyMcp, PipeKind::Data),
        ];
        let store = PipeStore::new(&edges).expect("two kinds");
        assert_eq!(store.len(), 2);
        let derived = store.derive_service_pipes();
        let web = derived.get(&Service::Web).expect("web");
        assert_eq!(web.outgoing.len(), 1);
        assert_eq!(web.outgoing_data.len(), 1);
        assert_eq!(web.outgoing[0].0, Service::ProxyMcp);
        assert_eq!(web.outgoing_data[0].0, Service::ProxyMcp);
        assert_ne!(web.outgoing[0].1, web.outgoing_data[0].1);
        let dup = PipeStore::new(&[edges[1], edges[1]]);
        assert!(dup.is_err(), "same kind twice is still a duplicate");
    }

    #[test]
    fn new_rejects_duplicate_edge() {
        let err = match PipeStore::new(&[web_rdp(), web_rdp()]) {
            Ok(_) => panic!("duplicate edge must fail"),
            Err(e) => e,
        };
        assert!(format!("{err}").contains("duplicate"));
    }

    fn derive_is_symmetric(service_pipes: &HashMap<Service, ServicePipes>) -> bool {
        for (from, pipes) in service_pipes {
            for &(to, _r, _w) in &pipes.outgoing {
                let Some(peer) = service_pipes.get(&to) else {
                    return false;
                };
                if !peer.incoming.iter().any(|(src, _, _)| src == from) {
                    return false;
                }
            }
            for &(src, _r, _w) in &pipes.incoming {
                let Some(peer) = service_pipes.get(&src) else {
                    return false;
                };
                if !peer.outgoing.iter().any(|(dst, _, _)| dst == from) {
                    return false;
                }
            }
        }
        true
    }

    #[test]
    fn replace_changes_fds_and_old_read_sees_eof() {
        let mut store = PipeStore::new(&[web_rdp()]).expect("new");
        let (from_ch, to_ch) = store
            .get(Service::Web, Service::ProxyRdp, PipeKind::Control)
            .expect("pair");
        let old_from_r = from_ch.read_fd();
        let old_from_w = from_ch.write_fd();
        let old_to_r = to_ch.read_fd();
        let old_to_w = to_ch.write_fd();

        let borrowed = unsafe { BorrowedFd::borrow_raw(old_to_r) };
        let duped = dup(borrowed).expect("dup old to-read");

        store
            .replace(Service::Web, Service::ProxyRdp, PipeKind::Control)
            .expect("replace");
        let (new_from, new_to) = store
            .get(Service::Web, Service::ProxyRdp, PipeKind::Control)
            .expect("new pair");
        assert_ne!(
            (
                new_from.read_fd(),
                new_from.write_fd(),
                new_to.read_fd(),
                new_to.write_fd()
            ),
            (old_from_r, old_from_w, old_to_r, old_to_w),
            "replace must install a different pair"
        );

        let mut buf = [0u8; 1];
        let n = read(duped, &mut buf).expect("read dup");
        assert_eq!(n, 0, "old write end dropped => dup'd read sees EOF");
    }

    #[test]
    fn replace_missing_edge_errors() {
        let mut store = PipeStore::new(&[web_rdp()]).expect("new");
        let err = match store.replace(Service::Web, Service::ProxySsh, PipeKind::Control) {
            Ok(()) => panic!("missing edge must fail"),
            Err(e) => e,
        };
        assert!(format!("{err}").contains("no pipe"));
    }

    #[test]
    fn derive_service_pipes_is_symmetric() {
        let store = PipeStore::new(&mini_topology()).expect("new");
        let derived = store.derive_service_pipes();
        assert!(derive_is_symmetric(&derived));
        let web = derived.get(&Service::Web).expect("web");
        assert_eq!(web.outgoing.len(), 2);
        assert!(web.incoming.is_empty());
        let rdp = derived.get(&Service::ProxyRdp).expect("rdp");
        assert_eq!(rdp.incoming.len(), 1);
        assert_eq!(rdp.incoming[0].0, Service::Web);
        assert!(rdp.outgoing.is_empty());
    }

    #[test]
    fn linked_closure_contains_key_and_unions_overlapping_groups() {
        let groups: &[&[&str]] = &[&["web", "proxy_ssh"], &["web", "proxy_rdp"]];
        let web = linked_closure(groups, "web");
        assert!(web.contains("web"));
        assert_eq!(web, BTreeSet::from(["web", "proxy_ssh", "proxy_rdp"]));
        assert_eq!(linked_closure(groups, "web"), web, "idempotent");
        assert_eq!(linked_closure(groups, "proxy_rdp"), web);
        assert_eq!(linked_closure(groups, "proxy_ssh"), web);
        assert!(linked_closure(groups, "vault").is_empty());
    }

    #[test]
    fn linked_closure_is_symmetric() {
        let groups: &[&[&str]] = &[&["web", "proxy_ssh"], &["web", "proxy_rdp"]];
        for a in ["web", "proxy_ssh", "proxy_rdp"] {
            for b in ["web", "proxy_ssh", "proxy_rdp"] {
                let ca = linked_closure(groups, a);
                let cb = linked_closure(groups, b);
                assert_eq!(ca.contains(b), cb.contains(a), "{a} vs {b}");
            }
        }
    }

    #[test]
    fn derived_fds_are_unique_and_open() {
        let store = PipeStore::new(&mini_topology()).expect("new");
        let fds = store.all_raw_fds();
        let unique: HashSet<RawFd> = fds.iter().copied().collect();
        assert_eq!(unique.len(), fds.len(), "no duplicate fds in the store");
        for fd in fds {
            assert!(fd_is_open(fd), "fd {fd} must be open");
        }
    }

    #[test]
    fn ping_round_trips_on_live_pair() {
        let store = PipeStore::new(&[web_rdp()]).expect("new");
        let (from_ch, to_ch) = store
            .get(Service::Web, Service::ProxyRdp, PipeKind::Control)
            .expect("pair");
        let msg = Message::Control(ControlMessage::Ping { seq: 7 });
        from_ch.send(&msg).expect("send");
        match to_ch.recv().expect("recv") {
            Message::Control(ControlMessage::Ping { seq }) => assert_eq!(seq, 7),
            other => panic!("unexpected {other:?}"),
        }
    }
}
