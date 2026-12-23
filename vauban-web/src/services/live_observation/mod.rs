//! Live observation of SSH and RDP sessions.
//!
//! An operator holding `sessions:observe` can watch a session while it
//! runs. The view is passive (no keystroke, no pointer, no resize ever
//! leaves it), announced (the owner's own page shows how many operators
//! are watching, before the first picture is sent) and traced (the WORM
//! journal acknowledges the start before the first picture is sent).
//!
//! Nothing here opens a second connection to the target or a second
//! subscription to the proxy. The owner's WebSocket loop stays the only
//! consumer of the proxy stream; it hands a copy of every output to the
//! [`hub`], which never blocks it.
//!
//! - [`hub`]: tickets, quotas, owner notice, fan-out, clean-up.
//! - [`ssh_screen`]: server-side screen state of an SSH session.
//! - [`cause`]: the stable codes that say why an observation ended.
//! - [`reason`]: validation of the motive the operator must give.
//! - [`pacer`]: the cooldown between two display synchronisations.

pub mod cause;
pub mod hub;
pub mod journal;
pub mod pacer;
pub mod reason;
pub mod revalidate;
pub mod ssh_screen;
pub mod target;
pub mod xterm_width;

pub use cause::EndCause;
pub use hub::{
    Admission, IssuedTicket, LiveObservationHub, ObserverEvent, ObserverHandle, OwnerEvent,
    OwnerHandle, OwnerNotice, Protocol, TicketRequest, next_owner_event,
};
