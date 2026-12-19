//! The MySQL and MariaDB adapter. Only the masking of statements is
//! written: the adapter itself is not, and no channel of these
//! engines is served.

pub mod mask;
