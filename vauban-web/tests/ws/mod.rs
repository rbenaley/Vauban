/// VAUBAN Web - WebSocket Tests.
///
/// All WebSocket-related tests organized by functionality:
/// - endpoints_test: WebSocket endpoint connection tests
/// - broadcast_test: Broadcast service tests
/// - connections_test: User connection registry tests
/// - live_observation_rig: real sockets, mock audit and proxies
/// - live_observation_e2e_test: live observation, end to end
/// - live_observation_battle_test: live observation under pressure
pub mod broadcast_test;
pub mod connections_test;
pub mod endpoints_test;
pub mod live_observation_battle_test;
pub mod live_observation_e2e_test;
pub mod live_observation_rig;
