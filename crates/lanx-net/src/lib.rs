//! Split-plane PSK encrypted LAN transport, virtual-NIC filter, and UDP auto-discovery.

pub mod bulk;
pub mod control;
pub mod crypto;
pub mod discovery;
pub mod fastpath;
pub mod manager;
pub mod nic;

pub use manager::{NetManager, NetManagerOptions};
pub use nic::{discover_local_nics, evaluate_adapter, filter_adapters, NetworkAdapterInfo, SelectedNic};
