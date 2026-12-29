//! Audio capture leases, PCM mixing, and on-demand endpoint rendering.
pub mod mixer;
mod service;
mod win_wasapi;

pub(super) use service::AudioService;
