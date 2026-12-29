//! Fixed-size stereo quanta. The renderer may request any number of stereo pairs.
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use lanx_proto::wire::{
    AUDIO_FLAG_SILENCE_KEEPALIVE, AUDIO_FLAG_STREAM_RESET, AUDIO_FRAME_MS, AUDIO_FRAME_PCM_BYTES,
    AUDIO_FRAME_SAMPLES,
};
use lanx_proto::{AudioConfig, AudioFrame, NodeId, PeerPolicyConfig};

const RING: usize = 64;
const FADE: usize = 96;
const RAMP: usize = 480;
type Pcm = [f32; AUDIO_FRAME_SAMPLES * 2];

#[derive(Clone, Copy, Default)]
pub struct Meter {
    pub packets_rx: u64,
    pub packets_lost: u64,
    pub loss_percent: f32,
    pub buffer_ms: u16,
    pub peak_level: f32,
    pub active_gain_percent: u16,
    pub last_packet: Option<Instant>,
    pub silent: bool,
}

struct PeerJitterBuffer {
    slots: Vec<Option<(u32, Pcm)>>,
    stream: Option<u32>,
    retired: Option<u32>,
    next: u32,
    queued: usize,
    target: usize,
    playing: bool,
    fade_in: bool,
    last: [f32; 2],
    // Last 200 playout decisions, independent of lifetime counters.
    losses: [bool; 200],
    decisions: usize,
    lost_in_window: usize,
    meter: Meter,
}

impl PeerJitterBuffer {
    fn new(ms: u16) -> Self {
        Self {
            slots: vec![None; RING],
            stream: None,
            retired: None,
            next: 0,
            queued: 0,
            target: target_frames(ms),
            playing: false,
            fade_in: true,
            last: [0.0; 2],
            losses: [false; 200],
            decisions: 0,
            lost_in_window: 0,
            meter: Meter::default(),
        }
    }

    fn restart(&mut self, id: u32, seq: u32) {
        if self.stream != Some(id) {
            self.retired = self.stream;
            self.stream = Some(id);
        }
        self.next = seq;
        for slot in &mut self.slots {
            *slot = None;
        }
        self.queued = 0;
        self.playing = false;
        self.fade_in = true;
    }

    fn push(&mut self, frame: &AudioFrame) {
        let silent = frame.flags & AUDIO_FLAG_SILENCE_KEEPALIVE != 0;
        let expected = if silent { 0 } else { AUDIO_FRAME_PCM_BYTES };
        if self.retired == Some(frame.stream_id) || frame.pcm.len() != expected {
            return;
        }
        let delta = frame.seq.wrapping_sub(self.next) as i32;
        if self.stream != Some(frame.stream_id)
            || (delta.unsigned_abs() > 40 && !silent)
            || (delta >= 0 && frame.flags & AUDIO_FLAG_STREAM_RESET != 0)
        {
            self.restart(frame.stream_id, frame.seq);
        } else if delta < 0 {
            // The very first packet of a burst can arrive out of order.
            if silent || self.playing || self.queued == 0 || !self.fade_in || delta < -8 {
                return;
            }
            self.next = frame.seq;
        }
        if silent {
            self.restart(frame.stream_id, frame.seq.wrapping_add(1));
        } else {
            let slot = &mut self.slots[frame.seq as usize % RING];
            if slot.is_some() {
                return;
            }
            let mut pcm = [0.0; AUDIO_FRAME_SAMPLES * 2];
            for (dst, bytes) in pcm.iter_mut().zip(frame.pcm.chunks_exact(2)) {
                *dst = i16::from_le_bytes([bytes[0], bytes[1]]) as f32 / 32768.0;
            }
            *slot = Some((frame.seq, pcm));
            self.queued += 1;
        }
        self.meter.packets_rx += 1;
        self.meter.last_packet = Some(Instant::now());
        self.meter.silent = silent;
    }

    fn take(&mut self) -> Option<Pcm> {
        let seq = self.next;
        self.next = seq.wrapping_add(1);
        let slot = &mut self.slots[seq as usize % RING];
        let lost = !matches!(slot, Some((s, _)) if *s == seq);
        let i = self.decisions % self.losses.len();
        self.lost_in_window -= self.losses[i] as usize;
        self.losses[i] = lost;
        self.lost_in_window += lost as usize;
        self.decisions += 1;
        self.meter.loss_percent =
            100.0 * self.lost_in_window as f32 / self.decisions.min(self.losses.len()) as f32;
        if lost {
            self.meter.packets_lost += 1;
            None
        } else {
            self.queued -= 1;
            slot.take().map(|(_, pcm)| pcm)
        }
    }

    fn render(&mut self, out: &mut Pcm) {
        if !self.playing && self.queued >= self.target {
            self.playing = true;
        }
        // Trim at most one quantum per tick. Blend the discarded head
        // into its successor so the splice does not cause a step.
        let trim = if self.playing && self.queued > self.target + 8 {
            self.take()
        } else {
            None
        };
        let pcm = if self.playing && self.queued > 0 {
            self.take()
        } else {
            self.playing = false;
            None
        };
        if let Some(mut pcm) = pcm {
            if self.fade_in || trim.is_some() {
                for i in 0..FADE * 2 {
                    let t = (i / 2 + 1) as f32 / FADE as f32;
                    let old = if self.fade_in {
                        self.last[i % 2]
                    } else {
                        trim.as_ref().unwrap()[i]
                    };
                    pcm[i] = old + (pcm[i] - old) * t;
                }
            }
            self.last.copy_from_slice(&pcm[pcm.len() - 2..]);
            self.fade_in = false;
            *out = pcm;
        } else {
            out.fill(0.0);
            // Decay from the actual last stereo sample, including on underrun.
            for i in 0..FADE * 2 {
                out[i] = self.last[i % 2] * (1.0 - (i / 2 + 1) as f32 / FADE as f32);
            }
            self.last = [0.0; 2];
            self.fade_in = true;
        }
    }
}

fn target_frames(ms: u16) -> usize {
    (ms.clamp(10, 100) / AUDIO_FRAME_MS).max(2) as usize
}

fn gain(cfg: &AudioConfig, policy: &PeerPolicyConfig, focused: bool, local: bool) -> f32 {
    if !cfg.enabled
        || cfg.master_muted
        || !policy.enabled
        || !policy.audio_enabled
        || policy.audio_muted
    {
        return 0.0;
    }
    let duck = if cfg.follow_kvm_focus && !focused && (!local || cfg.duck_when_local_focused) {
        cfg.unfocused_duck_percent as f32 / 100.0
    } else {
        1.0
    };
    cfg.master_volume as f32 * policy.audio_volume as f32 * duck / 10_000.0
}

struct Channel {
    name: String,
    policy: PeerPolicyConfig,
    buffer: PeerJitterBuffer,
    current: Pcm,
    offset: usize,
    gain: f32,
    desired: f32,
    remaining: usize,
}

impl Channel {
    fn retarget(&mut self, id: NodeId, cfg: &AudioConfig, focus: &str) {
        let focused = focus == id.to_string() || focus.eq_ignore_ascii_case(&self.name);
        let desired = gain(cfg, &self.policy, focused, focus == "self");
        if desired != self.desired {
            self.desired = desired;
            self.remaining = RAMP;
        }
        self.buffer.meter.active_gain_percent = (desired * 100.0).round() as u16;
    }

    fn mix(&mut self, out: &mut [f32]) {
        let mut peak = 0.0_f32;
        for pair in out.chunks_exact_mut(2) {
            if self.offset == self.current.len() {
                self.buffer.render(&mut self.current);
                self.offset = 0;
            }
            if self.remaining > 0 {
                self.gain += (self.desired - self.gain) / self.remaining as f32;
                self.remaining -= 1;
            }
            for dst in pair {
                let x = self.current[self.offset] * self.gain;
                self.offset += 1;
                peak = peak.max(x.abs());
                *dst += x;
            }
        }
        let meter = &mut self.buffer.meter;
        meter.peak_level = peak
            .min(1.0)
            .max(meter.peak_level * 0.98_f32.powf(out.len() as f32 / 480.0));
    }
}

struct MixState {
    config: AudioConfig,
    focus: String,
    peers: HashMap<NodeId, Channel>,
}

pub struct AudioMixer(Mutex<MixState>);

impl Default for AudioMixer {
    fn default() -> Self {
        Self(Mutex::new(MixState {
            config: AudioConfig::default(),
            focus: "self".into(),
            peers: HashMap::new(),
        }))
    }
}

impl AudioMixer {
    /// Only subscribed channels can enqueue PCM. Preserve buffered data on
    /// volume/focus changes, discard it on disable or disconnect.
    pub fn configure(
        &self,
        config: &AudioConfig,
        peers: HashMap<NodeId, (String, PeerPolicyConfig)>,
    ) {
        let mut state = self.0.lock().expect("audio mixer");
        let MixState {
            focus,
            peers: channels,
            ..
        } = &mut *state;
        channels.retain(|id, _| peers.contains_key(id));
        for (id, (name, policy)) in peers {
            let channel = channels.entry(id).or_insert_with(|| Channel {
                name: String::new(),
                policy: PeerPolicyConfig::default(),
                buffer: PeerJitterBuffer::new(config.target_buffer_ms),
                current: [0.0; AUDIO_FRAME_SAMPLES * 2],
                offset: AUDIO_FRAME_SAMPLES * 2,
                gain: 0.0,
                desired: 0.0,
                remaining: 0,
            });
            channel.name = name;
            channel.policy = policy;
            channel.buffer.target = target_frames(config.target_buffer_ms);
            channel.retarget(id, config, focus);
        }
        state.config = config.clone();
    }

    pub fn set_kvm_focus_target(&self, target: &str) {
        let mut state = self.0.lock().expect("audio mixer");
        let MixState {
            config,
            focus,
            peers,
        } = &mut *state;
        target.clone_into(focus);
        for (&id, channel) in peers {
            channel.retarget(id, config, focus);
        }
    }

    /// Returns true on the first packet of a subscription or after a timeout.
    pub fn push_frame(&self, from: NodeId, frame: &AudioFrame) -> bool {
        let mut state = self.0.lock().expect("audio mixer");
        let Some(channel) = state.peers.get_mut(&from) else {
            return false;
        };
        let previous = channel.buffer.meter.last_packet;
        channel.buffer.push(frame);
        previous != channel.buffer.meter.last_packet
            && previous.is_none_or(|t| t.elapsed().as_secs() >= 5)
    }

    pub fn meter(&self, id: NodeId) -> Meter {
        let state = self.0.lock().expect("audio mixer");
        state
            .peers
            .get(&id)
            .map(|ch| Meter {
                buffer_ms: ch.buffer.queued as u16 * AUDIO_FRAME_MS,
                ..ch.buffer.meter
            })
            .unwrap_or_default()
    }

    pub fn mix_into(&self, out: &mut [f32]) {
        out.fill(0.0);
        for block in out.chunks_mut(AUDIO_FRAME_SAMPLES * 2) {
            {
                let mut state = self.0.lock().expect("audio mixer");
                for channel in state.peers.values_mut() {
                    channel.mix(block);
                }
            }
            for x in block {
                if x.abs() > 0.95 {
                    *x = x.signum() * (0.95 + 0.05 * ((x.abs() - 0.95) / 0.05).tanh());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(seq: u32, value: i16) -> AudioFrame {
        AudioFrame::pcm(1, seq, 0, value.to_le_bytes().repeat(480))
    }

    fn channels() -> HashMap<NodeId, (String, PeerPolicyConfig)> {
        let policy = PeerPolicyConfig {
            audio_enabled: true,
            ..Default::default()
        };
        HashMap::from([
            (NodeId::from_bytes([1; 16]), ("Mac".into(), policy.clone())),
            (NodeId::from_bytes([2; 16]), ("Tablet".into(), policy)),
        ])
    }

    #[test]
    fn reorders_wraps_and_fades_at_burst_edges() {
        let mut b = PeerJitterBuffer::new(15);
        let mut pcm = [0.0; 480];
        b.push(&frame(u32::MAX, 16384));
        b.push(&frame(1, 8192));
        b.render(&mut pcm);
        assert_eq!(pcm, [0.0; 480]);
        b.push(&frame(0, -16384));
        b.push(&frame(0, -16384));
        b.render(&mut pcm);
        assert!(pcm[0] < 0.01 && pcm[190] == 0.5);
        b.render(&mut pcm);
        assert_eq!(pcm[0], -0.5);
        b.render(&mut pcm);
        assert_eq!(pcm[0], 0.25);
        b.render(&mut pcm);
        assert!(pcm[0] > 0.24 && pcm[190] == 0.0);
        assert_eq!((b.meter.packets_rx, b.meter.packets_lost), (3, 0));
    }

    #[test]
    fn loss_fades_both_sides_and_ages_out() {
        let mut b = PeerJitterBuffer::new(10);
        let mut pcm = [0.0; 480];
        for seq in [1, 3, 4] {
            b.push(&frame(seq, 16384));
        }
        b.render(&mut pcm);
        b.render(&mut pcm);
        assert!(pcm[0] > 0.49 && pcm[190] == 0.0);
        assert_eq!(b.meter.loss_percent, 50.0);
        b.render(&mut pcm);
        assert!(pcm[0] < 0.01 && pcm[190] == 0.5);
        for seq in 5..205 {
            b.push(&frame(seq, 1));
            b.render(&mut pcm);
        }
        assert_eq!(b.meter.packets_lost, 1);
        assert_eq!(b.meter.loss_percent, 0.0);
    }

    #[test]
    fn stale_stream_and_late_keepalive_cannot_restart_playout() {
        let mut b = PeerJitterBuffer::new(10);
        b.push(&frame(20, 1));
        b.push(&AudioFrame::pcm(3, 2, 0, vec![2; 960]));
        b.push(&AudioFrame::pcm(
            3,
            1,
            AUDIO_FLAG_STREAM_RESET,
            vec![2; 960],
        ));
        b.push(&AudioFrame::pcm(3, 0, AUDIO_FLAG_SILENCE_KEEPALIVE, vec![]));
        b.push(&frame(21, 1));
        assert_eq!(b.stream, Some(3));
        assert_eq!((b.next, b.queued), (1, 2));
        assert!(!b.meter.silent);
    }

    #[test]
    fn drift_trim_crossfades_and_resets_bound_latency() {
        let mut b = PeerJitterBuffer::new(10);
        let mut pcm = [0.0; 480];
        for seq in 0..11 {
            b.push(&frame(seq, if seq < 3 { 16384 } else { -16384 }));
        }
        b.render(&mut pcm);
        assert_eq!(b.queued, 9);
        for seq in 11..13 {
            b.push(&frame(seq, 1));
        }
        b.render(&mut pcm);
        assert_eq!(b.queued, 9);
        assert!(pcm[0] > 0.48 && pcm[190] == -0.5);
        b.push(&frame(100, 1));
        assert_eq!(b.queued, 1);
        let mut new = frame(101, 1);
        new.stream_id = 2;
        b.push(&new);
        assert_eq!(b.queued, 1);
        b.push(&AudioFrame::pcm(
            2,
            102,
            AUDIO_FLAG_SILENCE_KEEPALIVE,
            vec![],
        ));
        assert!(b.meter.silent && b.queued == 0);
        assert_eq!(b.meter.packets_lost, 0);
    }

    #[test]
    fn focus_by_id_name_and_local_and_mutes() {
        let m = AudioMixer::default();
        let id = NodeId::from_bytes([1; 16]);
        let mut cfg = AudioConfig {
            master_volume: 150,
            ..Default::default()
        };
        let mut peers = channels();
        peers.get_mut(&id).unwrap().1.audio_volume = 150;
        m.configure(&cfg, peers.clone());
        m.set_kvm_focus_target("Tablet");
        assert_eq!(m.meter(id).active_gain_percent, 225);
        cfg.follow_kvm_focus = true;
        m.configure(&cfg, peers.clone());
        assert_eq!(m.meter(id).active_gain_percent, 45);
        for target in ["self", "Mac", &id.to_string()] {
            m.set_kvm_focus_target(target);
            assert_eq!(m.meter(id).active_gain_percent, 225);
        }
        m.set_kvm_focus_target("self");
        cfg.duck_when_local_focused = true;
        m.configure(&cfg, peers.clone());
        assert_eq!(m.meter(id).active_gain_percent, 45);
        peers.get_mut(&id).unwrap().1.audio_muted = true;
        m.configure(&cfg, peers);
        assert_eq!(m.meter(id).active_gain_percent, 0);
    }

    #[test]
    fn partial_render_ramp_peak_decay_and_stereo_limiter() {
        let m = AudioMixer::default();
        let mut cfg = AudioConfig::default();
        m.configure(&cfg, channels());
        for id in channels().keys() {
            for seq in 0..10 {
                m.push_frame(
                    *id,
                    &AudioFrame::pcm(7, seq, 0, [255, 127, 0, 128].repeat(240)),
                );
            }
        }
        let mut out = [0.0; 960];
        m.mix_into(&mut out[..100]);
        m.mix_into(&mut out[100..]);
        assert!(out.iter().all(|x| x.abs() <= 1.0));
        assert!(out[958] > 0.95 && out[959] < -0.95);
        let id = NodeId::from_bytes([1; 16]);
        assert!(m.meter(id).peak_level > 0.99);
        cfg.master_muted = true;
        m.configure(&cfg, channels());
        m.mix_into(&mut out);
        assert!(out[0] > 0.95 && out[800] > 0.0 && out[958] == 0.0);
        m.mix_into(&mut out);
        assert!(m.meter(id).peak_level < 0.99);
        assert_eq!(out, [0.0; 960]);
    }
}
