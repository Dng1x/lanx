//! Cross-platform LAN network interface discovery, virtual/VPN/TUN filtering, and scoring.
//!
//! Implements all filtering rules specified in `PROTOCOL.md §2.1`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

use lanx_proto::NetworkConfig;

/// Raw metadata describing a local IPv4 network adapter prior to filtering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub description: Option<String>,
    pub ipv4: Ipv4Addr,
    pub netmask: Ipv4Addr,
    pub broadcast: Option<Ipv4Addr>,
    pub mac: Option<[u8; 6]>,
    pub is_up: bool,
    pub is_loopback: bool,
}

impl NetworkAdapterInfo {
    /// Convenience constructor for tests and synthetic adapter lists.
    pub fn new(name: impl Into<String>, ipv4: Ipv4Addr, netmask: Ipv4Addr) -> Self {
        Self {
            name: name.into(),
            description: None,
            ipv4,
            netmask,
            broadcast: Some(compute_subnet_broadcast(ipv4, netmask)),
            mac: None,
            is_up: true,
            is_loopback: ipv4.is_loopback(),
        }
    }

    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = Some(desc.into());
        self
    }

    pub fn with_mac(mut self, mac: [u8; 6]) -> Self {
        self.mac = Some(mac);
        self
    }

    pub fn with_up(mut self, is_up: bool) -> Self {
        self.is_up = is_up;
        self
    }
}

/// An accepted LAN interface paired with its directed broadcast address and priority score.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedNic {
    pub adapter: NetworkAdapterInfo,
    pub broadcast: Ipv4Addr,
    pub score: i32,
}

/// Substring denylist applied case-insensitively to both interface name and adapter description.
const DENY_SUBSTRINGS: &[&str] = &[
    "clash",
    "mihomo",
    "sing-box",
    "wintun",
    "wireguard",
    "tailscale",
    "zerotier",
    "tap-windows",
    "openvpn",
    "anyconnect",
    "pangp",
    "vpn",
    "vethernet",
    "wsl",
    "hyper-v",
    "vmware",
    "vmnet",
    "virtualbox",
    "vboxnet",
    "docker",
    "npcap",
    "bluetooth",
    "hamachi",
    "radmin",
    "loopback",
    "teredo",
    "isatap",
];

/// Token-boundary denylist (matched only as a whole alphanumeric word) to avoid false positives.
const DENY_WHOLE_WORDS: &[&str] = &["meta"];

/// Interface name prefix denylist for macOS, Linux, and Android (`PROTOCOL.md §2.1`).
///
/// Physical adapters such as `en0`, `wlan0`, `eth0`, `ap0`, `swlan0`, `rndis0`, `usb0`,
/// `"Wi-Fi"`, `"Ethernet"`, and `"Local Area Connection"` are NOT matched by these rules.
const DENY_PREFIXES: &[&str] = &[
    "utun",
    "tun",
    "tap",
    "ipsec",
    "ppp",
    "awdl",
    "llw",
    "bridge",
    "vmenet",
    "br-",
    "veth",
    "virbr",
    "rmnet",
    "ccmni",
    "dummy",
    "ip6tnl",
    "docker",
    "tailscale",
];

/// Short prefixes that require either exact match or a digit/`-`/`_` delimiter right after,
/// preventing false positives like `"Local Area Connection"` matching `"lo"`.
const DENY_BOUNDED_PREFIXES: &[&str] = &["lo", "wg", "gif", "stf", "sit", "p2p"];

/// Hypervisor / virtual NIC MAC OUI prefixes (`PROTOCOL.md §2.1`).
const VIRTUAL_MAC_OUIS: &[[u8; 3]] = &[
    [0x00, 0x15, 0x5D], // Hyper-V / WSL
    [0x00, 0x50, 0x56], // VMware
    [0x00, 0x0C, 0x29], // VMware
    [0x08, 0x00, 0x27], // VirtualBox
    [0x0A, 0x00, 0x27], // VirtualBox Host-Only
    [0x02, 0x42, 0xAC], // Docker
];

/// Computes the IPv4 directed subnet broadcast address from `ip` and `netmask`.
pub fn compute_subnet_broadcast(ip: Ipv4Addr, netmask: Ipv4Addr) -> Ipv4Addr {
    let ip_u32 = u32::from(ip);
    let mask_u32 = u32::from(netmask);
    if mask_u32 == 0 || mask_u32 == u32::MAX {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from((ip_u32 & mask_u32) | !mask_u32)
    }
}

/// Returns true if `ip` lies inside `198.18.0.0/15` (Clash/Mihomo/Sing-box Fake-IP TUN range).
pub fn is_clash_fake_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Returns true if `ip` lies inside `100.64.0.0/10` (CGNAT / Tailscale / WireGuard overlay range).
pub fn is_cgnat_overlay_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (b & 0b1100_0000) == 64
}

/// Returns true if `ip` belongs to an IPv4 CIDR string such as `"192.168.1.0/24"`.
pub fn ip_matches_cidr(ip: Ipv4Addr, cidr: &str) -> bool {
    let Some((net_str, prefix_str)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(net) = net_str.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn entry_matches_adapter(entry: &str, adapter: &NetworkAdapterInfo) -> bool {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('/') {
        return ip_matches_cidr(adapter.ipv4, trimmed);
    }
    if let Ok(exact_ip) = trimmed.parse::<Ipv4Addr>() {
        return adapter.ipv4 == exact_ip;
    }
    let pat = trimmed.to_ascii_lowercase();
    let name_lc = adapter.name.to_ascii_lowercase();
    let desc_lc = adapter
        .description
        .as_deref()
        .map(|d| d.to_ascii_lowercase());

    if let Some(prefix) = pat.strip_suffix('*') {
        if name_lc.starts_with(prefix) {
            return true;
        }
        if let Some(d) = &desc_lc {
            if d.starts_with(prefix) {
                return true;
            }
        }
        false
    } else {
        name_lc == pat || desc_lc.as_deref() == Some(pat.as_str())
    }
}

fn contains_whole_word(haystack_lc: &str, word: &str) -> bool {
    haystack_lc
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok == word)
}

fn matches_bounded_prefix(name_lc: &str, prefix: &str) -> bool {
    let Some(rest) = name_lc.strip_prefix(prefix) else {
        return false;
    };
    match rest.chars().next() {
        None => true,
        Some(c) => c.is_ascii_digit() || c == '-' || c == '_',
    }
}

fn matches_denied_name_or_desc(name: &str, description: Option<&str>) -> bool {
    let name_lc = name.trim().to_ascii_lowercase();
    let desc_lc = description.map(|d| d.trim().to_ascii_lowercase());

    for sub in DENY_SUBSTRINGS {
        if name_lc.contains(sub) {
            return true;
        }
        if let Some(d) = &desc_lc {
            if d.contains(sub) {
                return true;
            }
        }
    }

    for word in DENY_WHOLE_WORDS {
        if contains_whole_word(&name_lc, word) {
            return true;
        }
        if let Some(d) = &desc_lc {
            if contains_whole_word(d, word) {
                return true;
            }
        }
    }

    for prefix in DENY_PREFIXES {
        if name_lc.starts_with(prefix) {
            return true;
        }
    }

    for prefix in DENY_BOUNDED_PREFIXES {
        if matches_bounded_prefix(&name_lc, prefix) {
            return true;
        }
    }

    false
}

fn has_virtual_mac_oui(mac: [u8; 6]) -> bool {
    let oui = [mac[0], mac[1], mac[2]];
    VIRTUAL_MAC_OUIS.contains(&oui)
}

fn is_rfc1918_172_16(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 172 && (16..=31).contains(&b)
}

fn score_adapter(adapter: &NetworkAdapterInfo) -> i32 {
    let mut score = 0;
    let [a, b, _, _] = adapter.ipv4.octets();

    // Address range preference: private LAN > overlay > other routable
    if a == 192 && b == 168 {
        score += 30;
    } else if a == 10 {
        score += 25;
    } else if is_rfc1918_172_16(adapter.ipv4) {
        score += 20;
    } else if is_cgnat_overlay_ip(adapter.ipv4) {
        score += 10;
    } else {
        score += 5;
    }

    // Physical interface naming hint
    let name_lc = adapter.name.to_ascii_lowercase();
    if name_lc.starts_with("eth")
        || name_lc.starts_with("en")
        || name_lc.contains("ethernet")
        || name_lc.contains("wi-fi")
        || name_lc.contains("wifi")
        || name_lc.starts_with("wlan")
        || name_lc.starts_with("wl")
    {
        score += 15;
    } else if name_lc.starts_with("ap")
        || name_lc.starts_with("swlan")
        || name_lc.starts_with("rndis")
        || name_lc.starts_with("usb")
    {
        score += 10;
    }

    if adapter.mac.is_some() {
        score += 2;
    }

    score
}

/// Evaluates a single adapter against `PROTOCOL.md §2.1`.
///
/// Returns `Ok(SelectedNic)` if the adapter is eligible for LAN discovery/mesh traffic,
/// or `Err(reason)` describing why it was excluded.
pub fn evaluate_adapter(
    adapter: &NetworkAdapterInfo,
    config: &NetworkConfig,
) -> Result<SelectedNic, &'static str> {
    // 1. Explicit user overrides (`deny_interfaces` then `allow_interfaces`).
    if config
        .deny_interfaces
        .iter()
        .any(|e| entry_matches_adapter(e, adapter))
    {
        return Err("matched deny_interfaces");
    }

    let explicitly_allowed = if !config.allow_interfaces.is_empty() {
        if !config
            .allow_interfaces
            .iter()
            .any(|e| entry_matches_adapter(e, adapter))
        {
            return Err("not in allow_interfaces");
        }
        true
    } else {
        false
    };

    // 2. State & address sanity.
    if !adapter.is_up {
        return Err("interface down");
    }
    let ip = adapter.ipv4;
    if adapter.is_loopback || ip.is_loopback() {
        return Err("loopback address");
    }
    if ip.is_unspecified() {
        return Err("unspecified address");
    }
    if ip.is_link_local() {
        return Err("link-local APIPA address");
    }
    if ip.is_multicast() || ip.is_broadcast() || ip.octets()[0] >= 240 {
        return Err("multicast/broadcast/experimental address");
    }

    // Steps 3-5 apply unless explicitly matched by `allow_interfaces`.
    if !explicitly_allowed {
        // 3. Fake-IP & Overlay Subnet Exclusion.
        if is_clash_fake_ip(ip) {
            return Err("clash/proxy fake-ip 198.18.0.0/15");
        }
        if is_cgnat_overlay_ip(ip) && !config.allow_overlay_subnets {
            return Err("overlay/CGNAT 100.64.0.0/10 disabled");
        }

        // 4. OS interface name & adapter description denylist.
        if matches_denied_name_or_desc(&adapter.name, adapter.description.as_deref()) {
            return Err("matched virtual/VPN/cellular interface denylist");
        }

        // 5. Virtual MAC OUI exclusion.
        if let Some(mac) = adapter.mac {
            if has_virtual_mac_oui(mac) {
                return Err("matched hypervisor/virtual MAC OUI");
            }
        }
    }

    let broadcast = adapter
        .broadcast
        .unwrap_or_else(|| compute_subnet_broadcast(ip, adapter.netmask));
    let score = score_adapter(adapter);

    Ok(SelectedNic {
        adapter: adapter.clone(),
        broadcast,
        score,
    })
}

/// Pure, deterministic NIC filter & scorer suitable for unit tests and Phase 1 T9.
///
/// Deduplicates by IPv4 address (keeping the highest-scored entry) and sorts descending by score,
/// then ascending by IPv4 address for deterministic ordering.
pub fn filter_adapters(
    adapters: &[NetworkAdapterInfo],
    config: &NetworkConfig,
) -> Vec<SelectedNic> {
    let mut selected: Vec<SelectedNic> = adapters
        .iter()
        .filter_map(|a| evaluate_adapter(a, config).ok())
        .collect();

    selected.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.adapter.ipv4.cmp(&b.adapter.ipv4))
            .then_with(|| a.adapter.name.cmp(&b.adapter.name))
    });

    // Deduplicate identical IPv4 addresses while preserving highest-priority order.
    let mut seen_ips = Vec::new();
    selected.retain(|s| {
        if seen_ips.contains(&s.adapter.ipv4) {
            false
        } else {
            seen_ips.push(s.adapter.ipv4);
            true
        }
    });

    selected
}

/// Enumerates live OS IPv4 adapters and applies the `PROTOCOL.md §2.1` filtering pipeline,
/// falling back to a UDP routing-table probe if OS enumeration returns no usable interfaces.
pub fn discover_local_nics(config: &NetworkConfig) -> Vec<SelectedNic> {
    let raw = enumerate_os_adapters();
    let filtered = filter_adapters(&raw, config);
    if !filtered.is_empty() {
        return filtered;
    }

    if let Some(fallback) = udp_routing_fallback_adapter() {
        let fb = filter_adapters(&[fallback], config);
        if !fb.is_empty() {
            return fb;
        }
    }

    Vec::new()
}

/// Queries the OS routing table via an unconnected-wire UDP `connect` to determine the default
/// outbound IPv4 address when `if-addrs` returns empty (e.g., restricted Android sandboxes).
fn udp_routing_fallback_adapter() -> Option<NetworkAdapterInfo> {
    for target in ["192.0.2.1:52690", "198.51.100.1:52690", "8.8.8.8:80"] {
        let Ok(sock) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))) else {
            continue;
        };
        if sock.connect(target).is_err() {
            continue;
        }
        if let Ok(SocketAddr::V4(v4)) = sock.local_addr() {
            let ip = *v4.ip();
            if !ip.is_unspecified() && !ip.is_loopback() {
                return Some(NetworkAdapterInfo {
                    name: "default-route".to_string(),
                    description: None,
                    ipv4: ip,
                    netmask: Ipv4Addr::new(255, 255, 255, 0),
                    broadcast: Some(compute_subnet_broadcast(
                        ip,
                        Ipv4Addr::new(255, 255, 255, 0),
                    )),
                    mac: None,
                    is_up: true,
                    is_loopback: false,
                });
            }
        }
    }
    None
}

/// Enumerates local IPv4 adapters from the OS.
pub fn enumerate_os_adapters() -> Vec<NetworkAdapterInfo> {
    #[cfg(windows)]
    {
        if let Some(win_adapters) = enumerate_windows_adapters() {
            if !win_adapters.is_empty() {
                return win_adapters;
            }
        }
    }

    enumerate_via_if_addrs()
}

fn enumerate_via_if_addrs() -> Vec<NetworkAdapterInfo> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        let is_lb = iface.is_loopback();
        if let if_addrs::IfAddr::V4(v4) = iface.addr {
            out.push(NetworkAdapterInfo {
                name: iface.name,
                description: None,
                ipv4: v4.ip,
                netmask: v4.netmask,
                broadcast: v4
                    .broadcast
                    .or_else(|| Some(compute_subnet_broadcast(v4.ip, v4.netmask))),
                mac: None,
                is_up: true,
                is_loopback: is_lb || v4.ip.is_loopback(),
            });
        }
    }
    out
}

#[cfg(windows)]
fn enumerate_windows_adapters() -> Option<Vec<NetworkAdapterInfo>> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    const IF_OPER_STATUS_UP: i32 = 1;

    unsafe fn pwstr_to_string(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
            if len > 4096 {
                break;
            }
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        Some(OsString::from_wide(slice).to_string_lossy().into_owned())
    }

    let mut buf_len: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                GAA_FLAG_INCLUDE_PREFIX,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            )
        };
        if rc == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        if rc != NO_ERROR {
            return None;
        }
        break;
    }

    let mut results = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        let friendly_name =
            unsafe { pwstr_to_string(adapter.FriendlyName) }.unwrap_or_default();
        let description = unsafe { pwstr_to_string(adapter.Description) };
        let is_up = adapter.OperStatus == IF_OPER_STATUS_UP;

        let mac = if adapter.PhysicalAddressLength == 6 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&adapter.PhysicalAddress[..6]);
            Some(m)
        } else {
            None
        };

        let mut unicast = adapter.FirstUnicastAddress;
        while !unicast.is_null() {
            let ua = unsafe { &*unicast };
            if !ua.Address.lpSockaddr.is_null() {
                let sa = unsafe { &*ua.Address.lpSockaddr };
                if sa.sa_family == AF_INET {
                    let sin = unsafe { &*(ua.Address.lpSockaddr as *const SOCKADDR_IN) };
                    let ip_be = unsafe { sin.sin_addr.S_un.S_addr };
                    let ipv4 = Ipv4Addr::from(u32::from_be(ip_be));
                    let prefix_len = ua.OnLinkPrefixLength.min(32) as u32;
                    let mask_u32 = if prefix_len == 0 {
                        0
                    } else {
                        u32::MAX.checked_shl(32 - prefix_len).unwrap_or(0)
                    };
                    let netmask = Ipv4Addr::from(mask_u32);
                    let broadcast = compute_subnet_broadcast(ipv4, netmask);
                    results.push(NetworkAdapterInfo {
                        name: friendly_name.clone(),
                        description: description.clone(),
                        ipv4,
                        netmask,
                        broadcast: Some(broadcast),
                        mac,
                        is_up,
                        is_loopback: ipv4.is_loopback(),
                    });
                }
            }
            unicast = ua.Next;
        }

        ptr = adapter.Next;
    }

    Some(results)
}

#[allow(dead_code)]
pub(crate) fn ip_is_v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}
