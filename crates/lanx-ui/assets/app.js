import { TopologyCanvas } from "/assets/topology.js";
import { CurveCanvas } from "/assets/curves.js";

const $ = (id) => document.getElementById(id);
const SESSION_TOKEN = document.querySelector('meta[name="lanx-session"]').content;
const API = "/api/v1";
const MANAGE = `${API}/manage`;
const CONFIG = `${API}/config?device=self&redact_secrets=true`;
const DIRECTIONS = { top: "上方", left: "左侧", right: "右侧", bottom: "下方" };
const PLATFORM_NAMES = new Map([
  ["windows", "Windows"], ["macos", "macOS"], ["android", "Android"],
  ["linux", "Linux"], ["ios", "iOS"],
]);
const POLICY_LABELS = {
  enabled: "启用连接", kvm_enabled: "KVM 穿越",
  clipboard_enabled: "剪贴板同步", keep_awake_enabled: "联动防休眠",
};
const NODE_ID = /^(?:n-)?([0-9a-f]{32})$/i;
const DEVICE_DRAG = "application/x-lanx-device";

const state = {
  overview: null, generation: 0, overviewRequest: 0, overviewRevision: 0,
  config: null, configGeneration: -1, configRequest: 0,
  tab: "overview", focusPending: false, kvmPending: false,
  peerPending: new Map(), names: new Map(),
  topology: { mode: "neighbors", neighbors: {}, dirty: false, busy: false, signature: "", neighborView: "" },
  storage: { rows: [], nodes: [], enabled: false, dirty: false, busy: false, signature: "" },
  autostart: null, autostartBusy: false, autostartRequest: 0,
  androidDrive: "", basicsDirty: false, rulesDirty: false, rules: [], curveDrafts: new Map(),
  transfers: new Map(), transferRevision: 0, telemetry: [], events: [],
  telemetrySubscribed: false, telemetryBusy: false, ws: null,
};

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  const use = document.createElementNS(ns, "use");
  use.setAttribute("href", `#i-${name}`);
  svg.append(use);
  return svg;
}

function hardwareIcon(device) {
  if (device?.platform === "macos") return icon("laptop");
  if (["android", "ios"].includes(device?.platform)) {
    const display = primaryDisplay(device);
    return icon(display?.height > display?.width * 1.75 ? "phone" : "tablet");
  }
  return icon("screen");
}

function iconButton(name, label) {
  const control = button("", "btn small quiet icon-button");
  control.append(icon(name));
  control.title = label;
  control.setAttribute("aria-label", label);
  return control;
}

function button(label, className = "btn small") {
  const node = element("button", className, label);
  node.type = "button";
  return node;
}

function pill(label, tone = "muted", dot = false) {
  const node = element("span", `pill pill-${tone}`);
  if (dot) node.append(element("i", "dot"));
  node.append(label);
  return node;
}

function switchControl(label, checked, showLabel = true) {
  const wrapper = element("label", "switch");
  const input = element("input");
  input.type = "checkbox";
  input.role = "switch";
  input.checked = checked;
  input.setAttribute("aria-label", label);
  wrapper.append(input, element("span", "switch-track"));
  if (showLabel) wrapper.append(element("span", "", label));
  return { wrapper, input };
}

function setOptions(select, entries, selected = select.value) {
  const signature = JSON.stringify(entries);
  if (select.dataset.options !== signature) {
    select.replaceChildren(...entries.map(([value, label]) => new Option(label, value)));
    select.dataset.options = signature;
  }
  if (entries.some(([value]) => value === selected)) select.value = selected;
  else select.selectedIndex = entries.length ? 0 : -1;
}

function notice(node, message, tone = "") {
  node.className = `notice ${tone}`.trim();
  node.textContent = message;
  node.hidden = !message;
}

function toast(message, tone = "ok") {
  const container = $("toast-container");
  const node = element("div", `notice toast ${tone}`, message);
  if (container.childElementCount >= 3) container.firstElementChild.remove();
  container.append(node);
  setTimeout(() => node.remove(), tone === "danger" ? 6500 : 3900);
}

async function apiFetch(path, options = {}) {
  const headers = new Headers(options.headers);
  headers.set("X-Lanx-Session", SESSION_TOKEN);
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    const error = await response.json().catch(() => null);
    throw new Error(error?.message || error?.code || `HTTP ${response.status}`);
  }
  if (response.status === 204) return null;
  return response.json();
}

function send(path, data, method = "POST") {
  return apiFetch(path, {
    method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(data),
  });
}

function run(action) {
  Promise.resolve().then(action).catch((error) => toast(error.message, "danger"));
}

async function whileBusy(control, label, action) {
  const previous = [...control.childNodes];
  control.disabled = true;
  control.textContent = label;
  try {
    return await action();
  } finally {
    control.replaceChildren(...previous);
    control.disabled = false;
  }
}

function devices() { return state.overview?.devices ?? []; }
function peers() { return devices().filter((device) => !device.is_self); }
function localDevice() { return devices().find((device) => device.is_self); }
function selectorFor(device) { return device.is_self ? "self" : device.node_id; }
function platformName(platform) { return PLATFORM_NAMES.get(platform) ?? (platform || "未知系统"); }
function isOnline(device) { return device?.status === "connected" && device.policy?.enabled !== false; }
function nodeId(selector) {
  const match = NODE_ID.exec(selector ?? "");
  return match ? `n-${match[1].toLowerCase()}` : "";
}

function resolveDevice(selector) {
  const key = String(selector ?? "").trim().toLowerCase();
  if (!key) return undefined;
  const id = nodeId(key);
  if (key === "self") return localDevice();
  if (id) return devices().find((device) => device.node_id === id);
  const matches = devices().filter((device) => device.device_name.toLowerCase() === key);
  return matches.length === 1 ? matches[0] : undefined;
}

function stableSelector(selector) {
  const device = resolveDevice(selector);
  return device ? selectorFor(device) : nodeId(selector) || selector;
}

function deviceName(selector) {
  return resolveDevice(selector)?.device_name
    || (selector === "self" ? state.overview?.local_device_name : selector) || "—";
}

function deviceOption(device) {
  return [selectorFor(device), `${device.device_name} (${platformName(device.platform)})${device.is_self ? " · 本机" : ""}`];
}

function connectionStatus(device) {
  if (device?.policy?.enabled === false) return ["已禁用", "blocked", "danger"];
  if (isOnline(device) || device?.is_self) return ["在线", "online", "ok"];
  if (device?.status === "connecting") return ["连接中", "connecting", "warn"];
  return ["离线", "offline", "danger"];
}

function digits(value, places = 2) { return Number(value).toFixed(places); }

function recordGeneration(generation) {
  state.generation = Math.max(state.generation, generation ?? 0);
  if (state.overview) {
    $("local-meta").textContent =
      `${state.overview.local_device_name} · v${state.overview.app_version}`;
    $("local-meta").title = $("local-meta").textContent;
    $("config-generation").textContent = `配置 #${state.generation}`;
  }
}

function commitOverviewFields(fields, generation) {
  state.overviewRevision++;
  if (state.overview) Object.assign(state.overview, fields);
  recordGeneration(generation);
  scheduleOverview();
}

function renderHeader() {
  if (!state.overview) return;
  const enabled = state.overview.kvm_enabled;
  const toggle = $("kvm-toggle");
  toggle.title = state.kvmPending ? "正在更新 KVM…" : enabled ? "暂停 KVM 跨屏" : "启用 KVM 跨屏";
  toggle.setAttribute("aria-busy", String(state.kvmPending));
  toggle.setAttribute("aria-pressed", String(enabled));
  $("kvm-label").textContent = enabled ? "KVM 跨屏" : "KVM 暂停";
  toggle.disabled = state.kvmPending;
  const target = state.overview.kvm_active_target || "self";
  $("focus-pill").textContent = deviceName(target);
  $("focus-pill").title = deviceName(target);
  const local = target === "self"
    || target === state.overview.local_node_id || resolveDevice(target)?.is_self === true;
  $("focus-pill").parentElement.classList.toggle("remote", !local);
  $("focus-reset").disabled = state.focusPending || local;
  renderNeighborFocus();
}

let overviewTimer;
function scheduleOverview() {
  clearTimeout(overviewTimer);
  overviewTimer = setTimeout(refreshOverview, 250);
}

async function refreshOverview() {
  const request = ++state.overviewRequest;
  const revision = state.overviewRevision;
  try {
    const overview = await apiFetch(`${MANAGE}/overview`);
    if (request !== state.overviewRequest || revision !== state.overviewRevision) return;
    if (overview.config_generation < state.generation) {
      scheduleOverview();
      return;
    }
    state.overview = overview;
    refreshAudio();
    $("overview-error").hidden = true;
    recordGeneration(overview.config_generation);
    renderHeader();
    renderDevices();
    renderToolTargets();
    updateTopology();
    updateMounts();
    if (!state.autostartBusy) {
      state.autostart = overview.autostart;
      renderAutostart();
    }
    const neighborInput = $("wake-form").elements.neighbor_top;
    if (!neighborInput.dataset.initialized) {
      neighborInput.value = overview.local_device_name;
      neighborInput.dataset.initialized = "true";
    }
    if (overview.config_generation > state.configGeneration) run(refreshConfig);
  } catch (error) {
    if (request !== state.overviewRequest || revision !== state.overviewRevision) return;
    $("overview-error").textContent = `无法读取管理总览：${error.message}`;
    $("overview-error").hidden = false;
  }
}

async function changeFocus(target) {
  if (state.focusPending) return;
  state.focusPending = true;
  renderHeader();
  renderDevices();
  try {
    const response = await send(`${API}/kvm/focus`, { target_device: target });
    commitOverviewFields({ kvm_active_target: response.active_target });
    topoCanvas.setActiveTarget(stableSelector(response.active_target));
    toast(`焦点已切换到 ${deviceName(response.active_target)}`);
  } finally {
    state.focusPending = false;
    renderHeader();
    renderDevices();
  }
}

const topoCanvas = new TopologyCanvas($("topology-canvas"), (text) => {
  $("topology-coords").textContent = text;
  renderScreenControls();
}, () => {
  markTopologyDirty();
  renderScreenControls();
});

const curveCanvas = new CurveCanvas($("curve-canvas"), (text) => {
  $("curve-readout").textContent = text;
});

const SUBTITLES = {
  audio: "将多台设备的系统声音混合到本机播放",
  overview: "安排屏幕位置，管理局域网设备",
  storage: "将设备挂载到 Windows 资源管理器",
  system: "管理本机、Android 接入与输入偏好",
  tools: "传输文件、远程操作与实时诊断",
};

function showTab(tab, focus = false) {
  const title = $(`tab-${tab}`).querySelector("span").textContent;
  $("page-title").textContent = title;
  $("page-subtitle").textContent = SUBTITLES[tab];
  $("overview-refresh").title = `刷新${title}`;
  $("overview-refresh").setAttribute("aria-label", `刷新${title}`);
  const changed = state.tab !== tab;
  state.tab = tab;
  for (const node of document.querySelectorAll("[role=tab]")) {
    const selected = node.dataset.tab === tab;
    node.setAttribute("aria-selected", String(selected));
    node.tabIndex = selected ? 0 : -1;
    $(`panel-${node.dataset.tab}`).hidden = !selected;
    if (selected && focus) node.focus({ preventScroll: true });
  }
  if (changed) window.scrollTo(0, 0);
  if (tab === "overview") topoCanvas.render();
  if (tab === "system") {
    curveCanvas.render();
    run(refreshAutostart);
  }
  if (tab === "tools") queueToolsRender();
  watchAudio();
}

// Keep the same inputs mounted across meter samples. Mutations are serialized
// so a slow response cannot roll back a newer slider position.
const audioCards = new Map();
const audioSliders = new WeakSet();
const streamLabels = new Map([
  ["streaming", ["流式传输中", "ok"]], ["silent", ["静音休眠", "focus"]],
  ["connecting", ["连接中", "focus"]], ["inactive", ["未开启", "muted"]],
  ["unsupported", ["暂不支持", "muted"]], ["error", ["采集异常", "warn"]],
]);
let audioTimer, audioRequest, audioRevision = 0, audioWrites = 0;
let audioQueue = Promise.resolve();

function setAudioText(node, value) {
  if (node.textContent !== value) node.textContent = value;
}

function audioPill(node, text, tone) {
  setAudioText(node, text);
  const cls = `pill pill-${tone}`;
  if (node.className !== cls) node.className = cls;
}

function audioWarning(node, warning) {
  if (node.textContent !== (warning || "")) notice(node, warning || "", "warn");
}

function audioVisible() {
  return state.tab === "audio" && !document.hidden;
}

async function refreshAudio() {
  if (document.hidden || audioRequest || audioWrites) return;
  const revision = audioRevision;
  try {
    audioRequest = apiFetch(`${MANAGE}/audio`);
    const overview = await audioRequest;
    if (revision === audioRevision) renderAudio(overview);
  } catch (error) {
    if (revision === audioRevision) audioWarning($("audio-error"), `无法读取音频状态：${error.message}`);
  } finally {
    audioRequest = null;
  }
}

function watchAudio() {
  clearInterval(audioTimer);
  if (audioVisible()) {
    refreshAudio();
    audioTimer = setInterval(refreshAudio, 300);
  }
}

function saveAudio(change, device) {
  audioRevision++;
  audioWrites++;
  audioQueue = audioQueue.then(async () => {
    try {
      const result = device
        ? await send(`${MANAGE}/audio/peer`, { device, ...change })
        : await send(`${MANAGE}/audio/config`, change);
      if (audioWrites === 1) renderAudio(result);
    } catch (error) {
      toast(error.message, "danger");
    } finally {
      audioWrites--;
    }
  });
  return audioQueue;
}

function volumeReadout(input, output, value) {
  if (input.valueAsNumber !== value) input.value = value;
  const label = `${value}%`;
  if (output.value !== label || !input.hasAttribute("aria-valuetext")) {
    output.value = label;
    input.setAttribute("aria-valuetext", label);
    input.closest(".range-field").style.setProperty("--progress", value / 150);
  }
}

function bindVolume(input, output, onSave) {
  let timer, revision = 0;
  const edit = (delay) => {
    const value = input.valueAsNumber;
    const current = ++revision;
    volumeReadout(input, output, value);
    audioSliders.add(input);
    clearTimeout(timer);
    timer = setTimeout(async () => {
      await onSave(value);
      if (current === revision) audioSliders.delete(input);
    }, delay);
  };
  input.addEventListener("input", () => edit(160));
  input.addEventListener("change", () => edit(0));
  return (value) => {
    if (!audioSliders.has(input) && !input.matches(":active")) volumeReadout(input, output, value);
  };
}

function bindAudioMute(control, save) {
  control.addEventListener("click", () => {
    const pressed = control.getAttribute("aria-pressed") !== "true";
    control.setAttribute("aria-pressed", String(pressed));
    save(pressed);
  });
}

const masterVolume = bindVolume($("audio-master"), $("audio-master-value"),
  (master_volume) => saveAudio({ master_volume }));

function bindAudio() {
  document.addEventListener("visibilitychange", () => {
    watchAudio();
    if (!document.hidden && !audioVisible()) refreshAudio();
  });
  for (const [id, field] of [
    ["audio-enabled", "enabled"], ["audio-follow", "follow_kvm_focus"],
    ["audio-duck-local", "duck_when_local_focused"],
  ]) {
    $(id).addEventListener("change", () => saveAudio({ [field]: $(id).checked }));
  }
  bindAudioMute($("audio-master-mute"), (master_muted) => saveAudio({ master_muted }));
  $("audio-duck").addEventListener("change", (e) => saveAudio({ unfocused_duck_percent: Number(e.target.value) }));
  for (const control of $("audio-buffer").children) {
    control.addEventListener("click", () => saveAudio({ target_buffer_ms: Number(control.dataset.ms) }));
  }
}

function audioChannel(peer) {
  const save = (change) => saveAudio(change, peer.node_id);
  const card = element("article", "device-card audio-channel");
  const head = element("div", "device-head");
  const identity = element("div", "identity");
  const name = element("h3");
  const os = pill("");
  const status = pill("");
  identity.append(hardwareIcon(peer), name);
  head.append(identity, os, status);

  const row = element("div", "row");
  const enable = switchControl("接入音频", false);
  const gain = element("span", "audio-gain");
  row.append(enable.wrapper, gain);
  enable.input.addEventListener("change", () => save({ audio_enabled: enable.input.checked }));

  const level = element("div", "audio-level");
  const volume = element("label", "range-field");
  const label = element("span", "", "音量");
  const readout = element("output");
  const input = element("input");
  Object.assign(input, { type: "range", min: "0", max: "150" });
  label.append(readout);
  volume.append(label, input);
  const showVolume = bindVolume(input, readout, (audio_volume) => save({ audio_volume }));
  const mute = button("", "btn audio-mute");
  mute.append(icon("mute"), "静音");
  bindAudioMute(mute, (audio_muted) => save({ audio_muted }));
  level.append(volume, mute);

  const meter = element("div", "audio-meter");
  meter.setAttribute("role", "meter");
  meter.setAttribute("aria-label", "输出电平");
  meter.setAttribute("aria-valuemin", "0");
  meter.setAttribute("aria-valuemax", "100");
  const blocks = Array.from({ length: 20 }, () => element("i"));
  meter.append(...blocks);
  const speaker = element("label", "check-row");
  const silence = element("input");
  silence.type = "checkbox";
  speaker.append(silence, "接入时自动静音远端本机外放");
  silence.addEventListener("change", () => save({ audio_mute_remote_speaker: silence.checked }));
  const disconnect = element("label", "check-row");
  disconnect.title = "网络断开或主端退出时，自动将远端设为静音，防止突然外放";
  const muteOnDisconnect = element("input");
  muteOnDisconnect.type = "checkbox";
  disconnect.append(muteOnDisconnect, "断连后自动静音远端系统音量");
  muteOnDisconnect.addEventListener("change", () => save({ audio_mute_remote_on_disconnect: muteOnDisconnect.checked }));
  const warning = element("p", "notice warn");
  warning.hidden = true;
  const stats = element("footer", "card-footer");
  card.append(head, row, level, meter, speaker, disconnect, warning, stats);

  function update(p, overview) {
    const disabled = !p.capture_supported || !p.online || !overview.playback_supported;
    if (card.dataset.platform !== p.platform) card.dataset.platform = p.platform;
    if (name.textContent !== p.device_name) {
      setAudioText(name, p.device_name);
      input.setAttribute("aria-label", `${p.device_name} 音量`);
      mute.setAttribute("aria-label", `${p.device_name} 静音`);
    }
    setAudioText(os, platformName(p.platform));
    const badge = !p.online ? ["离线", "muted"]
      : p.stream_state === "error" && /权限|隐私|录制|permission/i.test(p.last_error) ? ["权限异常", "warn"]
      : streamLabels.get(p.stream_state) ?? ["未开启", "muted"];
    audioPill(status, ...badge);
    // An offline device that was enabled can still be removed from the mix.
    enable.input.disabled = disabled && !p.audio_enabled;
    enable.input.checked = p.audio_enabled;
    input.disabled = mute.disabled = silence.disabled = muteOnDisconnect.disabled = disabled;
    silence.checked = p.audio_mute_remote_speaker;
    muteOnDisconnect.checked = p.audio_mute_remote_on_disconnect;
    mute.setAttribute("aria-pressed", String(p.audio_muted));
    showVolume(p.audio_volume);
    const enabled = p.audio_enabled && overview.config.enabled && !disabled;
    setAudioText(gain, enabled ? `实际增益 ${p.active_gain_percent}%` : "");
    const lit = Math.min(20, Math.ceil(p.peak_level * 20));
    if (meter.dataset.level !== String(lit)) {
      blocks.forEach((block, i) => block.classList.toggle("lit", i < lit));
      meter.dataset.level = lit;
      meter.setAttribute("aria-valuenow", String(lit * 5));
    }
    const rtt = p.rtt_us == null ? "—" : `${digits(p.rtt_us / 1000, 1)}ms`;
    const route = p.udp_fastpath_active ? "UDP 直连" : "UDP 未就绪";
    setAudioText(stats, `缓冲 ${p.buffer_ms}ms · 丢包 ${digits(p.loss_percent, 1)}% · RTT ${rtt} · ${route}`);
    audioWarning(warning, p.last_error);
  }
  return { card, update };
}

function renderAudio(overview) {
  setAudioText($("nav-audio"), String(overview.active_streams));
  if (!audioVisible()) return;
  const cfg = overview.config;
  audioWarning($("audio-error"), "");
  audioWarning($("audio-playback-error"), overview.playback_error ||
    (!overview.playback_supported && "本机不支持混音播放，请在 Windows 端接入远端音频。"));
  setAudioText($("audio-output"), overview.output_device_name || "Windows 播放设备");
  const status = overview.playback_error ? ["异常", "warn"] : overview.playback_active ? ["播放中", "ok"] : ["待机", "muted"];
  audioPill($("audio-status"), ...status);
  $("audio-enabled").disabled = false;
  $("audio-enabled").checked = cfg.enabled;
  $("audio-follow").checked = cfg.follow_kvm_focus;
  $("audio-duck-local").checked = cfg.duck_when_local_focused;
  $("audio-master-mute").setAttribute("aria-pressed", String(cfg.master_muted));
  const disabled = !overview.playback_supported;
  $("audio-master").disabled = $("audio-master-mute").disabled = $("audio-follow").disabled = disabled;
  masterVolume(cfg.master_volume);
  for (const control of $("audio-buffer").children) {
    control.disabled = disabled;
    control.setAttribute("aria-pressed", String(Number(control.dataset.ms) === cfg.target_buffer_ms));
  }
  const duck = $("audio-duck");
  duck.disabled = $("audio-duck-local").disabled = disabled || !cfg.follow_kvm_focus;
  if (![...duck.options].some((option) => Number(option.value) === cfg.unfocused_duck_percent)) {
    duck.add(new Option(`${cfg.unfocused_duck_percent}%`, cfg.unfocused_duck_percent));
  }
  if (duck.value !== String(cfg.unfocused_duck_percent)) duck.value = cfg.unfocused_duck_percent;
  const ids = new Set(overview.peers.map((p) => p.node_id));
  for (const [id, view] of audioCards) {
    if (ids.has(id)) continue;
    view.card.remove();
    audioCards.delete(id);
  }
  $("audio-empty").hidden = ids.size > 0;
  if (!ids.size) setAudioText($("audio-empty"), "暂无远端设备。连接 Mac 后即可接入系统音频。");
  for (const peer of overview.peers) {
    if (!audioCards.has(peer.node_id)) {
      const view = audioChannel(peer);
      audioCards.set(peer.node_id, view);
      $("audio-grid").append(view.card);
    }
    audioCards.get(peer.node_id).update(peer, overview);
  }
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  for (const choice of $("theme-toggle").querySelectorAll("button")) {
    choice.setAttribute("aria-pressed", String(theme === choice.dataset.themeChoice));
  }
  topoCanvas.render();
  curveCanvas.render();
}

// Topology drafts are kept until the user applies the layout.
function resolution(display) {
  if (!display?.width || !display?.height) return "分辨率未知";
  const native = `${display.width} × ${display.height}`;
  const { logical_width: width, logical_height: height } = display;
  return width && height && (width !== display.width || height !== display.height)
    ? `${native}（逻辑 ${width} × ${height}）` : native;
}

function primaryDisplay(device) {
  return device?.displays?.find((display) => display.is_primary) ?? device?.displays?.[0];
}

function normalizeNeighbors(neighbors) {
  const aliases = { up: "top", down: "bottom" };
  const result = {};
  for (const [dir, device] of Object.entries(neighbors ?? {})) {
    const key = dir.trim().toLowerCase();
    const edge = Object.hasOwn(aliases, key) ? aliases[key] : key;
    if (Object.hasOwn(DIRECTIONS, edge) && device) result[edge] = stableSelector(device);
  }
  return result;
}

function screenRect(device, display) {
  return {
    device: selectorFor(device), display_index: display.index,
    x: display.x ?? 0, y: display.y ?? 0,
    width: display.logical_width || display.width || 1920,
    height: display.logical_height || display.height || 1080,
  };
}

function deviceScreens(device) {
  return (device.displays?.length ? device.displays : [{ index: 0 }]).map((display) => screenRect(device, display));
}

function appendScreens(screens, additional) {
  if (!additional.length) return screens;
  const right = screens.length ? Math.max(...screens.map(({ x, width }) => x + width)) : 0;
  const left = Math.min(...additional.map(({ x }) => x));
  const top = Math.min(...additional.map(({ y }) => y));
  return screens.concat(additional.map((rect) => ({ ...rect, x: rect.x + right - left, y: rect.y - top })));
}

function arrangedScreens() {
  const local = localDevice();
  const base = local ? deviceScreens(local) : [
    { device: "self", display_index: 0, x: 0, y: 0, width: 1920, height: 1080 },
  ];
  return peers().reduce((screens, device) => appendScreens(screens, deviceScreens(device)), base);
}

function screenPresentation(rect) {
  const device = resolveDevice(rect.device);
  const name = deviceName(rect.device);
  return {
    ...rect,
    label: `${name} · 屏幕 ${rect.display_index + 1}`,
    platform: device?.platform ?? (rect.device === "self" ? "windows" : ""),
  };
}

function setScreens(screens) {
  topoCanvas.setScreens(screens.map(screenPresentation));
  topoCanvas.setActiveTarget(stableSelector(state.overview?.kvm_active_target || "self"));
}

function updateTopology(force = false) {
  const model = state.topology;
  const topology = state.overview.topology;
  const signature = JSON.stringify(topology);
  if (force || (!model.dirty && !model.busy && signature !== model.signature)) {
    model.signature = signature;
    model.mode = topology.screens.length ? "screens" : "neighbors";
    model.neighbors = normalizeNeighbors(topology.neighbors);
    model.dirty = false;
    setScreens(topology.screens.map((rect) => ({ ...rect, device: stableSelector(rect.device) })));
  } else {
    topoCanvas.updatePresentation(screenPresentation);
    topoCanvas.setActiveTarget(stableSelector(state.overview.kvm_active_target || "self"));
  }
  model.neighbors = normalizeNeighbors(model.neighbors);
  renderTopology();
}

function markTopologyDirty() {
  state.topology.dirty = true;
  $("topology-results").hidden = true;
  $("topology-dirty").hidden = false;
}

function changeTopologyMode(mode) {
  if (!state.overview || state.topology.busy || state.topology.mode === mode) return;
  state.topology.mode = mode;
  if (mode === "screens" && !topoCanvas.getScreens().length) setScreens(arrangedScreens());
  markTopologyDirty();
  renderTopology();
}

function moveNeighbor(selector, edge) {
  if (!state.overview || state.topology.busy) return;
  const { neighbors } = state.topology;
  const from = Object.keys(neighbors).find((key) => neighbors[key] === selector);
  if (from === edge || (!from && !edge)) return;
  if (from) {
    if (edge && neighbors[edge]) neighbors[from] = neighbors[edge];
    else delete neighbors[from];
  }
  if (edge) neighbors[edge] = selector;
  markTopologyDirty();
  renderTopology();
}

function makeDraggable(node, selector) {
  node.draggable = !state.topology.busy;
  node.addEventListener("dragstart", (event) => {
    if (state.topology.busy) {
      event.preventDefault();
      return;
    }
    event.dataTransfer.setData(DEVICE_DRAG, selector);
    event.dataTransfer.effectAllowed = "move";
  });
}

function enableDrop(node, type, onDrop, effect, enabled = () => true) {
  const accepts = (event) => event.dataTransfer?.types.includes(type);
  node.addEventListener("dragover", (event) => {
    if (!accepts(event)) return;
    event.preventDefault();
    if (!enabled()) {
      event.dataTransfer.dropEffect = "none";
      return;
    }
    event.dataTransfer.dropEffect = effect;
    node.classList.add("drag-over");
  });
  node.addEventListener("dragleave", (event) => {
    if (!node.contains(event.relatedTarget)) node.classList.remove("drag-over");
  });
  node.addEventListener("drop", (event) => {
    if (!accepts(event)) return;
    event.preventDefault();
    node.classList.remove("drag-over");
    if (enabled()) onDrop(event.dataTransfer);
  });
}

// A transparent native picker keeps keyboard, touch and screen-reader support
// while the compact action underneath provides a consistent visible target.
function assignmentPicker(label, hint, choices, assign, replace = false) {
  const trigger = element("label", "assignment");
  const select = element("select", "edge-picker");
  select.setAttribute("aria-label", label);
  setOptions(select, [["", label], ...choices], "");
  select.options[0].disabled = true;
  select.disabled = state.topology.busy || !choices.length;
  trigger.title = choices.length ? label : "暂无其他可选设备";
  select.addEventListener("change", () => {
    if (select.value) assign(select.value);
  });
  trigger.append(icon(replace ? "swap" : "plus"), element("span", "", hint), select);
  return trigger;
}

function displayLine(display, primary) {
  const line = element("div", "display-line");
  line.title = resolution(display);
  const scale = display.scale_factor > 0 ? display.scale_factor
    : display.logical_width ? display.width / display.logical_width : 0;
  line.append(element("span", "display-label", primary ? "主屏" : `屏幕 ${display.index + 1}`),
    element("span", "pixels", display.width && display.height
      ? `${display.width} × ${display.height}` : "尺寸未知"));
  if (scale) line.append(element("span", "scale", `${Math.round(100 * scale)}%`));
  return line;
}

function assignEdge(selector, edge) {
  moveNeighbor(selector, edge);
  const slot = $(`edge-${edge}`);
  slot.querySelector(".edge-picker:enabled, button:enabled")?.focus({ preventScroll: true });
}

function focusBadge() {
  const badge = pill("焦点", "focus");
  badge.prepend(icon("focus"));
  return badge;
}

// A focus change should leave the assignment pickers and drag targets in place.
function renderNeighborFocus() {
  const target = state.overview ? stableSelector(state.overview.kvm_active_target || "self") : "";
  $("local-screen").classList.toggle("focused", target === "self");
  for (const edge of Object.keys(DIRECTIONS)) {
    $(`edge-${edge}`).classList.toggle("focused", state.topology.neighbors[edge] === target);
  }
}

function renderNeighbors() {
  const model = state.topology;
  const { neighbors, busy } = model;
  const local = localDevice();
  renderNeighborFocus();
  const signature = JSON.stringify([neighbors, busy, state.overview?.local_device_name,
    devices().map(({ node_id, device_name, platform, displays, status, policy }) =>
      [node_id, device_name, platform, displays, status, policy.enabled]),
  ]);
  if (model.neighborView === signature) return;
  model.neighborView = signature;
  const info = $("display-info");
  $("local-screen").dataset.platform = local?.platform || "windows";
  const title = element("strong", "local-title");
  title.append(icon(local?.platform === "windows" ? "windows" : "screen"),
    element("span", "", local?.device_name || state.overview?.local_device_name || "Windows"),
    element("small", "", "· 本机"), focusBadge());
  const specs = element("div", "display-specs");
  info.replaceChildren(title, specs);
  const primary = primaryDisplay(local);
  if (primary) {
    specs.append(displayLine(primary, true));
    for (const display of local.displays) {
      if (display !== primary) specs.append(displayLine(display, false));
    }
  } else {
    specs.append(element("small", "", state.overview ? "未报告屏幕尺寸" : "正在读取屏幕…"));
  }
  $("local-screen").title = [local?.device_name, ...(local?.displays ?? []).map(resolution)].join("\n");

  for (const [edge, label] of Object.entries(DIRECTIONS)) {
    const slot = $(`edge-${edge}`);
    const selected = neighbors[edge];
    const device = resolveDevice(selected);
    slot.classList.toggle("attached", Boolean(selected));
    slot.dataset.platform = device?.platform || "";
    const options = peers().filter((peer) => peer.node_id !== selected).map(deviceOption);
    const picker = assignmentPicker(`为${label}选择设备`, selected ? "更换" : "贴靠设备", options,
      (selector) => assignEdge(selector, edge), Boolean(selected));
    const direction = element("span", "direction");
    direction.append(icon("up"), label);
    if (!selected) {
      slot.replaceChildren(direction, element("span", "edge-empty", "拖拽设备至此"), picker);
      continue;
    }
    const name = deviceName(selected);
    const detach = iconButton("close", `从${label}移除 ${name}`);
    detach.classList.add("danger");
    detach.disabled = busy;
    detach.addEventListener("click", () => {
      moveNeighbor(selected, "");
      slot.querySelector("select").focus({ preventScroll: true });
    });
    const caption = element("div", "edge-caption");
    caption.append(direction, picker, detach);
    const attached = element("div", "edge-device");
    const [status, statusClass] = connectionStatus(device);
    attached.setAttribute("aria-label", `${label} · ${name} · ${status}`);
    const heading = element("strong", "edge-title");
    heading.append(hardwareIcon(device), element("span", "", name), focusBadge());
    const display = primaryDisplay(device);
    const summary = isOnline(device) && display?.width && display.height
      ? `${display.width} × ${display.height}` : `${platformName(device?.platform)} · ${status}`;
    const details = element("div", "edge-details");
    details.append(element("i", `dot ${statusClass}`), element("small", "", summary));
    attached.append(heading, details);
    attached.title = [name, status, resolution(display)].join(" · ");
    makeDraggable(attached, selected);
    slot.replaceChildren(attached, caption);
  }

  const dock = $("dock-devices");
  const assigned = new Set(Object.values(neighbors));
  const unassigned = peers().filter((peer) => !assigned.has(peer.node_id));
  dock.replaceChildren(...unassigned.map((peer) => {
    const chip = element("div", "dock-device");
    const [status, statusClass] = connectionStatus(peer);
    chip.dataset.platform = peer.platform;
    chip.title = `${peer.device_name} · ${platformName(peer.platform)} · ${status}`;
    const choices = Object.entries(DIRECTIONS).map(([edge, label]) => [
      edge, neighbors[edge] ? `${label} · 替换 ${deviceName(neighbors[edge])}` : label,
    ]);
    chip.append(hardwareIcon(peer), element("i", `dot ${statusClass}`),
      element("strong", "", peer.device_name),
      assignmentPicker(`贴靠 ${peer.device_name}`, "贴靠", choices, (edge) => assignEdge(peer.node_id, edge)));
    makeDraggable(chip, peer.node_id);
    return chip;
  }));
  if (!unassigned.length) {
    dock.append(element("span", "muted", !state.overview ? "正在读取设备…"
      : peers().length ? "拖回这里可取消贴靠" : "未发现对端设备"));
  }
}

function renderScreenControls() {
  const model = state.topology;
  const screens = topoCanvas.getScreens();
  const options = devices().filter((device) => deviceScreens(device).some((candidate) =>
    !screens.some((rect) => rect.device === candidate.device && rect.display_index === candidate.display_index)
  )).map(deviceOption);
  setOptions($("screen-device"), [["", "选择设备…"], ...options]);
  $("screen-device").disabled = model.busy || !options.length;
  $("screen-add").disabled = model.busy || !$("screen-device").value;
  $("screen-remove").disabled = model.busy || !topoCanvas.selectedScreen || topoCanvas.selectedScreen.device === "self";
  $("screen-arrange").disabled = model.busy;
}

function renderTopology() {
  const { mode, dirty, busy } = state.topology;
  const screens = mode === "screens";
  $("neighbors-editor").hidden = screens;
  $("screens-editor").hidden = !screens;
  $("topology-dirty").hidden = !dirty;
  for (const key of ["neighbors", "screens"]) {
    $(`mode-${key}`).setAttribute("aria-pressed", String(mode === key));
    $(`mode-${key}`).disabled = busy || !state.overview;
  }
  $("sync-remote").disabled = busy;
  const save = $("topology-save");
  save.disabled = busy || !state.overview;
  save.querySelector("span").textContent = busy ? "正在保存布局…"
    : !$("sync-remote").checked ? "保存到本机"
      : screens ? "保存坐标并同步" : "保存并同步布局";
  topoCanvas.setEditable(!busy);
  if (screens) {
    renderScreenControls();
    topoCanvas.render();
  } else {
    renderNeighbors();
  }
}

async function saveTopology() {
  const model = state.topology;
  const mode = model.mode;
  const screens = mode === "screens"
    ? topoCanvas.getScreens().map((rect) => ({ ...rect, device: stableSelector(rect.device) })) : [];
  const neighbors = mode === "neighbors" ? normalizeNeighbors(model.neighbors) : {};
  const unresolved = [...Object.values(neighbors), ...screens.map((rect) => rect.device)]
    .find((key) => !nodeId(key) && !(mode === "screens" && key === "self"));
  if (unresolved) throw new Error(`设备「${unresolved}」的节点 ID 未知。请重新选择设备或从布局中移除。`);
  const sync_remote = $("sync-remote").checked;
  const results = $("topology-results");
  results.hidden = true;
  model.busy = true;
  renderTopology();
  try {
    const response = await send(`${MANAGE}/topology/apply`, { mode, neighbors, screens, sync_remote });
    commitOverviewFields({ topology: response.topology }, response.config_generation);
    updateTopology(true);
    const badges = element("div", "row");
    for (const peer of response.remote_results) {
      const name = resolveDevice(peer.node_id)?.device_name || peer.device;
      const badge = pill(`${name} · ${peer.message}`, peer.synced ? "ok" : "warn");
      if (peer.synced) badge.prepend(icon("check"));
      badges.append(badge);
    }
    if (!badges.childElementCount) {
      badges.append(element("span", "muted", sync_remote ? "布局已保存。没有需要同步的对端。" : "布局已保存到本机。"));
    }
    results.replaceChildren(element("h3", "", "同步结果"), badges);
    results.hidden = false;
  } finally {
    model.busy = false;
    renderTopology();
  }
}

// Device cards keep their rename input and focus across status refreshes.
const deviceCards = new Map();
const lastSeenFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "medium", timeStyle: "short", hour12: false });

function renderDevices() {
  const grid = $("device-grid");
  const current = [...devices()].sort((a, b) => Number(b.is_self) - Number(a.is_self));
  const known = new Set(current.map((device) => device.node_id));
  const online = peers().filter(isOnline).length;
  const stats = $("peer-count");
  $("nav-peers").textContent = online;
  $("nav-peers").setAttribute("aria-label", `${online} 台对端在线`);
  stats.replaceChildren(pill(`在线对端 ${online}`, online ? "ok" : "muted", true),
    element("span", "muted", `已知对端 ${peers().length}`));
  for (const [key, card] of deviceCards) {
    if (!known.has(key)) {
      card.remove();
      deviceCards.delete(key);
    }
  }
  current.forEach((device, index) => {
    const pending = state.peerPending.get(device.node_id);
    const effective = { ...device, policy: { ...device.policy, ...pending?.policy } };
    const target = stableSelector(state.overview.kvm_active_target || "self");
    const focused = selectorFor(device) === target;
    const mounts = (state.overview.mounts ?? []).filter((mount) =>
      mount.state === "mounted" && stableSelector(mount.device) === selectorFor(device));
    const signature = JSON.stringify([
      effective, focused, pending, mounts, state.focusPending,
      state.overview.app_version, state.names.has(device.node_id),
    ]);
    const existing = deviceCards.get(device.node_id);
    let card = existing;
    if (existing?.dataset.signature !== signature) {
      const active = document.activeElement;
      const focusKey = existing?.contains(active) ? active.dataset.cardControl : "";
      const selection = focusKey === "name" ? [active.selectionStart, active.selectionEnd] : null;
      card = deviceCard(effective, focused, pending, mounts);
      card.dataset.signature = signature;
      if (existing) existing.replaceWith(card);
      deviceCards.set(device.node_id, card);
      if (focusKey) {
        const control = [...card.querySelectorAll("[data-card-control]")].find((node) => node.dataset.cardControl === focusKey);
        control?.focus({ preventScroll: true });
        if (selection) control?.setSelectionRange(...selection);
      }
    }
    if (grid.children[index] !== card) grid.insertBefore(card, grid.children[index] || null);
  });
}

function deviceIdentity(device, pending) {
  const id = device.node_id;
  const identity = element("div", "identity");
  const edit = (open) => {
    if (open) state.names.set(id, device.device_name);
    else state.names.delete(id);
    renderDevices();
    const control = deviceCards.get(id).querySelector(open ? ".name-form input" : ".edit-name");
    control.focus({ preventScroll: true });
    if (open) control.select();
  };
  if (!state.names.has(id)) {
    const title = element("h3", "", device.device_name);
    title.title = device.device_name;
    identity.append(title);
    if (!device.is_self) {
      const pencil = iconButton("edit", `重命名 ${device.device_name}`);
      pencil.classList.add("edit-name");
      pencil.dataset.cardControl = "edit";
      pencil.disabled = Boolean(pending) || !isOnline(device);
      if (!isOnline(device)) pencil.title = "设备在线时可以改名";
      pencil.addEventListener("click", () => edit(true));
      identity.append(pencil);
    }
    return identity;
  }

  const form = element("form", "name-form");
  const input = element("input");
  input.value = state.names.get(id);
  input.setAttribute("aria-label", `${device.device_name}的设备名称`);
  input.dataset.cardControl = "name";
  input.required = true;
  input.disabled = pending?.renaming === true;
  const rename = iconButton("check", "保存新名称");
  rename.type = "submit";
  rename.dataset.cardControl = "rename";
  const cancel = iconButton("close", "取消改名");
  cancel.dataset.cardControl = "cancel";
  cancel.disabled = input.disabled;
  const updateRename = () => {
    rename.disabled = Boolean(pending) || !isOnline(device)
      || !input.value.trim() || input.value.trim() === device.device_name;
  };
  updateRename();
  input.addEventListener("input", () => {
    state.names.set(id, input.value);
    updateRename();
  });
  cancel.addEventListener("click", () => edit(false));
  input.addEventListener("keydown", (event) => {
    if (!event.isComposing && event.key === "Escape") edit(false);
  });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (!rename.disabled) run(() => updatePeer(device, { rename_to: input.value.trim() }));
  });
  form.append(input, rename, cancel);
  identity.append(form);
  return identity;
}

function deviceCard(device, focused, pending, mounts) {
  const card = element("article", `device-card${focused ? " focused" : ""}`);
  card.dataset.platform = device.platform;
  const head = element("div", "device-head");
  const badge = element("span", "hardware");
  badge.append(hardwareIcon(device));
  const [status, , tone] = connectionStatus(device);
  const version = device.app_version;
  const mismatch = version && version !== state.overview.app_version;
  const versionPill = pill(version ? `v${version}` : "版本未知", mismatch ? "warn" : "muted");
  if (mismatch) versionPill.title = `与本机版本 v${state.overview.app_version} 不同`;
  const statuses = element("div", "row statuses");
  if (focused) statuses.append(focusBadge());
  statuses.append(pill(status, tone, true));
  head.append(badge, deviceIdentity(device, pending), statuses);
  card.append(head);

  const metadata = element("div", "metadata");
  const os = platformName(device.platform);
  const versionText = device.os_version || "";
  const platform = versionText.toLowerCase().startsWith(os.toLowerCase())
    ? versionText : [os, versionText].filter(Boolean).join(" ");
  const network = element("div", "row");
  network.append(element("span", "os", platform), versionPill,
    element("span", "mono", device.addrs?.join(" / ") || (device.is_self ? "本机" : "无地址")));
  const telemetry = element("div", "row");
  if (device.is_self) network.prepend(pill("本机"));
  if (!device.is_self) {
    const rtt = device.rtt_us == null ? "—" : device.rtt_us < 1000
      ? `${device.rtt_us} µs` : `${digits(device.rtt_us / 1000)} ms`;
    const latency = pill(`RTT ${rtt}`);
    latency.prepend(icon("network"));
    telemetry.append(latency, device.udp_fastpath_active ? pill("UDP FastPath", "ok") : pill("UDP 未启用", "warn"));
    const display = primaryDisplay(device);
    const summary = element("span", "display-summary", display?.width && display.height
      ? `${display.width} × ${display.height}${device.displays.length > 1 ? ` +${device.displays.length - 1}` : ""}`
      : "分辨率未知");
    summary.title = device.displays.map(resolution).join("\n");
    summary.prepend(icon("screen"));
    telemetry.append(summary);
  }
  metadata.append(network);
  if (telemetry.childElementCount) metadata.append(telemetry);
  if (!device.is_self && !isOnline(device)) {
    const date = new Date(device.last_seen_unix_ms);
    const lastSeen = device.last_seen_unix_ms && !Number.isNaN(date.valueOf())
      ? lastSeenFormat.format(date) : "暂无";
    metadata.append(element("p", "", `最后在线 ${lastSeen}`));
  }
  card.append(metadata);
  if (device.is_self && device.displays.length) {
    const screens = element("div", "local-displays");
    for (const display of device.displays) {
      const line = displayLine(display, display === primaryDisplay(device));
      line.prepend(icon("screen"));
      if (display.logical_width && display.logical_height) {
        line.append(element("span", "logical", `逻辑 ${display.logical_width} × ${display.logical_height}`));
      }
      screens.append(line);
    }
    card.append(screens);
  }
  if (!device.is_self) {
    const policies = element("div", "device-policies");
    for (const [key, label] of Object.entries(POLICY_LABELS)) {
      const { wrapper, input } = switchControl(label, device.policy[key]);
      input.disabled = Boolean(pending);
      input.dataset.cardControl = key;
      input.addEventListener("change", () => run(() => updatePeer(device, { [key]: input.checked })));
      policies.append(wrapper);
    }
    card.append(policies);
  }

  const actions = element("div", "card-footer");
  const focus = button(device.is_self ? "回本机" : "切换焦点");
  focus.prepend(icon(device.is_self ? "return" : "focus"));
  focus.dataset.cardControl = "focus";
  focus.disabled = state.focusPending || focused
    || (!device.is_self && (!isOnline(device) || !device.policy.kvm_enabled));
  focus.addEventListener("click", () => run(() => changeFocus(selectorFor(device))));
  actions.append(focus);
  for (const mount of mounts) {
    const open = button(`打开盘符 ${mount.drive}`);
    open.prepend(icon("disk"));
    open.addEventListener("click", () => run(() => openDrive(mount.drive)));
    actions.append(open);
  }
  if (!device.is_self) {
    const tuning = button("调整手感", "btn small quiet");
    tuning.prepend(icon("settings"));
    tuning.addEventListener("click", () => {
      $("curve-target").value = device.node_id;
      populateCurveForm();
      showTab("system");
      $("curve-panel").scrollIntoView({ block: "start" });
      $("curve-target").focus({ preventScroll: true });
    });
    actions.append(tuning);
  }
  card.append(actions);
  if (isOnline(device)) {
    const overlay = element("div", "file-overlay", `松开发送到 ${device.device_name}`);
    overlay.prepend(icon("upload"));
    card.append(overlay);
    enableDrop(card, "Files", ({ files }) => queueUpload(selectorFor(device), files), "copy");
  }
  return card;
}

async function updatePeer(device, change) {
  const id = device.node_id;
  if (state.peerPending.has(id)) return;
  const { rename_to, ...policy } = change;
  state.peerPending.set(id, { renaming: Boolean(rename_to), policy });
  renderDevices();
  try {
    const response = await send(`${MANAGE}/peer/policy`, { device: device.device_name, node_id: id, ...change });
    const peer = devices().find((item) => item.node_id === id);
    if (peer && response.config_generation >= state.overview.config_generation) {
      peer.policy = response.policy;
      if (response.renamed_remote?.synced) {
        peer.device_name = rename_to;
        state.names.delete(id);
      }
    }
    commitOverviewFields({}, response.config_generation);
    if (response.renamed_remote) {
      toast(response.renamed_remote.synced ? `设备已改名为 ${rename_to}`
        : response.renamed_remote.message, response.renamed_remote.synced ? "ok" : "warn");
    } else {
      toast(`${device.device_name}的策略已更新`);
    }
  } finally {
    state.peerPending.delete(id);
    renderDevices();
    renderToolTargets();
    updateTopology();
    updateMounts();
  }
}

// Mount drafts and runtime status can change independently.
const MOUNT_STATES = new Map([
  ["mounted", ["已挂载", "ok"]], ["disabled", ["未启用", "warn"]],
  ["drive_in_use", ["盘符冲突", "warn"]], ["win_fsp_unavailable", ["WinFsp 不可用", "warn"]],
  ["unsupported", ["不支持", "warn"]], ["error", ["异常", "danger"]],
]);

function mountFields({ device, drive, label, enabled }) {
  return { device, drive, label: label ?? "", enabled };
}

function normalizeDrive(drive) {
  const match = /^([a-z]):?$/i.exec(drive?.trim());
  return match ? `${match[1].toUpperCase()}:` : drive;
}

function driveOptions() {
  return [...new Set((state.overview?.available_drives ?? []).map(normalizeDrive))].sort();
}

function openDrive(drive) {
  return send(`${MANAGE}/mounts/open`, { drive });
}

function mountRow(row) {
  const tr = element("tr");
  const device = element("select");
  device.setAttribute("aria-label", "挂载设备");
  device.required = true;
  const driveTile = element("div", "drive-tile");
  const drive = element("select");
  driveTile.append(drive);
  drive.setAttribute("aria-label", "盘符");
  drive.required = true;
  const label = element("input");
  label.value = row.label;
  label.placeholder = "默认使用设备名";
  label.setAttribute("aria-label", "卷标名称");
  const { wrapper, input } = switchControl("自动挂载", row.enabled, false);
  const runtime = element("div", "runtime");
  const actions = element("div", "row mount-actions");
  const open = button("打开");
  const remove = button("删除", "btn small danger");
  actions.append(open, remove);
  const headings = $("mount-rows").closest("table").tHead.rows[0].cells;
  const fields = [driveTile, device, label, wrapper, runtime, actions];
  fields.forEach((child, index) => {
    const cell = element("td");
    cell.dataset.label = headings[index].textContent;
    cell.append(child);
    tr.append(cell);
  });
  device.addEventListener("change", () => {
    row.device = device.value;
    markMountDirty();
    renderMountControls();
  });
  drive.addEventListener("change", () => {
    row.drive = drive.value;
    markMountDirty();
    renderMountControls();
  });
  label.addEventListener("input", () => {
    row.label = label.value;
    markMountDirty();
  });
  input.addEventListener("change", () => {
    row.enabled = input.checked;
    markMountDirty();
    renderMountControls();
  });
  open.addEventListener("click", () => run(() => openDrive(normalizeDrive(row.drive))));
  remove.addEventListener("click", () => {
    const model = state.storage;
    const index = model.rows.indexOf(row);
    model.rows.splice(index, 1);
    model.nodes.splice(index, 1);
    tr.remove();
    markMountDirty();
    renderMountControls();
  });
  return { tr, device, drive, label, input, runtime, open, remove };
}

function markMountDirty() {
  state.storage.dirty = true;
  $("mount-dirty").hidden = false;
}

function updateMounts(force = false) {
  const model = state.storage;
  const mounts = state.overview.mounts ?? [];
  const signature = JSON.stringify([state.overview.vfs_enabled, mounts.map(mountFields)]);
  if (force || (!model.busy && !model.dirty && model.signature !== signature)) {
    model.signature = signature;
    model.enabled = state.overview.vfs_enabled;
    model.dirty = false;
    model.rows = mounts.map((mount) => ({ ...mountFields(mount), originalDrive: normalizeDrive(mount.drive) }));
    model.nodes = model.rows.map(mountRow);
    $("mount-rows").replaceChildren(...model.nodes.map(({ tr }) => tr));
  }
  renderMountControls();
}

function renderMountControls() {
  const model = state.storage;
  const available = driveOptions();
  const remoteOptions = peers().map(deviceOption);
  const runtimeMounts = state.overview?.mounts ?? [];
  const mounted = runtimeMounts.filter((mount) => mount.state === "mounted").length;
  $("nav-drives").textContent = mounted;
  $("nav-drives").setAttribute("aria-label", `已挂载 ${mounted} 个盘符`);
  const counts = new Map();
  for (const row of model.rows) {
    const drive = normalizeDrive(row.drive);
    if (row.enabled && drive) counts.set(drive, (counts.get(drive) ?? 0) + 1);
  }
  model.rows.forEach((row, index) => {
    const nodes = model.nodes[index];
    const selected = resolveDevice(row.device);
    const known = selected && !selected.is_self;
    const deviceChoices = [["", "选择设备…"], ...remoteOptions];
    if (row.device && !known) deviceChoices.push([row.device, `${row.device}（已配置）`]);
    setOptions(nodes.device, deviceChoices, known ? selected.node_id : row.device);
    const drive = normalizeDrive(row.drive);
    const driveChoices = [...new Set([row.originalDrive, drive, ...available].filter(Boolean))].sort();
    setOptions(nodes.drive, [["", "选择"], ...driveChoices.map((letter) => [letter, letter])], drive);
    const duplicate = row.enabled && (counts.get(drive) ?? 0) > 1;
    const unavailable = drive && drive !== row.originalDrive && !available.includes(drive);
    const validation = duplicate ? `${drive} 被多个已启用的挂载使用。` : unavailable ? `${drive} 已不在可用盘符列表中。` : "";
    nodes.drive.setCustomValidity(validation);
    nodes.drive.setAttribute("aria-invalid", String(Boolean(validation)));
    const runtime = runtimeMounts.find((item) => normalizeDrive(item.drive) === drive
      && stableSelector(item.device) === stableSelector(row.device));
    nodes.drive.classList.toggle("mounted", runtime?.state === "mounted" && !validation);
    const [status, tone] = runtime ? MOUNT_STATES.get(runtime.state) ?? ["未知状态", "muted"] : ["待应用", "muted"];
    const signature = JSON.stringify([status, tone, runtime?.message, validation]);
    if (nodes.runtime.dataset.status !== signature) {
      nodes.runtime.dataset.status = signature;
      nodes.runtime.replaceChildren(validation ? pill("盘符冲突", "danger", true) : pill(status, tone, true));
      if (runtime?.message) nodes.runtime.append(element("p", "muted", runtime.message));
      if (validation) nodes.runtime.append(element("p", "blocked", validation));
    }
    nodes.open.disabled = model.busy || runtime?.state !== "mounted";
    for (const control of [nodes.device, nodes.drive, nodes.label, nodes.input, nodes.remove]) {
      control.disabled = model.busy;
    }
  });
  const tbody = $("mount-rows");
  if (!model.rows.length && !tbody.children.length) emptyTable(tbody, 6, "暂无设备盘符");
  $("mount-dirty").hidden = !model.dirty;
  $("vfs-enabled").checked = model.enabled;
  $("vfs-enabled").disabled = model.busy;
  $("mount-add").disabled = model.busy || !remoteOptions.length;
  $("mount-save").disabled = model.busy;
  $("mount-save").textContent = model.busy ? "正在应用盘符…" : "应用并立即生效（免重启）";
  $("available-drives").textContent = `可用盘符  ${available.join("  ") || "—"}`;
  const wakeChoices = [["", "不分配"], ...available.map((drive) => [drive, drive])];
  if (state.androidDrive && !available.includes(state.androidDrive)) {
    wakeChoices.push([state.androidDrive, `${state.androidDrive}（已不可用）`]);
  }
  setOptions($("wake-drive"), wakeChoices, state.androidDrive);
}

function addMount() {
  const model = state.storage;
  const selected = new Set(model.rows.map((row) => normalizeDrive(row.drive)));
  const draft = {
    device: peers()[0]?.node_id ?? "",
    drive: driveOptions().find((drive) => !selected.has(drive)) ?? "",
    originalDrive: "", label: "", enabled: true,
  };
  if (!model.nodes.length) $("mount-rows").replaceChildren();
  const nodes = mountRow(draft);
  model.rows.push(draft);
  model.nodes.push(nodes);
  $("mount-rows").append(nodes.tr);
  markMountDirty();
  renderMountControls();
  nodes.device.focus();
}

async function saveMounts() {
  const model = state.storage;
  const mounts = model.rows.map((row) => ({
    device: row.device,
    drive: normalizeDrive(row.drive),
    label: row.label.trim() || (nodeId(row.device) ? resolveDevice(row.device)?.device_name : undefined),
    enabled: row.enabled,
  }));
  model.busy = true;
  renderMountControls();
  try {
    const data = await send(`${MANAGE}/mounts/apply`, { mounts, vfs_enabled: model.enabled });
    const { mounts: runtime, available_drives, vfs_enabled, config_generation } = data;
    commitOverviewFields({ mounts: runtime, available_drives, vfs_enabled }, config_generation);
    updateMounts(true);
    renderDevices();
    toast("盘符配置已应用");
  } finally {
    model.busy = false;
    renderMountControls();
  }
}

// Windows and Android management.
function renderAutostart() {
  const current = state.autostart;
  const control = $("autostart-enabled");
  control.checked = Boolean(current?.enabled);
  control.disabled = !current?.supported || state.autostartBusy;
  const sync = $("autostart-sync");
  sync.hidden = !current?.supported || !current.enabled || current.in_sync;
  sync.disabled = state.autostartBusy;
  const label = $("autostart-status");
  label.textContent = state.autostartBusy ? "正在更新…" : !current ? "正在读取"
    : !current.supported ? "当前平台不支持"
      : !current.enabled ? "未开启" : current.in_sync ? "已开启且路径一致" : "已开启但路径待同步";
  label.className = `pill pill-${!current ? "muted" : current.enabled && current.in_sync ? "ok" : "warn"}`;
  $("autostart-details").hidden = !current?.command;
  $("autostart-command").textContent = current?.command ?? "";
}

async function refreshAutostart() {
  const request = ++state.autostartRequest;
  const status = await apiFetch(`${MANAGE}/autostart`);
  if (request !== state.autostartRequest || state.autostartBusy) return;
  state.autostart = status;
  renderAutostart();
}

async function saveAutostart(enabled) {
  if (state.autostartBusy) return;
  state.autostartRequest++;
  state.autostartBusy = true;
  renderAutostart();
  try {
    state.autostart = await send(`${MANAGE}/autostart`, { enabled });
    commitOverviewFields({ autostart: state.autostart });
    toast(state.autostart.enabled ? "开机自启动已更新" : "开机自启动已关闭");
  } finally {
    state.autostartBusy = false;
    renderAutostart();
  }
}

function acceptConfig(config, generation) {
  if (generation < state.configGeneration) return;
  state.config = config;
  state.configGeneration = generation;
  recordGeneration(generation);
  for (const id of ["basics-fields", "curve-fields", "rules-fields"]) {
    if (!$(id).dataset.ready) {
      $(id).disabled = false;
      $(id).dataset.ready = "true";
    }
  }
  if (!state.basicsDirty) populateBasics();
  populateCurveForm();
  if (!state.rulesDirty) loadRules();
}

async function refreshConfig() {
  const request = ++state.configRequest;
  const data = await apiFetch(CONFIG);
  if (request === state.configRequest) acceptConfig(data.config, data.generation);
}

async function patchConfig(patch) {
  const data = await send(`${API}/config`, patch, "PATCH");
  acceptConfig(data.effective_config, data.generation);
  const fields = data.generation >= (state.overview?.config_generation ?? 0)
    ? { kvm_enabled: data.effective_config.kvm.enabled } : {};
  commitOverviewFields(fields, data.generation);
  toast(`设置已生效 · 配置 #${data.generation}`);
}

function populateBasics() {
  const form = $("basics-form").elements;
  const { kvm, power } = state.config;
  for (const name of ["panic_hotkey", "edge_dwell_ms", "corner_deadzone_px"]) form[name].value = kvm[name];
  for (const name of ["activity_idle_threshold_secs", "pulse_interval_secs"]) form[name].value = power[name];
  form.udp_fastpath.checked = kvm.udp_fastpath;
  form.only_on_ac_power.checked = power.only_on_ac_power;
  form.broadcast_activity.value = power.broadcast_activity == null ? "" : String(power.broadcast_activity);
}

async function saveBasics() {
  const form = $("basics-form").elements;
  const broadcast = form.broadcast_activity.value;
  const patch = {
    kvm: {
      panic_hotkey: form.panic_hotkey.value.trim(),
      edge_dwell_ms: form.edge_dwell_ms.valueAsNumber,
      corner_deadzone_px: form.corner_deadzone_px.valueAsNumber,
      udp_fastpath: form.udp_fastpath.checked,
    },
    power: {
      broadcast_activity: broadcast ? broadcast === "true" : null,
      activity_idle_threshold_secs: form.activity_idle_threshold_secs.valueAsNumber,
      pulse_interval_secs: form.pulse_interval_secs.valueAsNumber,
      only_on_ac_power: form.only_on_ac_power.checked,
    },
  };
  await whileBusy($("basics-form").querySelector("[type=submit]"), "正在保存…", async () => {
    $("basics-fields").disabled = true;
    try {
      await patchConfig(patch);
      state.basicsDirty = false;
      populateBasics();
    } finally {
      $("basics-fields").disabled = false;
    }
  });
}

async function exportConfig() {
  const { config } = await apiFetch(CONFIG);
  const file = new Blob([JSON.stringify(config, null, 2) + "\n"], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = element("a");
  link.href = url;
  link.download = "lanx-config-backup.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function discoveryRow(label, title, detail, action, tone, fill) {
  const result = element("div", "discovery-row");
  const info = element("div");
  info.append(pill(label, tone), element("p", "", title), element("p", "muted mono", detail));
  const choose = button(action);
  choose.addEventListener("click", fill);
  result.append(info, choose);
  return result;
}

async function scanAndroid() {
  const scan = $("android-scan");
  try {
    await whileBusy(scan, "正在扫描…", async () => {
      const data = await apiFetch(`${MANAGE}/android/status`);
      const adb = $("adb-badge");
      adb.className = `pill pill-${data.adb_supported ? "ok" : "warn"}`;
      const adbStatus = data.adb_supported ? "可用" : data.adb_available ? "版本或功能不受支持（需要 33 及以上）" : "未找到";
      adb.textContent = `ADB${data.adb_version ? ` ${data.adb_version}` : ""} · ${adbStatus}`;
      adb.title = data.adb_path ?? "";
      const binary = $("binary-badge");
      binary.className = `pill pill-${data.binary_available ? "ok" : "warn"}`;
      binary.textContent = `ARM64 二进制 · ${data.binary_available ? "就绪" : "未编译"}`;
      binary.title = data.binary_path ?? "";
      notice($("adb-error"), data.adb_error, "warn");

      const wake = $("wake-form").elements;
      const pair = $("pair-form").elements;
      const rows = data.mdns_services.map((service) => {
        const pairing = service.service_type.startsWith("_adb-tls-pairing.");
        const connect = service.service_type.startsWith("_adb-tls-connect.");
        const type = pairing ? "无线配对" : connect ? "无线连接" : service.service_type;
        return discoveryRow(type, service.instance, service.addr, pairing ? "填入配对" : "填入唤醒",
          pairing ? "warn" : "muted", () => {
            if (pairing) {
              $("pair-details").open = true;
              pair.addr.value = service.addr;
              pair.code.focus();
            } else {
              wake.addr.value = service.addr;
              wake.serial.value = "";
              wake.addr.focus();
            }
          });
      });
      for (const device of data.connected_devices) {
        const [label, tone] = device.state === "device" ? ["已连接", "ok"]
          : device.state === "offline" ? ["离线", "warn"]
            : device.state === "unauthorized" ? ["未授权", "warn"] : [device.state, "warn"];
        rows.push(discoveryRow(label, device.model || device.device || device.serial, device.serial, "填入 Serial", tone, () => {
          wake.serial.value = device.serial;
          wake.addr.value = "";
          wake.serial.focus();
        }));
      }
      $("android-discovery").replaceChildren(...(rows.length ? rows : [element("p", "muted", "暂无无线调试服务或已连接设备。")]));
    });
  } catch (error) {
    notice($("adb-error"), `扫描失败：${error.message}`, "danger");
  }
}

function optionalText(input) { return input.value.trim() || undefined; }

async function wakeAndroid(form) {
  const fields = form.elements;
  const data = {
    addr: optionalText(fields.addr),
    serial: optionalText(fields.serial),
    device_name: optionalText(fields.device_name),
    push_binary: fields.push_binary.checked,
    sync_config: fields.sync_config.checked,
    neighbor_top: optionalText(fields.neighbor_top),
    assign_drive: optionalText(fields.assign_drive),
    drive_label: optionalText(fields.drive_label),
  };
  const output = $("wake-result");
  const steps = $("wake-steps");
  if (!data.addr && !data.serial) {
    notice(output, "请填写连接地址或已连接设备的 Serial。", "warn");
    fields.addr.focus();
    return;
  }
  if (data.assign_drive && !driveOptions().includes(data.assign_drive)) {
    notice(output, `${data.assign_drive} 已不可用，请重新选择盘符。`, "warn");
    return;
  }
  steps.hidden = true;
  notice(output, "正在通过 ADB 启动 LANX…");
  await whileBusy(form.querySelector("[type=submit]"), "正在唤醒…", async () => {
    try {
      const result = await send(`${MANAGE}/android/wake`, data);
      const waiting = result.ok && !result.mesh_online;
      const message = waiting
        ? `${result.pid ? `进程已拉起（PID ${result.pid}）` : "进程已拉起"}，正在等待局域网自动发现上线...`
        : [result.message, result.pid && `PID ${result.pid}`, result.serial, result.device_name].filter(Boolean).join(" · ");
      notice(output, message || "ADB 已返回结果", waiting ? "warn" : result.ok ? "ok" : "danger");
      steps.replaceChildren(...result.steps.map((step) => element("li", "", step)));
      steps.hidden = !result.steps.length;
      if (result.ok) scheduleOverview();
      if (waiting) {
        setTimeout(scheduleOverview, 2000);
        setTimeout(scheduleOverview, 6000);
      }
    } catch (error) {
      notice(output, `唤醒失败：${error.message}`, "danger");
    }
  });
}

async function pairAndroid(form) {
  const fields = form.elements;
  const output = $("pair-result");
  const addr = fields.addr.value.trim();
  const code = fields.code.value.trim();
  await whileBusy(form.querySelector("[type=submit]"), "正在配对…", async () => {
    try {
      const result = await send(`${MANAGE}/android/pair`, { addr, code });
      notice(output, result.message || (result.ok ? "配对成功" : "配对失败"), result.ok ? "ok" : "danger");
      if (result.ok && fields.code.value === code) fields.code.value = "";
    } catch (error) {
      notice(output, `配对失败：${error.message}`, "danger");
    }
  });
}

// Sensitivity profiles and hotkey mappings.
const CURVE_RANGES = {
  base_gain: [.01, 20], accel_factor: [0, 10], accel_exponent: [.01, 10],
  speed_threshold: [0, 25], max_multiplier: [1, 20], scroll_gain_y: [.01, 20],
};
const HOTKEY_PROFILES = [
  ["", "自动（按平台）"], ["win_to_mac", "Windows → macOS"],
  ["desktop_to_android", "桌面 → Android"], ["none", "关闭内置映射"],
];

function curveTargetOptions() {
  const select = $("curve-target");
  const base = [["default", "默认配置"], ["macos", "macOS"], ["android", "Android"]];
  const entries = [...base, ...peers().map(deviceOption)];
  if (select.value && !entries.some(([key]) => key === select.value)) entries.push([select.value, select.selectedOptions[0].textContent]);
  setOptions(select, entries);
}

function configuredCurve(target) {
  const kvm = state.config.kvm;
  const overrides = kvm.per_target_overrides ?? {};
  const device = resolveDevice(target);
  const caseInsensitiveKey = (key) => key && Object.keys(overrides).find((entry) => entry.toLowerCase() === key.toLowerCase());
  const exact = target === "default" ? "" : caseInsensitiveKey(target);
  const name = device && caseInsensitiveKey(device.device_name);
  const platform = device && caseInsensitiveKey(device.platform);
  const override = overrides[exact || name || platform] ?? {};
  return { ...kvm.sensitivity_default, ...override, patchKey: exact || target };
}

function populateCurveForm() {
  curveTargetOptions();
  if (!state.config) return;
  const form = $("curve-form").elements;
  const profile = state.curveDrafts.get(form.target.value) ?? configuredCurve(form.target.value);
  form.mode.value = profile.mode;
  for (const [key, [min, max]] of Object.entries(CURVE_RANGES)) {
    form[key].min = Math.min(min, profile[key]);
    form[key].max = Math.max(max, profile[key]);
    form[key].value = profile[key];
  }
  form.invert_scroll_y.checked = profile.invert_scroll_y;
  const selected = profile.hotkey_profile ?? "";
  const options = HOTKEY_PROFILES.some(([key]) => key === selected) ? HOTKEY_PROFILES
    : [...HOTKEY_PROFILES, [selected, selected]];
  setOptions(form.hotkey_profile, options, selected);
  form.hotkey_profile.disabled = form.target.value === "default";
  updateCurve(readCurveForm());
}

function readCurveForm() {
  const form = $("curve-form").elements;
  const profile = {};
  for (const key of Object.keys(CURVE_RANGES)) profile[key] = form[key].valueAsNumber;
  return { ...profile, mode: form.mode.value, invert_scroll_y: form.invert_scroll_y.checked,
    hotkey_profile: form.hotkey_profile.value || null };
}

function updateCurve(profile) {
  for (const output of $("curve-form").querySelectorAll("[data-range]")) {
    const range = $("curve-form").elements[output.dataset.range];
    const fraction = (range.valueAsNumber - range.min) / (range.max - range.min);
    range.closest(".range-field").style.setProperty("--progress", fraction);
    output.textContent = digits(profile[output.dataset.range]);
  }
  curveCanvas.setProfile(profile);
}

async function saveCurve() {
  const target = $("curve-target").value;
  const { hotkey_profile, ...profile } = readCurveForm();
  const { patchKey, scroll_gain_x } = configuredCurve(target);
  const kvm = target === "default" ? { sensitivity_default: profile }
    : { per_target_overrides: { [patchKey]: { ...profile, scroll_gain_x, hotkey_profile } } };
  await whileBusy($("curve-form").querySelector("[type=submit]"), "正在保存…", async () => {
    $("curve-fields").disabled = true;
    try {
      await patchConfig({ kvm });
      state.curveDrafts.delete(target);
      populateCurveForm();
    } finally {
      $("curve-fields").disabled = false;
    }
  });
}

function emptyTable(body, columns, text) {
  const cell = element("td", "empty", text);
  cell.colSpan = columns;
  const row = element("tr");
  row.append(cell);
  body.replaceChildren(row);
}

function loadRules() {
  state.rules = state.config.kvm.custom_hotkey_rules.map((rule) => ({ ...rule }));
  renderRules();
}

function renderRules() {
  const body = $("hotkey-tbody");
  const columns = { id: "规则名称", target: "目标设备或平台", from: "原快捷键", to: "转换为" };
  const rows = state.rules.map((rule, index) => {
    const row = element("tr");
    for (const [key, label] of Object.entries(columns)) {
      const input = element("input", "mono");
      input.setAttribute("aria-label", label);
      input.required = key !== "target";
      input.value = rule[key];
      input.addEventListener("input", () => {
        rule[key] = input.value;
        state.rulesDirty = true;
      });
      row.appendChild(element("td")).append(input);
    }
    const remove = button("删除", "btn small danger");
    remove.addEventListener("click", () => {
      state.rules.splice(index, 1);
      state.rulesDirty = true;
      renderRules();
    });
    row.appendChild(element("td")).append(remove);
    return row;
  });
  if (rows.length) body.replaceChildren(...rows);
  else emptyTable(body, 5, "暂无自定义规则");
}

async function saveRules() {
  const rules = state.rules.map(({ id, target, from, to }) => ({
    id: id.trim(), target: target.trim(), from: from.trim(), to: to.trim(),
  }));
  await whileBusy($("rules-form").querySelector("[type=submit]"), "正在保存…", async () => {
    $("rules-fields").disabled = true;
    try {
      await patchConfig({ kvm: { custom_hotkey_rules: rules } });
      state.rulesDirty = false;
      loadRules();
    } finally {
      $("rules-fields").disabled = false;
    }
  });
}

// Transfers, remote tools, and diagnostics.
const TRANSFER_STATUS = new Map([
  ["pending", ["等待中", "muted"]], ["in_progress", ["传输中", "muted"]],
  ["completed", ["已完成", "ok"]], ["failed", ["失败", "danger"]], ["cancelled", ["已取消", "warn"]],
]);
const TELEMETRY_KIND = new Map([
  ["mouse_move", "鼠标移动"], ["mouse_button", "鼠标按键"], ["mouse_scroll", "滚轮"],
  ["key", "键盘"], ["screen_switch", "跨屏"], ["panic", "紧急回本机"],
]);

function renderToolTargets() {
  const onlinePeers = peers().filter(isOnline);
  const local = localDevice();
  const onlineOptions = [local ? deviceOption(local) : ["self", "本机"], ...onlinePeers.map(deviceOption)];
  const preferred = onlinePeers[0]?.node_id ?? "self";
  for (const id of ["upload-target", "clip-device", "tools-device", "telemetry-device"]) {
    const select = $(id);
    const previous = select.value;
    setOptions(select, onlineOptions, previous || (id === "upload-target" || id === "telemetry-device" ? preferred : "self"));
  }
  $("file-dropzone").disabled = !state.overview;
  $("telemetry-test").disabled = !state.overview || state.telemetryBusy;
  curveTargetOptions();
}

async function uploadFiles(target, files) {
  const status = $("upload-status");
  for (const file of files) {
    status.textContent = `正在发送 ${file.name}（${file.size} 字节）至 ${deviceName(target)}…`;
    const form = new FormData();
    form.append("file", file, file.name);
    try {
      const response = await apiFetch(`${API}/transfers/upload?target=${encodeURIComponent(target)}`, { method: "POST", body: form });
      const complete = response.status === "completed";
      const [label, tone] = TRANSFER_STATUS.get(response.status) ?? [response.status, "muted"];
      status.textContent = `${file.name} · ${label} · ${response.saved_paths?.[0] || deviceName(target)}`;
      toast(`${file.name} ${complete ? "已发送" : `· ${label}`}`, tone === "muted" ? "" : tone);
    } catch (error) {
      status.textContent = `${file.name} 发送失败：${error.message}`;
      toast(status.textContent, "danger");
    }
  }
  await refreshTransfers();
}

function queueUpload(target, fileList) {
  const files = [...fileList];
  if (files.length) run(() => uploadFiles(target, files));
}

function rowWithCells(cells) {
  const row = element("tr");
  for (const content of cells) row.appendChild(element("td")).append(content);
  return row;
}

function renderTransfers() {
  const tbody = $("transfers-tbody");
  if (!state.transfers.size) {
    emptyTable(tbody, 7, "暂无传输记录");
    return;
  }
  const rows = [...state.transfers.values()].reverse().map((transfer) => {
    const [label, tone] = TRANSFER_STATUS.get(transfer.status) ?? [transfer.status, "muted"];
    const progress = element("progress");
    progress.max = 100;
    progress.value = transfer.total_bytes > 0
      ? Math.max(0, Math.min(100, transfer.bytes_transferred / transfer.total_bytes * 100))
      : Number(transfer.status === "completed") * 100;
    progress.setAttribute("aria-label", "传输进度");
    const percentage = element("div", "progress-cell mono");
    percentage.append(progress, `${Math.round(progress.value)}%`);
    return rowWithCells([
      element("span", "mono", transfer.transfer_id),
      transfer.direction === "receive" ? "接收" : "发送",
      deviceName(transfer.target_device),
      pill(label, tone), percentage, `${digits(transfer.throughput_mbps ?? 0, 1)} MiB/s`,
      [transfer.error, ...(transfer.saved_paths ?? [])].filter(Boolean).join(" · ") || "—",
    ]);
  });
  tbody.replaceChildren(...rows);
}

async function refreshTransfers() {
  const revision = state.transferRevision;
  const transfers = await apiFetch(`${API}/transfers`);
  if (revision === state.transferRevision) {
    state.transfers = new Map(transfers.map((item) => [item.transfer_id, item]));
  } else {
    for (const item of transfers) {
      if (!state.transfers.has(item.transfer_id)) state.transfers.set(item.transfer_id, item);
    }
  }
  queueToolsRender();
}

function pngUrl(base64) {
  if (typeof base64 !== "string" || !base64 || /[^A-Za-z0-9+/=]/.test(base64)) {
    throw new Error("未收到有效的 PNG 图片");
  }
  return `data:image/png;base64,${base64}`;
}

async function readClipboard(format) {
  const target = $("clip-device").value || "self";
  const query = new URLSearchParams({ device: target, format });
  const response = await apiFetch(`${API}/clipboard?${query}`);
  const image = response.format === "image_png_base64";
  if (image) $("clip-img").src = pngUrl(response.content);
  else $("clip-text").value = response.content;
  $("clip-img").hidden = !image;
  $("clip-meta").textContent = `${deviceName(target)} · ${image ? "PNG" : "文本"} · ${response.byte_len} 字节`;
}

async function pushClipboard() {
  const device = $("clip-device").value || "self";
  const response = await send(`${API}/clipboard`, { device, format: "text", content: $("clip-text").value });
  $("clip-meta").textContent = `已向 ${deviceName(device)} 推送 ${response.byte_len} 字节文本`;
  $("clip-img").hidden = true;
}

async function runCommand(form) {
  const cmd = form.elements.cmd.value.trim();
  if (!cmd) return;
  const device = $("tools-device").value || "self";
  const meta = $("exec-meta");
  const output = $("exec-output");
  output.hidden = true;
  meta.textContent = `正在 ${deviceName(device)} 上执行…`;
  await whileBusy(form.querySelector("[type=submit]"), "执行中…", async () => {
    try {
      const result = await send(`${API}/exec`, { device, cmd });
      meta.textContent = [`退出码 ${result.exit_code}`, `${result.duration_ms} ms`,
        result.timed_out && "超时", result.truncated && "输出已截断"].filter(Boolean).join(" · ");
      output.textContent = [result.stdout, result.stderr && `标准错误\n${result.stderr}`].filter(Boolean).join("\n") || "无输出";
      output.hidden = false;
    } catch (error) {
      meta.textContent = `执行失败：${error.message}`;
    }
  });
}

async function takeScreenshot() {
  const device = $("tools-device").value || "self";
  const meta = $("screen-meta");
  const preview = $("screen-preview");
  const download = $("screen-download");
  preview.hidden = true;
  download.hidden = true;
  meta.textContent = `正在获取 ${deviceName(device)} 的截屏…`;
  await whileBusy($("screen-capture"), "正在截屏…", async () => {
    try {
      const response = await send(`${API}/screenshot`, { device, display_index: 0, max_width: 1920 });
      const url = pngUrl(response.data_base64);
      preview.src = url;
      download.href = url;
      preview.hidden = false;
      download.hidden = false;
      meta.textContent =
        `原始 ${response.native_width} × ${response.native_height} · 逻辑 ${response.logical_width} × ${response.logical_height} · 缩放 ${response.scale_factor}×`;
    } catch (error) {
      meta.textContent = `截屏失败：${error.message}`;
    }
  });
}

function mergeTelemetry(records) {
  const keyed = new Map(state.telemetry.map((record) => [record.seq, record]));
  for (const record of records) keyed.set(record.seq, record);
  state.telemetry = [...keyed.values()].sort((a, b) => b.seq - a.seq).slice(0, 120);
  queueToolsRender();
}

function renderTelemetry() {
  const rows = state.telemetry.map((record) => {
    const capture = record.capture ?? {};
    const transform = record.transform ?? {};
    const relative = record.kind === "mouse_move" || record.kind === "mouse_scroll";
    const raw = relative ? `${capture.dx_raw ?? 0}, ${capture.dy_raw ?? 0}` : capture.key_name || "—";
    const gain = transform.applied_gain == null ? "" : ` (${digits(transform.applied_gain)}×)`;
    const out = relative ? `${transform.dx_out ?? 0}, ${transform.dy_out ?? 0}${gain}` : transform.key_name_out || "—";
    const latency = record.remote_inject?.one_way_est_us;
    const label = TELEMETRY_KIND.get(record.kind) ?? record.kind;
    return rowWithCells([
      element("span", "mono", record.seq), pill(record.synthetic ? `${label} · 合成` : label),
      element("span", "mono", raw), element("span", "mono", out), transform.matched_hotkey_rule ?? "—",
      latency == null ? "—" : `${latency} µs`,
    ]);
  });
  if (rows.length) $("telemetry-tbody").replaceChildren(...rows);
  else emptyTable($("telemetry-tbody"), 6, "暂无输入事件");

  const gains = state.telemetry.map((record) => record.transform?.applied_gain).filter(Number.isFinite);
  const acks = state.telemetry.filter((record) => record.remote_inject?.ack_received);
  const latencies = acks.map((record) => record.remote_inject.one_way_est_us).filter(Number.isFinite).sort((a, b) => a - b);
  $("kpi-events").textContent = state.telemetry.length;
  $("kpi-mean-gain").textContent = gains.length ? `${digits(gains.reduce((sum, gain) => sum + gain, 0) / gains.length)}×` : "—";
  $("kpi-max-gain").textContent = gains.length ? `${digits(Math.max(...gains))}×` : "—";
  $("kpi-p50").textContent = latencies.length ? `${latencies[Math.floor(latencies.length / 2)]} µs` : "—";
  $("kpi-loss").textContent = state.telemetry.length ? `${digits((1 - acks.length / state.telemetry.length) * 100, 1)}%` : "—";
}

async function testTelemetry() {
  const device = $("telemetry-device").value || "self";
  state.telemetryBusy = true;
  try {
    await whileBusy($("telemetry-test"), "测试中…", async () => {
      const result = await send(`${API}/input/inject`, {
        device, route_via_kvm: true,
        steps: [
          { op: "move_rel", dx: 12, dy: -4 }, { op: "move_rel", dx: 18, dy: 6 },
          { op: "key_chord", chord: "Ctrl+C" },
        ],
      });
      const telemetry = await apiFetch(`${API}/telemetry/input?wait_ms=0&max_events=50`);
      mergeTelemetry(telemetry.events);
      toast(`已向 ${deviceName(device)} 注入 ${result.steps_executed} 个合成事件`);
    });
  } finally {
    state.telemetryBusy = false;
  }
}

function renderEventLog() {
  $("event-count").textContent = `${state.events.length} 条`;
  if (!state.events.length) {
    emptyTable($("event-log"), 3, "暂无事件");
    return;
  }
  $("event-log").replaceChildren(...state.events.map(({ time, name, data }) => rowWithCells([
    element("span", "mono", time), pill(name),
    element("span", "mono", JSON.stringify(data)?.slice(0, 320) ?? "—"),
  ])));
}

let toolsTimer;
function queueToolsRender() {
  if (state.tab !== "tools" || toolsTimer != null) return;
  toolsTimer = setTimeout(() => {
    toolsTimer = null;
    if (state.tab !== "tools") return;
    renderTransfers();
    renderTelemetry();
    renderEventLog();
  }, 80);
}

const OVERVIEW_EVENTS = new Set([
  "peer.connected", "peer.disconnected", "peer.updated", "kvm.focus_changed",
  "config.reloaded", "config.updated", "ws.lagged",
]);
const WS_TOPICS = ["peer.connected", "peer.disconnected", "config.reloaded"];

function updateSubscription() {
  if (state.ws?.readyState !== WebSocket.OPEN) return;
  const operation = state.telemetrySubscribed ? "subscribe" : "unsubscribe";
  state.ws.send(JSON.stringify({ [operation]: ["telemetry.input", "input.telemetry"] }));
}

function showConnection(connected) {
  const control = $("ws-status");
  control.className = `pill pill-${connected ? "ok" : "warn"}`;
  control.lastElementChild.textContent = connected ? "实时连接" : "重连中";
}

function connectWebSocket() {
  const url = new URL(`${API}/ws`, location.href);
  url.protocol = location.protocol === "https:" ? "wss:" : "ws:";
  // Browser WebSocket handshakes use the gateway's session query parameter.
  url.searchParams.set("session", SESSION_TOKEN);
  const ws = new WebSocket(url);
  state.ws = ws;
  ws.addEventListener("open", () => {
    showConnection(true);
    ws.send(JSON.stringify({ subscribe: WS_TOPICS }));
    if (state.telemetrySubscribed) updateSubscription();
    scheduleOverview();
    run(refreshTransfers);
  });
  ws.addEventListener("close", () => {
    showConnection(false);
    setTimeout(connectWebSocket, 2000);
  });
  ws.addEventListener("message", ({ data: message }) => {
    let envelope;
    try {
      envelope = JSON.parse(message);
    } catch {
      return;
    }
    const { event, data } = envelope ?? {};
    if (typeof event !== "string") return;
    state.events.unshift({ time: new Date().toLocaleTimeString("zh-CN", { hour12: false }), name: event, data });
    if (state.events.length > 80) state.events.pop();
    if (OVERVIEW_EVENTS.has(event)) scheduleOverview();
    if (event === "transfer.progress" && data?.transfer_id) {
      state.transfers.set(data.transfer_id, data);
      state.transferRevision++;
    }
    if ((event === "input.telemetry" || event === "telemetry.input") && Number.isFinite(data?.seq)) {
      mergeTelemetry([data]);
    }
    queueToolsRender();
  });
}

function click(id, action) {
  $(id).addEventListener("click", () => run(action));
}

function submit(id, action) {
  $(id).addEventListener("submit", (event) => {
    event.preventDefault();
    const form = event.currentTarget;
    run(() => action(form));
  });
}

function bindControls() {
  bindAudio();
  let initialTheme = "light";
  try {
    if (localStorage.getItem("lanx-theme") === "dark") initialTheme = "dark";
  } catch { /* Storage may be disabled. Keep the paper theme. */ }
  setTheme(initialTheme);
  for (const choice of $("theme-toggle").querySelectorAll("button")) {
    choice.addEventListener("click", () => {
      const theme = choice.dataset.themeChoice;
      setTheme(theme);
      try {
        localStorage.setItem("lanx-theme", theme);
      } catch { /* The live theme still works for this tab. */ }
    });
  }

  // A monitor change can alter pixel density without resizing the CSS box.
  function watchDensity() {
    const query = matchMedia(`(resolution: ${window.devicePixelRatio}dppx)`);
    query.addEventListener("change", () => {
      topoCanvas.render();
      curveCanvas.render();
      watchDensity();
    }, { once: true });
  }
  watchDensity();

  const vertical = matchMedia("(min-width: 900px)");
  const orientTabs = () => document.querySelector("[role=tablist]")
    .setAttribute("aria-orientation", vertical.matches ? "vertical" : "horizontal");
  vertical.addEventListener("change", orientTabs);
  orientTabs();
  const tabs = [...document.querySelectorAll("[role=tab]")];
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => showTab(tab.dataset.tab));
    tab.addEventListener("keydown", (event) => {
      const previous = (index + tabs.length - 1) % tabs.length;
      const next = (index + 1) % tabs.length;
      const moves = { ArrowLeft: previous, ArrowRight: next, Home: 0, End: tabs.length - 1 };
      if (vertical.matches) Object.assign(moves, { ArrowUp: previous, ArrowDown: next });
      if (!Object.hasOwn(moves, event.key)) return;
      event.preventDefault();
      showTab(tabs[moves[event.key]].dataset.tab, true);
    });
  });

  click("overview-refresh", async () => {
    const control = $("overview-refresh");
    control.disabled = true;
    try {
      await Promise.all([refreshOverview(), state.tab === "tools" && refreshTransfers(),
        state.tab === "system" && refreshConfig()]);
    } finally {
      control.disabled = false;
    }
  });
  click("kvm-toggle", async () => {
    state.kvmPending = true;
    renderHeader();
    try {
      await patchConfig({ kvm: { enabled: !state.overview.kvm_enabled } });
    } finally {
      state.kvmPending = false;
      renderHeader();
    }
  });
  click("focus-reset", () => changeFocus("self"));

  click("mode-neighbors", () => changeTopologyMode("neighbors"));
  click("mode-screens", () => changeTopologyMode("screens"));
  $("sync-remote").addEventListener("change", renderTopology);
  click("topology-save", saveTopology);
  click("screen-fit", () => topoCanvas.fitToView());
  click("screen-arrange", () => {
    setScreens(arrangedScreens());
    markTopologyDirty();
    renderScreenControls();
  });
  $("screen-device").addEventListener("change", renderScreenControls);
  click("screen-add", () => {
    const device = resolveDevice($("screen-device").value);
    if (!device) return;
    const screens = topoCanvas.getScreens();
    const add = deviceScreens(device).filter((candidate) =>
      !screens.some((rect) => rect.device === candidate.device && rect.display_index === candidate.display_index));
    setScreens(appendScreens(screens, add));
    markTopologyDirty();
    renderScreenControls();
  });
  click("screen-remove", () => topoCanvas.removeSelected());
  for (const edge of Object.keys(DIRECTIONS)) {
    enableDrop($(`edge-${edge}`), DEVICE_DRAG, (data) => {
      const selector = data.getData(DEVICE_DRAG);
      if (resolveDevice(selector) || Object.values(state.topology.neighbors).includes(selector)) moveNeighbor(selector, edge);
    }, "move", () => !state.topology.busy);
  }
  enableDrop($("device-dock"), DEVICE_DRAG, (data) => moveNeighbor(data.getData(DEVICE_DRAG), ""),
    "move", () => !state.topology.busy);

  $("vfs-enabled").addEventListener("change", (event) => {
    state.storage.enabled = event.target.checked;
    markMountDirty();
  });
  $("wake-drive").addEventListener("change", (event) => { state.androidDrive = event.target.value; });
  $("wake-form").elements.neighbor_top.addEventListener("input", (event) => {
    event.target.dataset.initialized = "true";
  });
  click("mount-add", addMount);
  submit("mount-form", saveMounts);

  $("autostart-enabled").addEventListener("change", (event) => {
    const enabled = event.target.checked;
    run(() => saveAutostart(enabled));
  });
  click("autostart-sync", () => saveAutostart(true));
  $("basics-form").addEventListener("input", () => { state.basicsDirty = true; });
  submit("basics-form", saveBasics);
  click("config-export", exportConfig);
  click("android-scan", scanAndroid);
  submit("wake-form", wakeAndroid);
  submit("pair-form", pairAndroid);

  $("curve-form").addEventListener("input", (event) => {
    if (event.target === $("curve-target")) return;
    const profile = readCurveForm();
    state.curveDrafts.set($("curve-target").value, profile);
    updateCurve(profile);
  });
  $("curve-target").addEventListener("change", populateCurveForm);
  submit("curve-form", saveCurve);
  click("rule-add", () => {
    let suffix = state.rules.length + 1;
    while (state.rules.some((rule) => rule.id === `rule_${suffix}`)) suffix++;
    state.rules.push({ id: `rule_${suffix}`, target: "macos", from: "Ctrl+C", to: "Cmd+C" });
    state.rulesDirty = true;
    renderRules();
    $("hotkey-tbody").lastElementChild.querySelector("input").focus();
  });
  submit("rules-form", saveRules);

  const picker = $("file-picker");
  click("file-dropzone", () => picker.click());
  picker.addEventListener("change", () => {
    queueUpload($("upload-target").value || "self", picker.files);
    picker.value = "";
  });
  enableDrop($("file-dropzone"), "Files", ({ files }) => queueUpload($("upload-target").value || "self", files),
    "copy", () => !$("file-dropzone").disabled);
  for (const eventName of ["dragover", "drop"]) {
    document.addEventListener(eventName, (event) => {
      if (event.dataTransfer?.types.includes("Files")) event.preventDefault();
    });
  }
  click("transfers-refresh", refreshTransfers);
  click("clip-get", () => readClipboard("text"));
  click("clip-png", () => readClipboard("image_png_base64"));
  click("clip-set", pushClipboard);
  submit("exec-form", runCommand);
  click("screen-capture", takeScreenshot);
  click("telemetry-toggle", () => {
    state.telemetrySubscribed = !state.telemetrySubscribed;
    $("telemetry-toggle").textContent = state.telemetrySubscribed ? "停止订阅" : "订阅实时流";
    $("telemetry-toggle").setAttribute("aria-pressed", String(state.telemetrySubscribed));
    updateSubscription();
  });
  click("telemetry-test", testTelemetry);
  click("telemetry-clear", () => {
    state.telemetry = [];
    queueToolsRender();
  });
}

bindControls();
renderTopology();
run(refreshOverview);
connectWebSocket();
