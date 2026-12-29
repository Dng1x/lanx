const READOUT = "拖动屏幕可吸附边缘。拖动空白处平移，滚轮缩放。";
const PAD = 29;
const SNAP_DISTANCE = 10;

export class TopologyCanvas {
  constructor(canvas, onSelection, onChange) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onSelection = onSelection;
    this.onChange = onChange;
    this.screens = [];
    this.selection = -1;
    this.activeTarget = "self";
    this.editable = true;
    this.scale = 1;
    this.fitScale = 1;
    this.offset = { x: 0, y: 0 };
    this.size = { width: 0, height: 0 };
    this.needsFit = true;
    this.drag = null;
    this.guides = [];

    new ResizeObserver(() => this.render()).observe(canvas);
    canvas.addEventListener("pointerdown", (event) => this.pointerDown(event));
    canvas.addEventListener("pointermove", (event) => this.pointerMove(event));
    canvas.addEventListener("pointerup", (event) => this.pointerEnd(event));
    canvas.addEventListener("pointercancel", (event) => this.pointerEnd(event));
    canvas.addEventListener("lostpointercapture", (event) => this.pointerEnd(event));
    canvas.addEventListener("wheel", (event) => this.zoom(event), { passive: false });
  }

  get selectedScreen() { return this.screens[this.selection]; }

  setScreens(screens) {
    this.screens = screens.map((rect) => ({ ...rect }));
    this.selection = -1;
    this.drag = null;
    this.guides = [];
    this.needsFit = true;
    this.reportSelection();
    this.render();
  }

  setActiveTarget(target) {
    if (target === this.activeTarget) return;
    this.activeTarget = target;
    this.render();
  }

  setEditable(editable) {
    if (!editable && this.drag) this.pointerEnd({ pointerId: this.drag.pointer });
    this.editable = editable;
  }

  updatePresentation(present) {
    this.screens = this.screens.map(present);
    this.reportSelection();
    this.render();
  }

  getScreens() {
    return this.screens.map(({ device, display_index, x, y, width, height }) => ({
      device, display_index, x, y, width, height,
    }));
  }

  removeSelected() {
    if (!this.editable || !this.selectedScreen || this.selectedScreen.device === "self") return;
    this.screens.splice(this.selection, 1);
    this.selection = -1;
    this.onChange();
    this.reportSelection();
    this.render();
  }

  fitToView() {
    this.needsFit = true;
    this.render();
  }

  fit() {
    const { width, height } = this.size;
    if (!this.screens.length) return;
    const left = Math.min(...this.screens.map((screen) => screen.x));
    const right = Math.max(...this.screens.map((screen) => screen.x + screen.width));
    const top = Math.min(...this.screens.map((screen) => screen.y));
    const bottom = Math.max(...this.screens.map((screen) => screen.y + screen.height));
    this.scale = Math.min((width - PAD * 2) / Math.max(1, right - left), (height - PAD * 2) / Math.max(1, bottom - top), 1);
    this.fitScale = this.scale;
    this.offset = {
      x: (width - (right + left) * this.scale) / 2,
      y: (height - (bottom + top) * this.scale) / 2,
    };
  }

  world(point) {
    return { x: (point.x - this.offset.x) / this.scale, y: (point.y - this.offset.y) / this.scale };
  }

  viewport(point) {
    return { x: point.x * this.scale + this.offset.x, y: point.y * this.scale + this.offset.y };
  }

  eventPoint(event) {
    const box = this.canvas.getBoundingClientRect();
    return { x: event.clientX - box.left - this.canvas.clientLeft, y: event.clientY - box.top - this.canvas.clientTop };
  }

  reportSelection() {
    const screen = this.selectedScreen;
    this.onSelection(screen ? `${screen.label} · ${screen.width} × ${screen.height} · (${screen.x}, ${screen.y})` : READOUT);
  }

  pointerDown(event) {
    if (!this.editable || this.drag || event.button !== 0) return;
    const point = this.eventPoint(event);
    const world = this.world(point);
    this.selection = -1;
    for (let index = this.screens.length - 1; index >= 0; index--) {
      const { x, y, width, height } = this.screens[index];
      if (world.x >= x && world.x <= x + width && world.y >= y && world.y <= y + height) {
        this.selection = index;
        break;
      }
    }
    this.drag = {
      pointer: event.pointerId, point,
      start: this.selectedScreen ? { x: this.selectedScreen.x, y: this.selectedScreen.y } : { ...this.offset },
      moved: false,
    };
    this.canvas.setPointerCapture(event.pointerId);
    this.reportSelection();
    this.render();
  }

  pointerMove(event) {
    const drag = this.drag;
    if (!drag || drag.pointer !== event.pointerId) return;
    const point = this.eventPoint(event);
    const dx = point.x - drag.point.x;
    const dy = point.y - drag.point.y;
    const screen = this.selectedScreen;
    if (screen) {
      const position = this.snap(screen, drag.start.x + dx / this.scale, drag.start.y + dy / this.scale);
      if (position.x !== screen.x || position.y !== screen.y) {
        Object.assign(screen, position);
        if (!drag.moved) this.onChange();
        drag.moved = true;
        this.reportSelection();
      }
    } else {
      this.offset = { x: drag.start.x + dx, y: drag.start.y + dy };
    }
    this.render();
  }

  pointerEnd(event) {
    if (this.drag?.pointer !== event.pointerId) return;
    this.drag = null;
    this.guides = [];
    if (this.canvas.hasPointerCapture(event.pointerId)) this.canvas.releasePointerCapture(event.pointerId);
    this.render();
  }

  snap(screen, x, y) {
    const threshold = SNAP_DISTANCE / this.scale;
    const candidate = { x: null, y: null };
    const nearest = (axis, from, to) => {
      const distance = to - from;
      if (Math.abs(distance) <= threshold && Math.abs(distance) < Math.abs(candidate[axis]?.distance ?? Infinity)) {
        candidate[axis] = { distance, guide: to };
      }
    };

    for (const other of this.screens) {
      if (other === screen) continue;
      const right = other.x + other.width;
      const bottom = other.y + other.height;
      if (y <= bottom + threshold && y + screen.height >= other.y - threshold) {
        nearest("x", x, right);
        nearest("x", x + screen.width, other.x);
        nearest("x", x, other.x);
        nearest("x", x + screen.width, right);
      }
      if (x <= right + threshold && x + screen.width >= other.x - threshold) {
        nearest("y", y, bottom);
        nearest("y", y + screen.height, other.y);
        nearest("y", y, other.y);
        nearest("y", y + screen.height, bottom);
      }
    }
    this.guides = Object.entries(candidate).filter(([, snap]) => snap).map(([axis, { guide }]) => [axis, guide]);
    const clamp = (value) => Math.max(-2147483648, Math.min(2147483647, Math.round(value)));
    return { x: clamp(x + (candidate.x?.distance ?? 0)), y: clamp(y + (candidate.y?.distance ?? 0)) };
  }

  zoom(event) {
    if (!this.screens.length || this.drag) return;
    event.preventDefault();
    const point = this.eventPoint(event);
    const before = this.world(point);
    const delta = Math.sign(event.deltaY);
    this.scale = Math.max(this.fitScale / 5, Math.min(Math.max(1, this.fitScale * 10), this.scale * Math.exp(-delta * .16)));
    this.offset = { x: point.x - before.x * this.scale, y: point.y - before.y * this.scale };
    this.render();
  }

  render() {
    const { canvas, ctx } = this;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!ctx || width <= PAD * 2 || height <= PAD * 2) return;
    const resized = width !== this.size.width || height !== this.size.height;
    this.size = { width, height };
    if (this.needsFit || resized) {
      this.fit();
      this.needsFit = false;
    }
    const ratio = window.devicePixelRatio || 1;
    const bitmapWidth = Math.round(width * ratio);
    const bitmapHeight = Math.round(height * ratio);
    if (canvas.width !== bitmapWidth) canvas.width = bitmapWidth;
    if (canvas.height !== bitmapHeight) canvas.height = bitmapHeight;
    ctx.setTransform(bitmapWidth / width, 0, 0, bitmapHeight / height, 0, 0);

    const styles = getComputedStyle(canvas);
    const color = (name) => styles.getPropertyValue(name).trim();
    ctx.shadowBlur = 0;
    ctx.clearRect(0, 0, width, height);
    this.drawGrid(ctx, width, height, color("--ink"));
    this.screens.forEach((screen, index) => {
      if (index !== this.selection) this.drawScreen(screen, index, color);
    });
    if (this.selectedScreen) this.drawScreen(this.selectedScreen, this.selection, color);
    this.drawGuides(ctx, width, height, color);
    if (!this.screens.length) {
      ctx.fillStyle = color("--muted");
      ctx.font = "14px system-ui, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("暂无可排列的屏幕", width / 2, height / 2);
      ctx.textAlign = "start";
    }
  }

  drawGrid(ctx, width, height, ink) {
    const step = Math.max(18, Math.min(56, this.scale * 120));
    ctx.fillStyle = ink;
    ctx.beginPath();
    for (let x = this.offset.x % step; x < width; x += step) {
      for (let y = this.offset.y % step; y < height; y += step) {
        ctx.moveTo(Math.round(x) + .75, Math.round(y));
        ctx.arc(Math.round(x), Math.round(y), .75, 0, Math.PI * 2);
      }
    }
    ctx.fill();
  }

  drawGuides(ctx, width, height, color) {
    if (!this.guides.length) return;
    ctx.save();
    ctx.setLineDash([9, 6]);
    ctx.beginPath();
    for (const [axis, guide] of this.guides) {
      const position = Math.round(guide * this.scale + this.offset[axis]);
      if (axis === "x") {
        ctx.moveTo(position, 0);
        ctx.lineTo(position, height);
      } else {
        ctx.moveTo(0, position);
        ctx.lineTo(width, position);
      }
    }
    ctx.strokeStyle = color("--ink");
    ctx.lineWidth = 4;
    ctx.stroke();
    ctx.strokeStyle = color("--warn");
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.restore();
  }

  drawScreen(screen, index, color) {
    const ctx = this.ctx;
    const { x, y } = this.viewport(screen);
    const width = screen.width * this.scale;
    const height = screen.height * this.scale;
    if (x + width < 0 || y + height < 0 || x > this.size.width || y > this.size.height) return;
    const focused = screen.device === this.activeTarget;
    const selected = index === this.selection;
    const dragging = selected && this.drag;
    const lift = dragging ? -2 : 0;
    const shadow = dragging ? 8 : 4;
    const platform = ["windows", "macos", "android"].includes(screen.platform)
      ? screen.platform : screen.platform === "ios" ? "macos" : "off";
    const ink = color("--ink");
    const black = color("--black");

    // Leave room for adjacent bezels. Only the drawing is lifted, never the stored rectangle.
    const inset = Math.min(4, width / 5, height / 5);
    const w = Math.max(1, Math.round(width - 2 * inset));
    const h = Math.max(1, Math.round(height - 2 * inset));
    const header = Math.min(38, Math.max(5, Math.round(h * .38)), h);
    ctx.save();
    ctx.translate(Math.round(x + inset) + lift, Math.round(y + inset) + lift);
    ctx.fillStyle = ink;
    ctx.fillRect(shadow, shadow, w, h);
    ctx.fillStyle = color("--surface");
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = color(`--${platform}`);
    ctx.fillRect(0, 0, w, header);
    ctx.strokeStyle = ink;
    ctx.lineWidth = 2;
    ctx.strokeRect(1, 1, Math.max(0, w - 2), Math.max(0, h - 2));
    ctx.fillStyle = ink;
    if (header < h) ctx.fillRect(0, header - 1, w, 2);

    const badge = focused && w >= 124 && header >= 27;
    const space = w - 16 - (badge ? 47 : focused ? 9 : 0);
    ctx.textBaseline = "middle";
    if (space > 24 && header >= 19) {
      ctx.font = '700 13px "Segoe UI", "Microsoft YaHei UI", sans-serif';
      ctx.textAlign = "left";
      ctx.fillStyle = black;
      let title = screen.label;
      if (ctx.measureText(title).width > space) {
        const chars = Array.from(title);
        let low = 0;
        let high = chars.length;
        while (low < high) {
          const mid = Math.ceil((low + high) / 2);
          if (ctx.measureText(chars.slice(0, mid).join("") + "…").width <= space) low = mid;
          else high = mid - 1;
        }
        title = chars.slice(0, low).join("") + "…";
      }
      ctx.fillText(title, 8, header / 2 + 1);
    }

    ctx.textAlign = "center";
    if (badge) {
      const top = Math.round((header - 20) / 2);
      ctx.fillStyle = black;
      ctx.fillRect(w - 44, top + 2, 38, 20);
      ctx.fillStyle = color("--yellow");
      ctx.fillRect(w - 46, top, 38, 20);
      ctx.strokeStyle = black;
      ctx.strokeRect(w - 45, top + 1, 36, 18);
      ctx.fillStyle = black;
      ctx.font = '700 11px "Microsoft YaHei UI", sans-serif';
      ctx.fillText("焦点", w - 27, top + 11);
    } else if (focused && w >= 14 && h >= 12) {
      ctx.fillStyle = color("--yellow");
      ctx.fillRect(w - 11, 1, 10, 9);
      ctx.strokeStyle = black;
      ctx.strokeRect(w - 11, 1, 10, 9);
    }

    const body = h - header;
    if (w >= 80 && body >= 23) {
      const showPosition = w >= 112 && body >= 48;
      const mid = Math.round(header + body / 2);
      ctx.fillStyle = ink;
      ctx.font = '700 13px "Cascadia Mono", Consolas, monospace';
      ctx.fillText(`${screen.width} × ${screen.height}`, w / 2, mid - (showPosition ? 9 : 0), w - 12);
      if (showPosition) {
        ctx.fillStyle = color("--muted");
        ctx.font = '12px "Cascadia Mono", Consolas, monospace';
        ctx.fillText(`(${screen.x}, ${screen.y})`, w / 2, mid + 11, w - 12);
      }
    }
    if (selected && w >= 22 && h >= 18) {
      ctx.strokeStyle = ink;
      ctx.fillStyle = color("--surface");
      for (const cx of [0, w]) {
        for (const cy of [0, h]) {
          ctx.fillRect(cx - 3, cy - 3, 6, 6);
          ctx.strokeRect(cx - 3, cy - 3, 6, 6);
        }
      }
    }
    ctx.restore();
  }
}
