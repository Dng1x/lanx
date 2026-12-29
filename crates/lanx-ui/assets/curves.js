const INITIAL_PROFILE = {
  mode: "power", base_gain: 1, accel_factor: .08, accel_exponent: 1.2,
  speed_threshold: 1.5, max_multiplier: 3,
};
const PADDING = { left: 53, right: 19, top: 32, bottom: 47 };
const READOUT = "将指针移到图中查看速度和增益。";

export function computeGain(profile, speed) {
  const {
    mode, base_gain, accel_factor, accel_exponent, speed_threshold, max_multiplier,
  } = { ...INITIAL_PROFILE, ...profile };
  const excess = Math.max(0, Math.max(0, speed) - speed_threshold);
  let multiplier = 1;
  if (mode === "power" && excess > 0) {
    multiplier = Math.min(1 + accel_factor * excess ** accel_exponent, max_multiplier);
  } else if (mode === "sigmoid" && excess > 0 && accel_factor > 0) {
    const sigmoid = 2 / (1 + Math.exp(-accel_factor * excess)) - 1;
    multiplier = 1 + (max_multiplier - 1) * sigmoid;
  }
  const gain = base_gain * multiplier;
  return Number.isFinite(gain) && gain > 0 ? gain : Math.max(base_gain, .01);
}

export class CurveCanvas {
  constructor(canvas, onHover) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onHover = onHover;
    this.profile = { ...INITIAL_PROFILE };
    this.hoverFraction = null;
    new ResizeObserver(() => this.render()).observe(canvas);
    canvas.addEventListener("pointermove", (event) => {
      const bounds = canvas.getBoundingClientRect();
      const plotWidth = canvas.clientWidth - PADDING.left - PADDING.right;
      if (plotWidth <= 0) return;
      const x = event.clientX - bounds.left - canvas.clientLeft - PADDING.left;
      this.hoverFraction = Math.max(0, Math.min(1, x / plotWidth));
      this.render();
    });
    canvas.addEventListener("pointerleave", () => {
      this.hoverFraction = null;
      this.onHover(READOUT);
      this.render();
    });
  }

  setProfile(profile) {
    this.profile = { ...INITIAL_PROFILE, ...profile };
    this.render();
  }

  render() {
    const { canvas, ctx, profile } = this;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    const plotWidth = width - PADDING.left - PADDING.right;
    const plotHeight = height - PADDING.top - PADDING.bottom;
    if (!ctx || plotWidth <= 0 || plotHeight <= 0) return;

    const ratio = window.devicePixelRatio || 1;
    const bitmapWidth = Math.round(width * ratio);
    const bitmapHeight = Math.round(height * ratio);
    if (canvas.width !== bitmapWidth) canvas.width = bitmapWidth;
    if (canvas.height !== bitmapHeight) canvas.height = bitmapHeight;
    ctx.setTransform(bitmapWidth / width, 0, 0, bitmapHeight / height, 0, 0);
    ctx.shadowBlur = 0;
    ctx.clearRect(0, 0, width, height);

    const styles = getComputedStyle(canvas);
    const color = (name) => styles.getPropertyValue(name).trim();
    const ink = color("--ink");
    const threshold = profile.speed_threshold;
    const maxSpeed = Math.max(25, Math.min(100, 5 * (Math.ceil(threshold / 5) + 1)));
    const maxGain = Math.max(1.25, computeGain(profile, maxSpeed) * 1.2);
    const xAt = (speed) => PADDING.left + (speed / maxSpeed) * plotWidth;
    const yAt = (gain) => PADDING.top + (1 - gain / maxGain) * plotHeight;
    const guide = (x1, y1, x2, y2) => {
      ctx.beginPath();
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
      ctx.stroke();
    };

    ctx.fillStyle = color("--muted");
    ctx.strokeStyle = color("--grid-line");
    ctx.lineWidth = 1;
    ctx.font = '12px "Cascadia Mono", Consolas, monospace';
    for (let index = 0; index <= 5; index++) {
      const speed = (maxSpeed * index) / 5;
      const x = Math.floor(xAt(speed)) + .5;
      guide(x, yAt(0), x, PADDING.top);
      ctx.textAlign = "center";
      ctx.fillText(String(speed), x, yAt(0) + 16);

      const gain = (maxGain * index) / 5;
      const y = Math.floor(yAt(gain)) + .5;
      guide(PADDING.left, y, xAt(maxSpeed), y);
      ctx.textAlign = "right";
      ctx.fillText(`${gain.toFixed(1)}×`, PADDING.left - 8, y + 4);
    }
    ctx.fillStyle = ink;
    ctx.strokeStyle = ink;
    ctx.lineWidth = 2;
    guide(xAt(0), PADDING.top, xAt(0), yAt(0) + 1);
    guide(xAt(0), yAt(0), xAt(maxSpeed), yAt(0));
    ctx.font = '700 12px "Segoe UI", "Microsoft YaHei UI", sans-serif';
    ctx.textAlign = "left";
    ctx.fillText("增益", PADDING.left, 20);
    ctx.textAlign = "center";
    ctx.fillText("输入速度（计数/ms）", PADDING.left + plotWidth / 2, height - 12);

    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = color("--muted");
    ctx.lineWidth = 1;
    guide(xAt(0), yAt(1), xAt(maxSpeed), yAt(1));
    if (profile.mode !== "linear" && threshold > 0 && threshold < maxSpeed) {
      ctx.strokeStyle = ink;
      ctx.lineWidth = 2;
      guide(Math.round(xAt(threshold)), PADDING.top, Math.round(xAt(threshold)), yAt(0));
      ctx.textAlign = "right";
      ctx.fillText(`阈值 ${threshold.toFixed(2)}`, xAt(maxSpeed), 20);
    }
    ctx.restore();

    const line = new Path2D();
    const samples = Math.max(160, plotWidth);
    for (let index = 0; index <= samples; index++) {
      const speed = (maxSpeed * index) / samples;
      if (index === 0) line.moveTo(xAt(speed), yAt(computeGain(profile, speed)));
      else line.lineTo(xAt(speed), yAt(computeGain(profile, speed)));
    }
    const area = new Path2D(line);
    area.lineTo(xAt(maxSpeed), yAt(0));
    area.lineTo(xAt(0), yAt(0));
    area.closePath();
    ctx.fillStyle = color("--chart-fill");
    ctx.fill(area);
    ctx.strokeStyle = ink;
    ctx.lineWidth = 3;
    ctx.stroke(line);

    if (this.hoverFraction != null) {
      const speed = this.hoverFraction * maxSpeed;
      const gain = computeGain(profile, speed);
      const x = xAt(speed);
      const y = yAt(gain);
      ctx.save();
      ctx.strokeStyle = ink;
      ctx.lineWidth = 2;
      ctx.setLineDash([4, 5]);
      guide(x, PADDING.top, x, yAt(0));
      guide(PADDING.left, y, xAt(maxSpeed), y);
      ctx.setLineDash([]);
      ctx.fillStyle = color("--yellow");
      ctx.fillRect(Math.round(x) - 5, Math.round(y) - 5, 10, 10);
      ctx.strokeRect(Math.round(x) - 5, Math.round(y) - 5, 10, 10);

      const rows = [
        ["输入", `${speed.toFixed(2)} /ms`],
        ["增益", `${gain.toFixed(2)}×`],
        ["输出", `${(speed * gain).toFixed(2)} /ms`],
      ];
      ctx.font = '600 12px "Cascadia Mono", Consolas, monospace';
      const boxWidth = Math.min(width - 14, Math.ceil(Math.max(...rows.map(([, value]) => ctx.measureText(value).width))) + 64);
      const boxHeight = 78;
      const left = Math.round(x + boxWidth + 20 < width ? x + 13 : Math.max(4, x - boxWidth - 13));
      const top = Math.round(Math.max(6, Math.min(height - boxHeight - 7, y - boxHeight / 2)));
      const black = color("--black");
      ctx.fillStyle = black;
      ctx.fillRect(left + 3, top + 3, boxWidth, boxHeight);
      ctx.fillStyle = color("--yellow");
      ctx.fillRect(left, top, boxWidth, boxHeight);
      ctx.strokeStyle = black;
      ctx.strokeRect(left + 1, top + 1, boxWidth - 2, boxHeight - 2);
      ctx.fillStyle = black;
      rows.forEach(([label, value], index) => {
        const baseline = top + 23 + index * 19;
        ctx.font = '12px "Microsoft YaHei UI", sans-serif';
        ctx.textAlign = "left";
        ctx.fillText(label, left + 12, baseline);
        ctx.font = '600 12px "Cascadia Mono", Consolas, monospace';
        ctx.textAlign = "right";
        ctx.fillText(value, left + boxWidth - 12, baseline, boxWidth - 56);
      });
      ctx.restore();
      this.onHover(`输入 ${speed.toFixed(2)} 计数/ms · 增益 ${gain.toFixed(2)}× · 输出 ${(speed * gain).toFixed(2)} 计数/ms`);
    }
  }
}
