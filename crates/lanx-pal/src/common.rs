//! Shared cross-platform helpers for `lanx-pal`: bounded subprocess execution,
//! pure-Rust PNG encoding/decoding/downscaling, and desktop `arboard` clipboard support.

use std::io::Cursor;
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use lanx_proto::rpc::{ExecRequest, ExecResult};
use lanx_proto::{LanxError, NodeId};

/// Maximum captured stdout / stderr bytes per `exec_cmd` invocation (4 MiB).
pub const MAX_EXEC_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound for `exec_cmd` timeout (5 minutes per `PROTOCOL.md §8.2`).
pub const MAX_EXEC_TIMEOUT_MS: u64 = 300_000;

/// Reads all bytes from `reader`, retaining at most `limit` bytes while continuing to drain
/// so the subprocess never blocks on a full OS pipe.
async fn read_bounded<R: AsyncRead + Unpin>(
    mut reader: R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut collected = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if collected.len() < limit {
            let take = n.min(limit - collected.len());
            collected.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((collected, truncated))
}

/// Cross-platform async subprocess runner with timeout kill, cwd/env support, and 4 MiB output cap.
pub async fn exec_cmd_os(req: ExecRequest) -> Result<ExecResult, LanxError> {
    if req.cmd.trim().is_empty() {
        return Err(LanxError::invalid_request("exec_cmd requires a non-empty 'cmd'"));
    }

    let start = Instant::now();
    let timeout_ms = req.timeout_ms.clamp(1, MAX_EXEC_TIMEOUT_MS);

    let mut command = if let Some(args) = &req.args {
        let mut c = Command::new(&req.cmd);
        c.args(args);
        c
    } else {
        #[cfg(windows)]
        {
            let mut c = Command::new("cmd.exe");
            c.args(["/C", &req.cmd]);
            c
        }
        #[cfg(not(windows))]
        {
            let mut c = Command::new("/bin/sh");
            c.args(["-c", &req.cmd]);
            c
        }
    };

    if let Some(cwd) = &req.cwd {
        if !cwd.trim().is_empty() {
            command.current_dir(cwd);
        }
    }
    for (k, v) in &req.env {
        command.env(k, v);
    }

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = command.spawn().map_err(LanxError::Io)?;
    tracing::debug!(cmd = %req.cmd, timeout_ms, "spawned exec_cmd child process");
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| LanxError::Other("failed to capture child stdout".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| LanxError::Other("failed to capture child stderr".to_string()))?;

    let stdout_task = tokio::spawn(read_bounded(stdout_pipe, MAX_EXEC_OUTPUT_BYTES));
    let stderr_task = tokio::spawn(read_bounded(stderr_pipe, MAX_EXEC_OUTPUT_BYTES));

    let (exit_code, timed_out) =
        match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
            Ok(Err(e)) => return Err(LanxError::Io(e)),
            Err(_) => {
                let _ = child.kill().await;
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                (-1, true)
            }
        };

    let (stdout_bytes, out_trunc) =
        match tokio::time::timeout(Duration::from_secs(2), stdout_task).await {
            Ok(Ok(Ok(res))) => res,
            _ => (Vec::new(), false),
        };
    let (stderr_bytes, err_trunc) =
        match tokio::time::timeout(Duration::from_secs(2), stderr_task).await {
            Ok(Ok(Ok(res))) => res,
            _ => (Vec::new(), false),
        };

    Ok(ExecResult {
        device: NodeId::default(),
        exit_code,
        timed_out,
        duration_ms: start.elapsed().as_millis() as u64,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
    })
}

/// Encodes an RGBA8 pixel buffer into PNG bytes using pure-Rust `png`.
pub fn encode_rgba_png(rgba: &[u8], width: u32, height: u32) -> Result<Vec<u8>, LanxError> {
    if width == 0 || height == 0 {
        return Err(LanxError::Other("cannot encode 0-sized PNG".to_string()));
    }
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| LanxError::Other("PNG dimensions overflow".to_string()))?;
    if rgba.len() < expected {
        return Err(LanxError::Other(format!(
            "RGBA buffer too short: need {expected}, got {}",
            rgba.len()
        )));
    }

    let mut buf = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut buf, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| LanxError::Other(format!("PNG header encode error: {e}")))?;
        writer
            .write_image_data(&rgba[..expected])
            .map_err(|e| LanxError::Other(format!("PNG pixel encode error: {e}")))?;
    }
    Ok(buf)
}

/// Decodes a PNG image into `(rgba8_bytes, width, height)`.
pub fn decode_png_rgba(png_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), LanxError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .map_err(|e| LanxError::invalid_request(format!("invalid PNG image: {e}")))?;

    let mut raw = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut raw)
        .map_err(|e| LanxError::invalid_request(format!("PNG frame decode error: {e}")))?;
    let frame = &raw[..info.buffer_size()];

    let rgba = match info.color_type {
        png::ColorType::Rgba => frame.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
            for chunk in frame.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
            for chunk in frame.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity((info.width * info.height * 4) as usize);
            for &g in frame {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        other => {
            return Err(LanxError::Other(format!(
                "unsupported decoded PNG color type: {other:?}"
            )));
        }
    };

    Ok((rgba, info.width, info.height))
}

/// Pure-Rust bilinear RGBA8 downscaler preserving aspect ratio when `max_width > 0 && src_w > max_width`.
pub fn downscale_rgba(
    rgba: &[u8],
    src_w: u32,
    src_h: u32,
    max_width: u32,
) -> (Vec<u8>, u32, u32) {
    if max_width == 0 || src_w <= max_width || src_w == 0 || src_h == 0 {
        return (rgba.to_vec(), src_w, src_h);
    }

    let dst_w = max_width.max(1);
    let scale = dst_w as f64 / src_w as f64;
    let dst_h = ((src_h as f64 * scale).round() as u32).max(1);

    let mut out = vec![0u8; (dst_w * dst_h * 4) as usize];
    let x_ratio = (src_w as f64) / (dst_w as f64);
    let y_ratio = (src_h as f64) / (dst_h as f64);

    for dy in 0..dst_h {
        let sy_f = (dy as f64 + 0.5) * y_ratio - 0.5;
        let y0 = sy_f.floor().clamp(0.0, (src_h - 1) as f64) as u32;
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = (sy_f - y0 as f64).clamp(0.0, 1.0);

        for dx in 0..dst_w {
            let sx_f = (dx as f64 + 0.5) * x_ratio - 0.5;
            let x0 = sx_f.floor().clamp(0.0, (src_w - 1) as f64) as u32;
            let x1 = (x0 + 1).min(src_w - 1);
            let wx = (sx_f - x0 as f64).clamp(0.0, 1.0);

            let i00 = ((y0 * src_w + x0) * 4) as usize;
            let i10 = ((y0 * src_w + x1) * 4) as usize;
            let i01 = ((y1 * src_w + x0) * 4) as usize;
            let i11 = ((y1 * src_w + x1) * 4) as usize;
            let dst_idx = ((dy * dst_w + dx) * 4) as usize;

            for c in 0..4 {
                let top = rgba[i00 + c] as f64 * (1.0 - wx) + rgba[i10 + c] as f64 * wx;
                let bot = rgba[i01 + c] as f64 * (1.0 - wx) + rgba[i11 + c] as f64 * wx;
                let val = top * (1.0 - wy) + bot * wy;
                out[dst_idx + c] = val.round().clamp(0.0, 255.0) as u8;
            }
        }
    }

    (out, dst_w, dst_h)
}

/// Downscales an already-encoded PNG if `max_width > 0 && native_w > max_width`.
/// Returns `(png_bytes, native_w, native_h, img_w, img_h)`.
#[allow(dead_code)]
pub fn downscale_png_if_needed(
    png_bytes: Vec<u8>,
    max_width: u32,
) -> Result<(Vec<u8>, u32, u32, u32, u32), LanxError> {
    let (rgba, native_w, native_h) = decode_png_rgba(&png_bytes)?;
    if max_width > 0 && native_w > max_width {
        let (scaled, img_w, img_h) = downscale_rgba(&rgba, native_w, native_h, max_width);
        let reencoded = encode_rgba_png(&scaled, img_w, img_h)?;
        Ok((reencoded, native_w, native_h, img_w, img_h))
    } else {
        Ok((png_bytes, native_w, native_h, native_w, native_h))
    }
}

/// Desktop clipboard implementation powered by `arboard`, executed cleanly on a blocking pool thread.
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub mod arboard_clipboard {
    use std::borrow::Cow;

    use lanx_proto::rpc::{ClipboardFormat, ClipboardPayload};
    use lanx_proto::LanxError;

    use super::{decode_png_rgba, encode_rgba_png};

    pub async fn clipboard_get(
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        tokio::task::spawn_blocking(move || clipboard_get_blocking(preferred_format))
            .await
            .map_err(|e| LanxError::Other(format!("clipboard task join error: {e}")))?
    }

    fn clipboard_get_blocking(
        preferred_format: Option<ClipboardFormat>,
    ) -> Result<ClipboardPayload, LanxError> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| LanxError::Other(format!("clipboard open failed: {e}")))?;

        let read_image = |cb: &mut arboard::Clipboard| -> Result<ClipboardPayload, LanxError> {
            let img = cb
                .get_image()
                .map_err(|e| LanxError::Other(format!("clipboard image read failed: {e}")))?;
            let png = encode_rgba_png(&img.bytes, img.width as u32, img.height as u32)?;
            Ok(ClipboardPayload::from_png(png))
        };

        let read_text = |cb: &mut arboard::Clipboard| -> Result<ClipboardPayload, LanxError> {
            let text = cb
                .get_text()
                .map_err(|e| LanxError::Other(format!("clipboard text read failed: {e}")))?;
            Ok(ClipboardPayload::from_text(text))
        };

        match preferred_format {
            Some(ClipboardFormat::ImagePng) => {
                if let Ok(img) = read_image(&mut cb) {
                    return Ok(img);
                }
                if let Ok(txt) = read_text(&mut cb) {
                    return Ok(txt);
                }
                Ok(ClipboardPayload::from_text(""))
            }
            Some(ClipboardFormat::Text) | None => {
                if let Ok(txt) = read_text(&mut cb) {
                    return Ok(txt);
                }
                if let Ok(img) = read_image(&mut cb) {
                    return Ok(img);
                }
                Ok(ClipboardPayload::from_text(""))
            }
        }
    }

    pub async fn clipboard_set(payload: ClipboardPayload) -> Result<(), LanxError> {
        tokio::task::spawn_blocking(move || clipboard_set_blocking(payload))
            .await
            .map_err(|e| LanxError::Other(format!("clipboard task join error: {e}")))?
    }

    fn clipboard_set_blocking(payload: ClipboardPayload) -> Result<(), LanxError> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| LanxError::Other(format!("clipboard open failed: {e}")))?;

        match payload.format {
            ClipboardFormat::Text => {
                let text = String::from_utf8(payload.data)
                    .map_err(|e| LanxError::invalid_request(format!("clipboard text invalid UTF-8: {e}")))?;
                cb.set_text(text)
                    .map_err(|e| LanxError::Other(format!("clipboard set_text failed: {e}")))?;
            }
            ClipboardFormat::ImagePng => {
                let (rgba, width, height) = decode_png_rgba(&payload.data)?;
                cb.set_image(arboard::ImageData {
                    width: width as usize,
                    height: height as usize,
                    bytes: Cow::Owned(rgba),
                })
                .map_err(|e| LanxError::Other(format!("clipboard set_image failed: {e}")))?;
            }
        }
        Ok(())
    }
}

/// Returns local system hostname or fallback string.
pub fn system_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "lanx-host".to_string())
}
