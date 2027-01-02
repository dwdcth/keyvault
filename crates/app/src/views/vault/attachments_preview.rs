//! 附件多格式内联预览解析与渲染（Wave C Track C4 / P2-19）。
//!
//! 支持：
//! - 文本：UTF-8 且无 NUL 字节、`<= 256 KiB`；
//! - 图片：PNG（`png` crate 限额解码）、BMP（24/32bpp 未压缩）、ICO（内嵌 PNG/BMP 帧），
//!   统一等比缩放至 `<= 480×320` 的 `Arc<cpui::Bitmap>`；
//! - ZIP 归档：纯 Rust EOCD (`PK\x05\x06`) + 中央目录 (`PK\x01\x02`) 解析，最多展示 200 项；
//! - PDF：识别 `%PDF-x.y` 头并粗略估算 `/Type /Page`（排除 `/Type /Pages`）页数；
//! - 通用兜底：前 4 KiB 十六进制 + ASCII 转储（16 字节/行）。

use std::io::Cursor;
use std::sync::Arc;

use cpui::{Bitmap, Style, Theme, Ui};

use crate::i18n::{is_en, tr};
use crate::theme::fmt_bytes;

/// 图片预览最大位图尺寸（逻辑/像素上限）。
const MAX_PREVIEW_W: u32 = 480;
const MAX_PREVIEW_H: u32 = 320;
/// 详情栏内展示的柔和尺寸上限。
const MAX_DISP_W: f32 = 320.0;
const MAX_DISP_H: f32 = 220.0;
/// 解码源图宽高安全上限（防解压炸弹）。
const MAX_SRC_DIM: u32 = 8192;
/// 解码器分配内存上限（64 MiB）。
const MAX_DECODE_BYTES: usize = 64 * 1024 * 1024;
/// ZIP 中央目录展示上限与迭代上限。
const MAX_ZIP_ENTRIES: usize = 200;
const MAX_ZIP_SCAN: usize = 100_000;
/// 十六进制转储上限（4 KiB）。
const HEX_DUMP_BYTES: usize = 4096;
/// 滚动预览区高度。
const PREVIEW_BOX_H: f32 = 176.0;

const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const ICO_SIG: &[u8; 4] = &[0x00, 0x00, 0x01, 0x00];
const EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const CDH_SIG: &[u8; 4] = b"PK\x01\x02";

/// ZIP 归档单条目摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ZipEntry {
    pub(super) name: String,
    pub(super) compressed_bytes: u32,
    pub(super) uncompressed_bytes: u32,
}

/// 附件预览内容（已预处理为可直接渲染的数据）。
pub(super) enum PreviewContent {
    Text(String),
    Image {
        bmp: Arc<Bitmap>,
        orig_w: u32,
        orig_h: u32,
        format: &'static str,
    },
    Zip {
        entries: Vec<ZipEntry>,
        total_entries: usize,
        truncated: bool,
    },
    Pdf {
        version: String,
        approx_pages: Option<usize>,
        size_bytes: usize,
    },
    Hex {
        dump: String,
        shown_bytes: usize,
        total_bytes: usize,
    },
}

/// 根据内容魔数（及辅助元数据）构建预览结构。
pub(super) fn build_preview(_name: &str, _mime: &str, data: &[u8]) -> PreviewContent {
    if let Some((orig_w, orig_h, bmp, format)) = decode_image_preview(data) {
        return PreviewContent::Image {
            bmp,
            orig_w,
            orig_h,
            format,
        };
    }
    if let Some(pdf) = parse_pdf_summary(data) {
        return pdf;
    }
    if let Some(zip) = parse_zip_central_dir(data) {
        return zip;
    }
    if data.len() as u64 <= keyvault_core::attachments::PREVIEW_MAX_BYTES
        && !data.contains(&0)
        && let Ok(text) = std::str::from_utf8(data)
    {
        return PreviewContent::Text(text.to_owned());
    }
    let shown_bytes = data.len().min(HEX_DUMP_BYTES);
    PreviewContent::Hex {
        dump: format_hex_dump(&data[..shown_bytes]),
        shown_bytes,
        total_bytes: data.len(),
    }
}

/// 渲染附件预览块（置于附件行下方）。
pub(super) fn render_preview(ui: &mut Ui<'_>, t: &Theme, content: &PreviewContent) {
    let box_style = Style::column()
        .w_fill()
        .p(10)
        .gap(6)
        .bg(t.muted)
        .border(1, t.border)
        .rounded(t.radius_sm);
    ui.container(box_style).children(|ui| match content {
        PreviewContent::Text(text) => {
            ui.scroll().w_fill().h(PREVIEW_BOX_H).scrollbar_gutter().pr(8).children(|ui| {
                ui.text(text).text_sm().mono().w_fill().selectable();
            });
        }
        PreviewContent::Image {
            bmp,
            orig_w,
            orig_h,
            format,
        } => {
            let (bw, bh) = bmp.size();
            let (dw, dh) = fit_dims(bw, bh, MAX_DISP_W, MAX_DISP_H);
            ui.text(format!("{format} · {orig_w}×{orig_h} px"))
                .text_sm()
                .muted();
            ui.image(bmp.as_ref())
                .size(dw, dh)
                .alt(tr("附件图片预览"));
        }
        PreviewContent::Zip {
            entries,
            total_entries,
            truncated,
        } => {
            let note = if *truncated {
                if is_en() {
                    format!("ZIP archive · {total_entries} items (showing first {})", entries.len())
                } else {
                    format!("ZIP 归档 · 共 {total_entries} 项（仅列前 {} 项）", entries.len())
                }
            } else if is_en() {
                format!("ZIP archive · {total_entries} items")
            } else {
                format!("ZIP 归档 · 共 {total_entries} 项")
            };
            ui.text(note).text_sm().muted();
            if entries.is_empty() {
                ui.text(tr("（空归档）")).text_sm().muted();
            } else {
                ui.scroll().w_fill().h(PREVIEW_BOX_H).scrollbar_gutter().pr(8).children(|ui| {
                    for (idx, e) in entries.iter().enumerate() {
                        ui.key(("zip_entry", idx), |ui| {
                            ui.row().w_fill().gap(8).items_center().children(|ui| {
                                ui.text(&e.name).text_sm().mono().truncate().w_fill();
                                ui.text(format!(
                                    "{} ({})",
                                    fmt_bytes(u64::from(e.uncompressed_bytes)),
                                    fmt_bytes(u64::from(e.compressed_bytes)),
                                ))
                                .text_sm()
                                .muted();
                            });
                        });
                    }
                });
            }
        }
        PreviewContent::Pdf {
            version,
            approx_pages,
            size_bytes,
        } => {
            let pages = match approx_pages {
                Some(n) => if is_en() { format!("~{n} pages (heuristic)") } else { format!("约 {n} 页（启发式估算）") },
                None => tr("页数未检出（可能为压缩对象流）").to_owned(),
            };
            ui.text(format!("PDF {version}")).text_sm().font_semibold();
            ui.text(format!("{pages} · {}", fmt_bytes(*size_bytes as u64)))
                .text_sm()
                .muted();
        }
        PreviewContent::Hex {
            dump,
            shown_bytes,
            total_bytes,
        } => {
            let caption = if shown_bytes < total_bytes {
                if is_en() {
                    format!(
                        "Hex preview · first {} / total {}",
                        fmt_bytes(*shown_bytes as u64),
                        fmt_bytes(*total_bytes as u64),
                    )
                } else {
                    format!(
                        "十六进制预览 · 前 {} / 共 {}",
                        fmt_bytes(*shown_bytes as u64),
                        fmt_bytes(*total_bytes as u64),
                    )
                }
            } else if is_en() {
                format!("Hex preview · total {}", fmt_bytes(*total_bytes as u64))
            } else {
                format!("十六进制预览 · 共 {}", fmt_bytes(*total_bytes as u64))
            };
            ui.text(caption).text_sm().muted();
            ui.scroll().w_fill().h(PREVIEW_BOX_H).scrollbar_gutter().pr(8).children(|ui| {
                ui.text(dump).text_sm().mono().w_fill().selectable();
            });
        }
    });
}

/// 等比计算缩放后的展示尺寸。
fn fit_dims(w: u32, h: u32, max_w: f32, max_h: f32) -> (f32, f32) {
    if w == 0 || h == 0 {
        return (1.0, 1.0);
    }
    let scale = (max_w / w as f32).min(max_h / h as f32).min(1.0);
    ((w as f32 * scale).max(1.0), (h as f32 * scale).max(1.0))
}

/// 解码 PNG / BMP / ICO 并缩放至 `<= 480×320`。
fn decode_image_preview(data: &[u8]) -> Option<(u32, u32, Arc<Bitmap>, &'static str)> {
    let (w, h, rgba, format) = if data.starts_with(PNG_SIG) {
        let (w, h, rgba) = decode_png_rgba(data, MAX_SRC_DIM)?;
        (w, h, rgba, "PNG")
    } else if data.starts_with(b"BM") {
        let (w, h, rgba) = decode_bmp_file_rgba(data, MAX_SRC_DIM)?;
        (w, h, rgba, "BMP")
    } else if data.starts_with(ICO_SIG) {
        let (w, h, rgba) = decode_ico_rgba(data, MAX_SRC_DIM)?;
        (w, h, rgba, "ICO")
    } else {
        return None;
    };
    let (tw, th, resized) = resize_rgba_fit(w, h, &rgba, MAX_PREVIEW_W, MAX_PREVIEW_H);
    let bmp = Bitmap::from_rgba(tw, th, resized)?;
    Some((w, h, Arc::new(bmp), format))
}

/// 使用 `png` crate 限额解码 PNG 为 8-bit RGBA。
pub(crate) fn decode_png_rgba(data: &[u8], max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    let mut decoder =
        png::Decoder::new_with_limits(Cursor::new(data), png::Limits { bytes: MAX_DECODE_BYTES });
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let (w, h) = reader.info().size();
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return None;
    }
    let buf_len = reader.output_buffer_size()?;
    if buf_len > MAX_DECODE_BYTES {
        return None;
    }
    let mut buf = vec![0u8; buf_len];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let (color, _) = reader.output_color_type();
    let rgba = match color {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for &[r, g, b] in raw.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for &[g, a] in raw.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity((w as usize) * (h as usize) * 4);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::Indexed => return None,
    };
    (rgba.len() == (w as usize) * (h as usize) * 4).then_some((w, h, rgba))
}

/// 解码未压缩 24/32bpp Windows BMP 文件。
pub(crate) fn decode_bmp_file_rgba(data: &[u8], max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    if data.len() < 54 || &data[0..2] != b"BM" {
        return None;
    }
    let pixel_offset = u32::from_le_bytes(data[10..14].try_into().ok()?) as usize;
    let dib_size = u32::from_le_bytes(data[14..18].try_into().ok()?);
    if dib_size < 40 {
        return None;
    }
    let bi_w = i32::from_le_bytes(data[18..22].try_into().ok()?);
    let bi_h = i32::from_le_bytes(data[22..26].try_into().ok()?);
    let planes = u16::from_le_bytes(data[26..28].try_into().ok()?);
    let bpp = u16::from_le_bytes(data[28..30].try_into().ok()?);
    let compression = u32::from_le_bytes(data[30..34].try_into().ok()?);
    if planes != 1 || !matches!(compression, 0 | 3) || !matches!(bpp, 24 | 32) {
        return None;
    }
    let top_down = bi_h < 0;
    let w = u32::try_from(bi_w).ok()?;
    let h = bi_h.unsigned_abs();
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return None;
    }
    let bytes_pp = usize::from(bpp / 8);
    let stride = (w as usize).checked_mul(bytes_pp)?.next_multiple_of(4);
    let end = pixel_offset.checked_add(stride.checked_mul(h as usize)?)?;
    let pixels = data.get(pixel_offset..end)?;
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let mut has_alpha = false;
    for y in 0..h as usize {
        let src_y = if top_down { y } else { h as usize - 1 - y };
        let row = src_y * stride;
        for x in 0..w as usize {
            let s = row + x * bytes_pp;
            let d = (y * w as usize + x) * 4;
            rgba[d] = pixels[s + 2];
            rgba[d + 1] = pixels[s + 1];
            rgba[d + 2] = pixels[s];
            if bpp == 32 {
                let a = pixels[s + 3];
                rgba[d + 3] = a;
                has_alpha |= a != 0;
            } else {
                rgba[d + 3] = 255;
            }
        }
    }
    if bpp == 32 && !has_alpha {
        for px in rgba.as_chunks_mut::<4>().0 {
            px[3] = 255;
        }
    }
    Some((w, h, rgba))
}

/// 从 ICO 容器提取最大合法内嵌 PNG 帧。
pub(crate) fn decode_ico_rgba(data: &[u8], max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    if data.len() < 6 || !data.starts_with(ICO_SIG) {
        return None;
    }
    let count = u16::from_le_bytes(data[4..6].try_into().ok()?) as usize;
    let header_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if count == 0 || header_end > data.len() {
        return None;
    }
    let mut best: Option<(u64, u32, u32, Vec<u8>)> = None;
    for idx in 0..count {
        let entry = &data[6 + idx * 16..6 + (idx + 1) * 16];
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        if offset < header_end {
            continue;
        }
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        let Some(slice) = data.get(offset..end) else {
            continue;
        };
        let decoded = if slice.starts_with(PNG_SIG) {
            decode_png_rgba(slice, max_dim)
        } else {
            decode_ico_bmp_dib(slice, max_dim)
        };
        if let Some((w, h, rgba)) = decoded {
            let area = u64::from(w) * u64::from(h);
            if best.as_ref().is_none_or(|(ba, ..)| area > *ba) {
                best = Some((area, w, h, rgba));
            }
        }
    }
    best.map(|(_, w, h, rgba)| (w, h, rgba))
}

fn decode_ico_bmp_dib(dib: &[u8], max_dim: u32) -> Option<(u32, u32, Vec<u8>)> {
    if dib.len() < 40 {
        return None;
    }
    let bi_size = u32::from_le_bytes(dib[0..4].try_into().ok()?);
    let bi_w = i32::from_le_bytes(dib[4..8].try_into().ok()?);
    let bi_h = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let planes = u16::from_le_bytes(dib[12..14].try_into().ok()?);
    let bpp = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let comp = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    if bi_size != 40 || planes != 1 || comp != 0 || !matches!(bpp, 24 | 32) {
        return None;
    }
    if bi_w <= 0 || bi_h <= 0 || bi_h % 2 != 0 {
        return None;
    }
    let w = bi_w as u32;
    let h = (bi_h / 2) as u32;
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return None;
    }
    let bpp_bytes = usize::from(bpp / 8);
    let xor_stride = (w as usize).checked_mul(bpp_bytes)?.next_multiple_of(4);
    let xor_end = 40usize.checked_add(xor_stride.checked_mul(h as usize)?)?;
    let xor = dib.get(40..xor_end)?;
    let and_stride = (w as usize).div_ceil(8).next_multiple_of(4);
    let and_mask = dib.get(xor_end..xor_end.saturating_add(and_stride.checked_mul(h as usize)?));
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let mut any_alpha = false;
    for y in 0..h as usize {
        let src_row = (h as usize - 1 - y) * xor_stride;
        for x in 0..w as usize {
            let s = src_row + x * bpp_bytes;
            let d = (y * w as usize + x) * 4;
            rgba[d] = xor[s + 2];
            rgba[d + 1] = xor[s + 1];
            rgba[d + 2] = xor[s];
            if bpp == 32 {
                let a = xor[s + 3];
                rgba[d + 3] = a;
                any_alpha |= a != 0;
            } else {
                rgba[d + 3] = 255;
            }
        }
    }
    if (bpp == 24 || !any_alpha)
        && let Some(mask) = and_mask
    {
        for y in 0..h as usize {
            let mask_row = (h as usize - 1 - y) * and_stride;
            for x in 0..w as usize {
                let transparent = (mask[mask_row + x / 8] & (0x80 >> (x % 8))) != 0;
                rgba[(y * w as usize + x) * 4 + 3] = if transparent { 0 } else { 255 };
            }
        }
    }
    Some((w, h, rgba))
}

/// 面积平均/双线性等比缩小 RGBA 图像至 `max_w × max_h` 以内。
fn resize_rgba_fit(w: u32, h: u32, rgba: &[u8], max_w: u32, max_h: u32) -> (u32, u32, Vec<u8>) {
    if w <= max_w && h <= max_h {
        return (w, h, rgba.to_vec());
    }
    let scale = (max_w as f32 / w as f32).min(max_h as f32 / h as f32);
    let tw = ((w as f32 * scale).round() as u32).clamp(1, max_w);
    let th = ((h as f32 * scale).round() as u32).clamp(1, max_h);
    let mut out = vec![0u8; (tw as usize) * (th as usize) * 4];
    for dy in 0..th as usize {
        let y0 = (dy * h as usize) / th as usize;
        let y1 = (((dy + 1) * h as usize).div_ceil(th as usize)).max(y0 + 1).min(h as usize);
        for dx in 0..tw as usize {
            let x0 = (dx * w as usize) / tw as usize;
            let x1 = (((dx + 1) * w as usize).div_ceil(tw as usize)).max(x0 + 1).min(w as usize);
            let (mut r, mut g, mut b, mut a, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let s = (sy * w as usize + sx) * 4;
                    let pa = u64::from(rgba[s + 3]);
                    r += u64::from(rgba[s]) * pa;
                    g += u64::from(rgba[s + 1]) * pa;
                    b += u64::from(rgba[s + 2]) * pa;
                    a += pa;
                    n += 1;
                }
            }
            let d = (dy * tw as usize + dx) * 4;
            if let (Some(rc), Some(gc), Some(bc)) = (r.checked_div(a), g.checked_div(a), b.checked_div(a)) {
                out[d] = rc as u8;
                out[d + 1] = gc as u8;
                out[d + 2] = bc as u8;
            }
            out[d + 3] = (a / n.max(1)) as u8;
        }
    }
    (tw, th, out)
}

/// 纯 Rust ZIP EOCD + 中央目录解析器。
pub(super) fn parse_zip_central_dir(data: &[u8]) -> Option<PreviewContent> {
    if data.len() < 22 {
        return None;
    }
    let search_start = data.len().saturating_sub(65_557);
    let mut eocd_pos = None;
    let mut i = data.len() - 22;
    loop {
        if &data[i..i + 4] == EOCD_SIG {
            let comment_len = u16::from_le_bytes(data[i + 20..i + 22].try_into().ok()?) as usize;
            if i + 22 + comment_len == data.len() {
                eocd_pos = Some(i);
                break;
            }
        }
        if i <= search_start {
            break;
        }
        i -= 1;
    }
    let eocd = eocd_pos?;
    let total_declared = u16::from_le_bytes(data[eocd + 10..eocd + 12].try_into().ok()?) as usize;
    let cd_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into().ok()?) as usize;
    let cd_offset = u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().ok()?) as usize;
    if cd_size == u32::MAX as usize || cd_offset == u32::MAX as usize {
        return None;
    }
    let cd_end = cd_offset.checked_add(cd_size)?;
    if cd_end > eocd {
        return None;
    }
    let mut entries = Vec::new();
    let mut cursor = cd_offset;
    let mut count = 0usize;
    while cursor + 46 <= cd_end && count < MAX_ZIP_SCAN {
        if &data[cursor..cursor + 4] != CDH_SIG {
            break;
        }
        let compressed_bytes = u32::from_le_bytes(data[cursor + 20..cursor + 24].try_into().ok()?);
        let uncompressed_bytes = u32::from_le_bytes(data[cursor + 24..cursor + 28].try_into().ok()?);
        let fn_len = u16::from_le_bytes(data[cursor + 28..cursor + 30].try_into().ok()?) as usize;
        let extra_len = u16::from_le_bytes(data[cursor + 30..cursor + 32].try_into().ok()?) as usize;
        let cmt_len = u16::from_le_bytes(data[cursor + 32..cursor + 34].try_into().ok()?) as usize;
        let name_start = cursor.checked_add(46)?;
        let name_end = name_start.checked_add(fn_len)?;
        let next = name_end.checked_add(extra_len)?.checked_add(cmt_len)?;
        if next > cd_end {
            break;
        }
        if entries.len() < MAX_ZIP_ENTRIES {
            let name = String::from_utf8_lossy(&data[name_start..name_end]).into_owned();
            entries.push(ZipEntry {
                name,
                compressed_bytes,
                uncompressed_bytes,
            });
        }
        count += 1;
        cursor = next;
    }
    let total_entries = total_declared.max(count);
    let truncated = total_entries > entries.len();
    Some(PreviewContent::Zip {
        entries,
        total_entries,
        truncated,
    })
}

/// PDF 头与 `/Type /Page`（非 `/Pages`）粗略统计。
pub(super) fn parse_pdf_summary(data: &[u8]) -> Option<PreviewContent> {
    if !data.starts_with(b"%PDF-") {
        return None;
    }
    let ver_bytes: Vec<u8> = data[5..]
        .iter()
        .copied()
        .take(8)
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .collect();
    let version = if ver_bytes.is_empty() {
        tr("未知版本").to_owned()
    } else {
        String::from_utf8_lossy(&ver_bytes).into_owned()
    };
    let mut pages = 0usize;
    let mut i = 0usize;
    while i + 5 < data.len() {
        if &data[i..i + 5] == b"/Type" {
            let mut j = i + 5;
            while j < data.len() && matches!(data[j], b' ' | b'\t' | b'\r' | b'\n') {
                j += 1;
            }
            if data[j..].starts_with(b"/Page") {
                let next = data.get(j + 5).copied();
                if !next.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
                    pages += 1;
                    i = j + 5;
                    continue;
                }
            }
        }
        i += 1;
    }
    Some(PreviewContent::Pdf {
        version,
        approx_pages: (pages > 0).then_some(pages),
        size_bytes: data.len(),
    })
}

/// 将字节切片格式化为 16 字节/行的 `0000: 89 50 ...  .P...` 十六进制与 ASCII 转储。
pub(super) fn format_hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        let off = row_idx * 16;
        out.push_str(&format!("{off:04x}: "));
        for col in 0..16 {
            if let Some(&b) = chunk.get(col) {
                out.push_str(&format!("{b:02x} "));
            } else {
                out.push_str("   ");
            }
        }
        out.push(' ');
        for &b in chunk {
            let ch = if (0x20..=0x7e).contains(&b) { b as char } else { '.' };
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个仅含 STORED 文件的最小合法 ZIP。
    fn make_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, body) in files {
            let local_off = out.len() as u32;
            let nb = name.as_bytes();
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(nb);
            out.extend_from_slice(body);

            cd.extend_from_slice(CDH_SIG);
            cd.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(nb);
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn zip_parser_lists_entries_and_sizes() {
        let zip = make_zip(&[("notes/a.txt", b"hello"), ("sub/b.bin", b"0123456789")]);
        match build_preview("arc.zip", "application/zip", &zip) {
            PreviewContent::Zip {
                entries,
                total_entries,
                truncated,
            } => {
                assert_eq!(total_entries, 2);
                assert!(!truncated);
                assert_eq!(entries[0].name, "notes/a.txt");
                assert_eq!(entries[0].uncompressed_bytes, 5);
                assert_eq!(entries[1].name, "sub/b.bin");
                assert_eq!(entries[1].compressed_bytes, 10);
            }
            _ => panic!("expected Zip preview"),
        }
    }

    #[test]
    fn pdf_summary_counts_page_not_pages() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Pages /Count 2 >> endobj\n\
            2 0 obj << /Type /Page >> endobj\n3 0 obj << /Type/Page>> endobj\n";
        match build_preview("doc.pdf", "application/pdf", pdf) {
            PreviewContent::Pdf {
                version,
                approx_pages,
                size_bytes,
            } => {
                assert_eq!(version, "1.7");
                assert_eq!(approx_pages, Some(2));
                assert_eq!(size_bytes, pdf.len());
            }
            _ => panic!("expected Pdf preview"),
        }
    }

    #[test]
    fn hex_dump_formats_rows_and_ascii() {
        let sample = [0x89, 0x50, 0x4e, 0x47, 0x00, b'A', b'z'];
        let dump = format_hex_dump(&sample);
        assert!(dump.starts_with("0000: 89 50 4e 47 00 41 7a "));
        assert!(dump.ends_with(" .PNG.Az"));
    }

    #[test]
    fn png_preview_resizes_large_image_to_fit() {
        let w = 640u32;
        let h = 480u32;
        let rgba = vec![0x44u8; (w * h * 4) as usize];
        let mut png_bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut png_bytes, w, h);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.write_header().unwrap().write_image_data(&rgba).unwrap();
        }
        match build_preview("big.png", "image/png", &png_bytes) {
            PreviewContent::Image {
                bmp,
                orig_w,
                orig_h,
                format,
            } => {
                assert_eq!(format, "PNG");
                assert_eq!((orig_w, orig_h), (640, 480));
                let (dw, dh) = bmp.size();
                assert!(dw <= MAX_PREVIEW_W && dh <= MAX_PREVIEW_H);
            }
            _ => panic!("expected Image preview"),
        }
    }

    #[test]
    fn text_and_binary_fallback_classification() {
        assert!(matches!(
            build_preview("a.txt", "text/plain", b"hello\nworld"),
            PreviewContent::Text(s) if s == "hello\nworld"
        ));
        assert!(matches!(
            build_preview("a.bin", "application/octet-stream", &[0xFF, 0x00, 0x01, 0x41]),
            PreviewContent::Hex { shown_bytes: 4, total_bytes: 4, .. }
        ));
    }
}
