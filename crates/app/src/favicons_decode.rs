//! 网站图标安全解码与归一化（`favicons.rs` 伴生子模块）：
//! - PNG（含 IHDR 校验、`<= 1024×1024`）及大图等比缩至 `64×64` PNG；
//! - ICO 容器内嵌 PNG 与经典 BMP-in-ICO（1 / 4 / 8bpp 调色板 + 24 / 32bpp + AND 掩码）；
//! - 独立 `BM` BMP 文件解码转 PNG。

use cpui::Bitmap;

pub(super) const MAX_BODY_BYTES: u64 = 512 * 1024;
pub(super) const MAX_IMAGE_DIM: u32 = 1024;
pub(super) const MAX_ICO_PREFERRED_DIM: u32 = 256;
pub(super) const MAX_BMP_DIM: u32 = 256;
pub(super) const CACHE_ICON_DIM: u32 = 64;
pub(super) const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
pub(super) const ICO_SIG: &[u8; 4] = &[0x00, 0x00, 0x01, 0x00];
pub(super) const PNG_IHDR_PREFIX_LEN: usize = 24;

/// 校验 PNG 魔数与 IHDR 宽高（`1..=MAX_IMAGE_DIM`），防解压炸弹。
pub(super) fn validate_png_ihdr(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < PNG_IHDR_PREFIX_LEN
        || &bytes[0..8] != PNG_SIG
        || bytes[8..12] != [0, 0, 0, 13]
        || &bytes[12..16] != b"IHDR"
    {
        return None;
    }
    let w = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    (w > 0 && h > 0 && w <= MAX_IMAGE_DIM && h <= MAX_IMAGE_DIM).then_some((w, h))
}

/// 从 ICO 提取最佳内嵌 PNG 帧（优先最大 `<=256×256`，拒 `>MAX_IMAGE_DIM` 及非 PNG 帧）。
pub(super) fn extract_png_from_ico(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 6 || !bytes.starts_with(ICO_SIG) {
        return None;
    }
    let count = u16::from_le_bytes(bytes[4..6].try_into().ok()?) as usize;
    let header_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if count == 0 || header_end > bytes.len() {
        return None;
    }
    let mut best: Option<((bool, u64), &[u8])> = None;
    for idx in 0..count {
        let entry = &bytes[6 + idx * 16..6 + (idx + 1) * 16];
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        if size < PNG_IHDR_PREFIX_LEN || offset < header_end {
            continue;
        }
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        let Some(slice) = bytes.get(offset..end) else {
            continue;
        };
        if !slice.starts_with(PNG_SIG) {
            continue;
        }
        let Some((w, h)) = validate_png_ihdr(slice) else {
            continue;
        };
        let score = (w <= MAX_ICO_PREFERRED_DIM && h <= MAX_ICO_PREFERRED_DIM, u64::from(w) * u64::from(h));
        if best.as_ref().is_none_or(|(bs, _)| score > *bs) {
            best = Some((score, slice));
        }
    }
    best.map(|(_, s)| s.to_vec())
}

/// 从经典 ICO 容器解码最大的 1/4/8bpp 调色板或 24/32bpp 未压缩 BMP 帧并转 PNG。
pub(super) fn extract_bmp_ico_as_png(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 6 || !bytes.starts_with(ICO_SIG) {
        return None;
    }
    let count = u16::from_le_bytes(bytes[4..6].try_into().ok()?) as usize;
    let header_end = 6usize.checked_add(count.checked_mul(16)?)?;
    if count == 0 || header_end > bytes.len() {
        return None;
    }
    struct BmpFrame {
        score: (bool, u64, u16),
        w: u32,
        h: u32,
        rgba: Vec<u8>,
    }
    let mut best: Option<BmpFrame> = None;
    for idx in 0..count {
        let entry = &bytes[6 + idx * 16..6 + (idx + 1) * 16];
        let size = u32::from_le_bytes(entry[8..12].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().ok()?) as usize;
        if size < 40 || offset < header_end {
            continue;
        }
        let Some(end) = offset.checked_add(size) else {
            continue;
        };
        let Some(slice) = bytes.get(offset..end) else {
            continue;
        };
        let Some((w, h, bpp, rgba)) = decode_bmp_dib(slice, true) else {
            continue;
        };
        let score = (w <= MAX_ICO_PREFERRED_DIM && h <= MAX_ICO_PREFERRED_DIM, u64::from(w) * u64::from(h), bpp);
        if best.as_ref().is_none_or(|b| score > b.score) {
            best = Some(BmpFrame { score, w, h, rgba });
        }
    }
    let frame = best?;
    encode_normalized_png(frame.w, frame.h, &frame.rgba)
}

/// 解码独立 `BM` BMP 文件为归一化 PNG。
fn decode_standalone_bmp_as_png(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return None;
    }
    let (w, h, _bpp, rgba) = decode_bmp_dib(&bytes[14..], false)?;
    encode_normalized_png(w, h, &rgba)
}

fn decode_bmp_dib(dib: &[u8], is_ico: bool) -> Option<(u32, u32, u16, Vec<u8>)> {
    if dib.len() < 40 {
        return None;
    }
    let bi_size = u32::from_le_bytes(dib[0..4].try_into().ok()?) as usize;
    let bi_w = i32::from_le_bytes(dib[4..8].try_into().ok()?);
    let bi_h = i32::from_le_bytes(dib[8..12].try_into().ok()?);
    let planes = u16::from_le_bytes(dib[12..14].try_into().ok()?);
    let bpp = u16::from_le_bytes(dib[14..16].try_into().ok()?);
    let compression = u32::from_le_bytes(dib[16..20].try_into().ok()?);
    let clr_used = u32::from_le_bytes(dib[32..36].try_into().ok()?) as usize;
    if bi_size < 40 || bi_size > dib.len() || planes != 1 || compression != 0 {
        return None;
    }
    if !matches!(bpp, 1 | 4 | 8 | 24 | 32) {
        return None;
    }
    let top_down = !is_ico && bi_h < 0;
    let (w, h) = if is_ico {
        if bi_w <= 0 || bi_h <= 0 || bi_h % 2 != 0 {
            return None;
        }
        (bi_w as u32, (bi_h / 2) as u32)
    } else {
        let abs_h = bi_h.unsigned_abs();
        if bi_w <= 0 || abs_h == 0 {
            return None;
        }
        (bi_w as u32, abs_h)
    };
    let max_dim = if is_ico { MAX_BMP_DIM } else { MAX_IMAGE_DIM };
    if w == 0 || h == 0 || w > max_dim || h > max_dim {
        return None;
    }

    let palette_entries = if bpp <= 8 {
        if clr_used == 0 { 1usize << bpp } else { clr_used.min(1usize << bpp) }
    } else {
        0
    };
    let palette_bytes = palette_entries.checked_mul(4)?;
    let xor_start = bi_size.checked_add(palette_bytes)?;
    let palette = dib.get(bi_size..xor_start)?;

    let row_bits = (w as usize).checked_mul(bpp as usize)?;
    let xor_stride = row_bits.div_ceil(8).next_multiple_of(4);
    let xor_len = xor_stride.checked_mul(h as usize)?;
    let xor_end = xor_start.checked_add(xor_len)?;
    let xor = dib.get(xor_start..xor_end)?;

    let and_stride = (w as usize).div_ceil(8).next_multiple_of(4);
    let and_len = and_stride.checked_mul(h as usize)?;
    let and_mask = if is_ico {
        dib.get(xor_end..xor_end.saturating_add(and_len))
    } else {
        None
    };

    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let mut any_nonzero_alpha = false;
    for y in 0..h as usize {
        // ICO BMP 像素行自底向上存储；独立 BMP 仅 biHeight < 0 时自顶向下。
        let src_row = if top_down { y } else { h as usize - 1 - y } * xor_stride;
        for x in 0..w as usize {
            let dst = (y * w as usize + x) * 4;
            match bpp {
                32 => {
                    let px = src_row + x * 4;
                    let a = xor[px + 3];
                    rgba[dst] = xor[px + 2];
                    rgba[dst + 1] = xor[px + 1];
                    rgba[dst + 2] = xor[px];
                    rgba[dst + 3] = a;
                    any_nonzero_alpha |= a != 0;
                }
                24 => {
                    let px = src_row + x * 3;
                    rgba[dst] = xor[px + 2];
                    rgba[dst + 1] = xor[px + 1];
                    rgba[dst + 2] = xor[px];
                    rgba[dst + 3] = 255;
                }
                8 | 4 | 1 => {
                    let idx = match bpp {
                        8 => xor[src_row + x] as usize,
                        4 => {
                            let byte = xor[src_row + x / 2];
                            (if x % 2 == 0 { byte >> 4 } else { byte & 0x0f }) as usize
                        }
                        _ => {
                            let byte = xor[src_row + x / 8];
                            ((byte >> (7 - (x % 8))) & 0x01) as usize
                        }
                    };
                    if let Some(p) = palette.get(idx * 4..idx * 4 + 4) {
                        rgba[dst] = p[2];
                        rgba[dst + 1] = p[1];
                        rgba[dst + 2] = p[0];
                        rgba[dst + 3] = 255;
                    }
                }
                _ => return None,
            }
        }
    }
    if is_ico
        && (bpp <= 24 || !any_nonzero_alpha)
        && let Some(mask) = and_mask
    {
        for y in 0..h as usize {
            let mask_row = (h as usize - 1 - y) * and_stride;
            for x in 0..w as usize {
                let byte = mask[mask_row + x / 8];
                let transparent = (byte & (0x80 >> (x % 8))) != 0;
                let dst = (y * w as usize + x) * 4;
                rgba[dst + 3] = if transparent { 0 } else { 255 };
            }
        }
    }
    Some((w, h, bpp, rgba))
}

fn downscale_rgba(w: u32, h: u32, rgba: &[u8], max_dim: u32) -> (u32, u32, Vec<u8>) {
    if w <= max_dim && h <= max_dim {
        return (w, h, rgba.to_vec());
    }
    let scale = (max_dim as f32 / w.max(h) as f32).min(1.0);
    let tw = ((w as f32 * scale).round() as u32).max(1);
    let th = ((h as f32 * scale).round() as u32).max(1);
    let mut out = vec![0u8; (tw as usize) * (th as usize) * 4];
    for dy in 0..th as usize {
        let sy0 = (dy as u64 * u64::from(h) / u64::from(th)) as usize;
        let sy1 = (((dy + 1) as u64 * u64::from(h)).div_ceil(u64::from(th)) as usize).max(sy0 + 1).min(h as usize);
        for dx in 0..tw as usize {
            let sx0 = (dx as u64 * u64::from(w) / u64::from(tw)) as usize;
            let sx1 = (((dx + 1) as u64 * u64::from(w)).div_ceil(u64::from(tw)) as usize).max(sx0 + 1).min(w as usize);
            let (mut r, mut g, mut b, mut a, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in sy0..sy1 {
                for sx in sx0..sx1 {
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

fn encode_normalized_png(w: u32, h: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let (tw, th, data) = downscale_rgba(w, h, rgba, CACHE_ICON_DIM);
    encode_rgba_png(tw, th, &data)
}

fn encode_rgba_png(w: u32, h: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, w, h);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

/// 若 PNG 宽高超过 `CACHE_ICON_DIM`，解码后等比缩至 `64×64` 以节省缓存与内存。
fn shrink_png_if_large(bytes: &[u8]) -> Option<Vec<u8>> {
    let (w, h) = validate_png_ihdr(bytes)?;
    if w <= CACHE_ICON_DIM && h <= CACHE_ICON_DIM {
        return Some(bytes.to_vec());
    }
    let mut decoder = png::Decoder::new(std::io::Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let buf_len = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_len];
    let info = reader.next_frame(&mut buf).ok()?;
    let raw = &buf[..info.buffer_size()];
    let (color, _) = reader.output_color_type();
    let rgba = match color {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => raw
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|&[r, g, b]| [r, g, b, 255])
            .collect(),
        png::ColorType::GrayscaleAlpha => raw
            .as_chunks::<2>()
            .0
            .iter()
            .flat_map(|&[g, a]| [g, g, g, a])
            .collect(),
        png::ColorType::Grayscale => raw.iter().flat_map(|&g| [g, g, g, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    encode_normalized_png(info.width, info.height, &rgba)
}

/// 统一解码下载得到的 Favicon 字节（PNG / ICO-PNG / ICO-BMP 1..32bpp / 独立 BMP）。
pub(super) fn decode_favicon_bytes(bytes: &[u8]) -> Option<(Vec<u8>, Bitmap)> {
    if bytes.is_empty() || bytes.len() as u64 > MAX_BODY_BYTES {
        return None;
    }
    let png = if bytes.starts_with(PNG_SIG) {
        shrink_png_if_large(bytes)?
    } else if bytes.starts_with(ICO_SIG) {
        let raw_png = extract_png_from_ico(bytes).or_else(|| extract_bmp_ico_as_png(bytes))?;
        shrink_png_if_large(&raw_png)?
    } else if bytes.starts_with(b"BM") {
        decode_standalone_bmp_as_png(bytes)?
    } else {
        return None;
    };
    validate_png_ihdr(&png)?;
    let bmp = Bitmap::from_png(&png).ok()?;
    Some((png, bmp))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_ico(dib: &[u8], w: u8, h: u8, bpp: u16) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ICO_SIG);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&[w, h, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&bpp.to_le_bytes());
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        out.extend_from_slice(&22u32.to_le_bytes());
        out.extend_from_slice(dib);
        out
    }

    fn dib_header(w: i32, h_double: i32, bpp: u16, clr_used: u32) -> Vec<u8> {
        let mut d = vec![0u8; 40];
        d[0..4].copy_from_slice(&40u32.to_le_bytes());
        d[4..8].copy_from_slice(&w.to_le_bytes());
        d[8..12].copy_from_slice(&h_double.to_le_bytes());
        d[12..14].copy_from_slice(&1u16.to_le_bytes());
        d[14..16].copy_from_slice(&bpp.to_le_bytes());
        d[32..36].copy_from_slice(&clr_used.to_le_bytes());
        d
    }

    #[test]
    fn bmp_ico_32bit_baidu_style_and_24bit_decode() {
        let mut dib64 = dib_header(64, 128, 32, 0);
        dib64.extend(std::iter::repeat_n([255u8, 100, 30, 255], 64 * 64).flatten());
        dib64.extend(vec![0u8; 8 * 64]); // 64×64 AND mask (512B)
        let ico64 = wrap_ico(&dib64, 64, 64, 32);
        let (png, bmp) = decode_favicon_bytes(&ico64).expect("Baidu 64x64 32bpp ICO 应解码成功");
        assert_eq!(validate_png_ihdr(&png), Some((64, 64)));
        assert_eq!(bmp.size(), (64, 64));

        let mut dib24 = dib_header(2, 4, 24, 0);
        dib24.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]);
        dib24.extend_from_slice(&[255, 0, 0, 128, 128, 128, 0, 0]);
        dib24.extend_from_slice(&[0x40, 0, 0, 0, 0x00, 0, 0, 0]);
        let ico24 = wrap_ico(&dib24, 2, 2, 24);
        let (out_png, bmp24) = decode_favicon_bytes(&ico24).expect("24bpp ICO");
        assert_eq!(validate_png_ihdr(&out_png), Some((2, 2)));
        assert_eq!(bmp24.size(), (2, 2));
    }

    #[test]
    fn bmp_ico_indexed_8bit_and_4bit_decode() {
        // 8bpp 调色板（2 色）。
        let mut dib8 = dib_header(2, 4, 8, 2);
        dib8.extend_from_slice(&[0, 0, 255, 0, 255, 0, 0, 0]); // red, blue
        dib8.extend_from_slice(&[0, 1, 0, 0, 1, 0, 0, 0]); // 2 行×4B 对齐
        dib8.extend_from_slice(&[0x00, 0, 0, 0, 0x40, 0, 0, 0]); // AND mask
        let (_, bmp8) = decode_favicon_bytes(&wrap_ico(&dib8, 2, 2, 8)).expect("8bpp ICO");
        assert_eq!(bmp8.size(), (2, 2));

        // 4bpp 调色板（2 色）。
        let mut dib4 = dib_header(2, 4, 4, 2);
        dib4.extend_from_slice(&[0, 255, 0, 0, 0, 0, 255, 0]);
        dib4.extend_from_slice(&[0x01, 0, 0, 0, 0x10, 0, 0, 0]);
        dib4.extend_from_slice(&[0x00, 0, 0, 0, 0x00, 0, 0, 0]);
        let (_, bmp4) = decode_favicon_bytes(&wrap_ico(&dib4, 2, 2, 4)).expect("4bpp ICO");
        assert_eq!(bmp4.size(), (2, 2));
    }

    #[test]
    fn large_png_downscales_to_64() {
        let rgba = vec![200u8; 180 * 180 * 4];
        let big_png = encode_rgba_png(180, 180, &rgba).expect("encode 180x180");
        let (out_png, bmp) = decode_favicon_bytes(&big_png).expect("decode & shrink");
        assert_eq!(validate_png_ihdr(&out_png), Some((64, 64)));
        assert_eq!(bmp.size(), (64, 64));
    }
}
