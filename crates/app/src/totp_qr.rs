//! 纯 Rust TOTP 二维码解码（图片文件 / 剪贴板图片 → 规范化 `otpauth://` URI）。
//!
//! 依赖 `rqrr`（关闭默认 `img` 特性以共享工作区 `image 0.25`）与 `arboard`，
//! 全程纯内存处理，绝不落盘明文图片或临时文件，零 C 依赖。

use std::path::Path;

use image::imageops::FilterType;
use rqrr::PreparedImage;

/// 解码图片字节上限（16 MiB，防超大图片耗尽内存）。
const MAX_QR_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// 解码前最长边缩放上限（保持清晰度同时加快 QR 网格定位）。
const MAX_QR_EDGE_PX: u32 = 2048;

fn try_decode_luma_once(width: u32, height: u32, luma: &[u8]) -> Result<String, String> {
    let mut prepared = PreparedImage::prepare_from_greyscale(
        width as usize,
        height as usize,
        |x, y| luma[y * width as usize + x],
    );
    let grids = prepared.detect_grids();
    if grids.is_empty() {
        return Err("未在图片中检测到二维码".to_owned());
    }
    let mut fallback: Option<String> = None;
    let mut first_parse_err: Option<String> = None;
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim();
            if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
                match keyvault_core::totp::parse_otpauth(trimmed) {
                    Ok(cfg) => return Ok(keyvault_core::totp::to_otpauth_url(&cfg)),
                    Err(e) => {
                        if first_parse_err.is_none() {
                            first_parse_err = Some(format!("二维码中的 TOTP 配置无效：{e}"));
                        }
                        continue;
                    }
                }
            }
            if fallback.is_none() && !trimmed.is_empty() {
                fallback = Some(trimmed.to_owned());
            }
        }
    }
    if let Some(raw) = fallback
        && let Ok(cfg) = keyvault_core::totp::parse_otpauth(&raw)
    {
        return Ok(keyvault_core::totp::to_otpauth_url(&cfg));
    }
    Err(first_parse_err
        .unwrap_or_else(|| "二维码内容不是有效的 otpauth:// URI 或 Base32 密钥".to_owned()))
}

/// 从灰度图（`width * height`）识别 QR 码并提取有效的 `otpauth://` URI（失败后自动反色重试）。
pub fn decode_qr_from_luma(width: u32, height: u32, luma: &[u8]) -> Result<String, String> {
    let expected = (width as usize).saturating_mul(height as usize);
    if width == 0 || height == 0 || luma.len() < expected {
        return Err("无效的图像尺寸或像素缓冲".to_owned());
    }
    match try_decode_luma_once(width, height, luma) {
        Ok(uri) => Ok(uri),
        Err(first_err) => {
            let inverted: Vec<u8> = luma[..expected].iter().map(|&p| 255 - p).collect();
            try_decode_luma_once(width, height, &inverted).map_err(|_| first_err)
        }
    }
}

/// 从内存图片字节（PNG / JPEG / WebP / BMP / GIF）解码 TOTP 二维码。
pub fn decode_totp_from_image_bytes(bytes: &[u8]) -> Result<String, String> {
    if bytes.is_empty() {
        return Err("图片内容为空".to_owned());
    }
    if bytes.len() > MAX_QR_IMAGE_BYTES {
        return Err("图片超出 16 MiB 上限".to_owned());
    }
    let img = image::load_from_memory(bytes)
        .map_err(|e| format!("无法解码图片：{e}"))?;
    let resized = if img.width().max(img.height()) > MAX_QR_EDGE_PX {
        img.resize(MAX_QR_EDGE_PX, MAX_QR_EDGE_PX, FilterType::Triangle)
    } else {
        img
    };
    let gray = resized.to_luma8();
    decode_qr_from_luma(gray.width(), gray.height(), gray.as_raw())
}

/// 从本地图片文件解码 TOTP 二维码。
pub fn decode_totp_from_image_file(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取图片信息失败：{e}"))?;
    if meta.len() > MAX_QR_IMAGE_BYTES as u64 {
        return Err("图片超出 16 MiB 上限".to_owned());
    }
    let bytes = std::fs::read(path)
        .map_err(|e| format!("读取图片失败：{e}"))?;
    decode_totp_from_image_bytes(&bytes)
}

/// 从系统剪贴板读取图片并解码 TOTP 二维码（全程内存处理，不落盘）。
pub fn decode_totp_from_clipboard() -> Result<String, String> {
    let mut cb = arboard::Clipboard::new()
        .map_err(|e| format!("无法访问系统剪贴板：{e}"))?;
    let img = cb
        .get_image()
        .map_err(|_| "剪贴板中没有可识别的图片，请先截图或复制二维码图片".to_owned())?;
    let width = u32::try_from(img.width).map_err(|_| "剪贴板图片尺寸无效".to_owned())?;
    let height = u32::try_from(img.height).map_err(|_| "剪贴板图片尺寸无效".to_owned())?;
    let pixels = &img.bytes;
    let total = (width as usize).saturating_mul(height as usize);
    if pixels.len() < total.saturating_mul(4) {
        return Err("剪贴板图片像素数据不完整".to_owned());
    }
    let mut luma = Vec::with_capacity(total);
    for px in pixels.as_chunks::<4>().0.iter().take(total) {
        // 标准 BT.601 灰度（兼容透明背景合成到白底，避免透明二维码全黑）。
        let a = u32::from(px[3]);
        let r = (u32::from(px[0]) * a + 255 * (255 - a)) / 255;
        let g = (u32::from(px[1]) * a + 255 * (255 - a)) / 255;
        let b = (u32::from(px[2]) * a + 255 * (255 - a)) / 255;
        luma.push(((r * 299 + g * 587 + b * 114) / 1000) as u8);
    }
    decode_qr_from_luma(width, height, &luma)
}

/// 在 `edit_item` 弹窗外无条件轮询二维码图片选择框结果。
pub fn poll_edit_qr_dialog(app: &mut crate::app::KeyVaultApp, ui: &mut cpui::Ui<'_>) {
    let Some(paths) = ui.file_dialog_result("pick_totp_qr") else {
        return;
    };
    if !ui.is_dialog_open("edit_item") {
        return;
    }
    let Some(path) = paths.first() else {
        return;
    };
    match decode_totp_from_image_file(path) {
        Ok(uri) => apply_uri_to_draft(app, &uri),
        Err(e) => app.toast_err(crate::i18n::tr("二维码识别失败"), e),
    }
}

/// 将解码得到的 `otpauth://` URI 回填至编辑草稿（顺带补全空标题与空用户名）。
pub fn apply_uri_to_draft(app: &mut crate::app::KeyVaultApp, uri: &str) {
    app.edit_draft.totp = uri.to_owned();
    if let Ok(cfg) = keyvault_core::totp::parse_otpauth(uri) {
        if app.edit_draft.name.trim().is_empty()
            && let Some(issuer) = cfg.issuer.filter(|s| !s.trim().is_empty())
        {
            app.edit_draft.name = issuer;
        }
        if app.edit_draft.username.trim().is_empty()
            && let Some(acct) = cfg.account_name.filter(|s| !s.trim().is_empty())
        {
            app.edit_draft.username = acct;
        }
    }
    app.toast_ok(
        crate::i18n::tr("已导入 TOTP"),
        crate::i18n::tr("已从二维码填充动态验证码配置"),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_and_blank_images() {
        assert!(decode_totp_from_image_bytes(b"").is_err());
        assert!(decode_totp_from_image_bytes(b"not-an-image").is_err());
        let blank = vec![255_u8; 64 * 64];
        assert!(decode_qr_from_luma(64, 64, &blank).is_err());
        assert!(decode_qr_from_luma(0, 10, &[]).is_err());
    }

    #[test]
    fn decodes_white_alpha_blending_without_panic() {
        // 100x100 全白缓冲：确认尺寸校验与 rqrr 扫描路径正常退出。
        let buf = vec![240_u8; 100 * 100];
        let err = decode_qr_from_luma(100, 100, &buf).unwrap_err();
        assert!(err.contains("未在图片中检测到二维码"));
    }

    #[test]
    fn inverted_luma_retry_handles_dark_buffer_cleanly() {
        // 全黑缓冲经正常扫描和反色重试均不应 panic，且保持原始报错文案。
        let dark = vec![0_u8; 64 * 64];
        let err = decode_qr_from_luma(64, 64, &dark).unwrap_err();
        assert!(err.contains("未在图片中检测到二维码"));
    }
}
