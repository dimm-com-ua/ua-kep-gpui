//! Turning file bytes into something to read on screen.
use encoding_rs::WINDOWS_1251;
use hayro::{
    PixmapSettings, RenderCache, RenderSettings, hayro_interpret::InterpreterSettings, hayro_syntax::Pdf,
    vello_cpu::color::palette::css::WHITE,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

const MAX_TEXT: usize = 512 * 1024;
const MAX_SIDE: f32 = 4000.;

pub enum Content {
    Text {
        text: String,
        cut: bool,
    },
    Image(ImageKind),
    /// Number of pages. Pages are drawn one at a time by [`page`].
    Pdf(usize),
    /// An archive inside another one.
    Container,
    Unsupported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    Png,
    Jpeg,
    Gif,
    Webp,
}

pub struct Page {
    pub width: u32,
    pub height: u32,
    /// Four bytes per pixel in BGRA order, as the graphics layer expects.
    pub bgra: Vec<u8>,
}

/// The type is detected by contents, names are used only to allow old encodings.
pub fn content(name: &str, bytes: &[u8]) -> Content {
    if bytes.starts_with(b"%PDF-") {
        return pages(bytes).map_or(Content::Unsupported, Content::Pdf);
    }
    let image = [
        (&b"\x89PNG\r\n\x1a\n"[..], ImageKind::Png),
        (b"\xff\xd8\xff", ImageKind::Jpeg),
        (b"GIF8", ImageKind::Gif),
    ];
    if let Some((_, kind)) = image.iter().find(|(magic, _)| bytes.starts_with(magic)) {
        return Content::Image(*kind);
    }
    if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP") {
        return Content::Image(ImageKind::Webp);
    }
    text(name, bytes).unwrap_or(Content::Unsupported)
}

fn text(name: &str, bytes: &[u8]) -> Option<Content> {
    let cut = bytes.len() > MAX_TEXT;
    let part = &bytes[..bytes.len().min(MAX_TEXT)];
    if part.contains(&0) {
        return None;
    }
    let text = match std::str::from_utf8(part) {
        Ok(text) => text.to_owned(),
        // The limit fell into the middle of a character.
        Err(e) if cut && e.error_len().is_none() => {
            String::from_utf8_lossy(&part[..e.valid_up_to()]).into_owned()
        }
        // Tax reports and older documents still use Windows-1251.
        Err(_) => {
            let extension = name.rsplit('.').next().unwrap_or_default().to_lowercase();
            if !["txt", "xml", "csv", "html", "htm"].contains(&extension.as_str()) {
                return None;
            }
            WINDOWS_1251.decode(part).0.into_owned()
        }
    };
    Some(Content::Text { text: text.trim_start_matches('\u{feff}').to_owned(), cut })
}

fn pages(bytes: &[u8]) -> Option<usize> {
    // A damaged file must not bring the app down.
    catch_unwind(AssertUnwindSafe(|| Pdf::new(bytes.to_vec()).ok().map(|p| p.pages().len())))
        .ok()
        .flatten()
        .filter(|n| *n > 0)
}

/// Draw one page. Slow, call it off the UI thread.
pub fn page(bytes: &[u8], index: usize, scale: f32) -> Option<Page> {
    let draw = || {
        let pdf = Pdf::new(bytes.to_vec()).ok()?;
        let page = pdf.pages().get(index)?;
        let (width, height) = page.render_dimensions();
        if !(width >= 1. && height >= 1.) {
            return None;
        }
        let scale = scale.min(MAX_SIDE / width.max(height));
        let settings = PixmapSettings { x_scale: scale, y_scale: scale, bg_color: WHITE };
        let pixmap = hayro::render(
            page,
            &RenderCache::new(),
            &InterpreterSettings::default(),
            &RenderSettings::default(),
            &settings,
        );
        let mut bgra = pixmap.data_as_u8_slice().to_vec();
        bgra.as_chunks_mut::<4>().0.iter_mut().for_each(|p| p.swap(0, 2));
        Some(Page { width: pixmap.width().into(), height: pixmap.height().into(), bgra })
    };
    catch_unwind(AssertUnwindSafe(draw)).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::testing;

    #[test]
    fn draws_a_page() {
        assert!(matches!(content("a.pdf", testing::PDF), Content::Pdf(1)));
        let page = page(testing::PDF, 0, 1.).unwrap();
        assert_eq!(page.bgra.len(), (page.width * page.height * 4) as usize);
        assert_eq!(&page.bgra[..4], &[255; 4], "white corner");
        assert!(page.bgra.chunks(4).any(|p| p[0] < 100), "some dark text");
        assert!(super::page(testing::PDF, 5, 1.).is_none());
        assert!(matches!(content("a.pdf", b"%PDF-1.7 broken"), Content::Unsupported));
    }

    #[test]
    fn reads_text_in_old_encoding() {
        let bytes = WINDOWS_1251.encode("Звіт їжака").0;
        assert!(matches!(content("a.xml", &bytes), Content::Text { text, .. } if text == "Звіт їжака"));
        assert!(matches!(content("a.bin", &bytes), Content::Unsupported));
        assert!(matches!(content("a.txt", b"\0\x01"), Content::Unsupported));
    }

    #[test]
    fn long_text_is_cut_between_characters() {
        let long = "ї".repeat(MAX_TEXT);
        let bytes = format!("a{long}");
        let Content::Text { text, cut } = content("a.txt", bytes.as_bytes()) else { panic!() };
        assert!(cut && text.ends_with('ї'));
    }
}
