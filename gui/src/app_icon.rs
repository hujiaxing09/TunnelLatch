//! Load EXE resources off the UI thread. One texture per path, shared by all views.
use eframe::egui::{ColorImage, Context, TextureHandle, TextureId, TextureOptions};
use std::{
    collections::HashMap,
    sync::{
        Arc, OnceLock,
        mpsc::{self, Sender},
    },
};
use windows::{
    Win32::{
        Foundation::SIZE,
        Graphics::{Gdi::*, Imaging::*},
        Storage::FileSystem::GetDriveTypeW,
        System::Com::*,
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::HSTRING,
};

/// Before the ID of an entry in the Start menu, to start it or for its icon.
pub const ENTRIES: &str = r"shell:AppsFolder\";

/// The icon that Windows shows for the entry. None for another user, whose
/// entries this one cannot see.
fn registered(factory: &IWICImagingFactory, entry: &str) -> Option<ColorImage> {
    unsafe {
        let image: IShellItemImageFactory =
            SHCreateItemFromParsingName(&HSTRING::from(entry), None).ok()?;
        let size = SIZE { cx: 48, cy: 48 };
        let handle = image.GetImage(size, SIIGBF_ICONONLY).ok()?;
        let palette = HPALETTE::default();
        let alpha = WICBitmapUsePremultipliedAlpha;
        let bitmap = factory.CreateBitmapFromHBITMAP(handle, palette, alpha);
        let _ = DeleteObject(handle.into());
        // An empty picture would look like a mistake.
        pixels(&bitmap.ok()?).filter(|image| image.pixels.iter().any(|p| p.a() > 0))
    }
}

fn extract(factory: &IWICImagingFactory, path: &str) -> Option<ColorImage> {
    if path.starts_with(ENTRIES) {
        return registered(factory, path);
    }
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || &bytes[1..3] != b":\\" {
        return None;
    }
    unsafe {
        if GetDriveTypeW(&HSTRING::from(&path[..3])) != 3 {
            return None;
        }
        let mut icon = HICON::default();
        if SHDefExtractIconW(&HSTRING::from(path), 0, 0, Some(&mut icon), None, 48).is_err()
            || icon.is_invalid()
        {
            return None;
        }
        let bitmap = factory.CreateBitmapFromHICON(icon);
        let _ = DestroyIcon(icon);
        pixels(&bitmap.ok()?)
    }
}

fn pixels(bitmap: &IWICBitmap) -> Option<ColorImage> {
    unsafe {
        let source = WICConvertBitmapSource(&GUID_WICPixelFormat32bppRGBA, bitmap).ok()?;
        let (mut w, mut h) = (0, 0);
        source.GetSize(&mut w, &mut h).ok()?;
        if !(1..=256).contains(&w) || !(1..=256).contains(&h) {
            return None;
        }
        let mut pixels = vec![0; (w * h * 4) as usize];
        source
            .CopyPixels(std::ptr::null(), w * 4, &mut pixels)
            .ok()?;
        Some(ColorImage::from_rgba_unmultiplied(
            [w as usize, h as usize],
            &pixels,
        ))
    }
}

type Entry = Arc<OnceLock<TextureHandle>>;

#[derive(Default)]
pub struct Icons {
    worker: Option<Sender<(String, Context, Entry)>>,
    cache: HashMap<String, Entry>,
}

impl Icons {
    pub fn get(&mut self, ctx: &Context, path: &str) -> Option<TextureId> {
        let sender = self.worker.get_or_insert_with(|| {
            let (jobs, queue) = mpsc::channel::<(String, Context, Entry)>();
            std::thread::spawn(move || unsafe {
                if CoInitializeEx(None, COINIT_MULTITHREADED).is_err() {
                    return;
                }
                if let Ok(factory) = CoCreateInstance::<_, IWICImagingFactory>(
                    &CLSID_WICImagingFactory,
                    None,
                    CLSCTX_INPROC_SERVER,
                ) {
                    for (path, ctx, entry) in queue {
                        if let Some(image) = extract(&factory, &path) {
                            let tex =
                                ctx.load_texture("application", image, TextureOptions::LINEAR);
                            let _ = entry.set(tex);
                            ctx.request_repaint();
                        }
                    }
                }
                CoUninitialize();
            });
            jobs
        });
        self.cache
            .entry(tunnellatch::wfp::lower(path))
            .or_insert_with(|| {
                let entry = Entry::default();
                let _ = sender.send((path.to_owned(), ctx.clone(), entry.clone()));
                entry
            })
            .get()
            .map(TextureHandle::id)
    }

    pub fn retain(&mut self, paths: &std::collections::HashSet<String>) {
        self.cache.retain(|key, _| paths.contains(key));
    }
}

/// The picture for an entry of the Start menu, on the kind of thread that
/// loads it for the window.
#[cfg(test)]
pub fn load(entry: &str) -> Option<ColorImage> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
        let factory: IWICImagingFactory =
            CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
        extract(&factory, &format!("{ENTRIES}{entry}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_a_local_icon_once_across_path_casing() {
        let path = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        let mut icons = Icons::default();
        let ctx = Context::default();
        let start = std::time::Instant::now();
        let id = loop {
            if let Some(id) = icons.get(&ctx, &path) {
                break id;
            }
            assert!(start.elapsed() < std::time::Duration::from_secs(5));
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(icons.get(&ctx, &path.to_uppercase()), Some(id));
        assert_eq!(icons.cache.len(), 1);
    }
}
