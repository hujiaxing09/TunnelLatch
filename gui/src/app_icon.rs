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
        Graphics::Imaging::*,
        Storage::FileSystem::GetDriveTypeW,
        System::Com::*,
        UI::{Shell::SHDefExtractIconW, WindowsAndMessaging::*},
    },
    core::HSTRING,
};

fn extract(factory: &IWICImagingFactory, path: &str) -> Option<ColorImage> {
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
        let source = WICConvertBitmapSource(&GUID_WICPixelFormat32bppRGBA, &bitmap.ok()?).ok()?;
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
