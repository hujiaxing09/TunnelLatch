//! Load icons off the UI thread. One texture per path, shared by all views.
use crate::{package, process::name};
use eframe::egui::{ColorImage, Context, TextureHandle, TextureId, TextureOptions};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
    sync::{
        Arc, OnceLock,
        mpsc::{self, Sender},
    },
    time::{Duration, Instant},
};
use tunnellatch::{scope, wfp::lower};
use windows::{
    Win32::{
        Foundation::{GENERIC_READ, SIZE},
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
        pixels(&bitmap.ok()?.into())
    }
}

/// Whether the file is on a disk of this computer, which answers at once.
fn local(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && &bytes[1..3] == b":\\"
        && unsafe { GetDriveTypeW(&HSTRING::from(&path[..3])) } == 3
}

/// The icon in the program itself.
fn extract(factory: &IWICImagingFactory, path: &str) -> Option<ColorImage> {
    unsafe {
        let mut icon = HICON::default();
        if SHDefExtractIconW(&HSTRING::from(path), 0, 0, Some(&mut icon), None, 48).is_err()
            || icon.is_invalid()
        {
            return None;
        }
        let bitmap = factory.CreateBitmapFromHICON(icon);
        let _ = DestroyIcon(icon);
        pixels(&bitmap.ok()?.into())
    }
}

fn picture(factory: &IWICImagingFactory, file: &Path) -> Option<ColorImage> {
    unsafe {
        let file = HSTRING::from(file);
        let mode = WICDecodeMetadataCacheOnDemand;
        let decoder = factory
            .CreateDecoderFromFilename(&file, None, GENERIC_READ, mode)
            .ok()?;
        pixels(&decoder.GetFrame(0).ok()?.into())
    }
}

/// A rule keeps the path of the version that was added. An update can remove
/// that file, while the rule covers the next one by `scope` or as a package.
/// None is better than the icon of another program.
fn find(factory: &IWICImagingFactory, path: &str, scope: Option<&str>) -> Option<ColorImage> {
    if path.starts_with(ENTRIES) {
        return registered(factory, path);
    }
    if !local(path) {
        return None;
    }
    if let Some(face) = package::face(path) {
        let entry = || registered(factory, &format!("{ENTRIES}{}", face.id.as_deref()?));
        let file = || extract(factory, face.file.as_deref()?);
        // Another program of the package may look different from its entry.
        let image = if face.own {
            entry().or_else(file)
        } else {
            file().or_else(entry)
        };
        return image.or_else(|| picture(factory, face.logo.as_deref()?));
    }
    if Path::new(path).is_file() {
        return extract(factory, path);
    }
    if package::is(path) {
        // Nobody knows its version, for example during an update.
        return None;
    }
    let new = scope::latest(scope?, name(path))?;
    extract(factory, new.to_str()?)
}

fn pixels(bitmap: &IWICBitmapSource) -> Option<ColorImage> {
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
        let image = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], &pixels);
        // There is nothing to see in a single color. Explorer puts one behind an
        // empty picture, black or that of the theme.
        let seen = image.pixels.iter().any(|p| *p != image.pixels[0]);
        seen.then_some(image)
    }
}

/// The texture, or when to look again. Nothing yet while it is being loaded.
type Answer = Arc<OnceLock<Result<TextureHandle, Instant>>>;

struct Job {
    path: String,
    scope: Option<String>,
    tries: u32,
    ctx: Context,
    answer: Answer,
}

#[derive(Default)]
struct Slot {
    answer: Answer,
    scope: Option<String>,
    /// How often it was asked for.
    tries: u32,
}

#[derive(Default)]
pub struct Icons {
    worker: Option<Sender<Job>>,
    cache: HashMap<String, Slot>,
    wanted: HashSet<String>,
}

/// An update can take a while to put the new file in place, and some programs
/// have no icon at all.
fn pause(tries: u32) -> Duration {
    Duration::from_secs(1 << tries.min(8))
}

fn work(queue: mpsc::Receiver<Job>) {
    let com = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let mut factory: Option<IWICImagingFactory> = None;
    for job in queue {
        // Nobody wants it any more.
        if Arc::strong_count(&job.answer) == 1 {
            continue;
        }
        if factory.is_none() {
            let class = &CLSID_WICImagingFactory;
            factory = unsafe { CoCreateInstance(class, None, CLSCTX_INPROC_SERVER) }.ok();
        }
        let image = factory
            .as_ref()
            .and_then(|factory| find(factory, &job.path, job.scope.as_deref()));
        let ctx = &job.ctx;
        if let Some(image) = image {
            let texture = ctx.load_texture("application", image, TextureOptions::LINEAR);
            let _ = job.answer.set(Ok(texture));
            ctx.request_repaint();
        } else {
            let pause = pause(job.tries);
            let _ = job.answer.set(Err(Instant::now() + pause));
            // The next frame that shows the tile asks again. None is drawn
            // while the window is hidden.
            ctx.request_repaint_after(pause);
        }
    }
    drop(factory);
    if com.is_ok() {
        unsafe { CoUninitialize() };
    }
}

impl Icons {
    /// `scope` is what the rule for this path covers, if the caller knows one.
    pub fn get(&mut self, ctx: &Context, path: &str, scope: Option<&str>) -> Option<TextureId> {
        let slot = self.cache.entry(lower(path)).or_default();
        // The same program can be on the page and in a dialog above it, which
        // must not take turns.
        let other = scope.is_some() && slot.scope.as_deref() != scope;
        match slot.answer.get() {
            Some(Ok(texture)) => return Some(texture.id()),
            Some(Err(due)) if Instant::now() >= *due || other => {}
            None if slot.tries == 0 => {}
            _ => return None,
        }
        slot.answer = Answer::default();
        if other {
            slot.scope = scope.map(str::to_owned);
        }
        slot.tries += 1;
        let job = Job {
            path: path.to_owned(),
            scope: slot.scope.clone(),
            tries: slot.tries,
            ctx: ctx.clone(),
            answer: slot.answer.clone(),
        };
        let worker = self.worker.get_or_insert_with(|| {
            let (jobs, queue) = mpsc::channel();
            std::thread::spawn(move || work(queue));
            jobs
        });
        let _ = worker.send(job);
        None
    }

    /// Drops everything else. A file that was not there before can be the new
    /// version of one that had no icon.
    pub fn keep(&mut self, paths: HashSet<String>) {
        let more = paths.iter().any(|path| !self.wanted.contains(path));
        self.cache.retain(|key, slot| {
            paths.contains(key) && !(more && matches!(slot.answer.get(), Some(Err(_))))
        });
        self.wanted = paths;
    }
}

#[cfg(test)]
impl Icons {
    pub fn keeps(&self, path: &str) -> bool {
        self.wanted.contains(&lower(path))
    }
}

/// Runs on the kind of thread that loads the icons for the window.
#[cfg(test)]
fn with_factory<T>(run: impl FnOnce(&IWICImagingFactory) -> Option<T>) -> Option<T> {
    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED).ok().ok()?;
        let class = &CLSID_WICImagingFactory;
        run(&CoCreateInstance(class, None, CLSCTX_INPROC_SERVER).ok()?)
    }
}

/// The picture of a tile.
#[cfg(test)]
pub fn load(path: &str) -> Option<ColorImage> {
    with_factory(|factory| find(factory, path, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait(icons: &mut Icons, ctx: &Context, path: &str, scope: Option<&str>) -> TextureId {
        let start = Instant::now();
        loop {
            if let Some(id) = icons.get(ctx, path, scope) {
                return id;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{path}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Until the worker has given up on it.
    fn fail(icons: &mut Icons, ctx: &Context, path: &str, scope: Option<&str>) {
        let start = Instant::now();
        loop {
            assert_eq!(icons.get(ctx, path, scope), None);
            if matches!(icons.cache[&lower(path)].answer.get(), Some(Err(_))) {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{path}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn loads_a_local_icon_once_across_path_casing() {
        let path = format!(r"{}\explorer.exe", std::env::var("SystemRoot").unwrap());
        let mut icons = Icons::default();
        let ctx = Context::default();
        let id = wait(&mut icons, &ctx, &path, None);
        assert_eq!(icons.get(&ctx, &path.to_uppercase(), None), Some(id));
        assert_eq!(icons.cache.len(), 1);
    }

    #[test]
    fn an_empty_picture_is_none() {
        let file = std::env::temp_dir().join(format!("tl-empty-{}.png", std::process::id()));
        let load = |image: &image::RgbaImage| {
            image.save(&file).unwrap();
            with_factory(|factory| picture(factory, &file))
        };
        for alpha in [0, 100, 255] {
            let mut image = image::RgbaImage::from_pixel(48, 48, image::Rgba([200, 0, 0, alpha]));
            image.get_pixel_mut(20, 20).0 = [0, 0, 200, alpha];
            assert_eq!(load(&image).is_some(), alpha > 0);
            image.get_pixel_mut(20, 20).0 = [200, 0, 0, alpha];
            assert!(load(&image).is_none(), "{alpha}");
        }
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn an_update_brings_the_icon_back() {
        let dir = std::env::temp_dir().join(format!("tl-icon-{}", std::process::id()));
        let program = |version: &str| dir.join(version).join("Tool.exe");
        let place = |version: &str| {
            std::fs::create_dir_all(dir.join(version)).unwrap();
            let icon = include_bytes!("../assets/TunnelLatch.ico");
            std::fs::write(program(version), icon).unwrap();
        };
        std::fs::create_dir_all(&dir).unwrap();
        let old = program("1.0").display().to_string();
        let scope = format!("{}\\", dir.display());
        let scope = Some(scope.as_str());
        let (mut icons, ctx) = (Icons::default(), Context::default());
        let keep = |paths: &[&str]| paths.iter().map(|path| lower(path)).collect();
        icons.keep(keep(&[&old]));

        // It asks once and then leaves the disk alone for a while.
        assert_eq!(icons.get(&ctx, &old, scope), None);
        fail(&mut icons, &ctx, &old, scope);
        place("2.0");
        for _ in 0..20 {
            assert_eq!(icons.get(&ctx, &old, scope), None);
        }
        assert_eq!(icons.cache[&lower(&old)].tries, 1);
        assert!(pause(1) < pause(2) && pause(99) < Duration::from_secs(300));
        // Nobody did anything since, so that is over by itself.
        let id = wait(&mut icons, &ctx, &old, scope);
        // The same read again keeps the texture.
        icons.keep(keep(&[&old]));
        assert_eq!(icons.get(&ctx, &old, scope), Some(id));

        // Without a rule for the folder, nothing else is shown for it.
        let exact = program("3.0").display().to_string();
        fail(&mut icons, &ctx, &exact, None);
        // A rule is news, but only once.
        let rule = format!("{}\\", dir.join("3.0").display());
        for _ in 0..20 {
            fail(&mut icons, &ctx, &exact, Some(&rule));
            fail(&mut icons, &ctx, &exact, None);
        }
        assert_eq!(icons.cache[&lower(&exact)].tries, 2);
        // The new version starts, which ends the wait.
        place("3.0");
        let new = program("4.0").display().to_string();
        icons.keep(keep(&[&old, &exact, &new]));
        let start = Instant::now();
        wait(&mut icons, &ctx, &exact, None);
        assert!(start.elapsed() < pause(1));
        // What is not listed any more takes no memory.
        icons.keep(keep(&[&new]));
        assert!(icons.cache.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
