use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

const LOG_LIMIT: u64 = 4 * 1024 * 1024;
pub struct EventLog {
    current: PathBuf,
    previous: PathBuf,
}

impl EventLog {
    pub fn service(dir: &Path) -> io::Result<Self> {
        let folder = dir.join("log");
        fs::create_dir_all(&folder)?;
        Ok(Self {
            current: folder.join("events.log"),
            previous: folder.join("previous.log"),
        })
    }

    pub fn desktop(dir: &Path) -> Option<Self> {
        let folder = dir.join("log");
        folder.is_dir().then(|| Self {
            current: folder.join("ui.log"),
            previous: folder.join("ui-previous.log"),
        })
    }
}

impl Write for EventLog {
    fn write(&mut self, record: &[u8]) -> io::Result<usize> {
        // tracing formats one event per write. Keep the record intact and
        // close the file between events so rotation needs no open handles.
        let log = &self.current;
        if let Ok(meta) = log.metadata()
            && meta.len() > 0
            && meta.len() + record.len() as u64 > LOG_LIMIT
        {
            fs::rename(log, &self.previous)?;
        }
        OpenOptions::new()
            .append(true)
            .create(true)
            .open(log)?
            .write_all(record)?;
        Ok(record.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn rotates_while_running_and_keeps_one_previous_log() -> io::Result<()> {
    let dir = std::env::temp_dir().join(format!("tl-log-test-{}", std::process::id()));
    fs::create_dir(&dir)?;
    assert!(EventLog::desktop(&dir).is_none());
    let mut log = EventLog::service(&dir)?;
    EventLog::desktop(&dir).unwrap().write_all(b"desktop")?;
    assert_eq!(fs::read(dir.join("log/ui.log"))?, b"desktop");
    fs::remove_file(dir.join("log/ui.log"))?;
    let current = dir.join("log/events.log");
    let previous = dir.join("log/previous.log");
    fs::File::create(&current)?.set_len(LOG_LIMIT - 1)?;
    log.write_all(b"x")?;
    assert!(!previous.exists());
    log.write_all(b"next")?;
    assert_eq!(previous.metadata()?.len(), LOG_LIMIT);
    assert_eq!(fs::read(&current)?, b"next");
    log.write_all(&vec![b'z'; LOG_LIMIT as usize])?;
    assert_eq!(fs::read(&previous)?, b"next");
    fs::remove_file(current)?;
    fs::remove_file(previous)?;
    fs::remove_dir(dir.join("log"))?;
    fs::remove_dir(dir)
}
