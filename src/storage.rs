use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

const PRIVATE_FILE_MODE: u32 = 0o600;
const RANDOM_SUFFIX_LENGTH: usize = 8;

pub(crate) fn lowercase_first(text: &str) -> String {
    let mut characters = text.chars();
    characters.next().map_or_else(String::new, |first| {
        first.to_lowercase().chain(characters).collect()
    })
}

pub(crate) fn end_with_period(text: &str) -> String {
    let mut text = text.to_owned();
    if !text.ends_with('.') {
        text.push('.');
    }
    text
}

pub(crate) fn sentence(fragment: &str) -> String {
    let mut characters = fragment.chars();
    let text: String = characters.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(characters).collect()
    });
    end_with_period(&text)
}

pub(crate) fn reason(error: &io::Error) -> String {
    let text = error.to_string();
    let text = text
        .rsplit_once(" (os error ")
        .map_or(text.as_str(), |(text, _)| text);
    lowercase_first(text.strip_suffix('.').unwrap_or(text))
}

fn random_suffix() -> io::Result<String> {
    let mut bytes = [0; RANDOM_SUFFIX_LENGTH];
    getrandom::fill(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    let mut suffix = String::with_capacity(2 * RANDOM_SUFFIX_LENGTH);
    for byte in bytes {
        let _ = write!(suffix, "{byte:02x}");
    }
    Ok(suffix)
}

pub(crate) fn write_atomically(directory: &Path, name: &str, contents: &[u8]) -> io::Result<()> {
    if name.is_empty() || name.contains('/') || name.starts_with('.') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "The file name isn't valid.",
        ));
    }
    let temporary = directory.join(format!(".{name}.{}.tmp", random_suffix()?));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&temporary)?;
        file.write_all(contents)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, directory.join(name))?;
        File::open(directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            static COUNTER: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "agent-crabs-storage-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_reason_is_a_lowercase_clause_without_a_final_period() {
        let custom = io::Error::other("The file is too large.");
        assert_eq!(reason(&custom), "the file is too large");
        let system = io::Error::from_raw_os_error(2);
        assert_eq!(reason(&system), "no such file or directory");
    }

    #[test]
    fn writes_and_replaces_a_private_file() {
        let directory = Directory::new();
        write_atomically(&directory.0, "key", b"first").unwrap();
        write_atomically(&directory.0, "key", b"second").unwrap();
        let path = directory.0.join("key");
        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            PRIVATE_FILE_MODE
        );
        assert_eq!(entries(&directory.0), ["key"]);
    }

    #[test]
    fn failure_keeps_the_old_file_and_removes_the_temporary_file() {
        let directory = Directory::new();
        write_atomically(&directory.0, "key", b"old").unwrap();
        fs::create_dir(directory.0.join("blocked")).unwrap();
        fs::write(directory.0.join("blocked").join("inside"), b"x").unwrap();
        assert!(write_atomically(&directory.0, "blocked", b"new").is_err());
        assert_eq!(fs::read(directory.0.join("key")).unwrap(), b"old");
        assert_eq!(entries(&directory.0), ["blocked", "key"]);
    }

    #[test]
    fn invalid_names_are_rejected() {
        let directory = Directory::new();
        for name in ["", "a/b", ".hidden"] {
            assert_eq!(
                write_atomically(&directory.0, name, b"x")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        assert_eq!(entries(&directory.0), Vec::<String>::new());
    }
}
