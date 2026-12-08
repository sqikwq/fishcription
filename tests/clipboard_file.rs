//! Tests for the file backed clipboard.

use fishcryption::clipboard::file::FileClipboard;
use fishcryption::clipboard::{self, Clipboard};
use tempfile::TempDir;

#[test]
fn file_clipboard_set_get_clear() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("nested").join("clipboard.txt");
    let clipboard = FileClipboard::new(&path);

    assert_eq!(clipboard.get().expect("empty clipboard"), "");

    clipboard.set("hello fish").expect("set");
    assert_eq!(clipboard.get().expect("get"), "hello fish");

    clipboard.clear().expect("clear");
    assert_eq!(clipboard.get().expect("get after clear"), "");
    assert!(path.exists(), "clear keeps the file, only truncates it");
}

#[test]
fn file_clipboard_overwrites_previous_content() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("clipboard.txt");
    let clipboard = FileClipboard::new(&path);

    clipboard.set("first").expect("first set");
    clipboard.set("second").expect("second set");

    assert_eq!(clipboard.get().expect("get"), "second");
}

#[test]
fn detect_uses_the_file_backend_from_the_environment() {
    let dir = TempDir::new().expect("temp dir");
    let path = dir.path().join("clipboard.txt");

    // Only this test touches the variable, and it restores it at the end.
    std::env::set_var(clipboard::FILE_ENV_VAR, &path);
    let backend = clipboard::detect().expect("detect");
    backend.set("via detect").expect("set");
    assert_eq!(backend.get().expect("get"), "via detect");
    backend.clear().expect("clear");
    assert_eq!(backend.get().expect("after clear"), "");
    std::env::remove_var(clipboard::FILE_ENV_VAR);
}
