#![cfg(windows)]
//! Isolated process-local shared-view tests. No executable mappings or title data.
use std::ffi::c_void;
type Handle = *mut c_void;
const UNIT: usize = 65536;
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileMappingW(
        file: Handle,
        security: Handle,
        protect: u32,
        high: u32,
        low: u32,
        name: *const u16,
    ) -> Handle;
    fn MapViewOfFile(section: Handle, access: u32, high: u32, low: u32, size: usize) -> Handle;
    fn UnmapViewOfFile(base: Handle) -> i32;
    fn CloseHandle(handle: Handle) -> i32;
}
struct Section(Handle);
struct View(*mut u8);
impl Section {
    fn new() -> Self {
        // SAFETY: unnamed, page-file-backed mapping, no executable access.
        let p = unsafe {
            CreateFileMappingW(
                -1isize as Handle,
                std::ptr::null_mut(),
                4,
                0,
                (2 * UNIT) as u32,
                std::ptr::null(),
            )
        };
        assert!(!p.is_null());
        Self(p)
    }
    fn map(&self, offset: u32) -> Option<View> {
        // SAFETY: the OS checks alignment and range. No mapping at caller-chosen addresses.
        let p = unsafe { MapViewOfFile(self.0, 2, 0, offset, UNIT) };
        if p.is_null() {
            None
        } else {
            Some(View(p.cast()))
        }
    }
}
impl View {
    fn read(&self, i: usize) -> u8 {
        assert!(i < UNIT);
        // SAFETY: valid live view, byte offset checked. Tests are single-threaded per mapping.
        unsafe { self.0.add(i).read_volatile() }
    }
    fn write(&self, i: usize, b: u8) {
        assert!(i < UNIT);
        // SAFETY: writable live view. No Rust slices alias this storage.
        unsafe { self.0.add(i).write_volatile(b) }
    }
}
impl Drop for Section {
    fn drop(&mut self) {
        // SAFETY: unique handle ownership.
        assert_ne!(unsafe { CloseHandle(self.0) }, 0);
    }
}
impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: unique view base, no outstanding references.
        assert_ne!(unsafe { UnmapViewOfFile(self.0.cast()) }, 0);
    }
}
#[test]
fn shared_bytes() {
    let s = Section::new();
    let a = s.map(0).unwrap();
    let b = s.map(0).unwrap();
    assert_ne!(a.0, b.0);
    for i in 0..UNIT {
        a.write(i, (i % 251) as u8);
    }
    for i in 0..UNIT {
        assert_eq!(b.read(i), (i % 251) as u8);
    }
    b.write(UNIT - 1, 255);
    assert_eq!(a.read(UNIT - 1), 255);
    drop(a);
    assert_eq!(b.read(UNIT - 1), 255);
    drop(s);
    assert_eq!(b.read(UNIT - 1), 255);
}
#[test]
fn split_views() {
    let s = Section::new();
    let a = s.map(0).unwrap();
    let b = s.map(UNIT as u32).unwrap();
    a.write(0, 10);
    b.write(0, 20);
    drop(b);
    assert_eq!(a.read(0), 10);
    assert_eq!(s.map(UNIT as u32).unwrap().read(0), 20);
}
#[test]
fn invalid_offsets() {
    let s = Section::new();
    assert!(s.map(1).is_none());
    assert!(s.map((UNIT * 2) as u32).is_none());
    assert!(s.map(0).is_some());
}
