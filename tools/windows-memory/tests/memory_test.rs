#![cfg(windows)]
//! Standalone Windows memory lifecycle tests. No game ABI or executable memory.
use std::{
    ffi::c_void,
    io,
    ptr::{NonNull, null_mut},
};
const RESERVE: u32 = 0x2000;
const COMMIT: u32 = 0x1000;
const DECOMMIT: u32 = 0x4000;
const RELEASE: u32 = 0x8000;
const READ_WRITE: u32 = 4;
const BLOCK: usize = 65536;
#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
    fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
}
struct Pool {
    base: NonNull<c_void>,
    active: Vec<bool>,
}
impl Pool {
    fn reserve(count: usize) -> io::Result<Self> {
        let size = count
            .checked_mul(BLOCK)
            .filter(|_| (1..=256).contains(&count))
            .ok_or(io::ErrorKind::InvalidInput)?;
        let active = vec![false; count];
        // SAFETY: the OS selects the address for our private reservation.
        let p = unsafe { VirtualAlloc(null_mut(), size, RESERVE, READ_WRITE) };
        Ok(Self {
            base: NonNull::new(p).ok_or_else(io::Error::last_os_error)?,
            active,
        })
    }
    fn address(&self, index: usize) -> io::Result<*mut c_void> {
        if index >= self.active.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self.base.as_ptr().wrapping_byte_add(index * BLOCK))
    }
    fn acquire(&mut self, index: usize) -> io::Result<&mut [u8]> {
        let p = self.address(index)?;
        if self.active[index] {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        // SAFETY: single aligned block within the live reservation, uniquely borrowed.
        if unsafe { VirtualAlloc(p, BLOCK, COMMIT, READ_WRITE) }.is_null() {
            return Err(io::Error::last_os_error());
        }
        self.active[index] = true;
        // SAFETY: committed, zero initialized, writable, lifetime tied to exclusive borrow.
        Ok(unsafe { std::slice::from_raw_parts_mut(p.cast(), BLOCK) })
    }
    fn discard(&mut self, index: usize) -> io::Result<()> {
        let p = self.address(index)?;
        if !self.active[index] {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // SAFETY: committed block, no outstanding views.
        if unsafe { VirtualFree(p, BLOCK, DECOMMIT) } == 0 {
            return Err(io::Error::last_os_error());
        }
        self.active[index] = false;
        Ok(())
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        // SAFETY: only the owner releases the entire original reservation.
        let success = unsafe { VirtualFree(self.base.as_ptr(), 0, RELEASE) };
        debug_assert_ne!(success, 0);
    }
}
#[test]
fn bounds() {
    assert!(Pool::reserve(0).is_err());
    assert!(Pool::reserve(usize::MAX).is_err());
    let mut p = Pool::reserve(1).unwrap();
    assert!(p.acquire(1).is_err());
    assert!(p.discard(0).is_err());
}
#[test]
fn reuse() {
    let mut p = Pool::reserve(2).unwrap();
    assert_eq!(p.base.as_ptr() as usize % BLOCK, 0);
    for i in 0..32 {
        let view = p.acquire(i % 2).unwrap();
        assert!(view.iter().all(|b| *b == 0));
        view.fill(0xa5);
        assert!(p.acquire(i % 2).is_err());
        p.discard(i % 2).unwrap();
        assert!(p.discard(i % 2).is_err());
    }
}
#[test]
fn independent() {
    let mut p = Pool::reserve(2).unwrap();
    p.acquire(0).unwrap().fill(1);
    p.acquire(1).unwrap().fill(2);
    p.discard(0).unwrap();
    assert!(p.acquire(0).unwrap().iter().all(|b| *b == 0));
    // SAFETY: second block is still committed and no mutable view survives.
    assert_eq!(unsafe { p.address(1).unwrap().cast::<u8>().read() }, 2);
}
