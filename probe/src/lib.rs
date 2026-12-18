//! Differential probing for functions you own and can export by name.
//!
//! The idea is deliberately small: load a reference library *you* supply,
//! look up an exported symbol, and run the reference and a candidate
//! implementation on the exact same boundary and seeded-random inputs.
//! Every mismatch keeps its concrete counterexample. A clean run means
//! "these cases agreed," never "the functions are equivalent."
//!
//! Loading a library executes its initializers, so only point this at
//! libraries you trust. There is no support for calling unexported code
//! by address, and no binary, case data, or expected output ships here.
use std::ffi::{c_void, CString};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discrepancy { pub function: String, pub case: String, pub input: String,
    pub reference: String, pub candidate: String }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report { pub function: String, pub total: usize, pub passed: usize,
    pub discrepancies: Vec<Discrepancy> }
impl Report {
    /// Zero cases is not a pass. That rule caught real false coverage in
    /// the work this came from, so it stays.
    pub fn is_clean(&self) -> bool { self.total > 0 && self.passed == self.total && self.discrepancies.is_empty() }
}
pub struct Suite { function: String, total: usize, passed: usize, discrepancies: Vec<Discrepancy> }
impl Suite {
    pub fn new(function: impl Into<String>) -> Self { Self { function: function.into(), total:0, passed:0, discrepancies:vec![] } }
    pub fn check_eq<T: PartialEq + std::fmt::Debug>(&mut self, case:&str, input:&str, reference:T, candidate:T) {
        self.total += 1;
        if reference == candidate { self.passed += 1; } else {
            self.discrepancies.push(Discrepancy{function:self.function.clone(),case:case.into(),
                input:input.into(),reference:format!("{reference:?}"),candidate:format!("{candidate:?}")});
        }
    }
    pub fn finish(self) -> Report { Report{function:self.function,total:self.total,passed:self.passed,discrepancies:self.discrepancies} }
}

/// Deterministic xorshift64: same seed, same cases, on every machine.
pub struct XorShift64(u64);
impl XorShift64 {
    pub fn new(seed:u64)->Self{Self(if seed==0{0x9e3779b97f4a7c15}else{seed})}
    pub fn next_u64(&mut self)->u64{let mut x=self.0;x^=x<<13;x^=x>>7;x^=x<<17;self.0=x;x}
    pub fn next_u32(&mut self)->u32{(self.next_u64()>>32) as u32}
}
/// Boundaries first, then seeded random values. Boundaries find the
/// off-by-ones; random values mostly prove you ran a lot of cases.
pub fn u32_cases(seed:u64, random:usize)->Vec<u32>{
    let mut v=vec![0,1,2,3,15,16,17,31,32,33,63,64,65,127,128,255,256,1023,1024,4095,4096,
        65535,65536,1<<20,1<<31,u32::MAX-1,u32::MAX];
    let mut r=XorShift64::new(seed); v.extend((0..random).map(|_|r.next_u32())); v
}

/// An opened reference library. Dropping it unloads the library, so any
/// function pointer you took from it must not outlive it.
pub struct Library { handle: *mut c_void }
impl Library {
    pub fn open(path:&Path)->Result<Self,String>{
        let handle = unsafe { sys::open(path) };
        if handle.is_null() { Err(format!("could not load {} (wrong architecture, missing dependency, or not a library?)", path.display())) }
        else { Ok(Self{handle}) }
    }
    /// Look up an exported symbol by name.
    /// # Safety
    /// `F` must be the symbol's real signature and calling convention.
    /// Guessing here is undefined behaviour, not a test failure.
    pub unsafe fn symbol<F>(&self, name:&str)->Result<F,String>{
        let c=CString::new(name).map_err(|_|"symbol name contains NUL".to_string())?;
        let p=unsafe{sys::symbol(self.handle,&c)};
        if p.is_null(){return Err(format!("no exported symbol named {name:?}"))}
        Ok(unsafe{std::mem::transmute_copy(&p)})
    }
}
impl Drop for Library { fn drop(&mut self){ unsafe{sys::close(self.handle)} } }

#[cfg(unix)] mod sys {
    use super::*; use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" { fn dlopen(p:*const i8,f:i32)->*mut c_void; fn dlsym(h:*mut c_void,n:*const i8)->*mut c_void; fn dlclose(h:*mut c_void)->i32; }
    pub unsafe fn open(p:&Path)->*mut c_void{ let Ok(c)=CString::new(p.as_os_str().as_bytes()) else {return std::ptr::null_mut()};
        unsafe{dlopen(c.as_ptr(),2)} } // RTLD_NOW
    pub unsafe fn symbol(h:*mut c_void,n:&CString)->*mut c_void{unsafe{dlsym(h,n.as_ptr())}}
    pub unsafe fn close(h:*mut c_void){unsafe{dlclose(h);}}
}
#[cfg(windows)] mod sys {
    use super::*; use std::os::windows::ffi::OsStrExt;
    #[link(name="kernel32")] unsafe extern "system" {
        fn LoadLibraryW(p:*const u16)->*mut c_void; fn GetProcAddress(h:*mut c_void,n:*const i8)->*mut c_void; fn FreeLibrary(h:*mut c_void)->i32; }
    pub unsafe fn open(p:&Path)->*mut c_void{ let w:Vec<u16>=p.as_os_str().encode_wide().chain([0]).collect();
        unsafe{LoadLibraryW(w.as_ptr())} }
    pub unsafe fn symbol(h:*mut c_void,n:&CString)->*mut c_void{unsafe{GetProcAddress(h,n.as_ptr())}}
    pub unsafe fn close(h:*mut c_void){unsafe{FreeLibrary(h);}}
}

#[cfg(test)] mod tests { use super::*;
    #[test] fn zero_cases_is_not_clean(){ assert!(!Suite::new("f").finish().is_clean()); }
    #[test] fn mismatches_keep_counterexamples(){ let mut s=Suite::new("f");
        s.check_eq("a","x=1",2u32,2); s.check_eq("b","x=2",4u32,5); let r=s.finish();
        assert!(!r.is_clean()); assert_eq!(r.discrepancies[0].input,"x=2"); }
    #[test] fn seeded_cases_repeat(){ assert_eq!(u32_cases(7,50),u32_cases(7,50)); assert_ne!(u32_cases(7,50),u32_cases(8,50)); }
}
