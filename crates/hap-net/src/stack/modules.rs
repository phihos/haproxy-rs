//! The loaded objects: where they are, their unwind tables and their files.

use std::ffi::CStr;
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::sync::{Arc, OnceLock};

use framehop::{ExplicitModuleSectionInfo, Module, SharedCache};
use object::{Object as _, ObjectSection as _};

/// An object of the process.
pub(super) struct Loaded {
    /// The name `dl_iterate_phdr()` gives it, empty for the program.
    pub name: Vec<u8>,
    /// What an address in the file is moved by.
    pub bias: u64,
    /// Where it is executable.
    pub code: Vec<Range<u64>>,
    /// Its file, or what is mapped of one which has none.
    pub image: &'static [u8],
}

pub(super) struct Modules {
    pub unwinder: framehop::UnwinderNative<&'static [u8]>,
    pub rules: Arc<SharedCache<framehop::ArchNative>>,
    pub objects: Vec<Loaded>,
}

static MODULES: OnceLock<Modules> = OnceLock::new();

/// What [`loaded`] has read, if it was asked.
pub(super) fn known() -> Option<&'static Modules> {
    MODULES.get()
}

pub(super) fn loaded() -> &'static Modules {
    MODULES.get_or_init(|| {
        let mut unwinder = framehop::UnwinderNative::new();
        let mut objects = objects();
        for object in &mut objects {
            add(&mut unwinder, object);
        }
        Modules {
            unwinder,
            rules: Arc::new(SharedCache::new()),
            objects,
        }
    })
}

fn add(unwinder: &mut framehop::UnwinderNative<&'static [u8]>, object: &Loaded) {
    let Ok(file) = object::File::parse(object.image) else {
        return;
    };
    let section = |name: &str| {
        let section = file.section_by_name(name)?;
        let range = section.address()..section.address() + section.size();
        Some((range, section.data().ok()?))
    };
    let text = section(".text");
    let frames = section(".eh_frame");
    let index = section(".eh_frame_hdr");
    let got = section(".got");
    let info = ExplicitModuleSectionInfo {
        base_svma: 0,
        text_svma: text.as_ref().map(|s| s.0.clone()),
        text: text.map(|s| s.1),
        got_svma: got.map(|s| s.0),
        eh_frame_svma: frames.as_ref().map(|s| s.0.clone()),
        eh_frame: frames.map(|s| s.1),
        eh_frame_hdr_svma: index.as_ref().map(|s| s.0.clone()),
        eh_frame_hdr: index.map(|s| s.1),
        ..ExplicitModuleSectionInfo::default()
    };
    for code in &object.code {
        unwinder.add_module(Module::new(
            String::from_utf8_lossy(&object.name).into_owned(),
            code.clone(),
            object.bias,
            info.clone(),
        ));
    }
}

/// Maps a file for reading, for as long as the process runs.
fn map(path: &[u8]) -> Option<&'static [u8]> {
    use std::os::unix::ffi::OsStrExt;
    let file = std::fs::File::open(std::ffi::OsStr::from_bytes(path)).ok()?;
    let length = usize::try_from(file.metadata().ok()?.len()).ok()?;
    if length == 0 {
        return None;
    }
    // SAFETY: a private, readable mapping of the whole file at an address the
    // kernel chooses. It is never unmapped, and the files of a running program
    // and its libraries are replaced, not rewritten.
    unsafe {
        let start = libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        (start != libc::MAP_FAILED).then(|| std::slice::from_raw_parts(start.cast(), length))
    }
}

extern "C" fn each(
    info: *mut libc::dl_phdr_info,
    _: libc::size_t,
    data: *mut libc::c_void,
) -> libc::c_int {
    // SAFETY: dl_iterate_phdr() hands a description which holds for this call,
    // and the pointer it was given.
    let (info, objects) = unsafe { (&*info, &mut *data.cast::<Vec<Loaded>>()) };
    let name = if info.dlpi_name.is_null() {
        Vec::new()
    } else {
        // SAFETY: the name is a C string which holds for this call.
        unsafe { CStr::from_ptr(info.dlpi_name) }
            .to_bytes()
            .to_vec()
    };
    let bias = info.dlpi_addr;
    // SAFETY: that many program headers are there.
    let headers =
        unsafe { std::slice::from_raw_parts(info.dlpi_phdr, usize::from(info.dlpi_phnum)) };
    let loads = || headers.iter().filter(|h| h.p_type == libc::PT_LOAD);
    let code: Vec<Range<u64>> = loads()
        .filter(|h| h.p_flags & libc::PF_X != 0)
        .map(|h| bias + h.p_vaddr..bias + h.p_vaddr + h.p_memsz)
        .collect();
    let image = if name.is_empty() && objects.is_empty() {
        map(b"/proc/self/exe")
    } else if name.starts_with(b"/") {
        map(&name)
    } else {
        // The kernel's own object is all in memory, in whole pages.
        loads().next().map(|h| {
            let length = (h.p_vaddr % 4096 + h.p_memsz).next_multiple_of(4096);
            let start = (bias + h.p_vaddr) & !4095;
            // SAFETY: the pages of a loaded segment are mapped and readable,
            // and the kernel's object is never unmapped.
            unsafe {
                std::slice::from_raw_parts(
                    std::ptr::with_exposed_provenance(start as usize),
                    length as usize,
                )
            }
        })
    };
    objects.push(Loaded {
        name,
        bias,
        code,
        image: image.unwrap_or_default(),
    });
    0
}

fn objects() -> Vec<Loaded> {
    let mut objects: Vec<Loaded> = Vec::new();
    // SAFETY: the callback gets the vector, which outlives the call.
    unsafe {
        libc::dl_iterate_phdr(Some(each), (&raw mut objects).cast());
    }
    objects
}
