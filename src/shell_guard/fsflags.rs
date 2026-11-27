use std::fs;
use std::path::Path;

use rustix::fs::{ioctl_getflags, IFlags};

/// True when `path` opens and carries the inode immutable flag (`chattr +i`).
/// Any open or ioctl failure reads as "not immutable" (fail closed for trust).
pub fn dir_is_immutable(path: &Path) -> bool {
    let Ok(f) = fs::File::open(path) else {
        return false;
    };
    ioctl_getflags(&f).is_ok_and(|flags| flags.contains(IFlags::IMMUTABLE))
}
