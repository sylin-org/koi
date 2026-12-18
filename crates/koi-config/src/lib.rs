/// For tests: files and folders made plainly, with no access list of Koi's
/// (the real one, `koi_crypto::private::LOCAL`, is the host's to pass).
#[cfg(test)]
pub(crate) const TEST_LOCAL: koi_common::persist::LocalPrivacy =
    koi_common::persist::LocalPrivacy {
        new_file: |path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
        },
        folder: |path| std::fs::create_dir_all(path),
    };

pub mod breadcrumb;
pub mod dirs;
pub mod installation;
pub mod local_access;
