use super::*;
use crate::platform::common::{
    install_recorded_binary, render_serve_args, run_checked, verify_binary,
};

pub(super) struct Job {
    scope: InstallScope,
    label: &'static str,
    plist: PathBuf,
    data: PathBuf,
    binary: PathBuf,
}

impl Job {
    pub(super) fn new(scope: InstallScope, library: &Path) -> Self {
        let (label, folder) = match scope {
            InstallScope::Machine => ("org.sylin.koi", "LaunchDaemons"),
            InstallScope::User => ("org.sylin.koi.user", "LaunchAgents"),
        };
        let data = library.join("Application Support/koi");
        Self {
            scope,
            label,
            plist: library.join(folder).join(format!("{label}.plist")),
            binary: data.join("bin/koi"),
            data,
        }
    }

    pub(super) fn plan(&self, relaxed: bool) -> InstallPlan {
        let machine = self.scope == InstallScope::Machine;
        let data_dir = self.data.display().to_string();
        let args = render_serve_args(self.scope, &format!("\"{data_dir}\""), relaxed).join(" ");
        InstallPlan {
            adapter_id: "macos".into(),
            scope: self.scope,
            os: TargetOs::MacOs,
            service_name: self.label.into(),
            binary_path: self.binary.display().to_string(),
            data_dir,
            certmesh_enabled: machine,
            requires_elevation: machine,
            unit_or_task_preview: format!(
                "{} -> \"{}\" {args}",
                self.plist.display(),
                self.binary.display()
            ),
            notes: if machine {
                machine_scope_notes()
            } else {
                user_scope_notes()
            },
        }
    }

    pub(super) fn render(&self, relaxed: bool) -> Result<String, SystemTrustError> {
        self.render_with_limits(relaxed, true)
    }

    fn render_with_limits(
        &self,
        relaxed: bool,
        core_limits: bool,
    ) -> Result<String, SystemTrustError> {
        fn path(file: &Path) -> Result<&str, SystemTrustError> {
            file.to_str()
                .filter(|s| !s.chars().any(char::is_control))
                .ok_or_else(|| {
                    SystemTrustError::Unsupported(
                        "Expected a valid UTF-8 launchd path without control characters".into(),
                    )
                })
        }
        let args = std::iter::once(path(&self.binary)?.to_owned())
            .chain(render_serve_args(self.scope, path(&self.data)?, relaxed))
            .map(|s| {
                format!(
                    "    <string>{}</string>\n",
                    s.replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;")
                )
            })
            .collect::<String>();
        let limits = if core_limits {
            "  <key>HardResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>\n  <key>SoftResourceLimits</key><dict><key>Core</key><integer>0</integer></dict>\n"
        } else {
            ""
        };
        Ok(format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>{}</string>
  <key>ProgramArguments</key>
  <array>
{args}  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
{limits}</dict></plist>
"#,
            self.label
        ))
    }

    fn domain(&self) -> Result<String, SystemTrustError> {
        if self.scope == InstallScope::Machine {
            return Ok("system".into());
        }
        let uid = system_command("id").arg("-u").output()?;
        let value = String::from_utf8_lossy(&uid.stdout)
            .trim()
            .parse::<u32>()
            .ok();
        match value {
            Some(id) if id != 0 && uid.status.success() => Ok(format!("gui/{id}")),
            _ => Err(SystemTrustError::Unsupported(
                "Install the LaunchAgent as the logged-in user without sudo".into(),
            )),
        }
    }

    fn receipt(&self) -> PathBuf {
        self.data.join("launchd-binary.sha256")
    }

    fn verify(&self) -> Result<bool, SystemTrustError> {
        verify_directory(&self.data)?;
        verify_directory(&self.data.join("bin"))?;
        let job = owned_file(&self.plist)?;
        if let Some(bytes) = &job
            && bytes != self.render_with_limits(false, true)?.as_bytes()
            && bytes != self.render_with_limits(true, true)?.as_bytes()
            && bytes != self.render_with_limits(false, false)?.as_bytes()
            && bytes != self.render_with_limits(true, false)?.as_bytes()
        {
            return Err(SystemTrustError::Unsupported(
                "Preserved modified or unmanaged launchd job".into(),
            ));
        }
        verify_binary(&self.binary, &self.receipt())?;
        Ok(job.is_some())
    }

    fn stop(&self, domain: &str) -> Result<(), SystemTrustError> {
        let target = format!("{domain}/{}", self.label);
        if system_command("launchctl")
            .args(["print", &target])
            .output()?
            .status
            .success()
        {
            run_checked(
                system_command("launchctl").args(["bootout", &target]),
                "launchctl bootout",
            )?;
        } else {
            // Distinguish an unloaded job from a missing login domain.
            run_checked(
                system_command("launchctl").args(["print", domain]),
                "launchctl print",
            )?;
        }
        Ok(())
    }

    pub(super) fn install(
        &self,
        resolved: &crate::platform::lifecycle::Resolved,
    ) -> Result<InstallApplyReport, SystemTrustError> {
        let plist = &resolved.plan.unit_or_task_preview;
        if Path::new(&resolved.plan.binary_path) != self.binary
            || Path::new(&resolved.plan.data_dir) != self.data
        {
            return Err(SystemTrustError::Unsupported(
                "launchd paths changed".into(),
            ));
        }
        let domain = self.domain()?;
        let previous = self.verify()?;
        fs::create_dir_all(&self.data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.data, fs::Permissions::from_mode(0o700))?;
        }
        install_recorded_binary(&resolved.source, &self.binary, &self.data, &self.receipt())?;
        stage(&self.plist, plist.as_bytes())?;
        run_checked(
            system_command("plutil").arg("-lint").arg(&self.plist),
            "plutil -lint",
        )?;
        if previous {
            self.stop(&domain)?;
        }
        run_checked(
            system_command("launchctl")
                .args(["bootstrap", &domain])
                .arg(&self.plist),
            "launchctl bootstrap",
        )?;
        run_checked(
            system_command("launchctl").args(["print", &format!("{domain}/{}", self.label)]),
            "launchctl print",
        )?;
        if fs::read(&self.plist)? != plist.as_bytes() {
            return Err(SystemTrustError::Unsupported(
                "Installed launchd job differs from plan".into(),
            ));
        }
        let plan = resolved.plan.clone();
        Ok(InstallApplyReport {
            adapter_id: plan.adapter_id,
            scope: self.scope,
            os: plan.os,
            installed_binary: plan.binary_path,
            data_dir: plan.data_dir,
            service_name: plan.service_name,
            steps: vec![format!("Installed {} in {domain}", self.plist.display())],
        })
    }

    pub(super) fn remove(&self) -> Result<Vec<String>, SystemTrustError> {
        if self.verify()? {
            self.stop(&self.domain()?)?;
            remove_if_present(&self.plist)?;
        }
        verify_binary(&self.binary, &self.receipt())?;
        remove_if_present(&self.binary)?;
        remove_if_present(self.receipt())?;
        Ok(vec![format!(
            "Removed {} job and executable. Retained {}",
            self.label,
            self.data.display()
        )])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_launchd_jobs_keep_spaces_and_escape_xml() {
        for scope in [InstallScope::Machine, InstallScope::User] {
            let job = Job::new(scope, Path::new("/A & B <C>/Library"));
            let plist = job.render(true).unwrap();
            assert!(plist.contains("A &amp; B &lt;C&gt;"));
            assert!(plist.contains("Application Support/koi</string>"));
            assert!(plist.contains(&format!("<string>{}</string>", job.label)));
            assert_eq!(plist.contains("--no-certmesh"), scope == InstallScope::User);
            assert_eq!(
                plist.contains("--auto-system-trust"),
                scope == InstallScope::Machine
            );
            assert_eq!(plist.contains("relaxed"), scope == InstallScope::Machine);
            assert_eq!(
                job.plist.parent().unwrap().ends_with("LaunchAgents"),
                scope == InstallScope::User
            );
            #[cfg(target_os = "macos")]
            {
                let temp = tempfile::tempdir().unwrap();
                let file = temp.path().join("job.plist");
                stage(&file, plist.as_bytes()).unwrap();
                run_checked(system_command("plutil").arg("-lint").arg(file), "plutil").unwrap();
            }
        }
        assert!(
            Job::new(InstallScope::User, Path::new("bad\npath"))
                .render(false)
                .is_err()
        );
    }

    #[test]
    fn modified_job_or_binary_blocks_removal() {
        let tmp = tempfile::tempdir().unwrap();
        let job = Job::new(InstallScope::User, tmp.path());
        stage(&job.plist, job.render(false).unwrap().as_bytes()).unwrap();
        stage(&job.binary, b"koi").unwrap();
        assert!(job.remove().is_err());
        stage(
            &job.receipt(),
            crate::platform::install::sha256_hex(b"koi").as_bytes(),
        )
        .unwrap();
        assert!(job.verify().unwrap());
        stage(
            &job.plist,
            job.render_with_limits(false, false).unwrap().as_bytes(),
        )
        .unwrap();
        assert!(job.verify().unwrap());
        stage(&job.plist, b"custom").unwrap();
        assert!(job.remove().is_err());
        assert!(job.binary.exists());
    }
}
