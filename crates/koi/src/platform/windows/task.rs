//! Windows runs a task with omitted Priority as background work (7).
//! A continuously serving daemon needs the regular scheduling class even
//! when other applications keep all processors busy. Elevation is separate.
use super::InstallScope;

// Task Scheduler's normal CPU, thread, I/O and memory priorities.
pub(super) const PRIORITY: u8 = 4;

pub(crate) fn render(scope: InstallScope, executable: &str, command: &str) -> String {
    let arguments = command
        .strip_prefix(&format!("\"{executable}\" "))
        .expect("command generated for this executable");
    let executable = executable.replace('\'', "''");
    let arguments = arguments.replace('\'', "''");
    let (name, identity) = match scope {
        InstallScope::Machine => (
            "Koi",
            r#"$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$trigger = New-ScheduledTaskTrigger -AtStartup"#,
        ),
        InstallScope::User => (
            "KoiUser",
            r#"$account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel Limited
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $account"#,
        ),
    };
    format!(
        r#"{identity}
$action = New-ScheduledTaskAction -Execute '{executable}' -Argument '{arguments}'
$settings = New-ScheduledTaskSettingsSet -Priority {PRIORITY}
$task = Register-ScheduledTask -TaskPath '\' -TaskName '{name}' -Action $action -Principal $principal -Trigger $trigger -Settings $settings -Force
if ($task.Settings.Priority -ne {PRIORITY}) {{ throw 'Koi task was registered at the wrong scheduling priority' }}"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::windows::task_command;

    #[test]
    fn regular_priority_for_both_daemons_without_changing_privileges() {
        for scope in [InstallScope::Machine, InstallScope::User] {
            let bin = r"C:\User's Files\koi.exe";
            let data = r"C:\User's Files\data";
            let command = task_command(bin, data, scope, &Default::default());
            let script = render(scope, bin, &command);
            assert!(script.contains(r"-Execute 'C:\User''s Files\koi.exe' -Argument 'serve "));
            assert!(script.contains(r#""C:\User''s Files\data""#));
            assert!(script.contains("New-ScheduledTaskSettingsSet -Priority 4"));
            assert!(script.contains("-Settings $settings"));
            assert!(script.contains("$task.Settings.Priority -ne 4"));
            match scope {
                InstallScope::Machine => {
                    assert!(script.contains("-AtStartup"));
                    assert!(
                        script.contains(
                            "-UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest"
                        )
                    );
                }
                InstallScope::User => {
                    assert!(script.contains("-AtLogOn -User $account"));
                    assert!(script.contains("-LogonType Interactive -RunLevel Limited"));
                    assert!(!script.contains("SYSTEM"));
                }
            }
        }
    }
}
