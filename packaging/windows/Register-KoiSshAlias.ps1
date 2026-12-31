# Register an already paired and verified per-user OpenSSH include.
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$name = 'KoiSshAlias'
if (Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction SilentlyContinue) {
    throw 'A task with this name already exists'
}
$script = "$env:USERPROFILE\.ssh\koi-ssh\Watch-KoiSshAlias.ps1"
if ((Get-FileHash -LiteralPath $script).Hash -ne (Get-FileHash "$PSScriptRoot\Watch-KoiSshAlias.ps1").Hash) {
    throw 'Installed watcher differs from the reviewed script'
}
& $script -Once
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -File "' + $script + '"')
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -Priority 4 -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$task = Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description 'Track an explicitly verified Koi member alias in this user OpenSSH configuration.'
if ($task.Principal.RunLevel -ne 'Limited') { throw 'Unexpected task privileges' }
Start-ScheduledTask -InputObject $task
