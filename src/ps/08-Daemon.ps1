# ----------------------------------------------------------------------------
# 08-Daemon.ps1 - access-daemon care (priority #1: exhaustive access).
# The 2022 original's C# tray daemon (local proxy 127.0.0.1:18080, per-domain
# routing, DPI-split, auto-SSTP) is the layer that defeats SNI/IP-level and
# WAF blocks DoH alone cannot. Reach13 does not contain that exe; it MANAGES
# the user's existing install: status probe, autostart task (logon, Highest,
# auto-restart like the original installer), and daily-benchmark health check
# with AC auto-start remediation. If the exe is absent, everything degrades to
# one explicit WARN naming the exact fix (run the 2022 installer once).
# ----------------------------------------------------------------------------

function Get-R13DaemonStatus {
    $exeExists = Test-Path $script:DaemonExe -ErrorAction SilentlyContinue
    $proc = Get-Process -Name 'NetForge' -ErrorAction SilentlyContinue | Select-Object -First 1
    $task = Get-ScheduledTask -TaskName $script:DaemonTaskName -ErrorAction SilentlyContinue
    $health = ''
    $healthOk = $false
    try {
        $resp = Invoke-WebRequest -Uri $script:DaemonHealthUrl -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
        if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) {
            $healthOk = $true
            $health = [string]$resp.Content
            if ($health.Length -gt 120) { $health = $health.Substring(0, 120) }
        }
    } catch { $health = '' }
    return [ordered]@{
        exe_path = $script:DaemonExe; exe_exists = [bool]$exeExists
        process_running = ($null -ne $proc); pid = $(if ($null -ne $proc) { [int]$proc.Id } else { 0 })
        task_installed = ($null -ne $task)
        health_ok = $healthOk; health = $health
    }
}

function Install-R13DaemonTask {
    Assert-R13Admin 'InstallDaemonTask'
    if (-not (Test-Path $script:DaemonExe)) {
        Write-R13Log 'WARN' ("Access daemon exe not found at " + $script:DaemonExe + ". Run the original 2022 NetForge installer once to create it; Reach13 then manages its autostart + health daily. Stack tuning (ApplyHome/Office, DoH, BBR2) already applies without it.")
        return
    }
    Unregister-ScheduledTask -TaskName $script:DaemonTaskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $script:DaemonExe -WorkingDirectory (Split-Path $script:DaemonExe -Parent)
    $trigLogon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $script:DaemonTaskName -Action $action -Trigger $trigLogon -Principal $principal -Settings $settings -Force | Out-Null
    Write-R13Log 'OK' ("Daemon autostart task '" + $script:DaemonTaskName + "' installed (logon, Highest, restart x999).")
    Ensure-R13DaemonRunning
}

function Uninstall-R13DaemonTask {
    Assert-R13Admin 'UninstallDaemonTask'
    Unregister-ScheduledTask -TaskName $script:DaemonTaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-R13Log 'OK' ("Daemon autostart task '" + $script:DaemonTaskName + "' removed (if present). NetForge.exe itself is left untouched.")
}

function Ensure-R13DaemonRunning {
    $st = Get-R13DaemonStatus
    if ($st.health_ok) { Write-R13Log 'OK' ("Access daemon healthy: " + $st.health); return $true }
    if (-not $st.exe_exists) {
        Write-R13Log 'WARN' ("Access daemon exe missing at " + $script:DaemonExe + "; cannot auto-start. Run the 2022 installer once.")
        return $false
    }
    if ($st.task_installed) {
        Write-R13Log 'ACT' ("Starting access daemon via task '" + $script:DaemonTaskName + "'...")
        try { Start-ScheduledTask -TaskName $script:DaemonTaskName -ErrorAction Stop } catch { Write-R13Log 'WARN' ("Task start failed: " + $_.Exception.Message) }
    } else {
        Write-R13Log 'ACT' ("Starting access daemon directly: " + $script:DaemonExe)
        try { Start-Process -FilePath $script:DaemonExe -WindowStyle Hidden -ErrorAction Stop } catch { Write-R13Log 'WARN' ("Daemon start failed: " + $_.Exception.Message) }
    }
    Start-Sleep -Seconds 3
    $st2 = Get-R13DaemonStatus
    if ($st2.health_ok) { Write-R13Log 'OK' ("Access daemon healthy after start: " + $st2.health); return $true }
    Write-R13Log 'WARN' 'Access daemon still not answering on 127.0.0.1:18080 after start attempt (check tray icon / C:\NetForge logs).'
    return $false
}

function Invoke-R13DaemonStatus {
    $st = Get-R13DaemonStatus
    Write-R13Log 'ACT' ("DAEMON exe={0} exists={1} running={2} pid={3} task={4} health_ok={5} health='{6}'" -f $st.exe_path, $st.exe_exists, $st.process_running, $st.pid, $st.task_installed, $st.health_ok, $st.health)
    if (-not $st.exe_exists) { Write-R13Log 'WARN' 'No access daemon installed. DNS-level blocks are handled by DoH; SNI/IP/WAF blocks need the daemon - run the 2022 installer once, then InstallDaemonTask.' }
    elseif (-not $st.health_ok) { Write-R13Log 'WARN' 'Daemon exe present but not healthy on 127.0.0.1:18080. Run InstallDaemonTask (admin) to autostart + start it now.' }
    else { Write-R13Log 'OK' 'Access daemon healthy - proxy/DPI-split/SSTP layer is live.' }
    return $st
}
