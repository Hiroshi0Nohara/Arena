# ----------------------------------------------------------------------------
# 05-Main.ps1 - mode dispatch + AC/SSID watcher (the automation 2022 lacked).
# Watcher signature = AC|Band|SSID. It only touches powercfg indexes and, on a
# band/profile transition, Preferred Band (+ one adapter restart). It never
# restarts the adapter repeatedly and never re-runs the full apply pipeline.
# ----------------------------------------------------------------------------

function Get-R13AcState {
    try {
        $b = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $b) { return ([int]$b.BatteryStatus -eq 2) }
    } catch { }
    return $true
}

function Invoke-R13WatchStep {
    param([string]$LastSignature)
    $ac = Get-R13AcState
    $link = Get-R13WlanInterfaces
    $band = ''
    if ($link.ContainsKey('Band')) { $band = [string]$link['Band'] }
    elseif ($link.ContainsKey('Radio type')) { $band = [string]$link['Radio type'] }
    $ssid = ''
    if ($link.ContainsKey('SSID')) { $ssid = [string]$link['SSID'] }
    $isOffice = $false
    if ($band -match '5') { $isOffice = $true }
    if ($OfficeSsidHint -and $ssid -like "*$OfficeSsidHint*") { $isOffice = $true }
    if ($HomeSsidHint -and $ssid -like "*$HomeSsidHint*") { $isOffice = $false }
    $profile = $(if ($isOffice) { 'Office' } else { 'Home' })
    $sig = "{0}|{1}|{2}|{3}" -f $ac, $band, $ssid, $profile
    if ($sig -eq $LastSignature) { return $LastSignature }
    Write-R13Log 'ACT' ("Watcher transition: AC=$ac Band='$band' SSID='$ssid' -> $profile signature changed")
    if ($ac) {
        Set-R13PowerIndex 'ac' $script:WirelessSubgroup $script:WirelessSetting 0 'WirelessAdapter' | Out-Null
        Set-R13PowerIndex 'ac' $script:PcieSubgroup $script:AspmSetting 0 'PCIeASPM' | Out-Null
        $tok = $(if ($isOffice) { '5G first' } else { '2.4G first' })
        if (Set-R13AdvancedGuarded 'Preferred Band' $tok) {
            try { Restart-NetAdapter -Name $script:NicName -Confirm:$false -ErrorAction Stop; Start-Sleep -Seconds 3 }
            catch { Write-R13Log 'WARN' ("Watcher adapter restart failed: " + $_.Exception.Message) }
        }
    } else {
        Write-R13Log 'ACT' 'On battery: applying Lecture DC indexes (display/sleep timeouts untouched by watcher - use -Mode LectureOn explicitly).'
        Set-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting 1 'WirelessAdapter' | Out-Null
        Set-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting 1 'PCIeASPM' | Out-Null
        $tok = $(if ($isOffice) { '5G first' } else { '2.4G first' })
        if (Set-R13AdvancedGuarded 'Preferred Band' $tok) {
            try { Restart-NetAdapter -Name $script:NicName -Confirm:$false -ErrorAction Stop; Start-Sleep -Seconds 3 }
            catch { Write-R13Log 'WARN' ("Watcher adapter restart failed: " + $_.Exception.Message) }
        }
    }
    return $sig
}

function Invoke-R13Watch {
    Assert-R13Admin 'Watch'
    Write-R13Log 'ACT' ("Watcher started (interval ${WatchIntervalSeconds}s). Ctrl+C to stop. It only reacts to AC/band/SSID transitions.")
    $sig = ''
    while ($true) {
        try { $sig = Invoke-R13WatchStep $sig }
        catch { Write-R13Log 'WARN' ("Watcher step failed (continuing): " + $_.Exception.Message) }
        Start-Sleep -Seconds $WatchIntervalSeconds
    }
}

function Install-R13WatcherTask {
    Assert-R13Admin 'InstallWatcherTask'
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) { throw 'Cannot determine script path; run from a .ps1 file, not pasted input.' }
    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`" -Mode Watch" -f $scriptPath)
    $trig = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $script:TaskName -Action $action -Trigger $trig -Principal $principal -Settings $settings -Force | Out-Null
    Write-R13Log 'OK' "Scheduled task '$($script:TaskName)' installed (AtLogOn, Highest, RestartCount 3)."
}

function Uninstall-R13WatcherTask {
    Assert-R13Admin 'UninstallWatcherTask'
    Unregister-ScheduledTask -TaskName $script:TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-R13Log 'OK' "Scheduled task '$($script:TaskName)' removed (if present). Watch loop stopped via task end if running."
}

function Invoke-R13EnsureElevated {
    # Ship-and-forget: mutating modes relaunch once through UAC instead of dying
    # with "run as admin". Read-only modes (Audit/XdpProbe) never elevate.
    # The scheduled Watcher task already runs Highest, so it never re-enters here;
    # -ElevatedRelaunch is the loop guard for the manual relaunch path.
    if ($ElevatedRelaunch) { return }
    if ($script:MutatingModes -notcontains $Mode) { return }
    if (Test-R13Admin) { return }
    if (-not $PSCommandPath) {
        throw 'Not elevated and script path unknown (pasted session?). Save as .ps1 and re-run from a file, or open Terminal (Admin).'
    }
    $parts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
               '-Mode', $Mode, '-NicName', ('"{0}"' -f $NicName),
               '-WatchIntervalSeconds', [string]$WatchIntervalSeconds, '-ElevatedRelaunch')
    if ($BackupPath) { $parts += @('-BackupPath', ('"{0}"' -f $BackupPath)) }
    if ($RestoreImportedRegistry) { $parts += '-RestoreImportedRegistry' }
    if ($HomeSsidHint) { $parts += @('-HomeSsidHint', ('"{0}"' -f $HomeSsidHint)) }
    if ($OfficeSsidHint) { $parts += @('-OfficeSsidHint', ('"{0}"' -f $OfficeSsidHint)) }
    $argLine = $parts -join ' '
    Write-R13Log 'ACT' "Mode $Mode needs elevation - relaunching via UAC: powershell.exe $argLine"
    $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs -Wait -PassThru
    Write-R13Log 'ACT' "Elevated instance finished with exit code $($proc.ExitCode). Original non-elevated instance exits now."
    exit ([int]$proc.ExitCode)
}

# ------------------------------- dispatch -----------------------------------
Initialize-R13BaseDir | Out-Null
Invoke-R13EnsureElevated
Write-R13Log 'ACT' ("NetForge-Reach13 v{0} mode={1} nic={2} host={3} user={4} admin={5} base={6}{7}" -f $script:ReleaseVersion, $Mode, $NicName, $env:COMPUTERNAME, $env:USERNAME, (Test-R13Admin), $script:BaseDir, $(if ($script:BaseFallback) { ' (TEMP fallback)' } else { '' }))
switch ($Mode) {
    'Audit'                { Invoke-R13Audit | Out-Null }
    'XdpProbe'             { Invoke-R13XdpProbe | Out-Null }
    'ApplyHome'            { Invoke-R13ApplyProfile 'Home' | Out-Null }
    'ApplyOffice'          { Invoke-R13ApplyProfile 'Office' | Out-Null }
    'LectureOn'            { Invoke-R13Lecture -On }
    'LectureOff'           { Invoke-R13Lecture }
    'Restore'              { Invoke-R13Restore }
    'Watch'                { Invoke-R13Watch }
    'InstallWatcherTask'   { Install-R13WatcherTask }
    'UninstallWatcherTask' { Uninstall-R13WatcherTask }
    'Uninstall'            { Invoke-R13Uninstall }
}
Write-R13Log 'ACT' "Done: $Mode"
