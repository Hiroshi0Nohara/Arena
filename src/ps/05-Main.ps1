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

# ------------------------------- dispatch -----------------------------------
Write-R13Log 'ACT' ("NetForge-Reach13 mode=$Mode nic=$NicName host=$env:COMPUTERNAME user=$env:USERNAME admin=$(Test-R13Admin)")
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
}
Write-R13Log 'ACT' "Done: $Mode"
