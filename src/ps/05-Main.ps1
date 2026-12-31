# ----------------------------------------------------------------------------
# 05-Main.ps1 - AC/SSID watcher + watcher task (dispatch lives in 07-Dispatch.ps1).
# Watcher signature = AC|Band|SSID. It only touches powercfg indexes and, on a
# band/profile transition, Preferred Band (+ one adapter restart). It never
# restarts the adapter repeatedly and never re-runs the full apply pipeline.
# ----------------------------------------------------------------------------

function Get-R13AcState {
    # Win32_Battery.BatteryStatus: 1=Discharging 2=OnAC 3=FullyCharged 4=Low
    # 5=Critical 6=Charging 7=ChargingHigh 8=ChargingLow 9=ChargingCritical
    # 10=Undefined 11=PartiallyCharged. Treating only 2 as AC misreads a full
    # battery on mains (3) or charging states (6-9) as 'on battery'.
    try {
        $b = Get-CimInstance Win32_Battery -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $b) { return ([int]$b.BatteryStatus -in @(2, 3, 6, 7, 8, 9, 11)) }
    } catch { }
    return $true
}

function Set-R13WatcherBand {
    param([bool]$IsOffice)
    $tok = $(if ($IsOffice) { '5G first' } else { '2.4G first' })
    $pp = Get-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName 'Preferred Band' -ErrorAction SilentlyContinue
    if ($null -ne $pp -and ([string]$pp.DisplayValue -like "*$tok*")) {
        Write-R13Log 'ACT' ("Preferred Band already '{0}' - no set, no adapter restart." -f $pp.DisplayValue)
        return
    }
    if (Set-R13AdvancedGuarded 'Preferred Band' $tok) {
        try { Restart-NetAdapter -Name $script:NicName -Confirm:$false -ErrorAction Stop; Start-Sleep -Seconds 3 }
        catch { Write-R13Log 'WARN' ("Watcher adapter restart failed: " + $_.Exception.Message) }
    }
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
        Set-R13WatcherBand $isOffice
    } else {
        Write-R13Log 'ACT' 'On battery: applying Lecture DC indexes (display/sleep timeouts untouched by watcher - use -Mode LectureOn explicitly).'
        Set-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting 1 'WirelessAdapter' | Out-Null
        Set-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting 1 'PCIeASPM' | Out-Null
        Set-R13WatcherBand $isOffice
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

