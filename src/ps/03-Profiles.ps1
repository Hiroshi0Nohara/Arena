# ----------------------------------------------------------------------------
# 03-Profiles.ps1 - Home / Office / Lecture / Restore.
# Every mutating entry point: backup bundle FIRST, apply, adapter restart once,
# then read-back verification with explicit PASS/FAIL log lines.
# ----------------------------------------------------------------------------

function Apply-R13CommonAdvanced {
    param([string]$ProfileName)
    Write-R13Log 'ACT' "Applying common advanced properties for $ProfileName (valid-value guarded)"
    Set-R13AdvancedGuarded 'Transmit power' 'Highest' | Out-Null
    Set-R13AdvancedGuarded 'HT mode' 'VHT mode' | Out-Null
    Set-R13AdvancedGuarded 'Preamble Mode' 'Short & long' | Out-Null
    Set-R13AdvancedGuarded 'Fat Channel Intolerant' 'Disabled' | Out-Null
    Set-R13AdvancedGuarded '802.11n channel width for 2.4GHz' 'Auto' | Out-Null
    Set-R13AdvancedGuarded '802.11n channel width for 5.2GHz' 'Auto' | Out-Null
    Set-R13AdvancedGuarded 'Multi-Channel Concurrent' 'Disabled' | Out-Null
    Set-R13AdvancedGuarded 'Roaming Aggressiveness' 'Lowest' | Out-Null
    Set-R13AdvancedGuarded 'MAC Randomization' 'Disabled' | Out-Null
    Set-R13AdvancedGuarded 'Wake on Magic Packet' 'Disabled' | Out-Null
    Set-R13AdvancedGuarded 'Wake on Pattern Match' 'Disabled' | Out-Null
    if ($ProfileName -eq 'Office') {
        Set-R13AdvancedGuarded 'Preferred Band' '5G first' | Out-Null
        # Plugged-in office: WoWLAN offloads free CPU; radio stalls are not a factor at a desk AP.
        Set-R13AdvancedGuarded 'ARP offload for WoWLAN' 'Enabled' | Out-Null
        Set-R13AdvancedGuarded 'NS offload for WoWLAN' 'Enabled' | Out-Null
        Set-R13AdvancedGuarded 'GTK rekeying for WoWLAN' 'Enabled' | Out-Null
    } else {
        Set-R13AdvancedGuarded 'Preferred Band' '2.4G first' | Out-Null
    }
    # Wireless Mode is deliberately NOT forced: the HP INF in this snapshot exposes only
    # a/b/g-family enums while the link negotiates 802.11n/VHT. Forcing would no-op/revert.
    Write-R13Log 'SKIP' 'Wireless Mode left untouched on purpose (INF label != capability; HT/VHT verified via live link instead).'
}

function Apply-R13DriverAntiStall {
    $nic = Get-R13Nic
    $key = $null
    if ($null -ne $nic) { $key = Get-R13NicKeyPath $nic }
    if (-not $key) { Write-R13Log 'WARN' 'NIC class key not found; anti-stall registry writes skipped.'; return }
    Write-R13Log 'ACT' "Writing anti-stall registry values to $key"
    foreach ($name in $script:AntiStallReg.Keys) {
        Set-R13NicRegValue $key $name ([int]$script:AntiStallReg[$name]) | Out-Null
    }
}

function Apply-R13PlatformTuning {
    # Access/speed-first platform tuning restored from the 2022 original:
    # clear the legacy fixed AFD/Tcpip window buffers (autotuning + BBR2 own
    # the window now), unthrottle MMCSS network scheduling, zero negative-DNS
    # cache lifetimes, and pin the NIC interrupt (MSI affinity, high priority).
    # Every write is individually guarded; the backup bundle already exports
    # these keys (.reg) before Apply, and Restore -RestoreImportedRegistry
    # reverts them. Benchmark PLATFORM-TUNING verifies the end state daily.
    Write-R13Log 'ACT' 'Applying platform tuning (AFD/Tcpip buffers cleared, MMCSS unthrottled, Dnscache zeros, IRQ affinity)'
    $afdPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\AFD\Parameters'
    $tcpPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters'
    $mmPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile'
    $dnsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'
    foreach ($kv in @(@($afdPath,'DefaultReceiveWindow'), @($afdPath,'DefaultSendWindow'),
                      @($tcpPath,'GlobalMaxTcpWindowSize'), @($tcpPath,'TcpWindowSize'), @($tcpPath,'Tcp1323Opts'))) {
        try { Remove-ItemProperty -Path $kv[0] -Name $kv[1] -ErrorAction Stop; Write-R13Log 'OK' ("Removed legacy buffer " + $kv[1]) }
        catch { Write-R13Log 'SKIP' ("Remove " + $kv[1] + " skipped (absent or denied)") }
    }
    $sets = @(
        @($afdPath, 'DynamicSendBufferDisable', [int]0),
        @($afdPath, 'FastSendDatagramThreshold', [int]1500),
        @($dnsPath, 'MaxNegativeCacheTtl', [int]0),
        @($dnsPath, 'NetFailureCacheTime', [int]0),
        @($mmPath, 'SystemResponsiveness', [int]10)
    )
    foreach ($s in $sets) {
        try {
            New-ItemProperty -Path $s[0] -Name $s[1] -PropertyType DWord -Value $s[2] -Force -ErrorAction Stop | Out-Null
            Write-R13Log 'OK' ("Set " + $s[1] + " = " + $s[2])
        } catch { Write-R13Log 'WARN' ("Set " + $s[1] + " failed: " + $_.Exception.Message) }
    }
    try {
        New-ItemProperty -Path $mmPath -Name 'NetworkThrottlingIndex' -PropertyType DWord -Value ([uint32]4294967295) -Force -ErrorAction Stop | Out-Null
        Write-R13Log 'OK' 'MMCSS NetworkThrottlingIndex = 0xFFFFFFFF (unthrottled)'
    } catch { Write-R13Log 'WARN' ("MMCSS NTI set failed: " + $_.Exception.Message) }
    # MSI IRQ affinity: NIC interrupts high-priority on the 5850U's core set.
    try {
        $nic = Get-R13Nic
        if ($null -ne $nic -and $nic.PnPDeviceID) {
            $affPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($nic.PnPDeviceID)\Device Parameters\Interrupt Management\Affinity Policy"
            New-Item -Path $affPath -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $affPath -Name 'DevicePolicy' -PropertyType DWord -Value 4 -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $affPath -Name 'DevicePriority' -PropertyType DWord -Value 3 -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $affPath -Name 'AssignmentSetOverride' -PropertyType Binary -Value ([byte[]](0x00,0x10,0x00,0x00,0x00,0x00,0x00,0x00)) -Force -ErrorAction Stop | Out-Null
            Write-R13Log 'OK' 'MSI IRQ affinity set (DevicePriority=3 High, core-set override)'
        } else { Write-R13Log 'WARN' 'IRQ affinity skipped: NIC PnPDeviceID unavailable.' }
    } catch { Write-R13Log 'WARN' ("IRQ affinity skipped: " + $_.Exception.Message) }
}

function Apply-R13TcpStack {
    Write-R13Log 'ACT' 'Applying TCP global set (matches audited live state; idempotent)'
    $r = Invoke-R13Native 'netsh.exe' 'int tcp set global autotuninglevel=normal ecncapability=disabled timestamps=enabled initialrto=1000 hystart=disabled prr=enabled pacingprofile=always rsc=disabled'
    Write-R13Log 'OK' ("netsh int tcp set global exit=$($r.ExitCode)")
    $r2 = Invoke-R13Native 'netsh.exe' 'int tcp set supplemental template=internet congestionprovider=bbr2 autotuninglevel=normal initialrto=1000 minrto=300 ecncapability=disabled timestamps=enabled maxsynretransmissions=4 heuristic=disabled'
    if ($r2.ExitCode -eq 0) {
        Write-R13Log 'OK' 'TCP supplemental template=internet set to BBR2'
    } else {
        Write-R13Log 'WARN' ("TCP supplemental set rejected by this build (exit $($r2.ExitCode)); global set above still applied. Output: " + ($r2.Output -replace "`r|`n", ' ').Trim())
    }
    Invoke-R13Native 'netsh.exe' 'int tcp show supplemental' | Out-Null
}

function Apply-R13DnsDoh {
    Write-R13Log 'ACT' 'Setting Wi-Fi DNS to 1.1.1.1/1.0.0.1 and registering DoH templates (UDP fallback kept: access first)'
    try {
        Set-DnsClientServerAddress -InterfaceAlias $script:NicName -AddressFamily IPv4 -ServerAddresses @('1.1.1.1','1.0.0.1') -ErrorAction Stop
        Write-R13Log 'OK' 'Wi-Fi DNS servers set to 1.1.1.1, 1.0.0.1'
    } catch { Write-R13Log 'WARN' ("Set-DnsClientServerAddress failed: " + $_.Exception.Message) }
    foreach ($srv in @('1.1.1.1','1.0.0.1')) {
        $tmpl = $script:DohTemplates[$srv]
        $r = Invoke-R13Native 'netsh.exe' ("dnsclient set encryption server=$srv dohtemplate=$tmpl autoupgrade=yes udpfallback=yes")
        if ($r.ExitCode -eq 0) { Write-R13Log 'OK' "DoH registered for $srv -> $tmpl" }
        else { Write-R13Log 'WARN' ("DoH registration for $srv exit=$($r.ExitCode): " + ($r.Output -replace "`r|`n", ' ').Trim()) }
    }
    $g = Invoke-R13Native 'netsh.exe' 'dnsclient set global doh=auto dot=yes ddr=yes'
    Write-R13Log 'OK' ("dnsclient global doh=auto exit=$($g.ExitCode)")
    Invoke-R13Native 'ipconfig.exe' '/flushdns' | Out-Null
}

function Apply-R13MtuProbed {
    $probed = Test-R13PathMtu '8.8.8.8'
    if ($probed -lt 576 -or $probed -gt 1500) {
        Write-R13Log 'WARN' "Path MTU probe inconclusive ($probed); keeping current MTU."
        return
    }
    $r = Invoke-R13Native 'netsh.exe' ("int ipv4 set subinterface `"$script:NicName`" mtu=$probed store=active")
    $r2 = Invoke-R13Native 'netsh.exe' ("int ipv4 set subinterface `"$script:NicName`" mtu=$probed store=persistent")
    $ipf = Get-NetIPInterface -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $live = $(if ($null -ne $ipf) { [int]$ipf.NlMtu } else { -1 })
    Write-R13Log 'OK' ("MTU set to probed $probed (live read-back $live, exits $($r.ExitCode)/$($r2.ExitCode))")
}

function Apply-R13PowerAcDcDefaults {
    Write-R13Log 'ACT' 'Applying AC=Maximum Performance / DC=Lecture-safe power indexes'
    Set-R13PowerIndex 'ac' $script:WirelessSubgroup $script:WirelessSetting 0 'WirelessAdapter' | Out-Null
    Set-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting 1 'WirelessAdapter' | Out-Null
    Set-R13PowerIndex 'ac' $script:PcieSubgroup $script:AspmSetting 0 'PCIeASPM' | Out-Null
    Set-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting 1 'PCIeASPM' | Out-Null
}

function Set-R13BrightnessPercent {
    param([int]$Percent)
    try {
        $mon = Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction Stop | Select-Object -First 1
        if ($null -ne $mon) {
            $null = Invoke-CimMethod -InputObject $mon -MethodName WmiSetBrightness -Arguments @{ Timeout = 0; Brightness = $Percent } -ErrorAction Stop
            Write-R13Log 'OK' "Display brightness set to $Percent%"
            return $true
        }
    } catch { Write-R13Log 'WARN' ("Brightness set skipped/unavailable: " + $_.Exception.Message) }
    return $false
}

function Invoke-R13Lecture {
    param([switch]$On)
    Assert-R13Admin $(if ($On) { 'LectureOn' } else { 'LectureOff' })
    if ($On) {
        Write-R13Log 'ACT' 'LECTURE ON (battery): anti-stall radio + never-sleep display + brightness step-down'
        Set-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting 1 'WirelessAdapter' | Out-Null
        Set-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting 1 'PCIeASPM' | Out-Null
        Set-R13PowerIndex 'dc' $script:DisplaySubgroup $script:VideoIdleSetting 0 'DisplayTimeout' | Out-Null
        Set-R13PowerIndex 'dc' $script:SleepSubgroup $script:SleepSetting 0 'SleepTimeout' | Out-Null
        $r = Invoke-R13Native 'powercfg.exe' ("/setdcvalueindex SCHEME_CURRENT $($script:SleepSubgroup) $($script:StandbyNetSetting) 0")
        Invoke-R13Native 'powercfg.exe' '/setactive SCHEME_CURRENT' | Out-Null
        if ($r.ExitCode -eq 0) { Write-R13Log 'OK' 'Standby networking (DC) disabled - Modern Standby will not drain the battery hunting Wi-Fi.' }
        else { Write-R13Log 'WARN' "Standby-networking setting not accepted by this build (exit $($r.ExitCode)); skipped." }
        Set-R13BrightnessPercent 35 | Out-Null
        Write-R13Log 'ACT' 'Lecture budget check: 53Wh design at 85% health = 7.51W average over 6h. Keep VP9 hardware decode on (edge://gpu / chrome://gpu -> Video Decode: Hardware accelerated) and YouTube quality at 1080p; display at 35% is the biggest lever after decode path.'
    } else {
        Write-R13Log 'ACT' 'LECTURE OFF: restoring display/sleep timeouts (radio indexes stay Lecture-safe by design)'
        Set-R13PowerIndex 'dc' $script:DisplaySubgroup $script:VideoIdleSetting 600 'DisplayTimeout' | Out-Null
        Set-R13PowerIndex 'dc' $script:SleepSubgroup $script:SleepSetting 900 'SleepTimeout' | Out-Null
        Set-R13BrightnessPercent 70 | Out-Null
    }
}

function Invoke-R13ApplyProfile {
    param([string]$ProfileName)
    Assert-R13Admin "Apply$ProfileName"
    $backupDir = Export-R13Backup "before-Apply$ProfileName"
    Apply-R13CommonAdvanced $ProfileName
    Apply-R13DriverAntiStall
    Apply-R13PlatformTuning
    Apply-R13TcpStack
    Apply-R13DnsDoh
    Apply-R13MtuProbed
    Apply-R13PowerAcDcDefaults
    foreach ($comp in @('ms_lltdio','ms_rspndr','ms_lldp')) {
        try { Disable-NetAdapterBinding -Name $script:NicName -ComponentID $comp -ErrorAction Stop; Write-R13Log 'OK' "Binding $comp disabled" }
        catch { Write-R13Log 'SKIP' "Binding $comp disable skipped: $($_.Exception.Message)" }
    }
    try { Disable-NetAdapterRsc -Name $script:NicName -ErrorAction Stop; Write-R13Log 'OK' 'Adapter RSC disabled (matches WdiRsc=0 driver state)' }
    catch { Write-R13Log 'SKIP' ("RSC disable skipped: " + $_.Exception.Message) }

    Write-R13Log 'ACT' 'Restarting Wi-Fi adapter once so advanced/registry values take effect...'
    try { Restart-NetAdapter -Name $script:NicName -Confirm:$false -ErrorAction Stop; Start-Sleep -Seconds 4 }
    catch { Write-R13Log 'WARN' ("Adapter restart failed: " + $_.Exception.Message + ' - values apply at next reboot.') }

    Write-R13Log 'ACT' '--- READ-BACK VERIFICATION ---'
    $fails = 0
    $pp = Get-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName 'Preferred Band' -ErrorAction SilentlyContinue
    $wantBand = $(if ($ProfileName -eq 'Office') { '5G first' } else { '2.4G first' })
    if ($null -ne $pp -and ([string]$pp.DisplayValue -like "*$wantBand*")) { Write-R13Log 'OK' "VERIFY Preferred Band = $($pp.DisplayValue)" }
    else { Write-R13Log 'WARN' "VERIFY Preferred Band mismatch: got '$($pp.DisplayValue)' want '*$wantBand*'. Driver may need a reboot to latch."; $fails++ }
    $doh = (Invoke-R13Native 'netsh.exe' 'dnsclient show encryption').Output
    if ($doh -match 'cloudflare-dns\.com') { Write-R13Log 'OK' 'VERIFY DoH template registered for Cloudflare' }
    else { Write-R13Log 'WARN' 'VERIFY DoH template NOT found in dnsclient show encryption output.'; $fails++ }
    $dcw = Get-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting
    if ($dcw -eq 1) { Write-R13Log 'OK' 'VERIFY DC wireless power saving = 1 (Low Power Saving)' }
    else { Write-R13Log 'WARN' "VERIFY DC wireless = $dcw, expected 1."; $fails++ }
    $tcpTxt = (Invoke-R13Native 'netsh.exe' 'int tcp show supplemental').Output
    if ($tcpTxt -match 'bbr2') { Write-R13Log 'OK' 'VERIFY TCP supplemental shows BBR2' }
    else { Write-R13Log 'WARN' 'VERIFY BBR2 not shown in supplemental output (see audit).'; $fails++ }
    if ($fails -eq 0) { Write-R13Log 'OK' "Apply$ProfileName complete: all read-backs PASS. Backup: $backupDir" }
    else { Write-R13Log 'WARN' "Apply$ProfileName finished with $fails read-back mismatch(es). Backup: $backupDir - run Audit and Restore if needed." }
    return @{ Backup = $backupDir; VerifyFailures = $fails }
}

function Invoke-R13Restore {
    Assert-R13Admin 'Restore'
    $dir = $BackupPath
    if (-not $dir) { $dir = Get-R13LatestBackup }
    if (-not $dir -or -not (Test-Path (Join-Path $dir 'manifest.json'))) {
        Write-R13Log 'ERR' 'No backup manifest found. Run ApplyHome once first (it creates the backup), or pass -BackupPath.'
        return
    }
    $preDir = Export-R13Backup 'before-Restore'
    Write-R13Log 'ACT' "Restoring recorded scalar values from $dir (pre-restore backup: $preDir)"
    $man = Get-Content (Join-Path $dir 'manifest.json') -Raw | ConvertFrom-Json
    if ($man.wifi_mtu_before -gt 0) {
        Invoke-R13Native 'netsh.exe' ("int ipv4 set subinterface `"$script:NicName`" mtu=$($man.wifi_mtu_before) store=persistent") | Out-Null
        Write-R13Log 'OK' "MTU restored to $($man.wifi_mtu_before)"
    }
    if ($man.dns_before -and @($man.dns_before).Count -gt 0) {
        try { Set-DnsClientServerAddress -InterfaceAlias $script:NicName -AddressFamily IPv4 -ServerAddresses @($man.dns_before) -ErrorAction Stop; Write-R13Log 'OK' "DNS restored to $($man.dns_before -join ',')" }
        catch { Write-R13Log 'WARN' ("DNS restore failed: " + $_.Exception.Message) }
    } else {
        try { Set-DnsClientServerAddress -InterfaceAlias $script:NicName -ResetServerAddresses -ErrorAction Stop; Write-R13Log 'OK' 'DNS reset to DHCP (recorded state was DHCP)' }
        catch { Write-R13Log 'WARN' ("DNS reset failed: " + $_.Exception.Message) }
    }
    if ($man.power) {
        if ($man.power.ac_wireless -ge 0) { Set-R13PowerIndex 'ac' $script:WirelessSubgroup $script:WirelessSetting ([int]$man.power.ac_wireless) 'WirelessAdapter' | Out-Null }
        if ($man.power.dc_wireless -ge 0) { Set-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting ([int]$man.power.dc_wireless) 'WirelessAdapter' | Out-Null }
        if ($man.power.ac_aspm -ge 0) { Set-R13PowerIndex 'ac' $script:PcieSubgroup $script:AspmSetting ([int]$man.power.ac_aspm) 'PCIeASPM' | Out-Null }
        if ($man.power.dc_aspm -ge 0) { Set-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting ([int]$man.power.dc_aspm) 'PCIeASPM' | Out-Null }
    }
    if ($man.prefer_band_before) {
        $tok = ([string]$man.prefer_band_before -replace '^\d+\.\s*', '').Trim()
        $tok = ($tok -split '\s*\(')[0].Trim()
        Set-R13AdvancedGuarded 'Preferred Band' $tok | Out-Null
    }
    Invoke-R13Native 'netsh.exe' 'int tcp reset' | Out-Null
    Write-R13Log 'OK' 'TCP stack reset to Windows defaults (netsh int tcp reset)'
    $del = Invoke-R13Native 'netsh.exe' 'dnsclient delete global all'
    Write-R13Log 'OK' ("dnsclient global reset to defaults (exit $($del.ExitCode))")
    if ($RestoreImportedRegistry) {
        Write-R13Log 'WARN' '-RestoreImportedRegistry set: importing .reg files from backup (this can clobber keys changed since).'
        foreach ($regFile in (Get-ChildItem $dir -Filter '*.reg' -ErrorAction SilentlyContinue)) {
            $ri = Invoke-R13Native 'reg.exe' ("import `"$($regFile.FullName)`"")
            Write-R13Log 'OK' ("Imported $($regFile.Name) exit=$($ri.ExitCode)")
        }
    } else {
        Write-R13Log 'SKIP' 'Registry .reg imports skipped (pass -RestoreImportedRegistry only if scalar restore is not enough).'
    }
    Write-R13Log 'OK' 'Restore complete. Reboot once to latch adapter values.'
}

function Invoke-R13Uninstall {
    # One-shot ship-and-forget undo: stop watcher task, restore recorded values.
    # Removes Reach13's own tasks (watcher, daily benchmark, daemon autostart).
    # Never deletes C:\NetForge\NetForge.exe or its config, and never deletes
    # backup bundles - those are the user's restore history / access daemon.
    Assert-R13Admin 'Uninstall'
    Write-R13Log 'ACT' 'UNINSTALL: removing watcher + daily-benchmark tasks, then restoring recorded values...'
    try { Uninstall-R13WatcherTask } catch { Write-R13Log 'WARN' ("Watcher task removal: " + $_.Exception.Message) }
    try { Uninstall-R13BenchmarkTask } catch { Write-R13Log 'WARN' ("Benchmark task removal: " + $_.Exception.Message) }
    try { Uninstall-R13DaemonTask } catch { Write-R13Log 'WARN' ("Daemon task removal: " + $_.Exception.Message) }
    Invoke-R13Restore
    Write-R13Log 'OK' 'Uninstall complete. Backups retained under the Backup root; reboot once to latch adapter values.'
}
