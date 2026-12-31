# ----------------------------------------------------------------------------
# 06-Benchmark.ps1 - daily unattended self-check vs stock-Windows baseline.
# The PC tests ITSELF every day (scheduled task, 09:00 + AtLogOn); the user
# never runs tests. Each check scores PASS/WARN/FAIL against Reach13 targets
# AND records the stock-baseline expectation, so the JSON answer to
# "faster than same hardware with mainstream settings?" is explicit per factor.
# Loaded-ping bufferbloat uses Waveform bands (rise <=60 ms PASS, <=200 WARN).
# Download uses a single 5 MB Cloudflare burst; HTTP 429 => WARN-skip (the
# endpoint rate-limits repeat pulls), never a false FAIL.
# -Remediate (daily task): on FAIL + AC power => full re-apply for current band;
# on FAIL + battery => power indexes only (no adapter restart mid-lecture).
# ----------------------------------------------------------------------------

function Measure-R13DownloadBurst {
    param([int]$Bytes = 5000000)
    $curl = Get-Command 'curl.exe' -ErrorAction SilentlyContinue
    if ($null -eq $curl) { return @{ Bps = -1; Http = 0; Note = 'curl.exe not found' } }
    $url = "https://speed.cloudflare.com/__down?bytes=$Bytes"
    $r = Invoke-R13Native 'curl.exe' ("-sS -o NUL --max-time 60 -w `"%{speed_download} %{http_code}`" `"$url`"")
    $m = [regex]::Match($r.Output, '([0-9]+(?:\.[0-9]+)?)\s+(\d{3})')
    if (-not $m.Success) { return @{ Bps = -1; Http = 0; Note = 'unparseable curl output' } }
    $bps = [double]$m.Groups[1].Value
    $code = [int]$m.Groups[2].Value
    $note = ''
    if ($code -eq 429) { $note = 'rate-limited by test endpoint; skipped' }
    elseif ($code -ne 200) { $note = "http $code" }
    return @{ Bps = $bps; Http = $code; Note = $note }
}

function Measure-R13LoadedPingRise {
    $idle = Measure-R13PingStats '8.8.8.8' 8
    $job = Start-Job -ScriptBlock {
        & curl.exe -sS -o NUL --max-time 60 'https://speed.cloudflare.com/__down?bytes=25000000' 2>$null
    }
    Start-Sleep -Seconds 2
    $loaded = Measure-R13PingStats '8.8.8.8' 6
    $null = Wait-Job $job -Timeout 75 -ErrorAction SilentlyContinue
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    $rise = -1
    if ($idle.Avg -ge 0 -and $loaded.Avg -ge 0) { $rise = [math]::Round($loaded.Avg - $idle.Avg, 1) }
    $grade = 'unknown'
    if ($rise -ge 0) {
        if ($rise -lt 5) { $grade = 'A+' }
        elseif ($rise -le 30) { $grade = 'A' }
        elseif ($rise -le 60) { $grade = 'B' }
        elseif ($rise -le 200) { $grade = 'C' }
        elseif ($rise -le 400) { $grade = 'D' }
        else { $grade = 'F' }
    }
    return @{ IdleAvg = $idle.Avg; LoadedAvg = $loaded.Avg; RiseMs = $rise; Grade = $grade }
}

function Invoke-R13Benchmark {
    Write-R13Log 'ACT' '=== NetForge-Reach13 DAILY BENCHMARK (vs stock baseline) ==='
    $checks = New-Object System.Collections.ArrayList
    $script:BenchmarkFailed = $false

    function Add-Check([string]$Name, [string]$Result, [string]$Detail, [string]$Baseline) {
        [void]$checks.Add([ordered]@{ name = $Name; result = $Result; detail = $Detail; baseline = $Baseline })
        $lvl = 'ACT'
        if ($Result -eq 'PASS') { $lvl = 'OK' }
        if ($Result -eq 'FAIL') { $lvl = 'ERR'; $script:BenchmarkFailed = $true }
        if ($Result -eq 'WARN') { $lvl = 'WARN' }
        Write-R13Log $lvl ("BENCH [{0}] {1} :: {2} (stock: {3})" -f $Result, $Name, $Detail, $Baseline)
    }

    $link = Get-R13WlanInterfaces
    $rate = 0.0
    if ($link.ContainsKey('Transmit rate (Mbps)')) {
        $rateStr = ([string]$link['Transmit rate (Mbps)'] -replace '[^0-9.]', '')
        if ($rateStr) { $rate = [double]$rateStr }
    }
    if ($rate -ge 117) { Add-Check 'LINK-RATE' 'PASS' "TX $rate Mbps" 'same PHY ceiling (tie)' }
    elseif ($rate -ge 65) { Add-Check 'LINK-RATE' 'WARN' "TX $rate Mbps below 117 snapshot target; PHY/MCS or AP width bound" 'same PHY ceiling (tie)' }
    else { Add-Check 'LINK-RATE' 'FAIL' "TX $rate Mbps (need >=65 for stable 1080p headroom)" 'same PHY ceiling (tie)' }

    $dnsCf = Measure-R13DnsMedian '1.1.1.1'
    $dnsGo = Measure-R13DnsMedian '8.8.8.8'
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    $gw = ''
    if ($null -ne $route) { $gw = [string]$route.NextHop }
    $dnsGw = -1
    if ($gw) { $dnsGw = Measure-R13DnsMedian $gw }
    $dnsBest = $dnsCf
    if ($dnsGo -ge 0 -and ($dnsBest -lt 0 -or $dnsGo -lt $dnsBest)) { $dnsBest = $dnsGo }
    if ($dnsBest -ge 0 -and $dnsBest -le 50) { Add-Check 'DNS-MEDIAN' 'PASS' "best public median ${dnsBest}ms (CF $dnsCf / Google $dnsGo)" "router DNS measured $dnsGw ms" }
    elseif ($dnsBest -gt 50) { Add-Check 'DNS-MEDIAN' 'FAIL' "best public median ${dnsBest}ms > 50ms" "router DNS measured $dnsGw ms" }
    else { Add-Check 'DNS-MEDIAN' 'FAIL' 'all public resolvers unreachable' "router DNS measured $dnsGw ms" }

    $doh = (Invoke-R13Native 'netsh.exe' 'dnsclient show encryption').Output
    if ($doh -match 'cloudflare-dns\.com') { Add-Check 'DOH' 'PASS' 'Cloudflare DoH template registered' 'plain UDP/53 to router (blockable)' }
    else { Add-Check 'DOH' 'FAIL' 'no DoH template registered' 'plain UDP/53 to router (blockable)' }

    $dcW = Get-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting
    if ($dcW -ge 0 -and $dcW -le 1) { Add-Check 'DC-WIRELESS' 'PASS' "DC wireless saving index $dcW" 'stock Medium (2)' }
    else { Add-Check 'DC-WIRELESS' 'FAIL' "DC wireless saving index $dcW (Lecture target <=1)" 'stock Medium (2)' }

    $dcA = Get-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting
    if ($dcA -ge 0 -and $dcA -le 1) { Add-Check 'DC-ASPM' 'PASS' "DC PCIe ASPM index $dcA" 'stock Maximum savings (2)' }
    else { Add-Check 'DC-ASPM' 'FAIL' "DC PCIe ASPM index $dcA (target <=1)" 'stock Maximum savings (2)' }

    $nic = Get-R13Nic
    $nicKey = $null
    if ($null -ne $nic) { $nicKey = Get-R13NicKeyPath $nic }
    $badRegs = @()
    if ($nicKey) {
        foreach ($n in $script:AntiStallReg.Keys) {
            $v = (Get-ItemProperty $nicKey -Name $n -ErrorAction SilentlyContinue).$n
            if ($null -ne $v -and [string]$v -ne '0') { $badRegs += $n }
        }
    }
    if ($badRegs.Count -eq 0) { Add-Check 'REG-ANTI-STALL' 'PASS' 'all anti-stall values 0' 'driver defaults (LPS/ASPM on)' }
    else { Add-Check 'REG-ANTI-STALL' 'FAIL' ("non-zero: " + ($badRegs -join ', ')) 'driver defaults (LPS/ASPM on)' }

    $tcpTxt = (Invoke-R13Native 'netsh.exe' 'int tcp show supplemental').Output
    if ($tcpTxt -match 'bbr2') { Add-Check 'TCP-BBR2' 'PASS' 'supplemental template BBR2' 'stock CUBIC' }
    else { Add-Check 'TCP-BBR2' 'FAIL' 'BBR2 not found in supplemental templates' 'stock CUBIC' }
    $ll = (Invoke-R13Native 'netsh.exe' 'int ipv4 show global').Output
    if (($ll -match 'loopbacklargemtu\s*:\s*enabled') -and ($tcpTxt -match 'bbr2')) {
        Add-Check 'LOOPBACK-LARGEMTU' 'WARN' 'BBR2 + loopback large MTU enabled (some loopback apps break on 24H2+); reported only, never auto-changed' 'n/a'
    }

    $probed = Test-R13PathMtu '8.8.8.8'
    $ipf = Get-NetIPInterface -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $liveMtu = $(if ($null -ne $ipf) { [int]$ipf.NlMtu } else { -1 })
    if ($probed -lt 576) { Add-Check 'MTU' 'WARN' "probe inconclusive ($probed), live $liveMtu" 'stock 1500 blind' }
    elseif ($liveMtu -eq $probed) { Add-Check 'MTU' 'PASS' "live = probed $probed" 'stock 1500 blind' }
    else { Add-Check 'MTU' 'FAIL' "live $liveMtu != probed $probed" 'stock 1500 blind' }

    $gwPing = $(if ($gw) { Measure-R13PingStats $gw 8 } else { @{ Avg = -1; Jitter = -1; LossPct = 100 } })
    $wanPing = Measure-R13PingStats '8.8.8.8' 8
    if ($gwPing.LossPct -eq 0 -and $wanPing.LossPct -eq 0 -and $wanPing.Jitter -le 30) {
        Add-Check 'PING-IDLE' 'PASS' ("GW avg $($gwPing.Avg)ms jitter $($gwPing.Jitter)ms | WAN avg $($wanPing.Avg)ms jitter $($wanPing.Jitter)ms loss GW$($gwPing.LossPct)%/WAN$($wanPing.LossPct)%") 'same path (tie unless stalls present)'
    } else {
        Add-Check 'PING-IDLE' 'FAIL' ("GW $($gwPing.Avg)ms/j$($gwPing.Jitter)/loss$($gwPing.LossPct)% WAN $($wanPing.Avg)ms/j$($wanPing.Jitter)/loss$($wanPing.LossPct)%") 'same path (tie unless stalls present)'
    }

    $loaded = Measure-R13LoadedPingRise
    if ($loaded.RiseMs -ge 0 -and $loaded.RiseMs -le 60) { Add-Check 'PING-LOADED' 'PASS' ("rise $($loaded.RiseMs)ms grade $($loaded.Grade) (idle $($loaded.IdleAvg) -> loaded $($loaded.LoadedAvg))") 'CUBIC queue fills harder under load' }
    elseif ($loaded.RiseMs -le 200) { Add-Check 'PING-LOADED' 'WARN' ("rise $($loaded.RiseMs)ms grade $($loaded.Grade)") 'CUBIC queue fills harder under load' }
    elseif ($loaded.RiseMs -gt 200) { Add-Check 'PING-LOADED' 'FAIL' ("rise $($loaded.RiseMs)ms grade $($loaded.Grade) - bufferbloat") 'CUBIC queue fills harder under load' }
    else { Add-Check 'PING-LOADED' 'WARN' 'loaded measurement inconclusive' 'CUBIC queue fills harder under load' }

    $dl = Measure-R13DownloadBurst
    if ($dl.Note -eq 'rate-limited by test endpoint; skipped') { Add-Check 'DOWNLOAD' 'WARN' 'endpoint rate-limited; skipped this run' 'same endpoint (tie)' }
    elseif ($dl.Bps -ge 1250000) { Add-Check 'DOWNLOAD' 'PASS' ("{0:N0} B/s ({1:N2} MB/s)" -f $dl.Bps, ($dl.Bps / 1048576)) 'same path (tie unless stalls)' }
    elseif ($dl.Bps -ge 0) { Add-Check 'DOWNLOAD' 'FAIL' ("{0:N0} B/s below 1.25 MB/s floor for 1080p headroom" -f $dl.Bps) 'same path (tie unless stalls)' }
    else { Add-Check 'DOWNLOAD' 'WARN' ("measurement unavailable: $($dl.Note)") 'same path (tie)' }

    $band = ''
    if ($link.ContainsKey('Band')) { $band = [string]$link['Band'] }
    $pp = Get-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName 'Preferred Band' -ErrorAction SilentlyContinue
    $want = $(if ($band -match '5') { '5G first' } else { '2.4G first' })
    if ($null -ne $pp -and ([string]$pp.DisplayValue -like "*$want*")) { Add-Check 'PREFERBAND' 'PASS' ("band '$band' prefers '*$want*' (now $($pp.DisplayValue))") 'global 2.4G-first stickiness' }
    elseif ($null -ne $pp) { Add-Check 'PREFERBAND' 'WARN' ("band '$band' but PreferBand='$($pp.DisplayValue)' want '*$want*'") 'global 2.4G-first stickiness' }

    $dispDc = Get-R13PowerIndex 'dc' $script:DisplaySubgroup $script:VideoIdleSetting
    if ($dispDc -eq 0) { Add-Check 'DISPLAY-DC' 'WARN' 'DC display timeout is Never (lecture mode); ensure LectureOff after lectures or battery drains' 'stock timeout' }

    $drv = Get-R13WlanDriver
    $drvOld = $false
    try { if ($drv.Version) { $drvOld = ([version]$drv.Version -lt [version]$script:KnownLatestDriver) } } catch { $drvOld = $false }
    if ($drvOld) { Add-Check 'DRIVER' 'WARN' "driver $($drv.Version) < known latest $($script:KnownLatestDriver); update manually from HP" 'same driver (tie)' }
    else { Add-Check 'DRIVER' 'PASS' "driver $($drv.Version)" 'same driver (tie)' }

$platBad = @()
    $afdFast = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\AFD\Parameters' -Name 'FastSendDatagramThreshold' -ErrorAction SilentlyContinue).FastSendDatagramThreshold
    if ($null -eq $afdFast -or [int]$afdFast -ne 1500) { $platBad += 'FastSendDatagramThreshold' }
    $nti = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile' -Name 'NetworkThrottlingIndex' -ErrorAction SilentlyContinue).NetworkThrottlingIndex
    if ($null -eq $nti -or [uint32]$nti -ne [uint32]4294967295) { $platBad += 'NetworkThrottlingIndex' }
    $negTtl = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters' -Name 'MaxNegativeCacheTtl' -ErrorAction SilentlyContinue).MaxNegativeCacheTtl
    if ($null -eq $negTtl -or [int]$negTtl -ne 0) { $platBad += 'MaxNegativeCacheTtl' }
    if ($badRegs.Count -eq 0 -and $platBad.Count -eq 0) { Add-Check 'PLATFORM-TUNING' 'PASS' 'AFD FastSend=1500, MMCSS NTI=max, Dnscache negative TTL=0, anti-stall regs 0' 'stock legacy buffers + MMCSS throttle' }
    elseif ($badRegs.Count -gt 0 -or $platBad.Count -gt 0) { Add-Check 'PLATFORM-TUNING' 'FAIL' ("missing/wrong: " + (($badRegs + $platBad) -join ', ')) 'stock legacy buffers + MMCSS throttle' }

    $st = Get-R13DaemonStatus
    if ($st.health_ok) { Add-Check 'DAEMON' 'PASS' ("access daemon healthy on 127.0.0.1:18080" + $(if ($st.health) { ": " + $st.health } else { '' })) 'no proxy/DPI/SSTP layer (SNI/IP blocks win)' }
    elseif ($st.exe_exists) { Add-Check 'DAEMON' 'FAIL' ("daemon exe present but not healthy (running={0} task={1}) - access layer DOWN" -f $st.process_running, $st.task_installed) 'no proxy/DPI/SSTP layer (SNI/IP blocks win)' }
    else { Add-Check 'DAEMON' 'WARN' ('access daemon not installed at ' + $script:DaemonExe + ' - run 2022 installer once, then InstallDaemonTask') 'no proxy/DPI/SSTP layer (SNI/IP blocks win)' }

    $eb = Get-R13EbpfXdpStatus
    if ($eb.r13_program_loaded) { Add-Check 'EBPF-XDP' 'PASS' ("custom XDP shield loaded (ebpf_svc={0} xdp_svc={1} driver={2})" -f $eb.ebpf_svc, $eb.xdp_svc, $eb.ebpfcore_driver) 'no programmable kernel packet path' }
    elseif ($eb.ebpf_svc -ne 'absent' -or $eb.xdp_svc -ne 'absent') { Add-Check 'EBPF-XDP' 'WARN' ("runtimes partially present (ebpf={0} xdp={1} driver={2} testsigning={3}) - run InstallEbpfXdp to finish the ladder" -f $eb.ebpf_svc, $eb.xdp_svc, $eb.ebpfcore_driver, $eb.testsigning_on) 'no programmable kernel packet path' }
    else { Add-Check 'EBPF-XDP' 'WARN' 'eBPF/XDP runtimes not installed - run -Mode InstallEbpfXdp (custom XDP shield is priority-#1 packet path)' 'no programmable kernel packet path' }

    $fails = @($checks | Where-Object { $_['result'] -eq 'FAIL' }).Count
    $warns = @($checks | Where-Object { $_['result'] -eq 'WARN' }).Count
    $verdict = $(if ($script:BenchmarkFailed) { 'FAIL' } else { 'PASS' })
    $summary = [ordered]@{ stamp = (Get-Date -Format 'yyyyMMdd-HHmmss'); release_version = $script:ReleaseVersion
                           verdict = $verdict; fail_count = $fails; warn_count = $warns
                           ac_power = [bool](Get-R13AcState); band = $band; checks = $checks }
    $stamp = $summary.stamp
    $outPath = Join-Path $script:BaseDir ("benchmark-{0}.json" -f $stamp)
    try { $summary | ConvertTo-Json -Depth 6 | Set-Content -Path $outPath -Encoding ASCII -ErrorAction Stop }
    catch { $outPath = Join-Path $env:TEMP ("benchmark-{0}.json" -f $stamp); $summary | ConvertTo-Json -Depth 6 | Set-Content -Path $outPath -Encoding ASCII }
    Write-R13Log $(if ($verdict -eq 'FAIL') { 'ERR' } else { 'OK' }) ("BENCHMARK {0}: {1} FAIL / {2} WARN -> {3}" -f $verdict, $fails, $warns, $outPath)

    if ($Remediate -and $script:BenchmarkFailed) {
        Assert-R13Admin 'Benchmark -Remediate'
        if (Get-R13AcState) {
            $prof = $(if ($band -match '5') { 'Office' } else { 'Home' })
            Write-R13Log 'ACT' "REMEDIATE: AC power - full re-apply of $prof profile (backup-first inside)"
            Invoke-R13ApplyProfile $prof | Out-Null
            Write-R13Log 'ACT' 'REMEDIATE: ensuring access daemon is up (priority #1 - proxy/DPI/SSTP layer)'
            [void](Ensure-R13DaemonRunning)
        } else {
            Write-R13Log 'ACT' 'REMEDIATE: on battery - fixing power indexes + platform tuning only (no adapter restart mid-lecture); full apply deferred to AC'
            Apply-R13PowerAcDcDefaults
            Apply-R13PlatformTuning
        }
    }
    return $summary
}

function Install-R13BenchmarkTask {
    Assert-R13Admin 'InstallBenchmarkTask'
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) { throw 'Cannot determine script path; run from a .ps1 file.' }
    $taskName = 'NetForgeReach13DailyBench'
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`" -Mode Benchmark -Remediate" -f $scriptPath)
    $trigDaily = New-ScheduledTaskTrigger -Daily -At '09:00'
    $trigLogon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -RestartCount 1 -RestartInterval (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger @($trigDaily, $trigLogon) -Principal $principal -Settings $settings -Force | Out-Null
    Write-R13Log 'OK' "Scheduled task '$taskName' installed (Daily 09:00 + AtLogOn, -Remediate, AC-guarded inside)."
}

function Uninstall-R13BenchmarkTask {
    Assert-R13Admin 'UninstallBenchmarkTask'
    Unregister-ScheduledTask -TaskName 'NetForgeReach13DailyBench' -Confirm:$false -ErrorAction SilentlyContinue
    Write-R13Log 'OK' "Scheduled task 'NetForgeReach13DailyBench' removed (if present)."
}
