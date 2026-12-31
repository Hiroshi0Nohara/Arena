# ----------------------------------------------------------------------------
# 02-Audit.ps1 - READ-ONLY audit. Safe without elevation. Never mutates state.
# Mirrors tools/audit_snapshot.py rule codes (DRIVER-UPDATE, DOH-MISSING, ...).
# ----------------------------------------------------------------------------

function Get-R13WlanInterfaces {
    $r = Invoke-R13Native 'netsh.exe' 'wlan show interfaces'
    $h = @{}
    foreach ($line in ($r.Output -split "`r?`n")) {
        if ($line -match '^\s*([^:]+?)\s*:\s*(.+?)\s*$') {
            $h[$matches[1].Trim()] = $matches[2].Trim()
        }
    }
    return $h
}

function Get-R13WlanDriver {
    $r = Invoke-R13Native 'netsh.exe' 'wlan show drivers'
    $ver = ''
    $date = ''
    foreach ($line in ($r.Output -split "`r?`n")) {
        if ($line -match 'Driver\s+Version\s*:\s*(.+?)\s*$') { $ver = $matches[1].Trim() }
        if ($line -match 'Driver\s+Date\s*:\s*(.+?)\s*$')   { $date = $matches[1].Trim() }
    }
    return @{ Version = $ver; Date = $date; Raw = $r.Output }
}

function Test-R13PathMtu {
    param([string]$Target = '8.8.8.8')
    $lo = 0; $hi = 1472
    $best = -1
    # DF ping binary search; each probe is one ICMP packet, ~11 probes worst case.
    while ($lo -le $hi) {
        $mid = [int](($lo + $hi) / 2)
        $r = Invoke-R13Native 'ping.exe' ("-4 -n 1 -w 900 -f -l $mid $Target")
        # 'Reply from' also appears on unreachable/expired errors - require a
        # real data reply and exclude error replies, or the probe overstates MTU.
        $okReply = ($r.Output -match 'bytes=\d+') -and ($r.Output -notmatch 'unreachable|expired|timed out')
        if ($okReply) { $best = $mid; $lo = $mid + 1 } else { $hi = $mid - 1 }
    }
    if ($best -lt 0) { return -1 }
    return $best + 28
}

function Measure-R13DnsMedian {
    param([string]$Server, [string]$Name = 'www.youtube.com', [int]$Tries = 5)
    $times = @()
    for ($i = 0; $i -lt $Tries; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            Resolve-DnsName -Name $Name -Server $Server -Type A -DnsOnly -ErrorAction Stop | Out-Null
            $sw.Stop(); $times += $sw.Elapsed.TotalMilliseconds
        } catch {
            $sw.Stop()
            Write-R13Log 'WARN' ("DNS probe via $Server failed: " + $_.Exception.Message)
        }
    }
    if ($times.Count -eq 0) { return -1 }
    $sorted = @($times | Sort-Object)
    return [math]::Round($sorted[[int][math]::Floor($sorted.Count / 2)], 1)
}

function Measure-R13PingStats {
    param([string]$Target, [int]$Count = 8)
    $times = @()
    try {
        $replies = Test-Connection -ComputerName $Target -Count $Count -ErrorAction Stop
        foreach ($rep in $replies) {
            if ($null -ne $rep.ResponseTime) { $times += [double]$rep.ResponseTime }
        }
    } catch {
        Write-R13Log 'WARN' ("Ping stats to $Target failed: " + $_.Exception.Message)
    }
    if ($times.Count -eq 0) { return @{ Avg = -1; Min = -1; Max = -1; Jitter = -1; LossPct = 100 } }
    $jit = 0.0
    for ($i = 1; $i -lt $times.Count; $i++) { $jit += [math]::Abs($times[$i] - $times[$i - 1]) }
    if ($times.Count -gt 1) { $jit = $jit / ($times.Count - 1) }
    return @{ Avg = [math]::Round(($times | Measure-Object -Average).Average, 1)
              Min = ($times | Measure-Object -Minimum).Minimum
              Max = ($times | Measure-Object -Maximum).Maximum
              Jitter = [math]::Round($jit, 1)
              LossPct = [math]::Round(100.0 * (1 - ($times.Count / [double]$Count)), 0) }
}

function Invoke-R13Audit {
    $report = [ordered]@{}
    $findings = New-Object System.Collections.ArrayList

    function Add-Finding([string]$Code, [string]$Severity, [string]$Text) {
        [void]$findings.Add([ordered]@{ code = $Code; severity = $Severity; finding = $Text })
        Write-R13Log 'ACT' ("[{0}/{1}] {2}" -f $Code, $Severity, $Text)
    }

    Write-R13Log 'ACT' '=== NetForge-Reach13 AUDIT (read-only) ==='
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $dv = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue)
        $report.os = [ordered]@{ caption = [string]$os.Caption; build = [string]$os.BuildNumber
                                 display_version = $(if ($dv) { [string]$dv.DisplayVersion } else { '' }) }
    } catch { Write-R13Log 'WARN' ("OS probe failed: " + $_.Exception.Message) }

    $nic = Get-R13Nic
    if ($null -ne $nic) {
        $report.adapter = [ordered]@{ name = [string]$nic.Name; description = [string]$nic.InterfaceDescription
                                      pnp = [string]$nic.PnPDeviceID; status = [string]$nic.Status
                                      link_speed = [string]$nic.LinkSpeed }
    }

    $drv = Get-R13WlanDriver
    $report.driver = [ordered]@{ version = $drv.Version; date = $drv.Date; known_latest = $script:KnownLatestDriver
                                 alt_branch_observed = $script:AltDriverBranch }
    $drvIsOld = $false
    try {
        if ($drv.Version) { $drvIsOld = ([version]$drv.Version -lt [version]$script:KnownLatestDriver) }
    } catch { $drvIsOld = $false; Write-R13Log 'WARN' "Driver version '$($drv.Version)' could not be parsed as [version]; comparison skipped." }
    if ($drvIsOld) {
        Add-Finding 'DRIVER-UPDATE' 'medium' ("Installed RTL8822CE driver $($drv.Version) predates known latest $($script:KnownLatestDriver). Update manually from HP after backup; script never auto-installs drivers.")
    } else {
        Add-Finding 'DRIVER-UPDATE' 'info' "Driver $($drv.Version) is at/above known latest $($script:KnownLatestDriver), or version could not be parsed."
    }

    $adv = @{}
    $props = Get-NetAdapterAdvancedProperty -Name $script:NicName -ErrorAction SilentlyContinue
    foreach ($p in $props) { $adv[[string]$p.DisplayName] = [string]$p.DisplayValue }
    $report.advanced = $adv
    if ($adv.ContainsKey('Preferred Band') -and $adv['Preferred Band'] -like '2.*') {
        Add-Finding 'PREFERBAND-HOME-ONLY' 'medium' "Preferred Band is '$($adv['Preferred Band'])' globally: right for the home 2.4GHz seat, sticky-wrong in the 5GHz office. Watcher switches it by band."
    }
    if ($adv.ContainsKey('Wireless Mode') -and $adv['Wireless Mode'] -like '*802.11a/b/g*') {
        Add-Finding 'WIRELESSMODE-LABEL' 'info' "Wireless Mode label '$($adv['Wireless Mode'])' is an INF label, not a capability cap (link negotiates 802.11n/VHT). Reach13 never forces WirelessMode; it checks HT mode + live radio type."
    }

    $link = Get-R13WlanInterfaces
    $report.link = $link
    $rate = 0
    if ($link.ContainsKey('Transmit rate (Mbps)')) { $rate = 0 + ($link['Transmit rate (Mbps)'] -replace '[^0-9.]','') }
    if ($rate -gt 0) {
        $margin = [math]::Round($rate / 12.0, 1)
        Add-Finding 'LINK-MARGIN' 'info' ("Live TX rate ~$rate Mbps is ~${margin}x a 1080p stream need. Buffering on this machine is stall/jitter (LPS/ASPM/scan/DC-wireless), not raw PHY rate.")
    }

    $nicKey = $null
    if ($null -ne $nic) { $nicKey = Get-R13NicKeyPath $nic }
    $regSnap = @{}
    if ($nicKey) {
        foreach ($n in @($script:AntiStallReg.Keys) + @('WirelessMode','HTMode')) {
            $v = (Get-ItemProperty $nicKey -Name $n -ErrorAction SilentlyContinue).$n
            if ($null -ne $v) { $regSnap[$n] = [string]$v }
        }
    }
    $report.nic_reg_subset = $regSnap
    $stallOn = @($regSnap.Keys | Where-Object { $regSnap[$_] -ne '0' -and $_ -in @($script:AntiStallReg.Keys) })
    if ($stallOn.Count -gt 0) {
        Add-Finding 'ANTI-STALL-REGS' 'high' ("Anti-stall registry values are NOT all zero: $($stallOn -join ', ') = $(($stallOn | ForEach-Object { $regSnap[$_] }) -join ','). ApplyHome/ApplyOffice set them to 0 with backup.")
    } else {
        Add-Finding 'ANTI-STALL-REGS' 'info' 'Anti-stall registry values are already 0 in the live class key (re-apply is idempotent insurance against Windows Update resets).'
    }

    $mtuProbed = Test-R13PathMtu '8.8.8.8'
    $mtuLive = -1
    $ipf = Get-NetIPInterface -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($null -ne $ipf) { $mtuLive = [int]$ipf.NlMtu }
    $report.mtu = [ordered]@{ live = $mtuLive; probed_path_to_8_8_8_8 = $mtuProbed }
    if ($mtuProbed -gt 0) {
        Add-Finding 'MTU-PROBE' 'info' ("Empirical DF-ping path MTU to 8.8.8.8 is $mtuProbed (live subinterface MTU $mtuLive). Measurement beats BSNL forum folklore (1492 vs 1460).")
    }

    $gw = ''
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    if ($null -ne $route) { $gw = [string]$route.NextHop }
    $dnsLive = @()
    $dnsCfg = Get-DnsClientServerAddress -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($null -ne $dnsCfg) { $dnsLive = @($dnsCfg.ServerAddresses) }
    $dohGlobal = (Invoke-R13Native 'netsh.exe' 'dnsclient show global').Output
    $dohEnc = (Invoke-R13Native 'netsh.exe' 'dnsclient show encryption').Output
    $report.dns = [ordered]@{ servers = $dnsLive; gateway = $gw; doh_global = $dohGlobal.Trim(); doh_encryption = $dohEnc.Trim() }
    if ($dnsLive.Count -gt 0 -and ($dohEnc -notmatch 'cloudflare-dns\.com')) {
        Add-Finding 'DOH-MISSING' 'high' "DNS servers are set ($($dnsLive -join ',')) but no Cloudflare DoH template is registered: queries leave as plain UDP/53 (ISP-spoofable/blockable). ApplyHome registers DoH with UDP fallback."
    }
    $dnsTimes = @{}
    foreach ($srv in @('1.1.1.1','8.8.8.8','9.9.9.9')) { $dnsTimes[$srv] = Measure-R13DnsMedian $srv }
    if ($gw) { $dnsTimes[$gw] = Measure-R13DnsMedian $gw }
    $report.dns_median_ms = $dnsTimes
    if ($dnsTimes['9.9.9.9'] -gt 200) {
        Add-Finding 'QUAD9-PATH' 'medium' ("9.9.9.9 median lookup is $($dnsTimes['9.9.9.9']) ms on this line (anycast path broken/slow). Reach13 excludes Quad9 here; leaders were 1.1.1.1/8.8.8.8.")
    }

    $tcpText = (Invoke-R13Native 'netsh.exe' 'int tcp show global').Output + "`n" + (Invoke-R13Native 'netsh.exe' 'int tcp show supplemental').Output
    $report.tcp_bbr2_present = ($tcpText -match 'bbr2')
    if ($tcpText -match 'bbr2') {
        Add-Finding 'TCP-OK' 'info' 'BBR2 supplemental template detected. Reach13 re-applies the same global TCP set idempotently and read-back verifies; no exotic stack changes.'
    } else {
        Add-Finding 'TCP-OK' 'medium' 'BBR2 not detected in TCP supplemental templates. ApplyHome sets template=internet congestionprovider=bbr2 (best-effort, logged).'
    }

    $pw = [ordered]@{
        ac_wireless = Get-R13PowerIndex 'ac' $script:WirelessSubgroup $script:WirelessSetting
        dc_wireless = Get-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting
        ac_aspm     = Get-R13PowerIndex 'ac' $script:PcieSubgroup $script:AspmSetting
        dc_aspm     = Get-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting
    }
    $report.power_indexes = $pw
    if ($pw.dc_wireless -eq 2) {
        Add-Finding 'DC-WIRELESS-MEDIUM' 'high' 'DC (battery) wireless adapter power saving is Medium (2) - the exact stall/buffering source during battery lectures. The 2022 script only tuned AC. Lecture profile sets DC=1 (Low Power Saving).'
    }
    if ($pw.dc_aspm -eq 2) {
        Add-Finding 'DC-ASPM-DEEP' 'medium' 'DC PCIe ASPM is Maximum savings (2 = L2/L3 deep). rtw88 evidence links deep ASPM+LPS to firmware leave-LPS stalls on this chip. Lecture profile sets DC ASPM=1 (moderate).'
    }

    try {
        $mp = Get-MpPreference -ErrorAction Stop
        $np = $mp | Get-Member -Name '*NetworkProtection*' -ErrorAction SilentlyContinue
        $report.defender_network_protection_member = $(if ($null -ne $np) { [string]$np[0].Name + '=' + [string]$mp.$($np[0].Name) } else { 'not exposed by Get-MpPreference on this build' })
    } catch { $report.defender_network_protection_member = 'unavailable: ' + $_.Exception.Message }
    Add-Finding 'DEFENDER-NETPROT' 'low' "Defender network-protection state: $($report.defender_network_protection_member). Reported only - Reach13 never toggles security features silently (user priority: access/speed first)."

    $report.ping_gateway = $(if ($gw) { Measure-R13PingStats $gw 8 } else { $null })
    $report.ping_wan_8_8_8_8 = Measure-R13PingStats '8.8.8.8' 8
    $report.xdp = Test-R13XdpApplicability
    Add-Finding 'XDP-VERDICT' 'info' ("XDP/eBPF: $($report.xdp.Verdict)")

    $report.findings = $findings
    $report.finding_count = $findings.Count
    $report.release_version = $script:ReleaseVersion
    $report.base_dir = $script:BaseDir
    $report.base_fallback = [bool]$script:BaseFallback
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outPath = Join-Path $script:BaseDir ("audit-{0}.json" -f $stamp)
    try {
        New-Item -ItemType Directory -Path $script:BaseDir -Force -ErrorAction Stop | Out-Null
        $report | ConvertTo-Json -Depth 6 | Set-Content -Path $outPath -Encoding ASCII -ErrorAction Stop
    } catch {
        $outPath = Join-Path $env:TEMP ("audit-{0}.json" -f $stamp)
        $report | ConvertTo-Json -Depth 6 | Set-Content -Path $outPath -Encoding ASCII
        Write-R13Log 'WARN' ("Primary audit path unwritable; wrote fallback $outPath : " + $_.Exception.Message)
    }
    Write-R13Log 'OK' ("Audit JSON -> $outPath ({0} findings)" -f $findings.Count)
    Write-R13Log 'ACT' '=== AUDIT DONE (nothing was changed) ==='
    return $report
}
