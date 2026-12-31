# NetForge-Reach13.ps1 - BUILT FILE, do not edit directly.
# Source modules: src/ps/00-Header.ps1 .. 08-Daemon.ps1 + 07-Dispatch.ps1 via tools/build_ps1.py
# 00-Header.ps1 sha256:bee9ec91152ec5f0 | 01-Util.ps1 sha256:ee0ffff66552297b | 02-Audit.ps1 sha256:d33089594af59fdf | 03-Profiles.ps1 sha256:9f01fb23fbee4545 | 04-XdpProbe.ps1 sha256:7fdfa849bb5216db | 05-Main.ps1 sha256:33f4df70eba9ebcb | 06-Benchmark.ps1 sha256:ee8b3bf7dd060fe2 | 08-Daemon.ps1 sha256:1bf145596be09686 | 09-EbpfXdp.ps1 sha256:b8021328b525678f | 07-Dispatch.ps1 sha256:3b4e7a5fa96e1ff3
# ============================================================================
# NetForge-Reach13 - true-nature upgrade of the 2022 NetForge PS1 installer
# Target : Windows 11 Pro 26H2 (26300.10251) | HP EliteBook 845 G8 (5850U)
#          Realtek RTL8822CE PCI\VEN_10EC&DEV_C822&SUBSYS_85F7103C
# Runtime: Windows PowerShell 5.1 ONLY (no PS7 syntax anywhere in this file)
# Design : Audit (read-only) -> backup bundle -> apply profile -> read-back verify
#          The companion NetForge C# daemon in C:\NetForge is left untouched.
# ============================================================================
[CmdletBinding()]
param(
    [ValidateSet('Audit','ApplyHome','ApplyOffice','LectureOn','LectureOff','Restore','Watch','XdpProbe','InstallWatcherTask','UninstallWatcherTask','Uninstall','Benchmark','InstallBenchmarkTask','UninstallBenchmarkTask','DaemonStatus','InstallDaemonTask','EbpfStatus','InstallEbpfXdp','UnloadEbpfProgram')]
    [string]$Mode = 'Audit',
    [string]$NicName = 'Wi-Fi',
    [string]$BackupPath = '',
    [switch]$RestoreImportedRegistry,
    [int]$WatchIntervalSeconds = 60,
    [string]$HomeSsidHint = '',
    [string]$OfficeSsidHint = '',
    [switch]$ElevatedRelaunch,
    [switch]$Remediate,
    [switch]$AllowTestSigning
)

$script:ReleaseVersion = '1.4.0'
$script:BenchmarkFailed = $false
$script:BaseDir        = 'C:\NetForgeReach13'
$script:BackupRoot     = 'C:\NetForgeReach13\Backup'
$script:LogFile        = 'C:\NetForgeReach13\reach13.log'
$script:BaseFallback   = $false
$script:KnownLatestDriver = '2024.10.231.0'
$script:AltDriverBranch   = '2024.0.8.x'
$script:TaskName       = 'NetForgeReach13Watch'
$script:MutatingModes  = @('ApplyHome','ApplyOffice','LectureOn','LectureOff','Restore','Watch','InstallWatcherTask','UninstallWatcherTask','Uninstall','InstallBenchmarkTask','UninstallBenchmarkTask','InstallDaemonTask','InstallEbpfXdp','UnloadEbpfProgram')

# powercfg GUIDs (Wireless Adapter Settings / Power Saving Mode) - verified contract
$script:WirelessSubgroup = '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'
$script:WirelessSetting  = '12bbebe6-58d6-4636-95bb-3217ef867c1a'
$script:PcieSubgroup     = '501a4d13-42af-4429-9fd1-a8218c268e20'
$script:AspmSetting      = 'ee12f906-d277-404b-b6da-e5fa1a576df5'
$script:SleepSubgroup    = '238c9fa8-0aad-41ed-83f4-97be242c8f20'
$script:SleepSetting     = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da'
$script:DisplaySubgroup  = '7516b95f-f776-4464-8c53-06167f40cc99'
$script:VideoIdleSetting = '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e'
$script:StandbyNetSetting = 'f15576e8-98b7-4186-b944-eafa664402d9'

$script:DohTemplates = @{
    '1.1.1.1' = 'https://cloudflare-dns.com/dns-query'
    '1.0.0.1' = 'https://cloudflare-dns.com/dns-query'
    '8.8.8.8' = 'https://dns.google/dns-query'
}

# Anti-stall NIC registry values. Rationale: rtw88 kernel evidence shows PCIe
# ASPM deep states + firmware LPS cause "firmware failed to leave lps state"
# stalls on battery for this exact chip family. Battery saving is taken from
# display/brightness/powercfg instead (see Lecture profile), not from radio stalls.
# PRIORITY ORDER (user-stated, binding): (1) exhaustive access - no IP ban,
# no DNS block, no banned-page wall; (2) maximum speed plugged-in (solar,
# power cost irrelevant); (3) reliable 6h battery lecture. Safety/privacy/
# protection are explicitly NOT priorities. Backup + read-back exist only so
# aggressive tuning stays reversible (anti-breakage), never as safety gating.
$script:AntiStallReg = @{
    'bFwCtrlLPS'     = 0
    'bLeisurePs'     = 0
    'bLowPowerEnable' = 0
    'bLPS_PG_En'     = 0
    'bLPSTuningEnable' = 0
    'Scan_IPSEnable' = 0
    'PciASPM'        = 0
    'L1Support'      = 0
    'L1OffSupport'   = 0
    'ClkReqSupport'  = 0
    'UseCoalesce'    = 0
    '*WdiRscIPv4'    = 0
    '*WdiRscIPv6'    = 0
    'RxReorder_PendTime' = 40
}
$script:DaemonExe = 'C:\NetForge\NetForge.exe'
$script:DaemonTaskName = 'NetForge_GoldMaster'
$script:DaemonHealthUrl = 'http://127.0.0.1:18080/health'
# ----------------------------------------------------------------------------
# 01-Util.ps1 - logging, native runner, backup, NIC helpers, powercfg helpers
# ----------------------------------------------------------------------------

function Initialize-R13BaseDir {
    # Pick a writable base before anything logs or writes audit JSON. C:\NetForgeReach13
    # needs creation rights at the drive root; when denied (standard user), fall back to
    # %TEMP%\NetForgeReach13 so read-only Audit always succeeds. Mutating modes elevate
    # first (05-Main), then the primary path is used.
    $probe = Join-Path $script:BaseDir '.write-probe'
    try {
        New-Item -ItemType Directory -Path $script:BaseDir -Force -ErrorAction Stop | Out-Null
        New-Item -ItemType Directory -Path $script:BackupRoot -Force -ErrorAction Stop | Out-Null
        Set-Content -Path $probe -Value 'ok' -Encoding ASCII -ErrorAction Stop
        Remove-Item $probe -Force -ErrorAction SilentlyContinue
        return $script:BaseDir
    } catch {
        $script:BaseDir = Join-Path $env:TEMP 'NetForgeReach13'
        $script:BackupRoot = Join-Path $script:BaseDir 'Backup'
        $script:LogFile = Join-Path $script:BaseDir 'reach13.log'
        $script:BaseFallback = $true
        try {
            New-Item -ItemType Directory -Path $script:BaseDir -Force -ErrorAction Stop | Out-Null
            New-Item -ItemType Directory -Path $script:BackupRoot -Force -ErrorAction Stop | Out-Null
        } catch {
            Write-Host ("[WARN] Neither C:\NetForgeReach13 nor $env:TEMP\NetForgeReach13 is writable; logging to console only.")
        }
        return $script:BaseDir
    }
}

function Write-R13Log {
    param([string]$Level, [string]$Message)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = 'Gray'
    if ($Level -eq 'OK')   { $color = 'Green' }
    if ($Level -eq 'WARN') { $color = 'Yellow' }
    if ($Level -eq 'ERR')  { $color = 'Red' }
    if ($Level -eq 'ACT')  { $color = 'Cyan' }
    Write-Host $line -ForegroundColor $color
    try {
        if (-not (Test-Path $script:BaseDir)) { New-Item -ItemType Directory -Path $script:BaseDir -Force | Out-Null }
        if (Test-Path $script:LogFile) {
            $len = (Get-Item $script:LogFile -ErrorAction SilentlyContinue).Length
            if ($len -gt 2097152) {
                Move-Item $script:LogFile (Join-Path $script:BaseDir 'reach13.log.1') -Force -ErrorAction SilentlyContinue
            }
        }
        Add-Content -Path $script:LogFile -Value $line -Encoding ASCII -ErrorAction SilentlyContinue
    } catch { }
}

function Test-R13Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = New-Object Security.Principal.WindowsPrincipal($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-R13Admin {
    param([string]$ForMode)
    if (-not (Test-R13Admin)) {
        Write-R13Log 'ERR' ("Mode $ForMode needs an elevated PowerShell. Right-click Start -> Terminal (Admin), then re-run.")
        throw "Elevation required for $ForMode"
    }
}

function Invoke-R13Native {
    param([string]$File, [string]$Arguments)
    $tmpOut = Join-Path $env:TEMP ('r13_out_' + [guid]::NewGuid().ToString('N') + '.txt')
    $tmpErr = Join-Path $env:TEMP ('r13_err_' + [guid]::NewGuid().ToString('N') + '.txt')
    $proc = Start-Process -FilePath $File -ArgumentList $Arguments -NoNewWindow -Wait -PassThru `
              -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr
    $out = ''
    $err = ''
    if (Test-Path $tmpOut) { $out = Get-Content $tmpOut -Raw -ErrorAction SilentlyContinue; Remove-Item $tmpOut -Force -ErrorAction SilentlyContinue }
    if (Test-Path $tmpErr) { $err = Get-Content $tmpErr -Raw -ErrorAction SilentlyContinue; Remove-Item $tmpErr -Force -ErrorAction SilentlyContinue }
    if ($null -eq $out) { $out = '' }
    if ($null -eq $err) { $err = '' }
    return @{ ExitCode = $proc.ExitCode; Output = ($out + $err) }
}

function Get-R13Nic {
    $nic = Get-NetAdapter -Name $script:NicName -ErrorAction SilentlyContinue
    if ($null -eq $nic) { $nic = Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object -First 1 }
    return $nic
}

function Get-R13NicKeyPath {
    param($Nic)
    if ($null -eq $Nic) { return $null }
    $classRoot = 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}'
    $keys = Get-ChildItem $classRoot -ErrorAction SilentlyContinue
    foreach ($k in $keys) {
        $inst = (Get-ItemProperty $k.PSPath -Name NetCfgInstanceId -ErrorAction SilentlyContinue).NetCfgInstanceId
        if ($inst -and ($inst -eq [string]$Nic.InterfaceGuid)) { return $k.PSPath }
    }
    return $null
}

function Get-R13PowerIndex {
    param([string]$AcDc, [string]$Subgroup, [string]$Setting)
    $r = Invoke-R13Native 'powercfg.exe' ("/query SCHEME_CURRENT $Subgroup $Setting")
    $label = 'Current AC Power Setting Index'
    if ($AcDc -eq 'dc') { $label = 'Current DC Power Setting Index' }
    $m = [regex]::Match($r.Output, [regex]::Escape($label) + ':\s*0x([0-9a-fA-F]+)')
    if ($m.Success) { return [Convert]::ToInt32($m.Groups[1].Value, 16) }
    return -1
}

function Set-R13PowerIndex {
    param([string]$AcDc, [string]$Subgroup, [string]$Setting, [int]$Value, [string]$Label)
    $verb = '/setacvalueindex'
    if ($AcDc -eq 'dc') { $verb = '/setdcvalueindex' }
    $r = Invoke-R13Native 'powercfg.exe' ("$verb SCHEME_CURRENT $Subgroup $Setting $Value")
    $r2 = Invoke-R13Native 'powercfg.exe' '/setactive SCHEME_CURRENT'
    $now = Get-R13PowerIndex $AcDc $Subgroup $Setting
    if ($now -eq $Value) {
        Write-R13Log 'OK' ("powercfg $Label $AcDc = $Value (read-back verified)")
        return $true
    }
    Write-R13Log 'WARN' ("powercfg $Label $AcDc read-back is $now, expected $Value (exit $($r.ExitCode)/$($r2.ExitCode))")
    return $false
}

function Set-R13NicRegValue {
    param([string]$PsPath, [string]$Name, [int]$Value)
    $rp = $PsPath -replace '^Microsoft\.PowerShell\.Core\\Registry::HKEY_LOCAL_MACHINE\\', ''
    $rp = $rp -replace '^HKLM:\\', ''
    $rk = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($rp, $true)
    if ($null -eq $rk) { Write-R13Log 'WARN' "Cannot open NIC registry key for $Name"; return $false }
    try {
        $kind = $null
        try { $kind = $rk.GetValueKind($Name) } catch { $kind = [Microsoft.Win32.RegistryValueKind]::DWord }
        if ($kind -eq [Microsoft.Win32.RegistryValueKind]::DWord) {
            $rk.SetValue($Name, $Value, $kind)
        } else {
            $rk.SetValue($Name, [string]$Value, $kind)
        }
        Write-R13Log 'OK' ("NIC reg $Name = $Value")
        return $true
    } catch {
        Write-R13Log 'WARN' ("NIC reg $Name failed: " + $_.Exception.Message)
        return $false
    } finally { $rk.Close() }
}

function Set-R13AdvancedGuarded {
    param([string]$DisplayName, [string]$RequestedToken)
    $prop = Get-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName $DisplayName -ErrorAction SilentlyContinue
    if ($null -eq $prop) {
        Write-R13Log 'SKIP' ("Advanced '$DisplayName' not exposed by this INF; skipped.")
        return $false
    }
    $valid = @($prop.ValidDisplayValues)
    $match = $null
    foreach ($v in $valid) {
        if ($v -eq $RequestedToken) { $match = $v; break }
    }
    if ($null -eq $match) {
        $cands = @($valid | Where-Object { $_ -like ('*' + $RequestedToken + '*') })
        if ($cands.Count -eq 1) { $match = $cands[0] }
    }
    if ($null -eq $match) {
        Write-R13Log 'WARN' ("Advanced '$DisplayName' token '$RequestedToken' not uniquely in valid values [$($valid -join ' | ')]; skipped (no blind force).")
        return $false
    }
    try {
        Set-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName $DisplayName -DisplayValue $match -NoRestart -ErrorAction Stop | Out-Null
        Write-R13Log 'OK' ("Advanced '$DisplayName' = '$match'")
        return $true
    } catch {
        Write-R13Log 'WARN' ("Advanced '$DisplayName' set failed: " + $_.Exception.Message)
        return $false
    }
}

function Export-R13Backup {
    param([string]$Reason)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $dir = Join-Path $script:BackupRoot $stamp
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    Write-R13Log 'ACT' "Backup bundle -> $dir (reason: $Reason)"

    $nic = Get-R13Nic
    $nicKeyPs = $null
    if ($null -ne $nic) { $nicKeyPs = Get-R13NicKeyPath $nic }
    if ($nicKeyPs) {
        $regPath = $nicKeyPs -replace '^Microsoft\.PowerShell\.Core\\Registry::', ''
        Invoke-R13Native 'reg.exe' ("export `"$regPath`" `"$dir\nic_class.reg`" /y") | Out-Null
    }
    Invoke-R13Native 'reg.exe' ("export `"HKLM\SYSTEM\CurrentControlSet\Services\AFD\Parameters`" `"$dir\afd.reg`" /y") | Out-Null
    Invoke-R13Native 'reg.exe' ("export `"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`" `"$dir\tcpip.reg`" /y") | Out-Null
    Invoke-R13Native 'reg.exe' ("export `"HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters`" `"$dir\dnscache.reg`" /y") | Out-Null
    Invoke-R13Native 'reg.exe' ("export `"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile`" `"$dir\mmcs.reg`" /y") | Out-Null

    $pq = Invoke-R13Native 'powercfg.exe' '/query SCHEME_CURRENT'
    Set-Content -Path (Join-Path $dir 'powercfg_query.txt') -Value $pq.Output -Encoding ASCII
    $tg = Invoke-R13Native 'netsh.exe' 'int tcp show global'
    Set-Content -Path (Join-Path $dir 'tcp_global.txt') -Value $tg.Output -Encoding ASCII
    $dh = Invoke-R13Native 'netsh.exe' 'dnsclient show global'
    Set-Content -Path (Join-Path $dir 'dns_global.txt') -Value $dh.Output -Encoding ASCII

    $mtuBefore = -1
    $ipf = Get-NetIPInterface -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($null -ne $ipf) { $mtuBefore = [int]$ipf.NlMtu }
    $dnsBefore = @()
    $dnsCfg = Get-DnsClientServerAddress -InterfaceAlias $script:NicName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($null -ne $dnsCfg) { $dnsBefore = @($dnsCfg.ServerAddresses) }
    $preferBefore = ''
    $pp = Get-NetAdapterAdvancedProperty -Name $script:NicName -DisplayName 'Preferred Band' -ErrorAction SilentlyContinue
    if ($null -ne $pp) { $preferBefore = [string]$pp.DisplayValue }

    $manifest = [ordered]@{
        stamp = $stamp; reason = $Reason
        host = $env:COMPUTERNAME; user = $env:USERNAME
        nic_name = $script:NicName
        nic_pnp = $(if ($null -ne $nic) { [string]$nic.PnPDeviceID } else { '' })
        nic_class_key_pspath = $(if ($null -ne $nicKeyPs) { [string]$nicKeyPs } else { '' })
        wifi_mtu_before = $mtuBefore
        dns_before = $dnsBefore
        prefer_band_before = $preferBefore
        power = [ordered]@{
            ac_wireless = Get-R13PowerIndex 'ac' $script:WirelessSubgroup $script:WirelessSetting
            dc_wireless = Get-R13PowerIndex 'dc' $script:WirelessSubgroup $script:WirelessSetting
            ac_aspm     = Get-R13PowerIndex 'ac' $script:PcieSubgroup $script:AspmSetting
            dc_aspm     = Get-R13PowerIndex 'dc' $script:PcieSubgroup $script:AspmSetting
        }
        known_latest_driver = $script:KnownLatestDriver
    }
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -Path (Join-Path $dir 'manifest.json') -Encoding ASCII
    Write-R13Log 'OK' "Backup manifest written (mtu_before=$mtuBefore, dns_before=$($dnsBefore -join ','), prefer_before='$preferBefore')"
    return $dir
}

function Get-R13LatestBackup {
    if (-not (Test-Path $script:BackupRoot)) { return $null }
    $dirs = Get-ChildItem $script:BackupRoot -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending
    if ($dirs.Count -ge 1) { return $dirs[0].FullName }
    return $null
}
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
        if ($r.Output -match 'Reply from') { $best = $mid; $lo = $mid + 1 } else { $hi = $mid - 1 }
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
        foreach ($n in @('bFwCtrlLPS','bLeisurePs','bLowPowerEnable','Scan_IPSEnable','PciASPM','L1Support','L1OffSupport','ClkReqSupport','RxReorder_PendTime','WirelessMode','HTMode')) {
            $v = (Get-ItemProperty $nicKey -Name $n -ErrorAction SilentlyContinue).$n
            if ($null -ne $v) { $regSnap[$n] = [string]$v }
        }
    }
    $report.nic_reg_subset = $regSnap
    $stallOn = @($regSnap.Keys | Where-Object { $regSnap[$_] -ne '0' -and $_ -in @('bFwCtrlLPS','bLeisurePs','bLowPowerEnable','Scan_IPSEnable','PciASPM','L1Support','L1OffSupport','ClkReqSupport') })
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
        @($dnsPath, 'NetFailureCacheTime', [int]0)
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
# ----------------------------------------------------------------------------
# 04-XdpProbe.ps1 - XDP / eBPF applicability probe for THIS hardware + OS SKU.
# Upstream facts (microsoft/xdp-for-windows docs/usage.md, fetched 2026-12-31):
#   * Prerequisites: Windows Server 2022 or 2025, x64. Client SKUs unsupported.
#   * Generic XDP inspects the NBL data path of any NDIS interface.
#   * Native XDP requires an updated NDIS driver (miniport-side support).
#   * Test-signed builds need test-signing ON + Secure Boot OFF.
# RTWlanE is a WDI native-802.11 miniport: frames are decrypted/aggregated by
# firmware+miniport before NDIS indication, so even generic XDP above it cannot
# recover airtime or exceed the negotiated PHY rate. Probe reports, never installs.
# ----------------------------------------------------------------------------

function Test-R13XdpApplicability {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $caption = $(if ($null -ne $os) { [string]$os.Caption } else { 'Unknown' })
    $isServer = ($caption -match 'Server')
    $xdpSvc = Get-Service -Name 'xdp' -ErrorAction SilentlyContinue
    $ebpfSvc = Get-Service -Name 'eBPFSvc' -ErrorAction SilentlyContinue
    $xdpcfg = Get-Command 'xdpcfg.exe' -ErrorAction SilentlyContinue
    $sb = 'Unknown'
    try { $sb = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $sb = 'Unknown (Confirm-SecureBootUEFI unavailable)' }
    $vbs = 'Unknown'
    try {
        $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
        $vbs = [string]$dg.VirtualizationBasedSecurityStatus
    } catch { $vbs = 'Unknown' }
    $verdict = ''
    if (-not $isServer) {
        $verdict = 'DO-NOT-INSTALL-XDP-ON-THIS-CLIENT-OS: upstream supports Server 2022/2025 only; generic XDP would sit ABOVE the RTWlanE WDI miniport (802.11 already aggregated/decrypted) and test builds would force Secure Boot off against running VBS. The achievable fast-path on this machine is BBR2+pacing, QUIC/HTTP3 to YouTube, driver offloads and the anti-stall profile - all applied by ApplyHome.'
    } else {
        $verdict = 'SERVER-OS-DETECTED: generic XDP may bind to NDIS interfaces; native XDP still requires a miniport that implements it (no evidence RTWlanE does). Lab-validate on a spare adapter first; XDP v1.4.0 + eBPF v1.8.0 are the current upstream versions.'
    }
    return [ordered]@{
        OsCaption = $caption
        IsServerOS = [bool]$isServer
        XdpServicePresent = [bool]$xdpSvc
        XdpServiceStatus = $(if ($null -ne $xdpSvc) { [string]$xdpSvc.Status } else { 'absent' })
        EbpfServicePresent = [bool]$ebpfSvc
        XdpcfgPresent = [bool]$xdpcfg
        SecureBoot = $sb
        VbsStatus = $vbs
        AdapterMiniport = 'RTWlanE (Realtek WDI native 802.11)'
        NativeXdpEvidenceForRTWlanE = 'none found in vendor/Microsoft docs as of 2026-12-31'
        UpstreamXdpLatest = 'v1.4.0 (2026-07-29, api.github.com)'
        UpstreamEbpfLatestTag = 'v1.8.0 (api.github.com tags; no GitHub Release object)'
        Verdict = $verdict
    }
}

function Invoke-R13XdpProbe {
    Write-R13Log 'ACT' '=== XDP / eBPF APPLICABILITY PROBE (read-only, installs nothing) ==='
    $r = Test-R13XdpApplicability
    foreach ($k in $r.Keys) { Write-R13Log 'ACT' ("{0}: {1}" -f $k, $r[$k]) }
    Write-R13Log 'ACT' 'Workaround that achieves the XDP *goal* on this client (no kernel driver risk): (1) BBR2 + pacing=always already in TCP profile; (2) QUIC on in Chrome/Edge bypasses TCP head-of-line loss for YouTube; (3) RSS is enabled and driver offloads stay on; (4) anti-stall LPS/ASPM-off removes the tail latency XDP is usually chased for on Wi-Fi clients.'
    return $r
}
# ----------------------------------------------------------------------------
# 05-Main.ps1 - AC/SSID watcher + watcher task (dispatch lives in 07-Dispatch.ps1).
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
# ----------------------------------------------------------------------------
# 09-EbpfXdp.ps1 - custom XDP (Express Data Path) + eBPF install ladder.
# Priority #1 (exhaustive access) extension, built on the researched
# workaround ladder in docs/XDP_EBPF_CUSTOM.md:
#   1. eBPF-for-Windows v1.8.0 MSI (pinned URL + SHA-256, verified pre-install)
#   2. XDP-for-Windows MSI via aka.ms with ADDLOCAL=xdp_ebpf (maintainer states
#      it runs on Win11 client despite the Server-only support matrix;
#      installer captures the real exit code either way)
#   3. xdpbpfexport.exe / xdp-setup.ps1 -Install xdpebpf when present
#   4. Reach13 custom XDP shield program (embedded .o below, source in
#      src/ebpf/r13_xdp_shield.c) verified + loaded via netsh ebpf
#   5. Signing ladder: install as-is first; -AllowTestSigning explicitly
#      enables test-signing (reboot required). Secure Boot is never touched.
# Every rung logs its real result; a failed rung never fakes the next one.
# ----------------------------------------------------------------------------

$script:EbpfMsiUrl = 'https://github.com/microsoft/ebpf-for-windows/releases/download/v1.8.0/ebpf-for-windows.x64.1.8.0.msi'
$script:EbpfMsiSha256 = 'f3e6269dfe8e5b51650cb90a8931f29dc39602408d3813218194291ecd375d54'
$script:XdpMsiUrl = 'https://aka.ms/xdp-v1.msi'
$script:R13XdpShieldOBase64 = @'
f0VMRgIBAQAAAAAAAAAAAAEA9wABAAAAAAAAAAAAAAAAAAAAAAAAAAAGAAAAAAAAAAAAAEAAAAAA
AEAACwABALQGAAABAAAAeRgIAAAAAAB5FwAAAAAAAL95AAAAAAAABwkAAA4AAAAtiXQAAAAAAGlx
DAAAAAAA3AEAABAAAAAWAUEA3YYAAFYBZQAACAAAtAEAAAIAAABjGvz/AAAAAL+iAAAAAAAABwIA
APz///8YAQAAAAAAAAAAAAAAAAAAhQAAAAEAAAAVAAMAAAAAAHkBAAAAAAAABwEAAAEAAAB7EAAA
AAAAAL9xAAAAAAAABwEAACIAAAAtgVcAAAAAAHFxFwAAAAAAVgFVABEAAABxkQAAAAAAAFQBAAAP
AAAApgFSAAUAAABkAQAAAgAAAA8ZAAAAAAAAv5EAAAAAAAAHAQAACAAAAC2BTQAAAAAAcXMeAAAA
AAC8MgAAAAAAAFQCAADwAAAAtAEAAAEAAAAWAgEA4AAAALQBAAAAAAAAaZICAAAAAABWAwcA/wAA
AHFzHwAAAAAAVgMFAP8AAABxcyAAAAAAAFYDAwD/AAAAcXMhAAAAAABWAwEA/wAAALQBAAABAAAA
FgILAACJAAC/IwAAAAAAANwDAAAQAAAAFgMIAIoAAAAWAwcA6xQAALQDAAABAAAAVgIBABTpAAC0
AwAAAAAAAKQBAAD/////TBMAAAAAAABUAwAAAQAAAFYDMgAAAAAAtAEAAAEAAABjGvz/AAAAAL+i
AAAAAAAABwIAAPz///8YAQAAAAAAAAAAAAAAAAAAhQAAAAEAAAAVAAMAAAAAAHkBAAAAAAAABwEA
AAEAAAB7EAAAAAAAALQGAAACAAAABQAwAAAAAAC0AQAAAwAAAGMa/P8AAAAAv6IAAAAAAAAHAgAA
/P///xgBAAAAAAAAAAAAAAAAAACFAAAAAQAAABUAAwAAAAAAeQEAAAAAAAAHAQAAAQAAAHsQAAAA
AAAAv3EAAAAAAAAHAQAANgAAAC2BFwAAAAAAcXEUAAAAAABWARUAEQAAAL9xAAAAAAAABwEAAD4A
AAAtgRIAAAAAAGlxOAAAAAAAFgEHAACJAAC/EgAAAAAAANwCAAAQAAAAFgIEAIoAAAAWAgMA6xQA
AFYBCwAU6QAAcXEmAAAAAABWAQkA/wAAALQBAAABAAAAYxr8/wAAAAC/ogAAAAAAAAcCAAD8////
GAEAAAAAAAAAAAAAAAAAAIUAAAABAAAAFQDa/wAAAAAFANb/AAAAALQBAAAAAAAAYxr8/wAAAAC/
ogAAAAAAAAcCAAD8////GAEAAAAAAAAAAAAAAAAAAIUAAAABAAAAFQADAAAAAAB5AQAAAAAAAAcB
AAABAAAAexAAAAAAAAC8YAAAAAAAAJUAAAAAAAAAAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAAAAAAAAAAAAABAAAAAAAAAAAXpSAAh8CwEMAAAAGAAAABgAAAAAAAAAAAAAAOADAAAAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHYAAAAEAPH/AAAAAAAAAAAAAAAAAAAAAAAAAAAD
AAMAAAAAAAAAAAAAAAAAAAAAAGcAAAASAAMAAAAAAAAAAADgAwAAAAAAABkAAAARAAYAAAAAAAAA
AAAgAAAAAAAAAEIAAAARAAUAAAAAAAAAAAABAAAAAAAAAHAAAAAAAAAAAQAAAAQAAAAIAgAAAAAA
AAEAAAAEAAAAcAIAAAAAAAABAAAABAAAAFADAAAAAAAAAQAAAAQAAACYAwAAAAAAAAEAAAAEAAAA
HAAAAAAAAAACAAAAAgAAAAQALnRleHQALmVicGZfZm9yX3dpbmRvd3MAcjEzX2NvdW50ZXJzAC5t
YXBzAC5yZWx4ZHAALmxsdm1fYWRkcnNpZwBfX2VicGZfZm9yX3dpbmRvd3NfdGFnAC5yZWwuZWhf
ZnJhbWUAcjEzX3hkcF9zaGllbGQAcjEzX3hkcF9zaGllbGQuYwAuc3RydGFiAC5zeW10YWIAAAAA
AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAAAIcAAAADAAAAAAAAAAAAAAAAAAAAAAAAAGkFAAAAAAAAlwAAAAAAAAAAAAAAAAAAAAEAAAAA
AAAAAAAAAAAAAAABAAAAAQAAAAYAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
AAAEAAAAAAAAAAAAAAAAAAAAMAAAAAEAAAAGAAAAAAAAAAAAAAAAAAAAQAAAAAAAAADgAwAAAAAA
AAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAACwAAAAJAAAAQAAAAAAAAAAAAAAAAAAAAAgFAAAAAAAA
UAAAAAAAAAAKAAAAAwAAAAgAAAAAAAAAEAAAAAAAAAAHAAAAAQAAAAIAAAAAAAAAAAAAAAAAAAAg
BAAAAAAAAAEAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAJgAAAAEAAAADAAAAAAAAAAAA
AAAAAAAAKAQAAAAAAAAgAAAAAAAAAAAAAAAAAAAACAAAAAAAAAAAAAAAAAAAAF0AAAABAAAAAgAA
AAAAAAAAAAAAAAAAAEgEAAAAAAAAMAAAAAAAAAAAAAAAAAAAAAgAAAAAAAAAAAAAAAAAAABZAAAA
CQAAAEAAAAAAAAAAAAAAAAAAAABYBQAAAAAAABAAAAAAAAAACgAAAAcAAAAIAAAAAAAAABAAAAAA
AAAANAAAAANM/28AAACAAAAAAAAAAAAAAAAAaAUAAAAAAAABAAAAAAAAAAoAAAAAAAAAAQAAAAAA
AAAAAAAAAAAAAI8AAAACAAAAAAAAAAAAAAAAAAAAAAAAAHgEAAAAAAAAkAAAAAAAAAABAAAAAwAA
AAgAAAAAAAAAGAAAAAAAAAA=
'@

function Get-R13EbpfXdpStatus {
    $ebpfSvc = Get-Service -Name 'eBPFSvc' -ErrorAction SilentlyContinue
    $xdpSvc = Get-Service -Name 'xdp' -ErrorAction SilentlyContinue
    $coreState = ''
    $core = Invoke-R13Native 'sc.exe' 'query ebpfcore'
    $m = [regex]::Match($core.Output, 'STATE\s*:\s*\d+\s+(\w+)')
    if ($m.Success) { $coreState = $m.Groups[1].Value }
    $ts = Invoke-R13Native 'bcdedit.exe' '/enum {current}'
    $testSigning = ($ts.Output -match 'testsigning\s+Yes')
    $sb = 'Unknown'
    try { $sb = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $sb = 'Unknown' }
    $showProg = Invoke-R13Native 'netsh.exe' 'ebpf show programs'
    $progLoaded = ($showProg.Output -match 'r13_xdp_shield')
    return [ordered]@{
        ebpf_svc = $(if ($null -ne $ebpfSvc) { [string]$ebpfSvc.Status } else { 'absent' })
        xdp_svc = $(if ($null -ne $xdpSvc) { [string]$xdpSvc.Status } else { 'absent' })
        ebpfcore_driver = $(if ($coreState) { $coreState } else { 'absent' })
        xdpcfg_present = [bool](Get-Command 'xdpcfg.exe' -ErrorAction SilentlyContinue)
        testsigning_on = [bool]$testSigning
        secure_boot = $sb
        netsh_ebpf_responds = ($showProg.Output -match 'ID|program')
        r13_program_loaded = [bool]$progLoaded
        ebpf_pinned = 'v1.8.0 ebpf-for-windows.x64.1.8.0.msi'
        xdp_channel = 'aka.ms/xdp-v1.msi ADDLOCAL=xdp_ebpf'
    }
}

function Find-R13FileUnder {
    param([string]$Root, [string]$Name)
    if (-not (Test-Path $Root)) { return $null }
    $hit = Get-ChildItem -Path $Root -Recurse -Filter $Name -File -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $hit) { return $hit.FullName }
    return $null
}

function Download-R13VerifiedMsi {
    param([string]$Url, [string]$Dest, [string]$ExpectedSha256, [switch]$RequireMicrosoftSignature)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Write-R13Log 'ACT' ("Downloading {0} -> {1}" -f $Url, $Dest)
    try {
        Invoke-WebRequest -Uri $Url -OutFile $Dest -UseBasicParsing -TimeoutSec 600 -ErrorAction Stop
    } catch {
        Write-R13Log 'ERR' ("Download failed: " + $_.Exception.Message)
        return $false
    }
    $hash = (Get-FileHash -Path $Dest -Algorithm SHA256).Hash.ToLower()
    Write-R13Log 'ACT' ("SHA256 {0} size={1}" -f $hash, (Get-Item $Dest).Length)
    if ($ExpectedSha256 -and $hash -ne $ExpectedSha256.ToLower()) {
        Write-R13Log 'ERR' ("SHA256 MISMATCH vs pin {0} - refusing to install this file." -f $ExpectedSha256)
        return $false
    }
    if ($RequireMicrosoftSignature) {
        $sig = Get-AuthenticodeSignature -FilePath $Dest
        $signer = ''
        if ($null -ne $sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
        Write-R13Log 'ACT' ("Authenticode: Status={0} Signer={1}" -f $sig.Status, $signer)
        if ([string]$sig.Status -ne 'Valid' -or $signer -notmatch 'Microsoft') {
            Write-R13Log 'ERR' 'Signature is not a valid Microsoft signature - refusing to install this file.'
            return $false
        }
    }
    Write-R13Log 'OK' ("Verified download: {0}" -f $_dest)
    return $true
}

function Install-R13MsiQuiet {
    param([string]$MsiPath, [string]$ExtraArgs, [string]$Label)
    $logPath = Join-Path $script:BaseDir ("{0}-install.log" -f $Label)
    $argList = @('/i', ('"{0}"' -f $MsiPath), '/quiet', '/norestart', '/l*v', ('"{0}"' -f $logPath))
    if ($ExtraArgs) { $argList += $ExtraArgs }
    Write-R13Log 'ACT' ("msiexec {0} (log: {1})" -f ($argList -join ' '), $logPath)
    $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $argList -Wait -PassThru -ErrorAction SilentlyContinue
    if ($null -eq $proc) { Write-R13Log 'ERR' ("{0}: msiexec could not be started." -f $Label); return $false }
    Write-R13Log 'ACT' ("{0}: msiexec exit={1} (0=ok, 3010=reboot pending)" -f $Label, $proc.ExitCode)
    return ($proc.ExitCode -eq 0 -or $proc.ExitCode -eq 3010)
}

function Load-R13CustomXdpProgram {
    $setupDir = Join-Path $script:BaseDir 'ebpf-setup'
    New-Item -ItemType Directory -Path $setupDir -Force | Out-Null
    $progPath = Join-Path $setupDir 'r13_xdp_shield.o'
    $bytes = [Convert]::FromBase64String(($script:R13XdpShieldOBase64 -replace '\s', ''))
    [IO.File]::WriteAllBytes($progPath, $bytes)
    Write-R13Log 'OK' ("Custom XDP shield written: {0} ({1} bytes, sha256 {2})" -f $progPath, $bytes.Length, (Get-FileHash $progPath -Algorithm SHA256).Hash.ToLower().Substring(0, 16))
    # Ensure the netsh ebpf helper is registered (ebpfnetsh.dll ships with the MSI).
    $helper = Find-R13FileUnder 'C:\Program Files\ebpf-for-windows' 'ebpfnetsh.dll'
    if ($helper) {
        $add = Invoke-R13Native 'netsh.exe' ("add helper `"{0}`"" -f $helper)
        Write-R13Log 'ACT' ("netsh add helper ebpfnetsh.dll exit={0}" -f $add.ExitCode)
    } else { Write-R13Log 'WARN' 'ebpfnetsh.dll not found under Program Files\ebpf-for-windows (MSI layout differs?); netsh ebpf may already be registered from a previous install.' }
    $ver = Invoke-R13Native 'netsh.exe' ("ebpf show verification `"{0}`"" -f $progPath)
    Write-R13Log 'ACT' ("netsh ebpf show verification exit={0} output: {1}" -f $ver.ExitCode, (($ver.Output -replace "`r|`n", ' ').Trim().Substring(0, [Math]::Min(400, ($ver.Output -replace "`r|`n", ' ').Trim().Length))))
    $loaded = $false
    $try1 = Invoke-R13Native 'netsh.exe' ("ebpf add program filename=`"{0}`" type=xdp/pass interface=`"{1}`" pinned=first" -f $progPath, $script:NicName)
    Write-R13Log 'ACT' ("load attempt1 (param form) exit={0} output: {1}" -f $try1.ExitCode, (($try1.Output -replace "`r|`n", ' ').Trim()))
    $st = Get-R13EbpfXdpStatus
    if ($st.r13_program_loaded) { $loaded = $true }
    if (-not $loaded) {
        $try2 = Invoke-R13Native 'netsh.exe' ("ebpf add program `"{0}`" xdp" -f $progPath)
        Write-R13Log 'ACT' ("load attempt2 (positional form) exit={0} output: {1}" -f $try2.ExitCode, (($try2.Output -replace "`r|`n", ' ').Trim()))
        $st = Get-R13EbpfXdpStatus
        if ($st.r13_program_loaded) { $loaded = $true }
    }
    if ($loaded) { Write-R13Log 'OK' 'Custom XDP shield LOADED (netsh ebpf show programs contains r13_xdp_shield).' }
    else { Write-R13Log 'WARN' 'Custom program did not load yet - see load output above (usual gates: XDP extension missing, or driver signing/testsigning; rerun InstallEbpfXdp after the ladder step it names).' }
    return $loaded
}

function Install-R13EbpfXdp {
    Assert-R13Admin 'InstallEbpfXdp'
    Write-R13Log 'ACT' '=== Reach13 XDP + eBPF INSTALL LADDER (custom packet path for RTL8822CE) ==='
    $pre = Get-R13EbpfXdpStatus
    Write-R13Log 'ACT' ("Pre-state: ebpf_svc={0} xdp_svc={1} driver={2} testsigning={3} secureboot={4} program={5}" -f $pre.ebpf_svc, $pre.xdp_svc, $pre.ebpfcore_driver, $pre.testsigning_on, $pre.secure_boot, $pre.r13_program_loaded)
    $setupDir = Join-Path $script:BaseDir 'ebpf-setup'
    New-Item -ItemType Directory -Path $setupDir -Force | Out-Null

    # Rung 1: eBPF-for-Windows runtime (pinned + hash-verified).
    $ebpfMsi = Join-Path $setupDir 'ebpf-for-windows.x64.1.8.0.msi'
    if (Download-R13VerifiedMsi $script:EbpfMsiUrl $ebpfMsi $script:EbpfMsiSha256) {
        [void](Install-R13MsiQuiet $ebpfMsi '' 'ebpf')
    } else { Write-R13Log 'ERR' 'Rung 1 failed: eBPF MSI download/verification failed; skipping its install.' }

    # Rung 2: XDP-for-Windows extension incl. eBPF component (signature-verified).
    $xdpMsi = Join-Path $setupDir 'xdp-v1.msi'
    if (Download-R13VerifiedMsi $script:XdpMsiUrl $xdpMsi '' -RequireMicrosoftSignature) {
        $okXdp = Install-R13MsiQuiet $xdpMsi 'ADDLOCAL=xdp_ebpf' 'xdp-ebpf'
        if (-not $okXdp) {
            Write-R13Log 'WARN' 'XDP install with ADDLOCAL=xdp_ebpf failed; retrying base XDP component only.'
            [void](Install-R13MsiQuiet $xdpMsi '' 'xdp-base')
        }
    } else { Write-R13Log 'ERR' 'Rung 2 failed: XDP MSI download/signature failed; skipping its install.' }

    # Rung 3: register XDP eBPF program type/helpers if the tools shipped.
    $xdpRoot = 'C:\Program Files\xdp'
    $exporter = Find-R13FileUnder $xdpRoot 'xdpbpfexport.exe'
    if ($exporter) {
        $ex = Invoke-R13Native $exporter ''
        Write-R13Log 'ACT' ("xdpbpfexport exit={0} output: {1}" -f $ex.ExitCode, (($ex.Output -replace "`r|`n", ' ').Trim()))
    } else { Write-R13Log 'SKIP' 'xdpbpfexport.exe not found under Program Files\xdp (not needed for runtime-only installs).' }
    $setupPs1 = Find-R13FileUnder $xdpRoot 'xdp-setup.ps1'
    if ($setupPs1) {
        $su = Invoke-R13Native 'powershell.exe' ("-NoProfile -ExecutionPolicy Bypass -File `"{0}`" -Install xdp_ebpf" -f $setupPs1)
        Write-R13Log 'ACT' ("xdp-setup -Install xdp_ebpf exit={0} output: {1}" -f $su.ExitCode, (($su.Output -replace "`r|`n", ' ').Trim().Substring(0, [Math]::Min(300, ($su.Output -replace "`r|`n", ' ').Trim().Length))))
    } else { Write-R13Log 'SKIP' 'xdp-setup.ps1 not found under Program Files\xdp (MSI path already registers components).' }

    # Rung 5 (signing ladder) is checked before load: drivers must be loadable.
    $mid = Get-R13EbpfXdpStatus
    if ($mid.ebpfcore_driver -ne 'RUNNING' -and -not $mid.testsigning_on) {
        if ($AllowTestSigning) {
            $bc = Invoke-R13Native 'bcdedit.exe' '/set testsigning on'
            Write-R13Log 'WARN' ("Test-signing enabled (exit={0}). REBOOT, then re-run InstallEbpfXdp to finish loading the custom program." -f $bc.ExitCode)
        } else {
            Write-R13Log 'WARN' 'ebpfcore driver is not running and test-signing is off. If the load below fails on signing, reboot is NOT needed to retry with: InstallEbpfXdp -AllowTestSigning (sets testsigning on; one reboot; re-run).'
        }
    }

    # Rung 4: verify + load the custom Reach13 XDP shield.
    [void](Load-R13CustomXdpProgram)

    $post = Get-R13EbpfXdpStatus
    Write-R13Log 'ACT' ("Post-state: ebpf_svc={0} xdp_svc={1} driver={2} program_loaded={3}" -f $post.ebpf_svc, $post.xdp_svc, $post.ebpfcore_driver, $post.r13_program_loaded)
    if ($post.r13_program_loaded) {
        Write-R13Log 'OK' 'XDP+eBPF ladder complete: custom Reach13 XDP shield is loaded on the packet path.'
    } else {
        Write-R13Log 'WARN' 'Ladder finished without a loaded program - the rung logs above name the exact gate (signing, extension, or verification). Stack tuning from ApplyHome/Office is unaffected.'
    }
    return $post
}

function Unload-R13EbpfXdpProgram {
    Assert-R13Admin 'UnloadEbpfProgram'
    $show = Invoke-R13Native 'netsh.exe' 'ebpf show programs'
    $removed = 0
    foreach ($line in ($show.Output -split "`r?`n")) {
        if ($line -match 'r13_xdp_shield') {
            $idTok = ($line.Trim() -split '\s+')[0]
            if ($idTok -match '^\d+$') {
                $del = Invoke-R13Native 'netsh.exe' ("ebpf delete program {0}" -f $idTok)
                Write-R13Log 'OK' ("Deleted program id {0} exit={1}" -f $idTok, $del.ExitCode)
                $removed++
            }
        }
    }
    if ($removed -eq 0) { Write-R13Log 'ACT' 'No loaded r13_xdp_shield program found (already unloaded).' }
    else { Write-R13Log 'OK' ("Unloaded {0} Reach13 XDP program(s). Runtimes (eBPFSvc/xdp) left installed; remove via msiexec /x if unwanted." -f $removed) }
}

function Invoke-R13EbpfStatus {
    $st = Get-R13EbpfXdpStatus
    Write-R13Log 'ACT' ("EBPF-XDP ebpf_svc={0} xdp_svc={1} driver={2} xdpcfg={3} testsigning={4} secureboot={5} netsh={6} program={7}" -f $st.ebpf_svc, $st.xdp_svc, $st.ebpfcore_driver, $st.xdpcfg_present, $st.testsigning_on, $st.secure_boot, $st.netsh_ebpf_responds, $st.r13_program_loaded)
    if ($st.r13_program_loaded) { Write-R13Log 'OK' 'Custom XDP shield loaded and active.' }
    elseif ($st.ebpf_svc -ne 'absent' -or $st.xdp_svc -ne 'absent') { Write-R13Log 'WARN' 'Runtimes present but custom program not loaded. Re-run InstallEbpfXdp (it re-verifies and retries the load without reinstalling drivers).' }
    else { Write-R13Log 'WARN' 'eBPF/XDP runtimes not installed yet. Run: -Mode InstallEbpfXdp (add -AllowTestSigning only if it asks for the signing ladder).' }
    return $st
}
# ----------------------------------------------------------------------------
# 07-Dispatch.ps1 - elevation relaunch + mode dispatch (LAST module by design:
# every function above must be defined before any top-level code runs).
# ----------------------------------------------------------------------------

function Invoke-R13EnsureElevated {
    # Ship-and-forget: mutating modes relaunch once through UAC instead of dying
    # with "run as admin". Read-only modes (Audit/XdpProbe/Benchmark without
    # -Remediate) never elevate. Scheduled tasks already run Highest.
    if ($ElevatedRelaunch) { return }
    $needsAdmin = ($script:MutatingModes -contains $Mode) -or ($Mode -eq 'Benchmark' -and $Remediate)
    if (-not $needsAdmin) { return }
    if (Test-R13Admin) { return }
    if (-not $PSCommandPath) {
        throw 'Not elevated and script path unknown (pasted session?). Save as .ps1 and re-run from a file, or open Terminal (Admin).'
    }
    $parts = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('"{0}"' -f $PSCommandPath),
               '-Mode', $Mode, '-NicName', ('"{0}"' -f $NicName),
               '-WatchIntervalSeconds', [string]$WatchIntervalSeconds, '-ElevatedRelaunch')
    if ($BackupPath) { $parts += @('-BackupPath', ('"{0}"' -f $BackupPath)) }
    if ($RestoreImportedRegistry) { $parts += '-RestoreImportedRegistry' }
    if ($Remediate) { $parts += '-Remediate' }
    if ($AllowTestSigning) { $parts += '-AllowTestSigning' }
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
    'Audit'                  { Invoke-R13Audit | Out-Null }
    'XdpProbe'               { Invoke-R13XdpProbe | Out-Null }
    'ApplyHome'              { Invoke-R13ApplyProfile 'Home' | Out-Null }
    'ApplyOffice'            { Invoke-R13ApplyProfile 'Office' | Out-Null }
    'LectureOn'              { Invoke-R13Lecture -On }
    'LectureOff'             { Invoke-R13Lecture }
    'Restore'                { Invoke-R13Restore }
    'Watch'                  { Invoke-R13Watch }
    'InstallWatcherTask'     { Install-R13WatcherTask }
    'UninstallWatcherTask'   { Uninstall-R13WatcherTask }
    'Uninstall'              { Invoke-R13Uninstall }
    'Benchmark'              { Invoke-R13Benchmark | Out-Null }
    'DaemonStatus'           { Invoke-R13DaemonStatus | Out-Null }
    'InstallDaemonTask'      { Install-R13DaemonTask }
    'EbpfStatus'             { Invoke-R13EbpfStatus | Out-Null }
    'InstallEbpfXdp'         { Install-R13EbpfXdp | Out-Null }
    'UnloadEbpfProgram'      { Unload-R13EbpfXdpProgram }
    'InstallBenchmarkTask'   { Install-R13BenchmarkTask }
    'UninstallBenchmarkTask' { Uninstall-R13BenchmarkTask }
}
Write-R13Log 'ACT' "Done: $Mode"
if ($script:BenchmarkFailed) {
    Write-R13Log 'ERR' 'Benchmark verdict FAIL (see benchmark-*.json). Exit code 1.'
    exit 1
}
exit 0
