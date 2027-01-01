# NetForge-Reach13.ps1 - BUILT FILE, do not edit directly.
# Source modules: src/ps modules + embedded daemon C# (src/daemon/NetForge.cs) via tools/build_ps1.py via tools/build_ps1.py
# 00-Header.ps1 sha256:e4bfd475712e1f7b | 01-Util.ps1 sha256:577676822370e013 | 02-Audit.ps1 sha256:9a26f716f250565f | 03-Profiles.ps1 sha256:bea00bd57b93290d | 04-XdpProbe.ps1 sha256:7fdfa849bb5216db | 05-Main.ps1 sha256:974b514485e6e00e | 06-Benchmark.ps1 sha256:ee8b3bf7dd060fe2 | 08-Daemon.ps1 sha256:1bf145596be09686 | 09-EbpfXdp.ps1 sha256:8f65ca7768f2bf29 | 10-DaemonEmbed.ps1 sha256:25846e05d6352b4d | 11-InstallAll.ps1 sha256:60356f7e4c6e4ecc | 07-Dispatch.ps1 sha256:c3e5157cce798368
# ============================================================================
# NetForge-Reach13 - true-nature upgrade of the 2022 NetForge PS1 installer
# Target : Windows 11 Pro 26H2 (26300.10251) | HP EliteBook 845 G8 (5850U)
#          Realtek RTL8822CE PCI\VEN_10EC&DEV_C822&SUBSYS_85F7103C
# Runtime: Windows PowerShell 5.1 ONLY (no PS7 syntax anywhere in this file)
# Design : Audit (read-only) -> backup bundle -> apply profile -> read-back verify
#          Includes embedded NetForge C# access daemon (10-DaemonEmbed) + custom XDP/eBPF ladder (09).
# ============================================================================
[CmdletBinding()]
param(
    [ValidateSet('Audit','ApplyHome','ApplyOffice','LectureOn','LectureOff','Restore','Watch','XdpProbe','InstallWatcherTask','UninstallWatcherTask','Uninstall','Benchmark','InstallBenchmarkTask','UninstallBenchmarkTask','DaemonStatus','InstallDaemonTask','EbpfStatus','InstallEbpfXdp','UnloadEbpfProgram','InstallAccessDaemon','UninstallAccessDaemon','InstallAll')]
    [string]$Mode = 'Audit',
    [string]$NicName = 'Wi-Fi',
    [string]$BackupPath = '',
    [switch]$RestoreImportedRegistry,
    [int]$WatchIntervalSeconds = 60,
    [string]$HomeSsidHint = '',
    [string]$OfficeSsidHint = '',
    [switch]$ElevatedRelaunch,
    [switch]$Remediate,
    [switch]$AllowTestSigning,
    [switch]$SkipDaemon,
    [switch]$SkipEbpfXdp
)

$script:ReleaseVersion = '1.5.3'
$script:BenchmarkFailed = $false
$script:BaseDir        = 'C:\NetForgeReach13'
$script:BackupRoot     = 'C:\NetForgeReach13\Backup'
$script:LogFile        = 'C:\NetForgeReach13\reach13.log'
$script:BaseFallback   = $false
$script:KnownLatestDriver = '2024.10.231.0'
$script:AltDriverBranch   = '2024.0.8.x'
$script:TaskName       = 'NetForgeReach13Watch'
$script:MutatingModes  = @('ApplyHome','ApplyOffice','LectureOn','LectureOff','Restore','Watch','InstallWatcherTask','UninstallWatcherTask','Uninstall','InstallBenchmarkTask','UninstallBenchmarkTask','InstallDaemonTask','InstallEbpfXdp','UnloadEbpfProgram','InstallAccessDaemon','UninstallAccessDaemon','InstallAll')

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
    'SupportBiosDynamicSAR' = 0
    'LoadWrdsSarTablefromACPI' = 0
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
    try {
        # No -NoNewWindow: it conflicts with redirected handles on some builds;
        # redirection alone already suppresses the console window.
        $proc = Start-Process -FilePath $File -ArgumentList $Arguments -Wait -PassThru `
                  -RedirectStandardOutput $tmpOut -RedirectStandardError $tmpErr -ErrorAction Stop
    } catch {
        return @{ ExitCode = -1; Output = ("LAUNCH-FAILED {0} {1} :: {2}" -f $File, $Arguments, $_.Exception.Message) }
    }
    $out = ''
    $err = ''
    if (Test-Path $tmpOut) { $out = Get-Content $tmpOut -Raw -ErrorAction SilentlyContinue; Remove-Item $tmpOut -Force -ErrorAction SilentlyContinue }
    if (Test-Path $tmpErr) { $err = Get-Content $tmpErr -Raw -ErrorAction SilentlyContinue; Remove-Item $tmpErr -Force -ErrorAction SilentlyContinue }
    if ($null -eq $out) { $out = '' }
    if ($null -eq $err) { $err = '' }
    $code = $proc.ExitCode
    if ($null -eq $code) { $code = -1 }
    return @{ ExitCode = $code; Output = ($out + $err) }
}

function Get-R13Nic {
    $nic = Get-NetAdapter -Name $script:NicName -ErrorAction SilentlyContinue
    if ($null -eq $nic) {
        # Fallback must stay on a wireless adapter: blindly taking the first
        # adapter could select vEthernet/loopback and aim registry writes at
        # the wrong device. Match by description (RTL8822CE / Wireless / Wi-Fi).
        $nic = Get-NetAdapter -ErrorAction SilentlyContinue |
            Where-Object { $_.InterfaceDescription -match 'RTL8822CE|Wireless|Wi-Fi|802\.11' } |
            Select-Object -First 1
    }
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
    $xdpEbpfEnabled = $null
    try { $xdpEbpfEnabled = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\xdp\Parameters' -Name 'XdpEbpfEnabled' -ErrorAction Stop).XdpEbpfEnabled } catch { $xdpEbpfEnabled = $null }
    return [ordered]@{
        ebpf_svc = $(if ($null -ne $ebpfSvc) { [string]$ebpfSvc.Status } else { 'absent' })
        xdp_svc = $(if ($null -ne $xdpSvc) { [string]$xdpSvc.Status } else { 'absent' })
        xdp_ebpf_enabled = $xdpEbpfEnabled
        ebpfcore_driver = $(if ($coreState) { $coreState } else { 'absent' })
        xdpcfg_present = [bool]((Get-Command 'xdpcfg.exe' -ErrorAction SilentlyContinue) -or (Find-R13FileUnder 'C:\Program Files\xdp' 'xdpcfg.exe'))
        testsigning_on = [bool]$testSigning
        secure_boot = $sb
        netsh_ebpf_responds = ($showProg.Output -match 'Pins|Links\s+Mode')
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

function Get-R13WifiIfIndex {
    $byName = @(Get-NetAdapter -Name $script:NicName -ErrorAction SilentlyContinue)
    if ($byName.Count -gt 0 -and $null -ne $byName[0].ifIndex) { return [int]$byName[0].ifIndex }
    $byDesc = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'RTL8822CE|Wireless|Wi-Fi|802\.11' })
    if ($byDesc.Count -gt 0 -and $null -ne $byDesc[0].ifIndex) { return [int]$byDesc[0].ifIndex }
    return 0
}

function Enable-R13XdpEbpfProvider {
    # Invented attach broker (ebpf-for-windows #3748): program loads fail with an
    # all-zero attach GUID when the XDP eBPF provider is not enabled, even with
    # both MSIs installed. Maintainer-prescribed enable sequence, idempotent:
    #   1) trust xdp.cer in Root + TrustedPublisher (certutil -addstore)
    #   2) HKLM\SYSTEM\CurrentControlSet\Services\xdp\Parameters\XdpEbpfEnabled = 1
    #   3) restart the xdp service ONLY if the value changed or it is not running
    $changed = $false
    $cer = Find-R13FileUnder 'C:\Program Files\xdp' 'xdp.cer'
    if ($cer) {
        foreach ($store in @('Root', 'TrustedPublisher')) {
            $ct = Invoke-R13Native 'certutil.exe' ("-addstore {0} `"{1}`"" -f $store, $cer)
            Write-R13Log 'ACT' ("certutil -addstore {0} xdp.cer exit={1}" -f $store, $ct.ExitCode)
        }
    } else {
        Write-R13Log 'SKIP' 'xdp.cer not found under Program Files\xdp; skipping cert-store step (installed layout differs).'
    }
    $paramKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\xdp\Parameters'
    $prior = $null
    try { $prior = (Get-ItemProperty -Path $paramKey -Name 'XdpEbpfEnabled' -ErrorAction Stop).XdpEbpfEnabled } catch { $prior = $null }
    New-Item -Path $paramKey -Force | Out-Null
    Set-ItemProperty -Path $paramKey -Name 'XdpEbpfEnabled' -Value 1 -Type DWord
    $nowVal = (Get-ItemProperty -Path $paramKey -Name 'XdpEbpfEnabled' -ErrorAction Stop).XdpEbpfEnabled
    if ([int]$nowVal -eq 1 -and ([string]$prior) -ne '1') { $changed = $true }
    Write-R13Log 'ACT' ("XdpEbpfEnabled prior={0} now={1} changed={2}" -f $prior, $nowVal, $changed)
    $svc = Get-Service -Name 'xdp' -ErrorAction SilentlyContinue
    if ($null -ne $svc -and ($changed -or $svc.Status -ne 'Running')) {
        $stopR = Invoke-R13Native 'net.exe' 'stop xdp'
        $startR = Invoke-R13Native 'net.exe' 'start xdp'
        Write-R13Log 'ACT' ("xdp service restart for provider enable: stop_exit={0} start_exit={1}" -f $stopR.ExitCode, $startR.ExitCode)
    }
    return $changed
}

function Test-R13AttachFailureSignature {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    return (($Text -match 'error 22\b') -or ($Text -match 'could not load program') -or ($Text -match 'module ID mismatch') -or ($Text -match 'all zeros'))
}

function Invoke-R13ShieldLoadAttempt {
    param([string]$Label, [string]$Arguments)
    $attempt = Invoke-R13Native 'netsh.exe' $Arguments
    $script:R13LastLoadOutput = [string]$attempt.Output
    Write-R13Log 'ACT' ("load attempt {0} exit={1} output: {2}" -f $Label, $attempt.ExitCode, (($attempt.Output -replace "`r|`n", ' ').Trim()))
    $st = Get-R13EbpfXdpStatus
    return [bool]$st.r13_program_loaded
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
    # Attach broker (invented for ebpf-for-windows #3748): enable the XDP eBPF
    # provider BEFORE first load, then load with the maintainer-canonical form
    #   netsh ebpf add program <file> interface=<ifIndex>
    # (program type comes from the SEC("xdp") section; our shield is SEC("xdp")).
    [void](Enable-R13XdpEbpfProvider)
    $script:R13LastLoadOutput = ''
    $loaded = $false
    $ifIndex = Get-R13WifiIfIndex
    if ($ifIndex -gt 0) {
        $loaded = Invoke-R13ShieldLoadAttempt 'canonical-ifindex' ("ebpf add program `"{0}`" interface={1}" -f $progPath, $ifIndex)
    }
    if (-not $loaded) {
        $loaded = Invoke-R13ShieldLoadAttempt 'param-name' ("ebpf add program filename=`"{0}`" type=xdp interface=`"{1}`" pinned=first" -f $progPath, $script:NicName)
    }
    if (-not $loaded) {
        $loaded = Invoke-R13ShieldLoadAttempt 'positional' ("ebpf add program `"{0}`" xdp" -f $progPath)
    }
    if ((-not $loaded) -and (Test-R13AttachFailureSignature $script:R13LastLoadOutput)) {
        Write-R13Log 'WARN' 'Attach failure signature matched (error 22 / module ID mismatch / all-zero GUID): running attach-broker repair cycle, then retrying canonical ifIndex load.'
        [void](Enable-R13XdpEbpfProvider)
        $ifIndexRetry = Get-R13WifiIfIndex
        if ($ifIndexRetry -gt 0) {
            $loaded = Invoke-R13ShieldLoadAttempt 'repair-canonical-ifindex' ("ebpf add program `"{0}`" interface={1}" -f $progPath, $ifIndexRetry)
        }
        if (-not $loaded) {
            $loaded = Invoke-R13ShieldLoadAttempt 'repair-param-name' ("ebpf add program filename=`"{0}`" type=xdp interface=`"{1}`" pinned=first" -f $progPath, $script:NicName)
        }
    }
    if ($loaded) { Write-R13Log 'OK' 'Custom XDP shield LOADED (netsh ebpf show programs contains r13_xdp_shield).' }
    else { Write-R13Log 'WARN' ('Custom program did not load yet - last load output: {0} (usual gates: XDP extension missing, or driver signing/testsigning; rerun InstallEbpfXdp after the ladder step it names).' -f (($script:R13LastLoadOutput -replace "`r|`n", ' ').Trim())) }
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
        Write-R13Log 'ACT' ("xdp-setup -Install xdpebpf exit={0} output: {1}" -f $su.ExitCode, (($su.Output -replace "`r|`n", ' ').Trim().Substring(0, [Math]::Min(300, ($su.Output -replace "`r|`n", ' ').Trim().Length))))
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
# 10-DaemonEmbed.ps1 - self-contained access-daemon build (parity with the
# 2022 installer, which embedded its C# Gold Master source and compiled it
# with the .NET Framework csc.exe). Reach13 embeds the SAME daemon source
# (src/daemon/NetForge.cs, extracted byte-for-byte from the user's 2022
# script; sha256 c125032f406315c05b248fa0bc96a69a28aedcb4b093373d7944210821222d45)
# as base64 injected at build time by tools/build_ps1.py. Nothing external
# is required: if C:\NetForge\NetForge.exe is missing, this module builds it.
# ----------------------------------------------------------------------------

$script:NetForgeCsBase64 = @'
Ly8gPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09
PT09PT09PT09PT09PT09PT09PT09PQovLyBOZXRGb3JnZSBHb2xkIE1hc3RlciB2Mi4wIChCdWls
ZCAyMDI2LTEyLTE5KQovLyBBdXRvbm9tb3VzIFplcm8tVG91Y2ggTmF0aXZlIFdpbmRvd3MgMTEg
UHJvICgxMC4wLjI2MzAwKSBBZGFwdGl2ZSBFbmdpbmUKLy8gUGxhdGZvcm0gOiBIUCBFbGl0ZUJv
b2sgODQ1IEc4IHwgUnl6ZW4gNyBQUk8gNTg1MFUgfCBSVEw4ODIyQ0UgfCBXaW4xMSAyNkgyCi8v
IENvbXBpbGVyIDogQnVpbHQtaW4gV2luZG93cyAuTkVUIDQuOCBjc2MuZXhlIChDIyA1LjAsIC90
YXJnZXQ6d2luZXhlKQovLyBSdW50aW1lICA6IEhlYWRsZXNzIFN5c3RlbS1UcmF5IERhZW1vbiB8
IFplcm8gQ29uc29sZSBXaW5kb3cgfCBaZXJvIEV4dCBEZXBzCi8vID09PT09PT09PT09PT09PT09
PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09
PT0KdXNpbmcgU3lzdGVtOwp1c2luZyBTeXN0ZW0uQ29sbGVjdGlvbnMuQ29uY3VycmVudDsKdXNp
bmcgU3lzdGVtLkNvbGxlY3Rpb25zLkdlbmVyaWM7CnVzaW5nIFN5c3RlbS5EaWFnbm9zdGljczsK
dXNpbmcgU3lzdGVtLkRyYXdpbmc7CnVzaW5nIFN5c3RlbS5JTzsKdXNpbmcgU3lzdGVtLkxpbnE7
CnVzaW5nIFN5c3RlbS5OZXQ7CnVzaW5nIFN5c3RlbS5OZXQuTmV0d29ya0luZm9ybWF0aW9uOwp1
c2luZyBTeXN0ZW0uTmV0LlNlY3VyaXR5Owp1c2luZyBTeXN0ZW0uTmV0LlNvY2tldHM7CnVzaW5n
IFN5c3RlbS5SdW50aW1lLkludGVyb3BTZXJ2aWNlczsKdXNpbmcgU3lzdGVtLlNlY3VyaXR5LkF1
dGhlbnRpY2F0aW9uOwp1c2luZyBTeXN0ZW0uU2VjdXJpdHkuQ3J5cHRvZ3JhcGh5Owp1c2luZyBT
eXN0ZW0uU2VjdXJpdHkuUHJpbmNpcGFsOwp1c2luZyBTeXN0ZW0uVGV4dDsKdXNpbmcgU3lzdGVt
LlRleHQuUmVndWxhckV4cHJlc3Npb25zOwp1c2luZyBTeXN0ZW0uVGhyZWFkaW5nOwp1c2luZyBT
eXN0ZW0uVGhyZWFkaW5nLlRhc2tzOwp1c2luZyBTeXN0ZW0uV2luZG93cy5Gb3JtczsKdXNpbmcg
TWljcm9zb2Z0LldpbjMyOwoKbmFtZXNwYWNlIE5ldEZvcmdlCnsKICAgIGludGVybmFsIGVudW0g
Um91dGVBY3Rpb24geyBEaXJlY3QgPSAwLCBCeXBhc3MgPSAxLCBEcGlTcGxpdCA9IDIgfQogICAg
aW50ZXJuYWwgZW51bSBQcm94eU1vZGUgeyBBZGFwdGl2ZSA9IDAsIFN0cmljdFBhYyA9IDEsIERp
cmVjdE9ubHkgPSAyIH0KICAgIGludGVybmFsIGVudW0gRWdyZXNzVHlwZSB7IEF1dG8gPSAwLCBJ
bnRlcmZhY2VCaW5kID0gMSwgU29ja3M1ID0gMiwgSHR0cENvbm5lY3QgPSAzLCBEaXJlY3RPbmx5
ID0gNCB9CgogICAgaW50ZXJuYWwgc2VhbGVkIGNsYXNzIERvbWFpblJlY29yZAogICAgewogICAg
ICAgIHB1YmxpYyBzdHJpbmcgSG9zdDsKICAgICAgICBwdWJsaWMgUm91dGVBY3Rpb24gQWN0aW9u
OwogICAgICAgIHB1YmxpYyBzdHJpbmcgUmVhc29uOwogICAgICAgIHB1YmxpYyBib29sIE1hbnVh
bExvY2s7CiAgICAgICAgcHVibGljIGxvbmcgVXBkYXRlZFV0YzsKICAgIH0KCiAgICBpbnRlcm5h
bCBzZWFsZWQgY2xhc3MgVHJhZmZpY0V2ZW50CiAgICB7CiAgICAgICAgcHVibGljIHN0cmluZyBU
aW1lOwogICAgICAgIHB1YmxpYyBzdHJpbmcgSG9zdDsKICAgICAgICBwdWJsaWMgaW50IFBvcnQ7
CiAgICAgICAgcHVibGljIHN0cmluZyBQYXRoOwogICAgICAgIHB1YmxpYyBzdHJpbmcgTm90ZTsK
ICAgIH0KCiAgICBpbnRlcm5hbCBzZWFsZWQgY2xhc3MgQXBwQ29uZmlnCiAgICB7CiAgICAgICAg
cHVibGljIGludCBMaXN0ZW5Qb3J0OwogICAgICAgIHB1YmxpYyBQcm94eU1vZGUgTW9kZTsKICAg
ICAgICBwdWJsaWMgRWdyZXNzVHlwZSBFZ3Jlc3M7CiAgICAgICAgcHVibGljIHN0cmluZyBTZWNv
bmRhcnlJZk5hbWU7CiAgICAgICAgcHVibGljIHN0cmluZyBVcHN0cmVhbUhvc3Q7CiAgICAgICAg
cHVibGljIGludCBVcHN0cmVhbVBvcnQ7CiAgICAgICAgcHVibGljIHN0cmluZyBVcHN0cmVhbVVz
ZXI7CiAgICAgICAgcHVibGljIHN0cmluZyBVcHN0cmVhbVBhc3M7CiAgICAgICAgcHVibGljIGJv
b2wgQXV0b1Byb2JlV2FmOwogICAgICAgIHB1YmxpYyBib29sIEF1dG9Tc3RwRmFsbGJhY2s7CiAg
ICAgICAgcHVibGljIGJvb2wgQXV0b0R5bmFtaWNNdHU7CiAgICAgICAgcHVibGljIGJvb2wgRHBp
U3BsaXRPbkRpcmVjdDsKCiAgICAgICAgcHVibGljIEFwcENvbmZpZygpCiAgICAgICAgewogICAg
ICAgICAgICBMaXN0ZW5Qb3J0ID0gMTgwODA7CiAgICAgICAgICAgIE1vZGUgPSBQcm94eU1vZGUu
QWRhcHRpdmU7CiAgICAgICAgICAgIEVncmVzcyA9IEVncmVzc1R5cGUuQXV0bzsKICAgICAgICAg
ICAgU2Vjb25kYXJ5SWZOYW1lID0gIiI7CiAgICAgICAgICAgIFVwc3RyZWFtSG9zdCA9ICIiOwog
ICAgICAgICAgICBVcHN0cmVhbVBvcnQgPSAxMDgwOwogICAgICAgICAgICBVcHN0cmVhbVVzZXIg
PSAiIjsKICAgICAgICAgICAgVXBzdHJlYW1QYXNzID0gIiI7CiAgICAgICAgICAgIEF1dG9Qcm9i
ZVdhZiA9IHRydWU7CiAgICAgICAgICAgIEF1dG9Tc3RwRmFsbGJhY2sgPSB0cnVlOwogICAgICAg
ICAgICBBdXRvRHluYW1pY010dSA9IHRydWU7CiAgICAgICAgICAgIERwaVNwbGl0T25EaXJlY3Qg
PSBmYWxzZTsKICAgICAgICB9CiAgICB9CgogICAgaW50ZXJuYWwgc2VhbGVkIGNsYXNzIFNlY29u
ZGFyeU5pY0luZm8KICAgIHsKICAgICAgICBwdWJsaWMgc3RyaW5nIE5hbWU7CiAgICAgICAgcHVi
bGljIHN0cmluZyBEZXNjcmlwdGlvbjsKICAgICAgICBwdWJsaWMgSVBBZGRyZXNzIElQdjQ7CiAg
ICAgICAgcHVibGljIGludCBJZkluZGV4OwogICAgICAgIHB1YmxpYyBib29sIElzVnBuOwogICAg
ICAgIHB1YmxpYyBib29sIElzUGhvbmVPclVzYjsKICAgICAgICBwdWJsaWMgYm9vbCBJc29sYXRl
ZDsKICAgIH0KCiAgICBpbnRlcm5hbCBzdGF0aWMgY2xhc3MgTmF0aXZlV2luMzIKICAgIHsKICAg
ICAgICBwdWJsaWMgY29uc3QgaW50IElQUFJPVE9fSVAgPSAwOwogICAgICAgIHB1YmxpYyBjb25z
dCBpbnQgSVBfVU5JQ0FTVF9JRiA9IDMxOwogICAgICAgIHB1YmxpYyBjb25zdCBpbnQgSU5URVJO
RVRfT1BUSU9OX1NFVFRJTkdTX0NIQU5HRUQgPSAzOTsKICAgICAgICBwdWJsaWMgY29uc3QgaW50
IElOVEVSTkVUX09QVElPTl9SRUZSRVNIID0gMzc7CgogICAgICAgIFtEbGxJbXBvcnQoIndpbmlu
ZXQuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldCiAgICAgICAgcHVibGljIHN0YXRpYyBleHRl
cm4gYm9vbCBJbnRlcm5ldFNldE9wdGlvbihJbnRQdHIgaEludGVybmV0LCBpbnQgZHdPcHRpb24s
IEludFB0ciBscEJ1ZmZlciwgaW50IGR3QnVmZmVyTGVuZ3RoKTsKCiAgICAgICAgW0RsbEltcG9y
dCgid3MyXzMyLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUpXQogICAgICAgIHB1YmxpYyBzdGF0
aWMgZXh0ZXJuIGludCBzZXRzb2Nrb3B0KEludFB0ciBzLCBpbnQgbGV2ZWwsIGludCBvcHRuYW1l
LCByZWYgaW50IG9wdHZhbCwgaW50IG9wdGxlbik7CgogICAgICAgIHB1YmxpYyBzdGF0aWMgdm9p
ZCBSZWZyZXNoV2luSW5ldCgpCiAgICAgICAgewogICAgICAgICAgICB0cnkKICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgSW50ZXJuZXRTZXRPcHRpb24oSW50UHRyLlplcm8sIElOVEVSTkVU
X09QVElPTl9TRVRUSU5HU19DSEFOR0VELCBJbnRQdHIuWmVybywgMCk7CiAgICAgICAgICAgICAg
ICBJbnRlcm5ldFNldE9wdGlvbihJbnRQdHIuWmVybywgSU5URVJORVRfT1BUSU9OX1JFRlJFU0gs
IEludFB0ci5aZXJvLCAwKTsKICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAg
ICAgICB9CgogICAgICAgIHB1YmxpYyBzdGF0aWMgYm9vbCBCaW5kU29ja2V0VG9JbnRlcmZhY2Uo
U29ja2V0IHNvY2ssIGludCBpZkluZGV4LCBJUEFkZHJlc3MgbG9jYWxJcCkKICAgICAgICB7CiAg
ICAgICAgICAgIHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpbnQgbmV0T3JkZXJJ
ZiA9IElQQWRkcmVzcy5Ib3N0VG9OZXR3b3JrT3JkZXIoaWZJbmRleCk7CiAgICAgICAgICAgICAg
ICBpbnQgcmMgPSBzZXRzb2Nrb3B0KHNvY2suSGFuZGxlLCBJUFBST1RPX0lQLCBJUF9VTklDQVNU
X0lGLCByZWYgbmV0T3JkZXJJZiwgc2l6ZW9mKGludCkpOwogICAgICAgICAgICAgICAgaWYgKHJj
ICE9IDApIHJldHVybiBmYWxzZTsKICAgICAgICAgICAgICAgIGlmIChsb2NhbElwICE9IG51bGwp
CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgc29jay5CaW5kKG5ldyBJUEVu
ZFBvaW50KGxvY2FsSXAsIDApKTsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIHJl
dHVybiB0cnVlOwogICAgICAgICAgICB9CiAgICAgICAgICAgIGNhdGNoCiAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgIHJldHVybiBmYWxzZTsKICAgICAgICAgICAgfQogICAgICAgIH0KICAg
IH0KCiAgICBpbnRlcm5hbCBzdGF0aWMgY2xhc3MgV2luUHJveHlHdWFyZAogICAgewogICAgICAg
IHByaXZhdGUgY29uc3Qgc3RyaW5nIFJlZ0tleVBhdGggPSBAIlNvZnR3YXJlXE1pY3Jvc29mdFxX
aW5kb3dzXEN1cnJlbnRWZXJzaW9uXEludGVybmV0IFNldHRpbmdzIjsKICAgICAgICBwcml2YXRl
IHN0YXRpYyByZWFkb25seSBvYmplY3QgX3N5bmMgPSBuZXcgb2JqZWN0KCk7CiAgICAgICAgcHJp
dmF0ZSBzdGF0aWMgYm9vbCBfY2FwdHVyZWQgPSBmYWxzZTsKICAgICAgICBwcml2YXRlIHN0YXRp
YyBib29sIF9hcHBsaWVkID0gZmFsc2U7CiAgICAgICAgcHJpdmF0ZSBzdGF0aWMgaW50IF9vcmln
RW5hYmxlID0gMDsKICAgICAgICBwcml2YXRlIHN0YXRpYyBzdHJpbmcgX29yaWdTZXJ2ZXIgPSAi
IjsKICAgICAgICBwcml2YXRlIHN0YXRpYyBzdHJpbmcgX29yaWdPdmVycmlkZSA9ICIiOwogICAg
ICAgIHByaXZhdGUgc3RhdGljIHN0cmluZyBfb3JpZ0F1dG9Db25maWcgPSAiIjsKCiAgICAgICAg
cHVibGljIHN0YXRpYyB2b2lkIENhcHR1cmVPcmlnaW5hbCgpCiAgICAgICAgewogICAgICAgICAg
ICBsb2NrIChfc3luYykKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKF9jYXB0dXJl
ZCkgcmV0dXJuOwogICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAg
ICAgICAgICAgICAgdXNpbmcgKFJlZ2lzdHJ5S2V5IHJrID0gUmVnaXN0cnkuQ3VycmVudFVzZXIu
T3BlblN1YktleShSZWdLZXlQYXRoLCBmYWxzZSkpCiAgICAgICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgICAgICBpZiAocmsgIT0gbnVsbCkKICAgICAgICAgICAgICAgICAgICAg
ICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgb2JqZWN0IGVuID0gcmsuR2V0VmFsdWUo
IlByb3h5RW5hYmxlIik7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBfb3JpZ0VuYWJsZSA9
IChlbiBpcyBpbnQpID8gKGludCllbiA6IDA7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBf
b3JpZ1NlcnZlciA9IChyay5HZXRWYWx1ZSgiUHJveHlTZXJ2ZXIiKSBhcyBzdHJpbmcpID8/ICIi
OwogICAgICAgICAgICAgICAgICAgICAgICAgICAgX29yaWdPdmVycmlkZSA9IChyay5HZXRWYWx1
ZSgiUHJveHlPdmVycmlkZSIpIGFzIHN0cmluZykgPz8gIiI7CiAgICAgICAgICAgICAgICAgICAg
ICAgICAgICBfb3JpZ0F1dG9Db25maWcgPSAocmsuR2V0VmFsdWUoIkF1dG9Db25maWdVUkwiKSBh
cyBzdHJpbmcpID8/ICIiOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAg
ICAgICAgfQogICAgICAgICAgICAgICAgICAgIGlmIChfb3JpZ1NlcnZlci5JbmRleE9mKCIxMjcu
MC4wLjE6IiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdub3JlQ2FzZSkgPj0gMCkKICAgICAg
ICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIF9vcmlnRW5hYmxlID0gMDsK
ICAgICAgICAgICAgICAgICAgICAgICAgX29yaWdTZXJ2ZXIgPSAiIjsKICAgICAgICAgICAgICAg
ICAgICB9CiAgICAgICAgICAgICAgICAgICAgaWYgKF9vcmlnQXV0b0NvbmZpZy5JbmRleE9mKCIx
MjcuMC4wLjE6IiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdub3JlQ2FzZSkgPj0gMCkKICAg
ICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIF9vcmlnQXV0b0NvbmZp
ZyA9ICIiOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICBfY2FwdHVy
ZWQgPSB0cnVlOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgY2F0Y2ggeyB9CiAg
ICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHB1YmxpYyBzdGF0aWMgdm9pZCBBcHBseShQ
cm94eU1vZGUgbW9kZSwgaW50IHBvcnQpCiAgICAgICAgewogICAgICAgICAgICBsb2NrIChfc3lu
YykKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgQ2FwdHVyZU9yaWdpbmFsKCk7CiAgICAg
ICAgICAgICAgICB0cnkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICB1c2lu
ZyAoUmVnaXN0cnlLZXkgcmsgPSBSZWdpc3RyeS5DdXJyZW50VXNlci5PcGVuU3ViS2V5KFJlZ0tl
eVBhdGgsIHRydWUpKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAg
ICAgaWYgKHJrID09IG51bGwpIHJldHVybjsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKG1v
ZGUgPT0gUHJveHlNb2RlLkFkYXB0aXZlKQogICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICAgICAgICAgICAgICByay5TZXRWYWx1ZSgiUHJveHlFbmFibGUiLCAxLCBSZWdp
c3RyeVZhbHVlS2luZC5EV29yZCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICByay5TZXRW
YWx1ZSgiUHJveHlTZXJ2ZXIiLCBzdHJpbmcuRm9ybWF0KCIxMjcuMC4wLjE6ezB9IiwgcG9ydCks
IFJlZ2lzdHJ5VmFsdWVLaW5kLlN0cmluZyk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBy
ay5TZXRWYWx1ZSgiUHJveHlPdmVycmlkZSIsICJsb2NhbGhvc3Q7MTI3Lio7MTAuKjsxOTIuMTY4
Lio7MTcyLjE2Lio7Ki5sb2NhbDs8bG9jYWw+IiwgUmVnaXN0cnlWYWx1ZUtpbmQuU3RyaW5nKTsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIHJrLkRlbGV0ZVZhbHVlKCJBdXRvQ29uZmlnVVJM
IiwgZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAg
ICAgIGVsc2UgaWYgKG1vZGUgPT0gUHJveHlNb2RlLlN0cmljdFBhYykKICAgICAgICAgICAgICAg
ICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgcmsuU2V0VmFsdWUoIlByb3h5
RW5hYmxlIiwgMCwgUmVnaXN0cnlWYWx1ZUtpbmQuRFdvcmQpOwogICAgICAgICAgICAgICAgICAg
ICAgICAgICAgcmsuU2V0VmFsdWUoIkF1dG9Db25maWdVUkwiLCBzdHJpbmcuRm9ybWF0KCJodHRw
Oi8vMTI3LjAuMC4xOnswfS9wcm94eS5wYWMiLCBwb3J0KSwgUmVnaXN0cnlWYWx1ZUtpbmQuU3Ry
aW5nKTsKICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgICAgICBl
bHNlCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAg
IHJrLlNldFZhbHVlKCJQcm94eUVuYWJsZSIsIDAsIFJlZ2lzdHJ5VmFsdWVLaW5kLkRXb3JkKTsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIHJrLkRlbGV0ZVZhbHVlKCJBdXRvQ29uZmlnVVJM
IiwgZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAg
fQogICAgICAgICAgICAgICAgICAgIF9hcHBsaWVkID0gdHJ1ZTsKICAgICAgICAgICAgICAgICAg
ICBOYXRpdmVXaW4zMi5SZWZyZXNoV2luSW5ldCgpOwogICAgICAgICAgICAgICAgfQogICAgICAg
ICAgICAgICAgY2F0Y2ggeyB9CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHB1Ymxp
YyBzdGF0aWMgdm9pZCBSZXN0b3JlKCkKICAgICAgICB7CiAgICAgICAgICAgIGxvY2sgKF9zeW5j
KQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpZiAoIV9hcHBsaWVkICYmICFfY2FwdHVy
ZWQpIHJldHVybjsKICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgewogICAgICAg
ICAgICAgICAgICAgIHVzaW5nIChSZWdpc3RyeUtleSByayA9IFJlZ2lzdHJ5LkN1cnJlbnRVc2Vy
Lk9wZW5TdWJLZXkoUmVnS2V5UGF0aCwgdHJ1ZSkpCiAgICAgICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgICAgICBpZiAocmsgIT0gbnVsbCkKICAgICAgICAgICAgICAgICAgICAg
ICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgcmsuU2V0VmFsdWUoIlByb3h5RW5hYmxl
IiwgX29yaWdFbmFibGUsIFJlZ2lzdHJ5VmFsdWVLaW5kLkRXb3JkKTsKICAgICAgICAgICAgICAg
ICAgICAgICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShfb3JpZ1NlcnZlcikpIHJrLkRl
bGV0ZVZhbHVlKCJQcm94eVNlcnZlciIsIGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAg
ICAgIGVsc2UgcmsuU2V0VmFsdWUoIlByb3h5U2VydmVyIiwgX29yaWdTZXJ2ZXIsIFJlZ2lzdHJ5
VmFsdWVLaW5kLlN0cmluZyk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpZiAoc3RyaW5n
LklzTnVsbE9yRW1wdHkoX29yaWdPdmVycmlkZSkpIHJrLkRlbGV0ZVZhbHVlKCJQcm94eU92ZXJy
aWRlIiwgZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgZWxzZSByay5TZXRWYWx1
ZSgiUHJveHlPdmVycmlkZSIsIF9vcmlnT3ZlcnJpZGUsIFJlZ2lzdHJ5VmFsdWVLaW5kLlN0cmlu
Zyk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpZiAoc3RyaW5nLklzTnVsbE9yRW1wdHko
X29yaWdBdXRvQ29uZmlnKSkgcmsuRGVsZXRlVmFsdWUoIkF1dG9Db25maWdVUkwiLCBmYWxzZSk7
CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBlbHNlIHJrLlNldFZhbHVlKCJBdXRvQ29uZmln
VVJMIiwgX29yaWdBdXRvQ29uZmlnLCBSZWdpc3RyeVZhbHVlS2luZC5TdHJpbmcpOwogICAgICAg
ICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAg
ICAgIF9hcHBsaWVkID0gZmFsc2U7CiAgICAgICAgICAgICAgICAgICAgTmF0aXZlV2luMzIuUmVm
cmVzaFdpbkluZXQoKTsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIGNhdGNoIHsg
fQogICAgICAgICAgICB9CiAgICAgICAgfQogICAgfQoKICAgIGludGVybmFsIHN0YXRpYyBjbGFz
cyBTeXN0ZW1Ub29scwogICAgewogICAgICAgIHB1YmxpYyBzdGF0aWMgYm9vbCBJc0FkbWluKCkK
ICAgICAgICB7CiAgICAgICAgICAgIHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB1
c2luZyAoV2luZG93c0lkZW50aXR5IGlkID0gV2luZG93c0lkZW50aXR5LkdldEN1cnJlbnQoKSkK
ICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBXaW5kb3dzUHJpbmNpcGFsIHAg
PSBuZXcgV2luZG93c1ByaW5jaXBhbChpZCk7CiAgICAgICAgICAgICAgICAgICAgcmV0dXJuIHAu
SXNJblJvbGUoV2luZG93c0J1aWx0SW5Sb2xlLkFkbWluaXN0cmF0b3IpOwogICAgICAgICAgICAg
ICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIGNhdGNoIHsgcmV0dXJuIGZhbHNlOyB9CiAg
ICAgICAgfQoKICAgICAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBSdW5Qcm9jZXNzKHN0cmluZyBl
eGUsIHN0cmluZyBhcmdzLCBpbnQgdGltZW91dE1zLCBvdXQgaW50IGV4aXRDb2RlKQogICAgICAg
IHsKICAgICAgICAgICAgZXhpdENvZGUgPSAtMTsKICAgICAgICAgICAgdHJ5CiAgICAgICAgICAg
IHsKICAgICAgICAgICAgICAgIFByb2Nlc3NTdGFydEluZm8gcHNpID0gbmV3IFByb2Nlc3NTdGFy
dEluZm8oKTsKICAgICAgICAgICAgICAgIHBzaS5GaWxlTmFtZSA9IGV4ZTsKICAgICAgICAgICAg
ICAgIHBzaS5Bcmd1bWVudHMgPSBhcmdzOwogICAgICAgICAgICAgICAgcHNpLlVzZVNoZWxsRXhl
Y3V0ZSA9IGZhbHNlOwogICAgICAgICAgICAgICAgcHNpLlJlZGlyZWN0U3RhbmRhcmRPdXRwdXQg
PSB0cnVlOwogICAgICAgICAgICAgICAgcHNpLlJlZGlyZWN0U3RhbmRhcmRFcnJvciA9IHRydWU7
CiAgICAgICAgICAgICAgICBwc2kuQ3JlYXRlTm9XaW5kb3cgPSB0cnVlOwogICAgICAgICAgICAg
ICAgdXNpbmcgKFByb2Nlc3MgcHJvYyA9IFByb2Nlc3MuU3RhcnQocHNpKSkKICAgICAgICAgICAg
ICAgIHsKICAgICAgICAgICAgICAgICAgICBpZiAocHJvYyA9PSBudWxsKSByZXR1cm4gIiI7CiAg
ICAgICAgICAgICAgICAgICAgU3RyaW5nQnVpbGRlciBzYiA9IG5ldyBTdHJpbmdCdWlsZGVyKCk7
CiAgICAgICAgICAgICAgICAgICAgVGFzayB0T3V0ID0gVGFzay5SdW4oZGVsZWdhdGUgeyB0cnkg
eyBzYi5BcHBlbmQocHJvYy5TdGFuZGFyZE91dHB1dC5SZWFkVG9FbmQoKSk7IH0gY2F0Y2ggeyB9
IH0pOwogICAgICAgICAgICAgICAgICAgIFRhc2sgdEVyciA9IFRhc2suUnVuKGRlbGVnYXRlIHsg
dHJ5IHsgc2IuQXBwZW5kKHByb2MuU3RhbmRhcmRFcnJvci5SZWFkVG9FbmQoKSk7IH0gY2F0Y2gg
eyB9IH0pOwogICAgICAgICAgICAgICAgICAgIGlmICghcHJvYy5XYWl0Rm9yRXhpdCh0aW1lb3V0
TXMpKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgdHJ5IHsg
cHJvYy5LaWxsKCk7IH0gY2F0Y2ggeyB9CiAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybiAi
VElNRU9VVCI7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIFRhc2su
V2FpdEFsbChuZXcgVGFza1tdIHsgdE91dCwgdEVyciB9LCAyMDAwKTsKICAgICAgICAgICAgICAg
ICAgICBleGl0Q29kZSA9IHByb2MuRXhpdENvZGU7CiAgICAgICAgICAgICAgICAgICAgcmV0dXJu
IHNiLlRvU3RyaW5nKCk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAgICAg
ICAgY2F0Y2ggKEV4Y2VwdGlvbiBleCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgcmV0
dXJuICJFUlI6ICIgKyBleC5NZXNzYWdlOwogICAgICAgICAgICB9CiAgICAgICAgfQoKICAgICAg
ICBwdWJsaWMgc3RhdGljIHZvaWQgRGlzY29ubmVjdExlZ2FjeUZ1bGxUdW5uZWxzKCkKICAgICAg
ICB7CiAgICAgICAgICAgIGludCBlYzsKICAgICAgICAgICAgUnVuUHJvY2VzcygicmFzZGlhbC5l
eGUiLCAiXCJOZXRGaXhcIiAvZGlzY29ubmVjdCIsIDQwMDAsIG91dCBlYyk7CiAgICAgICAgICAg
IFJ1blByb2Nlc3MoInJhc2RpYWwuZXhlIiwgIlwiQ0YtT25seVwiIC9kaXNjb25uZWN0IiwgNDAw
MCwgb3V0IGVjKTsKICAgICAgICB9CgogICAgICAgIHB1YmxpYyBzdGF0aWMgdm9pZCBEaXNjb25u
ZWN0U3BsaXRTc3RwKCkKICAgICAgICB7CiAgICAgICAgICAgIGludCBlYzsKICAgICAgICAgICAg
UnVuUHJvY2VzcygicmFzZGlhbC5leGUiLCAiXCJOZXRGb3JnZS1TcGxpdFwiIC9kaXNjb25uZWN0
IiwgNDAwMCwgb3V0IGVjKTsKICAgICAgICB9CgogICAgICAgIHB1YmxpYyBzdGF0aWMgc3RyaW5n
IEdldFByaW1hcnlJbnRlcmZhY2VOYW1lKCkKICAgICAgICB7CiAgICAgICAgICAgIHRyeQogICAg
ICAgICAgICB7CiAgICAgICAgICAgICAgICBmb3JlYWNoIChOZXR3b3JrSW50ZXJmYWNlIG5pYyBp
biBOZXR3b3JrSW50ZXJmYWNlLkdldEFsbE5ldHdvcmtJbnRlcmZhY2VzKCkpCiAgICAgICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICAgICAgaWYgKG5pYy5PcGVyYXRpb25hbFN0YXR1cyAhPSBP
cGVyYXRpb25hbFN0YXR1cy5VcCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgc3RyaW5n
IG5hbWUgPSBuaWMuTmFtZSA/PyAiIjsKICAgICAgICAgICAgICAgICAgICBzdHJpbmcgZGVzYyA9
IChuaWMuRGVzY3JpcHRpb24gPz8gIiIpLlRvTG93ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAg
ICAgICAgICBpZiAobmFtZS5FcXVhbHMoIldpLUZpIiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFs
SWdub3JlQ2FzZSkgfHwgZGVzYy5Db250YWlucygicnRsODgyMmNlIikgfHwgZGVzYy5Db250YWlu
cygiODAyLjExIikpCiAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybiBuaWMuTmFtZTsKICAg
ICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAgICAg
ICAgICAgcmV0dXJuICJXaS1GaSI7CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMgc3RhdGljIHN0
cmluZyBHZXRQcmltYXJ5R2F0ZXdheVNpZ25hdHVyZSgpCiAgICAgICAgewogICAgICAgICAgICB0
cnkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgU3RyaW5nQnVpbGRlciBzYiA9IG5ldyBT
dHJpbmdCdWlsZGVyKCk7CiAgICAgICAgICAgICAgICBmb3JlYWNoIChOZXR3b3JrSW50ZXJmYWNl
IG5pYyBpbiBOZXR3b3JrSW50ZXJmYWNlLkdldEFsbE5ldHdvcmtJbnRlcmZhY2VzKCkpCiAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgaWYgKG5pYy5PcGVyYXRpb25hbFN0YXR1
cyAhPSBPcGVyYXRpb25hbFN0YXR1cy5VcCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAg
c3RyaW5nIGRlc2MgPSAobmljLkRlc2NyaXB0aW9uID8/ICIiKS5Ub0xvd2VySW52YXJpYW50KCk7
CiAgICAgICAgICAgICAgICAgICAgc3RyaW5nIG5hbWUgPSAobmljLk5hbWUgPz8gIiIpLlRvTG93
ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAgICAgICAgICBpZiAobmFtZS5Db250YWlucygibmV0
Zm9yZ2UiKSB8fCBkZXNjLkNvbnRhaW5zKCJ3YW4gbWluaXBvcnQiKSB8fCBkZXNjLkNvbnRhaW5z
KCJoeXBlci12IikgfHwgZGVzYy5Db250YWlucygibG9vcGJhY2siKSkKICAgICAgICAgICAgICAg
ICAgICAgICAgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgSVBJbnRlcmZhY2VQcm9wZXJ0
aWVzIHAgPSBuaWMuR2V0SVBQcm9wZXJ0aWVzKCk7CiAgICAgICAgICAgICAgICAgICAgZm9yZWFj
aCAoR2F0ZXdheUlQQWRkcmVzc0luZm9ybWF0aW9uIGcgaW4gcC5HYXRld2F5QWRkcmVzc2VzKQog
ICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGcuQWRkcmVz
cy5BZGRyZXNzRmFtaWx5ID09IEFkZHJlc3NGYW1pbHkuSW50ZXJOZXR3b3JrKQogICAgICAgICAg
ICAgICAgICAgICAgICAgICAgc2IuQXBwZW5kKG5pYy5OYW1lKS5BcHBlbmQoIj0iKS5BcHBlbmQo
Zy5BZGRyZXNzKS5BcHBlbmQoIjsiKTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAg
ICAgICB9CiAgICAgICAgICAgICAgICByZXR1cm4gc2IuVG9TdHJpbmcoKTsKICAgICAgICAgICAg
fQogICAgICAgICAgICBjYXRjaCB7IHJldHVybiAiIjsgfQogICAgICAgIH0KCiAgICAgICAgcHVi
bGljIHN0YXRpYyBMaXN0PFNlY29uZGFyeU5pY0luZm8+IERpc2NvdmVyU2Vjb25kYXJ5SW50ZXJm
YWNlcygpCiAgICAgICAgewogICAgICAgICAgICBMaXN0PFNlY29uZGFyeU5pY0luZm8+IHJlc3Vs
dCA9IG5ldyBMaXN0PFNlY29uZGFyeU5pY0luZm8+KCk7CiAgICAgICAgICAgIHRyeQogICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICBOZXR3b3JrSW50ZXJmYWNlW10gbmljcyA9IE5ldHdvcmtJ
bnRlcmZhY2UuR2V0QWxsTmV0d29ya0ludGVyZmFjZXMoKTsKICAgICAgICAgICAgICAgIGZvcmVh
Y2ggKE5ldHdvcmtJbnRlcmZhY2UgbmljIGluIG5pY3MpCiAgICAgICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICAgICAgaWYgKG5pYy5PcGVyYXRpb25hbFN0YXR1cyAhPSBPcGVyYXRpb25hbFN0
YXR1cy5VcCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgaWYgKG5pYy5OZXR3b3JrSW50
ZXJmYWNlVHlwZSA9PSBOZXR3b3JrSW50ZXJmYWNlVHlwZS5Mb29wYmFjaykgY29udGludWU7CiAg
ICAgICAgICAgICAgICAgICAgc3RyaW5nIGRlc2MgPSAobmljLkRlc2NyaXB0aW9uID8/ICIiKS5U
b0xvd2VySW52YXJpYW50KCk7CiAgICAgICAgICAgICAgICAgICAgc3RyaW5nIG5hbWUgPSAobmlj
Lk5hbWUgPz8gIiIpLlRvTG93ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAgICAgICAgICBpZiAo
ZGVzYy5Db250YWlucygiaHlwZXItdiIpIHx8IGRlc2MuQ29udGFpbnMoInZpcnR1YWwgZXRoZXJu
ZXQiKSB8fCBkZXNjLkNvbnRhaW5zKCJibHVldG9vdGgiKSB8fCBuYW1lLkNvbnRhaW5zKCJ2ZXRo
ZXJuZXQiKSkKICAgICAgICAgICAgICAgICAgICAgICAgY29udGludWU7CiAgICAgICAgICAgICAg
ICAgICAgaWYgKG5hbWUgPT0gIndpLWZpIiB8fCBkZXNjLkNvbnRhaW5zKCJydGw4ODIyY2UiKSB8
fCBkZXNjLkNvbnRhaW5zKCI4MDIuMTEiKSkKICAgICAgICAgICAgICAgICAgICAgICAgY29udGlu
dWU7CgogICAgICAgICAgICAgICAgICAgIElQSW50ZXJmYWNlUHJvcGVydGllcyBpcFByb3BzID0g
bmljLkdldElQUHJvcGVydGllcygpOwogICAgICAgICAgICAgICAgICAgIElQdjRJbnRlcmZhY2VQ
cm9wZXJ0aWVzIHY0UHJvcHMgPSBudWxsOwogICAgICAgICAgICAgICAgICAgIHRyeSB7IHY0UHJv
cHMgPSBpcFByb3BzLkdldElQdjRQcm9wZXJ0aWVzKCk7IH0gY2F0Y2ggeyBjb250aW51ZTsgfQog
ICAgICAgICAgICAgICAgICAgIGlmICh2NFByb3BzID09IG51bGwpIGNvbnRpbnVlOwoKICAgICAg
ICAgICAgICAgICAgICBJUEFkZHJlc3MgdjRBZGRyID0gbnVsbDsKICAgICAgICAgICAgICAgICAg
ICBmb3JlYWNoIChVbmljYXN0SVBBZGRyZXNzSW5mb3JtYXRpb24gdWEgaW4gaXBQcm9wcy5Vbmlj
YXN0QWRkcmVzc2VzKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAg
ICAgaWYgKHVhLkFkZHJlc3MuQWRkcmVzc0ZhbWlseSA9PSBBZGRyZXNzRmFtaWx5LkludGVyTmV0
d29yayAmJiAhSVBBZGRyZXNzLklzTG9vcGJhY2sodWEuQWRkcmVzcykpCiAgICAgICAgICAgICAg
ICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBiID0gdWEuQWRk
cmVzcy5HZXRBZGRyZXNzQnl0ZXMoKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChi
WzBdID09IDE2OSAmJiBiWzFdID09IDI1NCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAg
ICAgICAgICB2NEFkZHIgPSB1YS5BZGRyZXNzOwogICAgICAgICAgICAgICAgICAgICAgICAgICAg
YnJlYWs7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICB9CiAg
ICAgICAgICAgICAgICAgICAgaWYgKHY0QWRkciA9PSBudWxsKSBjb250aW51ZTsKCiAgICAgICAg
ICAgICAgICAgICAgYm9vbCBpc1ZwbiA9IChuaWMuTmV0d29ya0ludGVyZmFjZVR5cGUgPT0gTmV0
d29ya0ludGVyZmFjZVR5cGUuUHBwIHx8CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICBuaWMuTmV0d29ya0ludGVyZmFjZVR5cGUgPT0gTmV0d29ya0ludGVyZmFjZVR5cGUuVHVubmVs
IHx8CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBkZXNjLkNvbnRhaW5zKCJ3YW4g
bWluaXBvcnQiKSB8fCBkZXNjLkNvbnRhaW5zKCJ3aXJlZ3VhcmQiKSB8fAogICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgZGVzYy5Db250YWlucygid2ludHVuIikgfHwgZGVzYy5Db250
YWlucygidGFwLSIpIHx8IG5hbWUuQ29udGFpbnMoIm5ldGZvcmdlIikpOwogICAgICAgICAgICAg
ICAgICAgIGJvb2wgaXNQaG9uZSA9IChkZXNjLkNvbnRhaW5zKCJybmRpcyIpIHx8IGRlc2MuQ29u
dGFpbnMoImFwcGxlIG1vYmlsZSIpIHx8CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgIGRlc2MuQ29udGFpbnMoInJlbW90ZSBuZGlzIikgfHwgZGVzYy5Db250YWlucygiYW5kcm9p
ZCIpIHx8CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGRlc2MuQ29udGFpbnMo
InVzYiBldGhlcm5ldCIpIHx8IGRlc2MuQ29udGFpbnMoImNlbGx1bGFyIikgfHwKICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgKCFpc1ZwbiAmJiBuaWMuTmV0d29ya0ludGVyZmFj
ZVR5cGUgPT0gTmV0d29ya0ludGVyZmFjZVR5cGUuRXRoZXJuZXQpKTsKCiAgICAgICAgICAgICAg
ICAgICAgU2Vjb25kYXJ5TmljSW5mbyBpbmZvID0gbmV3IFNlY29uZGFyeU5pY0luZm8oKTsKICAg
ICAgICAgICAgICAgICAgICBpbmZvLk5hbWUgPSBuaWMuTmFtZTsKICAgICAgICAgICAgICAgICAg
ICBpbmZvLkRlc2NyaXB0aW9uID0gbmljLkRlc2NyaXB0aW9uOwogICAgICAgICAgICAgICAgICAg
IGluZm8uSVB2NCA9IHY0QWRkcjsKICAgICAgICAgICAgICAgICAgICBpbmZvLklmSW5kZXggPSB2
NFByb3BzLkluZGV4OwogICAgICAgICAgICAgICAgICAgIGluZm8uSXNWcG4gPSBpc1ZwbjsKICAg
ICAgICAgICAgICAgICAgICBpbmZvLklzUGhvbmVPclVzYiA9IGlzUGhvbmU7CiAgICAgICAgICAg
ICAgICAgICAgaW5mby5Jc29sYXRlZCA9IGZhbHNlOwogICAgICAgICAgICAgICAgICAgIHJlc3Vs
dC5BZGQoaW5mbyk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAgICAgICAg
Y2F0Y2ggeyB9CiAgICAgICAgICAgIHJldHVybiByZXN1bHQ7CiAgICAgICAgfQoKICAgICAgICBw
dWJsaWMgc3RhdGljIGJvb2wgRW5zdXJlSGlnaE1ldHJpY0lzb2xhdGlvbihTZWNvbmRhcnlOaWNJ
bmZvIG5pYykKICAgICAgICB7CiAgICAgICAgICAgIGlmIChuaWMgPT0gbnVsbCB8fCAhSXNBZG1p
bigpKSByZXR1cm4gZmFsc2U7CiAgICAgICAgICAgIGludCBlYzsKICAgICAgICAgICAgUnVuUHJv
Y2VzcygibmV0c2guZXhlIiwgc3RyaW5nLkZvcm1hdCgiaW50ZXJmYWNlIGlwdjQgc2V0IGludGVy
ZmFjZSB7MH0gbWV0cmljPTkwMDAiLCBuaWMuSWZJbmRleCksIDQwMDAsIG91dCBlYyk7CiAgICAg
ICAgICAgIHN0cmluZyBuZXh0SG9wID0gbmljLklzVnBuID8gIjAuMC4wLjAiIDogRmluZEdhdGV3
YXlGb3JJbnRlcmZhY2UobmljLklmSW5kZXgpOwogICAgICAgICAgICBpZiAoIXN0cmluZy5Jc051
bGxPckVtcHR5KG5leHRIb3ApKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBSdW5Qcm9j
ZXNzKCJuZXRzaC5leGUiLCBzdHJpbmcuRm9ybWF0KCJpbnRlcmZhY2UgaXB2NCBkZWxldGUgcm91
dGUgMC4wLjAuMC8wIGludGVyZmFjZT17MH0gc3RvcmU9YWN0aXZlIiwgbmljLklmSW5kZXgpLCA0
MDAwLCBvdXQgZWMpOwogICAgICAgICAgICAgICAgUnVuUHJvY2VzcygibmV0c2guZXhlIiwgc3Ry
aW5nLkZvcm1hdCgiaW50ZXJmYWNlIGlwdjQgYWRkIHJvdXRlIDAuMC4wLjAvMCBpbnRlcmZhY2U9
ezB9IG5leHRob3A9ezF9IG1ldHJpYz05MDAwIHN0b3JlPWFjdGl2ZSIsIG5pYy5JZkluZGV4LCBu
ZXh0SG9wKSwgNDAwMCwgb3V0IGVjKTsKICAgICAgICAgICAgICAgIGlmIChuaWMuSXNWcG4pCiAg
ICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgUnVuUHJvY2VzcygibmV0c2guZXhl
Iiwgc3RyaW5nLkZvcm1hdCgiaW50ZXJmYWNlIGlwdjQgc2V0IHN1YmludGVyZmFjZSB7MH0gbXR1
PTEzNjAgc3RvcmU9YWN0aXZlIiwgbmljLklmSW5kZXgpLCA0MDAwLCBvdXQgZWMpOwogICAgICAg
ICAgICAgICAgfQogICAgICAgICAgICAgICAgbmljLklzb2xhdGVkID0gdHJ1ZTsKICAgICAgICAg
ICAgICAgIHJldHVybiB0cnVlOwogICAgICAgICAgICB9CiAgICAgICAgICAgIHJldHVybiBmYWxz
ZTsKICAgICAgICB9CgogICAgICAgIHByaXZhdGUgc3RhdGljIHN0cmluZyBGaW5kR2F0ZXdheUZv
ckludGVyZmFjZShpbnQgaWZJbmRleCkKICAgICAgICB7CiAgICAgICAgICAgIHRyeQogICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICBmb3JlYWNoIChOZXR3b3JrSW50ZXJmYWNlIG5pYyBpbiBO
ZXR3b3JrSW50ZXJmYWNlLkdldEFsbE5ldHdvcmtJbnRlcmZhY2VzKCkpCiAgICAgICAgICAgICAg
ICB7CiAgICAgICAgICAgICAgICAgICAgaWYgKG5pYy5PcGVyYXRpb25hbFN0YXR1cyAhPSBPcGVy
YXRpb25hbFN0YXR1cy5VcCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgSVBJbnRlcmZh
Y2VQcm9wZXJ0aWVzIHByb3BzID0gbmljLkdldElQUHJvcGVydGllcygpOwogICAgICAgICAgICAg
ICAgICAgIElQdjRJbnRlcmZhY2VQcm9wZXJ0aWVzIHY0ID0gbnVsbDsKICAgICAgICAgICAgICAg
ICAgICB0cnkgeyB2NCA9IHByb3BzLkdldElQdjRQcm9wZXJ0aWVzKCk7IH0gY2F0Y2ggeyBjb250
aW51ZTsgfQogICAgICAgICAgICAgICAgICAgIGlmICh2NCAhPSBudWxsICYmIHY0LkluZGV4ID09
IGlmSW5kZXgpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBm
b3JlYWNoIChHYXRld2F5SVBBZGRyZXNzSW5mb3JtYXRpb24gZ3cgaW4gcHJvcHMuR2F0ZXdheUFk
ZHJlc3NlcykKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAg
ICAgICAgaWYgKGd3LkFkZHJlc3MuQWRkcmVzc0ZhbWlseSA9PSBBZGRyZXNzRmFtaWx5LkludGVy
TmV0d29yaykKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICByZXR1cm4gZ3cuQWRkcmVz
cy5Ub1N0cmluZygpOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAg
ICAgfQogICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIGNhdGNoIHsg
fQogICAgICAgICAgICByZXR1cm4gIiI7CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMgc3RhdGlj
IGludCBQcm9iZUV4YWN0UGF0aE10dShzdHJpbmcgaG9zdCkKICAgICAgICB7CiAgICAgICAgICAg
IGludCBsb3cgPSAxMjgwOwogICAgICAgICAgICBpbnQgaGlnaCA9IDE0NzI7CiAgICAgICAgICAg
IGludCBlYzsKICAgICAgICAgICAgUnVuUHJvY2VzcygicGluZy5leGUiLCBzdHJpbmcuRm9ybWF0
KCItNCAtbiAxIC13IDEwMDAgLWYgLWwgezB9IHsxfSIsIGxvdywgaG9zdCksIDIwMDAsIG91dCBl
Yyk7CiAgICAgICAgICAgIGlmIChlYyAhPSAwKSByZXR1cm4gLTE7CiAgICAgICAgICAgIHdoaWxl
IChsb3cgPCBoaWdoKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpbnQgbWlkID0gKGxv
dyArIGhpZ2ggKyAxKSAvIDI7CiAgICAgICAgICAgICAgICBSdW5Qcm9jZXNzKCJwaW5nLmV4ZSIs
IHN0cmluZy5Gb3JtYXQoIi00IC1uIDEgLXcgMTAwMCAtZiAtbCB7MH0gezF9IiwgbWlkLCBob3N0
KSwgMjAwMCwgb3V0IGVjKTsKICAgICAgICAgICAgICAgIGlmIChlYyA9PSAwKSBsb3cgPSBtaWQ7
CiAgICAgICAgICAgICAgICBlbHNlIGhpZ2ggPSBtaWQgLSAxOwogICAgICAgICAgICB9CiAgICAg
ICAgICAgIHJldHVybiBsb3cgKyAyODsKICAgICAgICB9CgogICAgICAgIHB1YmxpYyBzdGF0aWMg
aW50IEFwcGx5RHluYW1pY1BhdGhNdHUoKQogICAgICAgIHsKICAgICAgICAgICAgaWYgKCFJc0Fk
bWluKCkpIHJldHVybiAtMTsKICAgICAgICAgICAgaW50IG10dSA9IFByb2JlRXhhY3RQYXRoTXR1
KCI4LjguOC44Iik7CiAgICAgICAgICAgIGlmIChtdHUgPCAxMzYwIHx8IG10dSA+IDE1MDApIG10
dSA9IFByb2JlRXhhY3RQYXRoTXR1KCIxLjEuMS4xIik7CiAgICAgICAgICAgIGlmIChtdHUgPj0g
MTM2MCAmJiBtdHUgPD0gMTUwMCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgc3RyaW5n
IGlmTmFtZSA9IEdldFByaW1hcnlJbnRlcmZhY2VOYW1lKCk7CiAgICAgICAgICAgICAgICBpbnQg
ZWM7CiAgICAgICAgICAgICAgICBSdW5Qcm9jZXNzKCJuZXRzaC5leGUiLCBzdHJpbmcuRm9ybWF0
KCJpbnQgaXB2NCBzZXQgc3ViaW50ZXJmYWNlIFwiezB9XCIgbXR1PXsxfSBzdG9yZT1hY3RpdmUi
LCBpZk5hbWUsIG10dSksIDQwMDAsIG91dCBlYyk7CiAgICAgICAgICAgICAgICBSdW5Qcm9jZXNz
KCJuZXRzaC5leGUiLCBzdHJpbmcuRm9ybWF0KCJpbnQgaXB2NCBzZXQgc3ViaW50ZXJmYWNlIFwi
ezB9XCIgbXR1PXsxfSBzdG9yZT1wZXJzaXN0ZW50IiwgaWZOYW1lLCBtdHUpLCA0MDAwLCBvdXQg
ZWMpOwogICAgICAgICAgICAgICAgcmV0dXJuIG10dTsKICAgICAgICAgICAgfQogICAgICAgICAg
ICByZXR1cm4gLTE7CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMgc3RhdGljIHN0cmluZyBBcHBs
eVBlYWtQbGF0Zm9ybVR1bmluZygpCiAgICAgICAgewogICAgICAgICAgICBpZiAoIUlzQWRtaW4o
KSkgcmV0dXJuICJBZG1pbiByZXF1aXJlZCBmb3IgcGxhdGZvcm0gdHVuaW5nLiI7CiAgICAgICAg
ICAgIFN0cmluZ0J1aWxkZXIgbG9nID0gbmV3IFN0cmluZ0J1aWxkZXIoKTsKICAgICAgICAgICAg
aW50IGVjOwoKICAgICAgICAgICAgaW50IG10dSA9IEFwcGx5RHluYW1pY1BhdGhNdHUoKTsKICAg
ICAgICAgICAgaWYgKG10dSA+IDApIGxvZy5BcHBlbmRMaW5lKHN0cmluZy5Gb3JtYXQoIltPS10g
RHluYW1pYyBQYXRoIE1UVSBsb2NrZWQgdG8gezB9IiwgbXR1KSk7CiAgICAgICAgICAgIGVsc2Ug
bG9nLkFwcGVuZExpbmUoIltTS0lQXSBJQ01QIERGIHByb2JlIHVuYXZhaWxhYmxlOyBNVFUga2Vw
dC4iKTsKCiAgICAgICAgICAgIFJ1blByb2Nlc3MoIm5ldHNoLmV4ZSIsICJpbnQgdGNwIHNldCBn
bG9iYWwgYXV0b3R1bmluZ2xldmVsPW5vcm1hbCBlY25jYXBhYmlsaXR5PWRpc2FibGVkIHRpbWVz
dGFtcHM9ZW5hYmxlZCBpbml0aWFscnRvPTEwMDAgaHlzdGFydD1kaXNhYmxlZCBwcnI9ZW5hYmxl
ZCBwYWNpbmdwcm9maWxlPWFsd2F5cyByc2M9ZGlzYWJsZWQiLCA1MDAwLCBvdXQgZWMpOwogICAg
ICAgICAgICBsb2cuQXBwZW5kTGluZSgiW09LXSBUQ1AvQkJSMiBzdGFjayB0dW5lZCAocGFjaW5n
PWFsd2F5cywgdGltZXN0YW1wcz1vbiwgaHlzdGFydD1vZmYsIGVjbj1vZmYsIHJ0bz0xMDAwLCBy
c2M9b2ZmKSIpOwoKICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAg
IHVzaW5nIChSZWdpc3RyeUtleSBhZmQgPSBSZWdpc3RyeS5Mb2NhbE1hY2hpbmUuT3BlblN1Yktl
eShAIlNZU1RFTVxDdXJyZW50Q29udHJvbFNldFxTZXJ2aWNlc1xBRkRcUGFyYW1ldGVycyIsIHRy
dWUpKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIGlmIChhZmQgIT0gbnVs
bCkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGFmZC5EZWxl
dGVWYWx1ZSgiRGVmYXVsdFJlY2VpdmVXaW5kb3ciLCBmYWxzZSk7CiAgICAgICAgICAgICAgICAg
ICAgICAgIGFmZC5EZWxldGVWYWx1ZSgiRGVmYXVsdFNlbmRXaW5kb3ciLCBmYWxzZSk7CiAgICAg
ICAgICAgICAgICAgICAgICAgIGFmZC5TZXRWYWx1ZSgiRHluYW1pY1NlbmRCdWZmZXJEaXNhYmxl
IiwgMCwgUmVnaXN0cnlWYWx1ZUtpbmQuRFdvcmQpOwogICAgICAgICAgICAgICAgICAgICAgICBh
ZmQuU2V0VmFsdWUoIkZhc3RTZW5kRGF0YWdyYW1UaHJlc2hvbGQiLCAxNTAwLCBSZWdpc3RyeVZh
bHVlS2luZC5EV29yZCk7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgfQog
ICAgICAgICAgICAgICAgdXNpbmcgKFJlZ2lzdHJ5S2V5IHRjcCA9IFJlZ2lzdHJ5LkxvY2FsTWFj
aGluZS5PcGVuU3ViS2V5KEAiU1lTVEVNXEN1cnJlbnRDb250cm9sU2V0XFNlcnZpY2VzXFRjcGlw
XFBhcmFtZXRlcnMiLCB0cnVlKSkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAg
ICBpZiAodGNwICE9IG51bGwpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgICAgICB0Y3AuRGVsZXRlVmFsdWUoIkdsb2JhbE1heFRjcFdpbmRvd1NpemUiLCBmYWxzZSk7
CiAgICAgICAgICAgICAgICAgICAgICAgIHRjcC5EZWxldGVWYWx1ZSgiVGNwV2luZG93U2l6ZSIs
IGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgdGNwLkRlbGV0ZVZhbHVlKCJUY3AxMzIz
T3B0cyIsIGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICB9CiAg
ICAgICAgICAgICAgICB1c2luZyAoUmVnaXN0cnlLZXkgbW0gPSBSZWdpc3RyeS5Mb2NhbE1hY2hp
bmUuT3BlblN1YktleShAIlNPRlRXQVJFXE1pY3Jvc29mdFxXaW5kb3dzIE5UXEN1cnJlbnRWZXJz
aW9uXE11bHRpbWVkaWFcU3lzdGVtUHJvZmlsZSIsIHRydWUpKQogICAgICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgICAgIGlmIChtbSAhPSBudWxsKSBtbS5TZXRWYWx1ZSgiTmV0d29ya1Ro
cm90dGxpbmdJbmRleCIsIHVuY2hlY2tlZCgoaW50KTB4RkZGRkZGRkYpLCBSZWdpc3RyeVZhbHVl
S2luZC5EV29yZCk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICB1c2luZyAoUmVn
aXN0cnlLZXkgZG5zID0gUmVnaXN0cnkuTG9jYWxNYWNoaW5lLk9wZW5TdWJLZXkoQCJTWVNURU1c
Q3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcRG5zY2FjaGVcUGFyYW1ldGVycyIsIHRydWUpKQog
ICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIGlmIChkbnMgIT0gbnVsbCkKICAg
ICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGRucy5TZXRWYWx1ZSgi
TWF4TmVnYXRpdmVDYWNoZVR0bCIsIDAsIFJlZ2lzdHJ5VmFsdWVLaW5kLkRXb3JkKTsKICAgICAg
ICAgICAgICAgICAgICAgICAgZG5zLlNldFZhbHVlKCJOZXRGYWlsdXJlQ2FjaGVUaW1lIiwgMCwg
UmVnaXN0cnlWYWx1ZUtpbmQuRFdvcmQpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAg
ICAgICAgIH0KICAgICAgICAgICAgICAgIGxvZy5BcHBlbmRMaW5lKCJbT0tdIENsZWFyZWQgMTZN
QiBBRkQgYnVmZmVyYmxvYXQsIHNldCBVRFAgRmFzdFNlbmQ9MTUwMCwgTkRJUyB1bnRocm90dGxl
LCAwcyBuZWdhdGl2ZSBETlMuIik7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgY2F0Y2ggKEV4
Y2VwdGlvbiBleCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgbG9nLkFwcGVuZExpbmUo
IltXQVJOXSBSZWdpc3RyeSB0dW5pbmcgcGFydGlhbDogIiArIGV4Lk1lc3NhZ2UpOwogICAgICAg
ICAgICB9CgogICAgICAgICAgICBSdW5Qcm9jZXNzKCJwb3dlcmNmZy5leGUiLCAiL3NldGFjdmFs
dWVpbmRleCBTQ0hFTUVfQ1VSUkVOVCBTVUJfUENJRVhQUkVTUyBBU1BNIDAiLCA0MDAwLCBvdXQg
ZWMpOwogICAgICAgICAgICBSdW5Qcm9jZXNzKCJwb3dlcmNmZy5leGUiLCAiL3NldGFjdmFsdWVp
bmRleCBTQ0hFTUVfQ1VSUkVOVCAxOWNiYjhmYS01Mjc5LTQ1MGUtOWZhYy04YTNkNWZlZGQwYzEg
MTJiYmViZTYtNThkNi00NjM2LTk1YmItMzIxN2VmODY3YzFhIDAiLCA0MDAwLCBvdXQgZWMpOwog
ICAgICAgICAgICBSdW5Qcm9jZXNzKCJwb3dlcmNmZy5leGUiLCAiL3NldGFjdGl2ZSBTQ0hFTUVf
Q1VSUkVOVCIsIDQwMDAsIG91dCBlYyk7CgogICAgICAgICAgICBSdW5Qcm9jZXNzKCJwb3dlcnNo
ZWxsLmV4ZSIsICItTm9Qcm9maWxlIC1Db21tYW5kIFwiRGlzYWJsZS1OZXRBZGFwdGVyUnNjIC1O
YW1lICdXaS1GaScgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IERpc2FibGUtTmV0QWRh
cHRlckJpbmRpbmcgLU5hbWUgJ1dpLUZpJyAtQ29tcG9uZW50SUQgbXNfbGx0ZGlvLG1zX3JzcG5k
cixtc19sbGRwIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlXCIiLCA5MDAwLCBvdXQgZWMp
OwogICAgICAgICAgICBSdW5Qcm9jZXNzKCJpcGNvbmZpZy5leGUiLCAiL2ZsdXNoZG5zIiwgNDAw
MCwgb3V0IGVjKTsKICAgICAgICAgICAgbG9nLkFwcGVuZExpbmUoIltPS10gV2ktRmkgUlNDIGRp
c2FibGVkLCBkZWFkIE5ESVMgYmluZGluZ3Mgc3RyaXBwZWQsIEFDIHBvd2VyIHNhdmluZyBkaXNh
YmxlZC4iKTsKICAgICAgICAgICAgcmV0dXJuIGxvZy5Ub1N0cmluZygpOwogICAgICAgIH0KCiAg
ICAgICAgcHVibGljIHN0YXRpYyBzdHJpbmcgUmVzdG9yZVBsYXRmb3JtRGVmYXVsdHMoKQogICAg
ICAgIHsKICAgICAgICAgICAgaWYgKCFJc0FkbWluKCkpIHJldHVybiAiQWRtaW4gcmVxdWlyZWQu
IjsKICAgICAgICAgICAgaW50IGVjOwogICAgICAgICAgICBSdW5Qcm9jZXNzKCJuZXRzaC5leGUi
LCAiaW50IGlwdjQgc2V0IHN1YmludGVyZmFjZSBcIldpLUZpXCIgbXR1PTE1MDAgc3RvcmU9cGVy
c2lzdGVudCIsIDUwMDAsIG91dCBlYyk7CiAgICAgICAgICAgIFJ1blByb2Nlc3MoIm5ldHNoLmV4
ZSIsICJpbnQgdGNwIHJlc2V0IiwgNTAwMCwgb3V0IGVjKTsKICAgICAgICAgICAgUnVuUHJvY2Vz
cygicG93ZXJzaGVsbC5leGUiLCAiLU5vUHJvZmlsZSAtQ29tbWFuZCBcIkVuYWJsZS1OZXRBZGFw
dGVyUnNjIC1OYW1lICdXaS1GaScgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IEVuYWJs
ZS1OZXRBZGFwdGVyQmluZGluZyAtTmFtZSAnV2ktRmknIC1Db21wb25lbnRJRCBtc19sbHRkaW8s
bXNfcnNwbmRyLG1zX2xsZHAgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWVcIiIsIDkwMDAs
IG91dCBlYyk7CiAgICAgICAgICAgIHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICB1
c2luZyAoUmVnaXN0cnlLZXkgYWZkID0gUmVnaXN0cnkuTG9jYWxNYWNoaW5lLk9wZW5TdWJLZXko
QCJTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcQUZEXFBhcmFtZXRlcnMiLCB0cnVl
KSkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBpZiAoYWZkICE9IG51bGwp
CiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBhZmQuRGVsZXRl
VmFsdWUoIkZhc3RTZW5kRGF0YWdyYW1UaHJlc2hvbGQiLCBmYWxzZSk7CiAgICAgICAgICAgICAg
ICAgICAgICAgIGFmZC5EZWxldGVWYWx1ZSgiRHluYW1pY1NlbmRCdWZmZXJEaXNhYmxlIiwgZmFs
c2UpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAg
ICAgIHVzaW5nIChSZWdpc3RyeUtleSBtbSA9IFJlZ2lzdHJ5LkxvY2FsTWFjaGluZS5PcGVuU3Vi
S2V5KEAiU09GVFdBUkVcTWljcm9zb2Z0XFdpbmRvd3MgTlRcQ3VycmVudFZlcnNpb25cTXVsdGlt
ZWRpYVxTeXN0ZW1Qcm9maWxlIiwgdHJ1ZSkpCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAg
ICAgICAgICAgaWYgKG1tICE9IG51bGwpIG1tLlNldFZhbHVlKCJOZXR3b3JrVGhyb3R0bGluZ0lu
ZGV4IiwgMTAsIFJlZ2lzdHJ5VmFsdWVLaW5kLkRXb3JkKTsKICAgICAgICAgICAgICAgIH0KICAg
ICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KICAgICAgICAgICAgcmV0dXJuICJbT0td
IFJlc3RvcmVkIHN0b2NrIFdpbmRvd3MgZGVmYXVsdHMuIjsKICAgICAgICB9CgogICAgICAgIHB1
YmxpYyBzdGF0aWMgYm9vbCBWZXJpZnlOaWNDb25uZWN0aXZpdHlBbmRTcGVlZChTZWNvbmRhcnlO
aWNJbmZvIG5pYywgb3V0IGRvdWJsZSBtYnBzLCBvdXQgaW50IHR0ZmJNcykKICAgICAgICB7CiAg
ICAgICAgICAgIG1icHMgPSAwOwogICAgICAgICAgICB0dGZiTXMgPSA5OTk5OwogICAgICAgICAg
ICBpZiAobmljID09IG51bGwpIHJldHVybiBmYWxzZTsKICAgICAgICAgICAgdHJ5CiAgICAgICAg
ICAgIHsKICAgICAgICAgICAgICAgIElQQWRkcmVzc1tdIGlwcyA9IERucy5HZXRIb3N0QWRkcmVz
c2VzKCJzcGVlZC5jbG91ZGZsYXJlLmNvbSIpOwogICAgICAgICAgICAgICAgSVBBZGRyZXNzIGlw
ID0gaXBzLkZpcnN0T3JEZWZhdWx0KGRlbGVnYXRlIChJUEFkZHJlc3MgYSkgeyByZXR1cm4gYS5B
ZGRyZXNzRmFtaWx5ID09IEFkZHJlc3NGYW1pbHkuSW50ZXJOZXR3b3JrOyB9KTsKICAgICAgICAg
ICAgICAgIGlmIChpcCA9PSBudWxsKSByZXR1cm4gZmFsc2U7CgogICAgICAgICAgICAgICAgdXNp
bmcgKFRjcENsaWVudCB0Y3AgPSBuZXcgVGNwQ2xpZW50KEFkZHJlc3NGYW1pbHkuSW50ZXJOZXR3
b3JrKSkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICB0Y3AuTm9EZWxheSA9
IHRydWU7CiAgICAgICAgICAgICAgICAgICAgaWYgKCFOYXRpdmVXaW4zMi5CaW5kU29ja2V0VG9J
bnRlcmZhY2UodGNwLkNsaWVudCwgbmljLklmSW5kZXgsIG5pYy5JUHY0KSkgcmV0dXJuIGZhbHNl
OwogICAgICAgICAgICAgICAgICAgIFN0b3B3YXRjaCBzdyA9IFN0b3B3YXRjaC5TdGFydE5ldygp
OwogICAgICAgICAgICAgICAgICAgIElBc3luY1Jlc3VsdCBhciA9IHRjcC5CZWdpbkNvbm5lY3Qo
aXAsIDQ0MywgbnVsbCwgbnVsbCk7CiAgICAgICAgICAgICAgICAgICAgaWYgKCFhci5Bc3luY1dh
aXRIYW5kbGUuV2FpdE9uZSg0MDAwLCBmYWxzZSkgfHwgIXRjcC5Db25uZWN0ZWQpIHJldHVybiBm
YWxzZTsKICAgICAgICAgICAgICAgICAgICB0Y3AuRW5kQ29ubmVjdChhcik7CiAgICAgICAgICAg
ICAgICAgICAgdGNwLlJlY2VpdmVUaW1lb3V0ID0gNTAwMDsKICAgICAgICAgICAgICAgICAgICB0
Y3AuU2VuZFRpbWVvdXQgPSA1MDAwOwogICAgICAgICAgICAgICAgICAgIHVzaW5nIChTc2xTdHJl
YW0gc3NsID0gbmV3IFNzbFN0cmVhbSh0Y3AuR2V0U3RyZWFtKCksIGZhbHNlKSkKICAgICAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIHNzbC5BdXRoZW50aWNhdGVBc0Ns
aWVudCgic3BlZWQuY2xvdWRmbGFyZS5jb20iLCBudWxsLCBTc2xQcm90b2NvbHMuVGxzMTIsIGZh
bHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgYnl0ZVtdIHJlcSA9IEVuY29kaW5nLkFTQ0lJ
LkdldEJ5dGVzKCJHRVQgL19fZG93bj9ieXRlcz0yNjIxNDQgSFRUUC8xLjFcclxuSG9zdDogc3Bl
ZWQuY2xvdWRmbGFyZS5jb21cclxuQ29ubmVjdGlvbjogY2xvc2VcclxuXHJcbiIpOwogICAgICAg
ICAgICAgICAgICAgICAgICBzc2wuV3JpdGUocmVxLCAwLCByZXEuTGVuZ3RoKTsKICAgICAgICAg
ICAgICAgICAgICAgICAgc3NsLkZsdXNoKCk7CgogICAgICAgICAgICAgICAgICAgICAgICBieXRl
W10gYnVmID0gbmV3IGJ5dGVbMTYzODRdOwogICAgICAgICAgICAgICAgICAgICAgICBpbnQgZmly
c3QgPSBzc2wuUmVhZChidWYsIDAsIGJ1Zi5MZW5ndGgpOwogICAgICAgICAgICAgICAgICAgICAg
ICBpZiAoZmlyc3QgPD0gMCkgcmV0dXJuIGZhbHNlOwogICAgICAgICAgICAgICAgICAgICAgICB0
dGZiTXMgPSAoaW50KXN3LkVsYXBzZWRNaWxsaXNlY29uZHM7CiAgICAgICAgICAgICAgICAgICAg
ICAgIGxvbmcgdG90YWwgPSBmaXJzdDsKICAgICAgICAgICAgICAgICAgICAgICAgaW50IG47CiAg
ICAgICAgICAgICAgICAgICAgICAgIHdoaWxlICgobiA9IHNzbC5SZWFkKGJ1ZiwgMCwgYnVmLkxl
bmd0aCkpID4gMCkKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAg
ICAgICAgICAgdG90YWwgKz0gbjsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChzdy5F
bGFwc2VkTWlsbGlzZWNvbmRzID4gNjAwMCkgYnJlYWs7CiAgICAgICAgICAgICAgICAgICAgICAg
IH0KICAgICAgICAgICAgICAgICAgICAgICAgc3cuU3RvcCgpOwogICAgICAgICAgICAgICAgICAg
ICAgICBkb3VibGUgc2VjcyA9IE1hdGguTWF4KDAuMDUsIHN3LkVsYXBzZWQuVG90YWxTZWNvbmRz
KTsKICAgICAgICAgICAgICAgICAgICAgICAgbWJwcyA9IE1hdGguUm91bmQoKHRvdGFsICogOC4w
KSAvIChzZWNzICogMTAwMDAwMC4wKSwgMik7CiAgICAgICAgICAgICAgICAgICAgICAgIHJldHVy
biAodG90YWwgPiAzMjc2OCk7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAg
fQogICAgICAgICAgICB9CiAgICAgICAgICAgIGNhdGNoCiAgICAgICAgICAgIHsKICAgICAgICAg
ICAgICAgIHJldHVybiBmYWxzZTsKICAgICAgICAgICAgfQogICAgICAgIH0KCiAgICAgICAgcHVi
bGljIHN0YXRpYyBzdHJpbmcgRGlhbElzb2xhdGVkU3BsaXRTc3RwKHN0cmluZyBleHBsaWNpdEhv
c3RQb3J0LCBIYXNoU2V0PHN0cmluZz4gc2tpcFJlbGF5cywgb3V0IFNlY29uZGFyeU5pY0luZm8g
Ym91bmROaWMsIG91dCBzdHJpbmcgY2hvc2VuUmVsYXkpCiAgICAgICAgewogICAgICAgICAgICBi
b3VuZE5pYyA9IG51bGw7CiAgICAgICAgICAgIGNob3NlblJlbGF5ID0gIiI7CiAgICAgICAgICAg
IGlmICghSXNBZG1pbigpKSByZXR1cm4gIkFkbWluIHJlcXVpcmVkIGZvciBpc29sYXRlZCBTcGxp
dC1TU1RQLiI7CiAgICAgICAgICAgIGludCBlYzsKICAgICAgICAgICAgY29uc3Qgc3RyaW5nIHZw
bk5hbWUgPSAiTmV0Rm9yZ2UtU3BsaXQiOwoKICAgICAgICAgICAgRGlzY29ubmVjdFNwbGl0U3N0
cCgpOwogICAgICAgICAgICBSdW5Qcm9jZXNzKCJwb3dlcnNoZWxsLmV4ZSIsCiAgICAgICAgICAg
ICAgICBzdHJpbmcuRm9ybWF0KCItTm9Qcm9maWxlIC1Db21tYW5kIFwidHJ5IHt7IFJlbW92ZS1W
cG5Db25uZWN0aW9uIC1OYW1lICd7MH0nIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250
aW51ZSB9fSBjYXRjaCB7e319OyBBZGQtVnBuQ29ubmVjdGlvbiAtTmFtZSAnezB9JyAtU2VydmVy
QWRkcmVzcyAnMTI3LjAuMC4xJyAtVHVubmVsVHlwZSBTc3RwIC1FbmNyeXB0aW9uTGV2ZWwgT3B0
aW9uYWwgLUF1dGhlbnRpY2F0aW9uTWV0aG9kIE1TQ2hhcHYyIC1TcGxpdFR1bm5lbGluZyAtUmVt
ZW1iZXJDcmVkZW50aWFsIC1Gb3JjZSAtV2FybmluZ0FjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwg
T3V0LU51bGxcIiIsIHZwbk5hbWUpLAogICAgICAgICAgICAgICAgMTIwMDAsIG91dCBlYyk7Cgog
ICAgICAgICAgICBMaXN0PHN0cmluZz4gY2FuZGlkYXRlcyA9IG5ldyBMaXN0PHN0cmluZz4oKTsK
ICAgICAgICAgICAgaWYgKCFzdHJpbmcuSXNOdWxsT3JXaGl0ZVNwYWNlKGV4cGxpY2l0SG9zdFBv
cnQpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBjYW5kaWRhdGVzLkFkZChleHBsaWNp
dEhvc3RQb3J0LlRyaW0oKSk7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZQogICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICBjYW5kaWRhdGVzID0gRmV0Y2hSZXNpbGllbnRTc3RwQ2Fu
ZGlkYXRlcygpOwogICAgICAgICAgICB9CgogICAgICAgICAgICBpZiAoY2FuZGlkYXRlcy5Db3Vu
dCA9PSAwKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICByZXR1cm4gIlB1YmxpYyByZWxh
eSBmZWVkcyB1bnJlYWNoYWJsZSByaWdodCBub3cuIE5vcm1hbCBpbnRlcm5ldCBzdGF5cyAxMDAl
IGRpcmVjdDsgcGx1ZyBKaW8gVVNCIHBob25lIG9yIGNvbmZpZ3VyZSBTT0NLUzUgZm9yIHplcm8t
QVBJIGJ5cGFzcy4iOwogICAgICAgICAgICB9CgogICAgICAgICAgICBmb3JlYWNoIChzdHJpbmcg
YWRkciBpbiBjYW5kaWRhdGVzKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpZiAoc2tp
cFJlbGF5cyAhPSBudWxsICYmIHNraXBSZWxheXMuQ29udGFpbnMoYWRkcikpIGNvbnRpbnVlOwog
ICAgICAgICAgICAgICAgc3RyaW5nIGhvc3QgPSBhZGRyOwogICAgICAgICAgICAgICAgaW50IHBv
cnQgPSA0NDM7CiAgICAgICAgICAgICAgICBpbnQgY29sb24gPSBhZGRyLkxhc3RJbmRleE9mKCc6
Jyk7CiAgICAgICAgICAgICAgICBpZiAoY29sb24gPiAwKQogICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgIGludCBwYXJzZWRQb3J0OwogICAgICAgICAgICAgICAgICAgIGlmIChp
bnQuVHJ5UGFyc2UoYWRkci5TdWJzdHJpbmcoY29sb24gKyAxKSwgb3V0IHBhcnNlZFBvcnQpKQog
ICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgaG9zdCA9IGFkZHIu
U3Vic3RyaW5nKDAsIGNvbG9uKTsKICAgICAgICAgICAgICAgICAgICAgICAgcG9ydCA9IHBhcnNl
ZFBvcnQ7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgfQoKICAgICAgICAg
ICAgICAgIGlmICghUHJlVmVyaWZ5U3N0cFRscyhob3N0LCBwb3J0LCAxMjAwKSkgY29udGludWU7
CgogICAgICAgICAgICAgICAgUnVuUHJvY2VzcygicG93ZXJzaGVsbC5leGUiLAogICAgICAgICAg
ICAgICAgICAgIHN0cmluZy5Gb3JtYXQoIi1Ob1Byb2ZpbGUgLUNvbW1hbmQgXCJTZXQtVnBuQ29u
bmVjdGlvbiAtTmFtZSAnezB9JyAtU2VydmVyQWRkcmVzcyAnezF9JyAtV2FybmluZ0FjdGlvbiBT
aWxlbnRseUNvbnRpbnVlXCIiLCB2cG5OYW1lLCBhZGRyLlJlcGxhY2UoIiciLCAiIikpLAogICAg
ICAgICAgICAgICAgICAgIDgwMDAsIG91dCBlYyk7CgogICAgICAgICAgICAgICAgUnVuUHJvY2Vz
cygicmFzZGlhbC5leGUiLCBzdHJpbmcuRm9ybWF0KCJcInswfVwiIHZwbiB2cG4iLCB2cG5OYW1l
KSwgMTYwMDAsIG91dCBlYyk7CiAgICAgICAgICAgICAgICBpZiAoZWMgPT0gMCkKICAgICAgICAg
ICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBUaHJlYWQuU2xlZXAoMTUwMCk7CiAgICAgICAg
ICAgICAgICAgICAgTGlzdDxTZWNvbmRhcnlOaWNJbmZvPiBuaWNzID0gRGlzY292ZXJTZWNvbmRh
cnlJbnRlcmZhY2VzKCk7CiAgICAgICAgICAgICAgICAgICAgU2Vjb25kYXJ5TmljSW5mbyBmb3Vu
ZCA9IG5pY3MuRmlyc3RPckRlZmF1bHQoZGVsZWdhdGUgKFNlY29uZGFyeU5pY0luZm8gbikgewog
ICAgICAgICAgICAgICAgICAgICAgICByZXR1cm4gbi5OYW1lLkVxdWFscyh2cG5OYW1lLCBTdHJp
bmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSB8fCBuLklzVnBuOwogICAgICAgICAgICAg
ICAgICAgIH0pOwogICAgICAgICAgICAgICAgICAgIGlmIChmb3VuZCAhPSBudWxsKQogICAgICAg
ICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgRW5zdXJlSGlnaE1ldHJpY0lz
b2xhdGlvbihmb3VuZCk7CiAgICAgICAgICAgICAgICAgICAgICAgIGRvdWJsZSBtYnBzOwogICAg
ICAgICAgICAgICAgICAgICAgICBpbnQgdHRmYjsKICAgICAgICAgICAgICAgICAgICAgICAgaWYg
KFZlcmlmeU5pY0Nvbm5lY3Rpdml0eUFuZFNwZWVkKGZvdW5kLCBvdXQgbWJwcywgb3V0IHR0ZmIp
ICYmIG1icHMgPj0gMC44ICYmIHR0ZmIgPD0gNDAwMCkKICAgICAgICAgICAgICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgICAgICAgICAgICAgYm91bmROaWMgPSBmb3VuZDsKICAgICAgICAg
ICAgICAgICAgICAgICAgICAgIGNob3NlblJlbGF5ID0gYWRkcjsKICAgICAgICAgICAgICAgICAg
ICAgICAgICAgIHJldHVybiBzdHJpbmcuRm9ybWF0KCJJc29sYXRlZCBTcGxpdC1TU1RQIGFjdGl2
ZTogezB9ICh7MX0sIHsyfSBNYnBzLCB7M31tcyBUVEZCLCBtZXRyaWMgOTAwMCkuIiwgYWRkciwg
Zm91bmQuSVB2NCwgbWJwcywgdHRmYik7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAg
ICAgICAgICAgICAgICAgICAgRGlzY29ubmVjdFNwbGl0U3N0cCgpOwogICAgICAgICAgICAgICAg
ICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICByZXR1cm4g
Ik5vIGZhc3QgcmVzaWRlbnRpYWwgcHVibGljIFNTVFAgcmVsYXkgcGFzc2VkIGxpdmUgc3BlZWQg
YXVkaXQgcmlnaHQgbm93LiBEaXJlY3QgaW50ZXJuZXQgcmVtYWlucyAxMDAlIHVudG91Y2hlZC4i
OwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSBzdGF0aWMgTGlzdDxzdHJpbmc+IEZldGNoUmVz
aWxpZW50U3N0cENhbmRpZGF0ZXMoKQogICAgICAgIHsKICAgICAgICAgICAgTGlzdDxzdHJpbmc+
IGxpc3QgPSBuZXcgTGlzdDxzdHJpbmc+KCk7CiAgICAgICAgICAgIERpY3Rpb25hcnk8c3RyaW5n
LCBpbnQ+IGh0bWxQb3J0cyA9IG5ldyBEaWN0aW9uYXJ5PHN0cmluZywgaW50PihTdHJpbmdDb21w
YXJlci5PcmRpbmFsSWdub3JlQ2FzZSk7CgogICAgICAgICAgICB0cnkKICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgc3RyaW5nIGh0bWwgPSBEb3dubG9hZFN0cmluZ0RpcmVjdCgiaHR0cHM6
Ly93d3cudnBuZ2F0ZS5uZXQvZW4vIiwgNzAwMCk7CiAgICAgICAgICAgICAgICBpZiAoIXN0cmlu
Zy5Jc051bGxPckVtcHR5KGh0bWwpKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgIE1hdGNoQ29sbGVjdGlvbiBtYyA9IFJlZ2V4Lk1hdGNoZXMoaHRtbCwgQCIoW2EtejAtOV1b
YS16MC05XC1dKlwub3Blbmd3XC5uZXQpOihcZHsyLDV9KSIsIFJlZ2V4T3B0aW9ucy5JZ25vcmVD
YXNlKTsKICAgICAgICAgICAgICAgICAgICBmb3JlYWNoIChNYXRjaCBtIGluIG1jKQogICAgICAg
ICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgaW50IHA7CiAgICAgICAgICAg
ICAgICAgICAgICAgIGlmIChpbnQuVHJ5UGFyc2UobS5Hcm91cHNbMl0uVmFsdWUsIG91dCBwKSkK
ICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgc3Ry
aW5nIGggPSBtLkdyb3Vwc1sxXS5WYWx1ZS5Ub0xvd2VySW52YXJpYW50KCk7CiAgICAgICAgICAg
ICAgICAgICAgICAgICAgICBpZiAoIWh0bWxQb3J0cy5Db250YWluc0tleShoKSkgaHRtbFBvcnRz
W2hdID0gcDsKICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIH0K
ICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7IH0KCiAg
ICAgICAgICAgIHN0cmluZ1tdIGZlZWRVcmxzID0gbmV3IHN0cmluZ1tdIHsKICAgICAgICAgICAg
ICAgICJodHRwczovL3d3dy52cG5nYXRlLm5ldC9hcGkvaXBob25lLyIsCiAgICAgICAgICAgICAg
ICAiaHR0cDovL3d3dy52cG5nYXRlLm5ldC9hcGkvaXBob25lLyIKICAgICAgICAgICAgfTsKICAg
ICAgICAgICAgZm9yZWFjaCAoc3RyaW5nIHVybCBpbiBmZWVkVXJscykKICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAg
c3RyaW5nIGNzdiA9IERvd25sb2FkU3RyaW5nRGlyZWN0KHVybCwgODAwMCk7CiAgICAgICAgICAg
ICAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPckVtcHR5KGNzdikgfHwgY3N2LkluZGV4T2YoIiNI
b3N0TmFtZSxJUCwiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWwpIDwgMCkgY29udGludWU7CiAg
ICAgICAgICAgICAgICAgICAgc3RyaW5nW10gbGluZXMgPSBjc3YuU3BsaXQobmV3IGNoYXJbXSB7
ICdccicsICdcbicgfSwgU3RyaW5nU3BsaXRPcHRpb25zLlJlbW92ZUVtcHR5RW50cmllcyk7CiAg
ICAgICAgICAgICAgICAgICAgTGlzdDxUdXBsZTxsb25nLCBzdHJpbmc+PiByYW5rZWQgPSBuZXcg
TGlzdDxUdXBsZTxsb25nLCBzdHJpbmc+PigpOwogICAgICAgICAgICAgICAgICAgIGZvcmVhY2gg
KHN0cmluZyBsaW5lIGluIGxpbmVzKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAg
ICAgICAgICAgICAgaWYgKGxpbmUuU3RhcnRzV2l0aCgiKiIpIHx8IGxpbmUuU3RhcnRzV2l0aCgi
IyIpKSBjb250aW51ZTsKICAgICAgICAgICAgICAgICAgICAgICAgc3RyaW5nW10gY29scyA9IGxp
bmUuU3BsaXQoJywnKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGNvbHMuTGVuZ3RoIDwg
MTUpIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgICAgICAgICBzdHJpbmcgaG4gPSBjb2xzWzBd
LlRyaW0oKTsKICAgICAgICAgICAgICAgICAgICAgICAgbG9uZyBzcGQ7CiAgICAgICAgICAgICAg
ICAgICAgICAgIGlmICghbG9uZy5UcnlQYXJzZShjb2xzWzRdLlRyaW0oKSwgb3V0IHNwZCkgfHwg
c3BkIDwgODAwMDAwMCkgY29udGludWU7CiAgICAgICAgICAgICAgICAgICAgICAgIHN0cmluZyBm
cWRuID0gaG4uQ29udGFpbnMoIi4iKSA/IGhuIDogKGhuICsgIi5vcGVuZ3cubmV0Iik7CiAgICAg
ICAgICAgICAgICAgICAgICAgIGludCBwb3J0ID0gNDQzOwogICAgICAgICAgICAgICAgICAgICAg
ICBpZiAoaHRtbFBvcnRzLkNvbnRhaW5zS2V5KGZxZG4pKSBwb3J0ID0gaHRtbFBvcnRzW2ZxZG5d
OwogICAgICAgICAgICAgICAgICAgICAgICBlbHNlCiAgICAgICAgICAgICAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIGludCBvdnBuUG9ydCA9IEV4dHJhY3RUY3BQb3J0
RnJvbUJhc2U2NChjb2xzWzE0XSk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpZiAob3Zw
blBvcnQgPiAwKSBwb3J0ID0gb3ZwblBvcnQ7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAg
ICAgICAgICAgICAgICAgICAgICAgc3RyaW5nIGVudHJ5ID0gKHBvcnQgPT0gNDQzKSA/IGZxZG4g
OiBzdHJpbmcuRm9ybWF0KCJ7MH06ezF9IiwgZnFkbiwgcG9ydCk7CiAgICAgICAgICAgICAgICAg
ICAgICAgIGxvbmcgd2VpZ2h0ID0gaG4uU3RhcnRzV2l0aCgicHVibGljLXZwbi0iLCBTdHJpbmdD
b21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSA/IHNwZCA6IChzcGQgKyA4MDAwMDAwMDAwTCk7
CiAgICAgICAgICAgICAgICAgICAgICAgIHJhbmtlZC5BZGQoVHVwbGUuQ3JlYXRlKHdlaWdodCwg
ZW50cnkpKTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgcmFua2Vk
LlNvcnQoZGVsZWdhdGUgKFR1cGxlPGxvbmcsIHN0cmluZz4gYSwgVHVwbGU8bG9uZywgc3RyaW5n
PiBiKSB7IHJldHVybiBiLkl0ZW0xLkNvbXBhcmVUbyhhLkl0ZW0xKTsgfSk7CiAgICAgICAgICAg
ICAgICAgICAgZm9yZWFjaCAoVHVwbGU8bG9uZywgc3RyaW5nPiBpdGVtIGluIHJhbmtlZC5UYWtl
KDMwKSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmICgh
bGlzdC5Db250YWlucyhpdGVtLkl0ZW0yKSkgbGlzdC5BZGQoaXRlbS5JdGVtMik7CiAgICAgICAg
ICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIGlmIChsaXN0LkNvdW50ID4gMCkgYnJl
YWs7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBjYXRjaCB7IH0KICAgICAgICAg
ICAgfQogICAgICAgICAgICByZXR1cm4gbGlzdDsKICAgICAgICB9CgogICAgICAgIHByaXZhdGUg
c3RhdGljIGludCBFeHRyYWN0VGNwUG9ydEZyb21CYXNlNjQoc3RyaW5nIGI2NCkKICAgICAgICB7
CiAgICAgICAgICAgIHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpZiAoc3RyaW5n
LklzTnVsbE9yV2hpdGVTcGFjZShiNjQpKSByZXR1cm4gLTE7CiAgICAgICAgICAgICAgICBzdHJp
bmcgY2ZnID0gRW5jb2RpbmcuVVRGOC5HZXRTdHJpbmcoQ29udmVydC5Gcm9tQmFzZTY0U3RyaW5n
KGI2NC5UcmltKCkpKTsKICAgICAgICAgICAgICAgIGlmIChSZWdleC5Jc01hdGNoKGNmZywgQCJe
XHMqcHJvdG9ccyt0Y3AiLCBSZWdleE9wdGlvbnMuTXVsdGlsaW5lIHwgUmVnZXhPcHRpb25zLkln
bm9yZUNhc2UpKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIE1hdGNoIG0g
PSBSZWdleC5NYXRjaChjZmcsIEAiXlxzKnJlbW90ZVxzK1tcZFwuXStccysoXGQrKSIsIFJlZ2V4
T3B0aW9ucy5NdWx0aWxpbmUgfCBSZWdleE9wdGlvbnMuSWdub3JlQ2FzZSk7CiAgICAgICAgICAg
ICAgICAgICAgaW50IHA7CiAgICAgICAgICAgICAgICAgICAgaWYgKG0uU3VjY2VzcyAmJiBpbnQu
VHJ5UGFyc2UobS5Hcm91cHNbMV0uVmFsdWUsIG91dCBwKSAmJiBwID4gMCAmJiBwIDw9IDY1NTM1
KSByZXR1cm4gcDsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBj
YXRjaCB7IH0KICAgICAgICAgICAgcmV0dXJuIC0xOwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0
ZSBzdGF0aWMgc3RyaW5nIERvd25sb2FkU3RyaW5nRGlyZWN0KHN0cmluZyB1cmwsIGludCB0aW1l
b3V0TXMpCiAgICAgICAgewogICAgICAgICAgICBIdHRwV2ViUmVxdWVzdCByZXEgPSAoSHR0cFdl
YlJlcXVlc3QpV2ViUmVxdWVzdC5DcmVhdGUodXJsKTsKICAgICAgICAgICAgcmVxLlByb3h5ID0g
bnVsbDsKICAgICAgICAgICAgcmVxLkF1dG9tYXRpY0RlY29tcHJlc3Npb24gPSBEZWNvbXByZXNz
aW9uTWV0aG9kcy5HWmlwIHwgRGVjb21wcmVzc2lvbk1ldGhvZHMuRGVmbGF0ZTsKICAgICAgICAg
ICAgcmVxLlRpbWVvdXQgPSB0aW1lb3V0TXM7CiAgICAgICAgICAgIHJlcS5SZWFkV3JpdGVUaW1l
b3V0ID0gdGltZW91dE1zOwogICAgICAgICAgICByZXEuVXNlckFnZW50ID0gIk1vemlsbGEvNS4w
IChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQpIEFwcGxlV2ViS2l0LzUzNy4zNiI7CiAgICAg
ICAgICAgIHVzaW5nIChIdHRwV2ViUmVzcG9uc2UgcmVzcCA9IChIdHRwV2ViUmVzcG9uc2UpcmVx
LkdldFJlc3BvbnNlKCkpCiAgICAgICAgICAgIHVzaW5nIChTdHJlYW0gc3QgPSByZXNwLkdldFJl
c3BvbnNlU3RyZWFtKCkpCiAgICAgICAgICAgIHVzaW5nIChTdHJlYW1SZWFkZXIgc3IgPSBuZXcg
U3RyZWFtUmVhZGVyKHN0LCBFbmNvZGluZy5VVEY4KSkKICAgICAgICAgICAgewogICAgICAgICAg
ICAgICAgcmV0dXJuIHNyLlJlYWRUb0VuZCgpOwogICAgICAgICAgICB9CiAgICAgICAgfQoKICAg
ICAgICBwcml2YXRlIHN0YXRpYyBib29sIFByZVZlcmlmeVNzdHBUbHMoc3RyaW5nIGhvc3QsIGlu
dCBwb3J0LCBpbnQgdGltZW91dE1zKQogICAgICAgIHsKICAgICAgICAgICAgdXNpbmcgKFRjcENs
aWVudCB0Y3AgPSBuZXcgVGNwQ2xpZW50KCkpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAg
IHRyeQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIElBc3luY1Jlc3VsdCBh
ciA9IHRjcC5CZWdpbkNvbm5lY3QoaG9zdCwgcG9ydCwgbnVsbCwgbnVsbCk7CiAgICAgICAgICAg
ICAgICAgICAgaWYgKCFhci5Bc3luY1dhaXRIYW5kbGUuV2FpdE9uZSh0aW1lb3V0TXMsIGZhbHNl
KSB8fCAhdGNwLkNvbm5lY3RlZCkgcmV0dXJuIGZhbHNlOwogICAgICAgICAgICAgICAgICAgIHRj
cC5FbmRDb25uZWN0KGFyKTsKICAgICAgICAgICAgICAgICAgICB0Y3AuUmVjZWl2ZVRpbWVvdXQg
PSB0aW1lb3V0TXM7CiAgICAgICAgICAgICAgICAgICAgdGNwLlNlbmRUaW1lb3V0ID0gdGltZW91
dE1zOwogICAgICAgICAgICAgICAgICAgIHVzaW5nIChTc2xTdHJlYW0gc3NsID0gbmV3IFNzbFN0
cmVhbSh0Y3AuR2V0U3RyZWFtKCksIGZhbHNlKSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICAgICAgICAgIHNzbC5BdXRoZW50aWNhdGVBc0NsaWVudChob3N0LCBudWxsLCBT
c2xQcm90b2NvbHMuVGxzMTIsIGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgcmV0dXJu
IHRydWU7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgfQogICAgICAgICAg
ICAgICAgY2F0Y2ggeyByZXR1cm4gZmFsc2U7IH0KICAgICAgICAgICAgfQogICAgICAgIH0KICAg
IH0KCiAgICBpbnRlcm5hbCBzZWFsZWQgY2xhc3MgTmV0Rm9yZ2VDb3JlCiAgICB7CiAgICAgICAg
cHJpdmF0ZSByZWFkb25seSBzdHJpbmcgX2Jhc2VEaXI7CiAgICAgICAgcHJpdmF0ZSByZWFkb25s
eSBzdHJpbmcgX2NmZ1BhdGg7CiAgICAgICAgcHJpdmF0ZSByZWFkb25seSBzdHJpbmcgX2RiUGF0
aDsKICAgICAgICBwcml2YXRlIHJlYWRvbmx5IHN0cmluZyBfY3NyZlRva2VuOwogICAgICAgIHBy
aXZhdGUgcmVhZG9ubHkgb2JqZWN0IF9zdGF0ZUxvY2sgPSBuZXcgb2JqZWN0KCk7CiAgICAgICAg
cHJpdmF0ZSByZWFkb25seSBvYmplY3QgX2VncmVzc0xvY2sgPSBuZXcgb2JqZWN0KCk7CgogICAg
ICAgIHB1YmxpYyBBcHBDb25maWcgQ29uZmlnOwogICAgICAgIHByaXZhdGUgcmVhZG9ubHkgQ29u
Y3VycmVudERpY3Rpb25hcnk8c3RyaW5nLCBEb21haW5SZWNvcmQ+IF9kb21haW5zID0gbmV3IENv
bmN1cnJlbnREaWN0aW9uYXJ5PHN0cmluZywgRG9tYWluUmVjb3JkPihTdHJpbmdDb21wYXJlci5P
cmRpbmFsSWdub3JlQ2FzZSk7CiAgICAgICAgcHJpdmF0ZSByZWFkb25seSBDb25jdXJyZW50RGlj
dGlvbmFyeTxzdHJpbmcsIGJ5dGU+IF9wcm9iaW5nID0gbmV3IENvbmN1cnJlbnREaWN0aW9uYXJ5
PHN0cmluZywgYnl0ZT4oU3RyaW5nQ29tcGFyZXIuT3JkaW5hbElnbm9yZUNhc2UpOwogICAgICAg
IHByaXZhdGUgcmVhZG9ubHkgQ29uY3VycmVudFF1ZXVlPFRyYWZmaWNFdmVudD4gX2V2ZW50cyA9
IG5ldyBDb25jdXJyZW50UXVldWU8VHJhZmZpY0V2ZW50PigpOwogICAgICAgIHByaXZhdGUgcmVh
ZG9ubHkgSGFzaFNldDxzdHJpbmc+IF9iYWRSZWxheXMgPSBuZXcgSGFzaFNldDxzdHJpbmc+KFN0
cmluZ0NvbXBhcmVyLk9yZGluYWxJZ25vcmVDYXNlKTsKCiAgICAgICAgcHJpdmF0ZSBTZWNvbmRh
cnlOaWNJbmZvIF9hY3RpdmVOaWM7CiAgICAgICAgcHJpdmF0ZSBzdHJpbmcgX2FjdGl2ZVJlbGF5
SG9zdCA9ICIiOwogICAgICAgIHByaXZhdGUgc3RyaW5nIF9sYXN0R2F0ZXdheVNpZyA9ICIiOwog
ICAgICAgIHByaXZhdGUgVGNwTGlzdGVuZXIgX2xpc3RlbmVyOwogICAgICAgIHByaXZhdGUgdm9s
YXRpbGUgYm9vbCBfcnVubmluZzsKICAgICAgICBwcml2YXRlIHZvbGF0aWxlIGJvb2wgX3dhdGNo
ZG9nQnVzeTsKICAgICAgICBwcml2YXRlIGxvbmcgX2RpcmVjdENvdW50OwogICAgICAgIHByaXZh
dGUgbG9uZyBfYnlwYXNzQ291bnQ7CiAgICAgICAgcHJpdmF0ZSBsb25nIF9kcGlTcGxpdENvdW50
OwogICAgICAgIHByaXZhdGUgbG9uZyBfYXV0b0RldGVjdGVkQ291bnQ7CiAgICAgICAgcHJpdmF0
ZSBzdHJpbmcgX2xhc3RTdGF0dXNNc2cgPSAiQXV0b25vbW91cyBEaXJlY3QtRmlyc3QgZW5naW5l
IGFjdGl2ZSAoMCUgYnVmZmVyaW5nIG9uIG5vcm1hbCBpbnRlcm5ldCkuIjsKCiAgICAgICAgcHJp
dmF0ZSBzdGF0aWMgcmVhZG9ubHkgUmVnZXggV2FmSGFyZEJsb2NrUmVnZXggPSBuZXcgUmVnZXgo
CiAgICAgICAgICAgIEAiU29ycnksXHMqeW91IGhhdmUgYmVlbiBibG9ja2VkfEF0dGVudGlvbiBS
ZXF1aXJlZCFccypcfFxzKkNsb3VkZmxhcmV8Y2YtZXJyb3ItZGV0YWlsc3xSZXF1ZXN0IGJsb2Nr
ZWRcLlxzKldlIGNhbi4/dCBjb25uZWN0fEdlbmVyYXRlZCBieSBjbG91ZGZyb250fEVycm9yXHMq
MTAyMHxBY2Nlc3MgRGVuaWVkLipSZWZlcmVuY2VccyojfEluY2Fwc3VsYSBpbmNpZGVudCBJRHxo
YXMgYmFubmVkIHlvdXIgSVB8ZGRvcy1ndWFyZHxBY2Nlc3MgdG8gdGhpcyBwYWdlIGhhcyBiZWVu
IGRlbmllZCIsCiAgICAgICAgICAgIFJlZ2V4T3B0aW9ucy5JZ25vcmVDYXNlIHwgUmVnZXhPcHRp
b25zLkNvbXBpbGVkIHwgUmVnZXhPcHRpb25zLlNpbmdsZWxpbmUpOwoKICAgICAgICBwdWJsaWMg
TmV0Rm9yZ2VDb3JlKCkKICAgICAgICB7CiAgICAgICAgICAgIF9iYXNlRGlyID0gQXBwRG9tYWlu
LkN1cnJlbnREb21haW4uQmFzZURpcmVjdG9yeTsKICAgICAgICAgICAgX2NmZ1BhdGggPSBQYXRo
LkNvbWJpbmUoX2Jhc2VEaXIsICJuZXRmb3JnZS5jZmciKTsKICAgICAgICAgICAgX2RiUGF0aCA9
IFBhdGguQ29tYmluZShfYmFzZURpciwgIm5ldGZvcmdlLmRiIik7CiAgICAgICAgICAgIGJ5dGVb
XSB0b2sgPSBuZXcgYnl0ZVsxNl07CiAgICAgICAgICAgIHVzaW5nIChSTkdDcnlwdG9TZXJ2aWNl
UHJvdmlkZXIgcm5nID0gbmV3IFJOR0NyeXB0b1NlcnZpY2VQcm92aWRlcigpKSB7IHJuZy5HZXRC
eXRlcyh0b2spOyB9CiAgICAgICAgICAgIF9jc3JmVG9rZW4gPSBCaXRDb252ZXJ0ZXIuVG9TdHJp
bmcodG9rKS5SZXBsYWNlKCItIiwgIiIpLlRvTG93ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAg
Q29uZmlnID0gbmV3IEFwcENvbmZpZygpOwogICAgICAgICAgICBMb2FkQ29uZmlnKCk7CiAgICAg
ICAgICAgIExvYWREYigpOwogICAgICAgICAgICBfbGFzdEdhdGV3YXlTaWcgPSBTeXN0ZW1Ub29s
cy5HZXRQcmltYXJ5R2F0ZXdheVNpZ25hdHVyZSgpOwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0
ZSBzdGF0aWMgdm9pZCBGaXJlQW5kRm9yZ2V0KFRhc2sgdCkKICAgICAgICB7CiAgICAgICAgICAg
IGlmICh0ID09IG51bGwpIHJldHVybjsKICAgICAgICAgICAgdC5Db250aW51ZVdpdGgoZGVsZWdh
dGUgKFRhc2sgZmF1bHRlZCkgeyBpZiAoZmF1bHRlZC5FeGNlcHRpb24gIT0gbnVsbCkgR0MuS2Vl
cEFsaXZlKGZhdWx0ZWQuRXhjZXB0aW9uKTsgfSwgVGFza0NvbnRpbnVhdGlvbk9wdGlvbnMuT25s
eU9uRmF1bHRlZCk7CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMgc3RyaW5nIEdldFRyYXlUb29s
dGlwKCkKICAgICAgICB7CiAgICAgICAgICAgIHN0cmluZyBlZyA9IChfYWN0aXZlTmljICE9IG51
bGwpID8gKF9hY3RpdmVOaWMuSXNQaG9uZU9yVXNiID8gIkppby9VU0IiIDogIlNwbGl0LVNTVFAi
KSA6IENvbmZpZy5FZ3Jlc3MuVG9TdHJpbmcoKTsKICAgICAgICAgICAgc3RyaW5nIHMgPSBzdHJp
bmcuRm9ybWF0KCJOZXRGb3JnZSB2MiB8IERpcmVjdDp7MH0gQnlwYXNzOnsxfSBbezJ9XSIsCiAg
ICAgICAgICAgICAgICBJbnRlcmxvY2tlZC5SZWFkKHJlZiBfZGlyZWN0Q291bnQpLCBJbnRlcmxv
Y2tlZC5SZWFkKHJlZiBfYnlwYXNzQ291bnQpLCBlZyk7CiAgICAgICAgICAgIHJldHVybiAocy5M
ZW5ndGggPiA2MykgPyBzLlN1YnN0cmluZygwLCA2MykgOiBzOwogICAgICAgIH0KCiAgICAgICAg
cHVibGljIHZvaWQgTG9hZENvbmZpZygpCiAgICAgICAgewogICAgICAgICAgICB0cnkKICAgICAg
ICAgICAgewogICAgICAgICAgICAgICAgaWYgKCFGaWxlLkV4aXN0cyhfY2ZnUGF0aCkpIHJldHVy
bjsKICAgICAgICAgICAgICAgIGZvcmVhY2ggKHN0cmluZyByYXcgaW4gRmlsZS5SZWFkQWxsTGlu
ZXMoX2NmZ1BhdGgsIEVuY29kaW5nLlVURjgpKQogICAgICAgICAgICAgICAgewogICAgICAgICAg
ICAgICAgICAgIGludCBlcSA9IHJhdy5JbmRleE9mKCc9Jyk7CiAgICAgICAgICAgICAgICAgICAg
aWYgKGVxIDw9IDApIGNvbnRpbnVlOwogICAgICAgICAgICAgICAgICAgIHN0cmluZyBrID0gcmF3
LlN1YnN0cmluZygwLCBlcSkuVHJpbSgpOwogICAgICAgICAgICAgICAgICAgIHN0cmluZyB2ID0g
cmF3LlN1YnN0cmluZyhlcSArIDEpLlRyaW0oKTsKICAgICAgICAgICAgICAgICAgICBpbnQgaXY7
CiAgICAgICAgICAgICAgICAgICAgYm9vbCBidjsKICAgICAgICAgICAgICAgICAgICBpZiAoayA9
PSAiTGlzdGVuUG9ydCIgJiYgaW50LlRyeVBhcnNlKHYsIG91dCBpdikgJiYgaXYgPj0gMTAyNCAm
JiBpdiA8PSA2NTUzNSkgQ29uZmlnLkxpc3RlblBvcnQgPSBpdjsKICAgICAgICAgICAgICAgICAg
ICBlbHNlIGlmIChrID09ICJNb2RlIiAmJiBpbnQuVHJ5UGFyc2Uodiwgb3V0IGl2KSAmJiBpdiA+
PSAwICYmIGl2IDw9IDIpIENvbmZpZy5Nb2RlID0gKFByb3h5TW9kZSlpdjsKICAgICAgICAgICAg
ICAgICAgICBlbHNlIGlmIChrID09ICJFZ3Jlc3MiICYmIGludC5UcnlQYXJzZSh2LCBvdXQgaXYp
ICYmIGl2ID49IDAgJiYgaXYgPD0gNCkgQ29uZmlnLkVncmVzcyA9IChFZ3Jlc3NUeXBlKWl2Owog
ICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0gIlNlY29uZGFyeUlmTmFtZSIpIENvbmZp
Zy5TZWNvbmRhcnlJZk5hbWUgPSB2OwogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0g
IlVwc3RyZWFtSG9zdCIpIENvbmZpZy5VcHN0cmVhbUhvc3QgPSB2OwogICAgICAgICAgICAgICAg
ICAgIGVsc2UgaWYgKGsgPT0gIlVwc3RyZWFtUG9ydCIgJiYgaW50LlRyeVBhcnNlKHYsIG91dCBp
dikgJiYgaXYgPj0gMSAmJiBpdiA8PSA2NTUzNSkgQ29uZmlnLlVwc3RyZWFtUG9ydCA9IGl2Owog
ICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0gIlVwc3RyZWFtVXNlciIpIENvbmZpZy5V
cHN0cmVhbVVzZXIgPSB2OwogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0gIlVwc3Ry
ZWFtUGFzcyIpIENvbmZpZy5VcHN0cmVhbVBhc3MgPSB2OwogICAgICAgICAgICAgICAgICAgIGVs
c2UgaWYgKGsgPT0gIkF1dG9Qcm9iZVdhZiIgJiYgYm9vbC5UcnlQYXJzZSh2LCBvdXQgYnYpKSBD
b25maWcuQXV0b1Byb2JlV2FmID0gYnY7CiAgICAgICAgICAgICAgICAgICAgZWxzZSBpZiAoayA9
PSAiQXV0b1NzdHBGYWxsYmFjayIgJiYgYm9vbC5UcnlQYXJzZSh2LCBvdXQgYnYpKSBDb25maWcu
QXV0b1NzdHBGYWxsYmFjayA9IGJ2OwogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0g
IkF1dG9EeW5hbWljTXR1IiAmJiBib29sLlRyeVBhcnNlKHYsIG91dCBidikpIENvbmZpZy5BdXRv
RHluYW1pY010dSA9IGJ2OwogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGsgPT0gIkRwaVNw
bGl0T25EaXJlY3QiICYmIGJvb2wuVHJ5UGFyc2Uodiwgb3V0IGJ2KSkgQ29uZmlnLkRwaVNwbGl0
T25EaXJlY3QgPSBidjsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAg
ICBjYXRjaCB7IH0KICAgICAgICB9CgogICAgICAgIHB1YmxpYyB2b2lkIFNhdmVDb25maWcoKQog
ICAgICAgIHsKICAgICAgICAgICAgbG9jayAoX3N0YXRlTG9jaykKICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgU3Ry
aW5nQnVpbGRlciBzYiA9IG5ldyBTdHJpbmdCdWlsZGVyKCk7CiAgICAgICAgICAgICAgICAgICAg
c2IuQXBwZW5kTGluZSgiTGlzdGVuUG9ydD0iICsgQ29uZmlnLkxpc3RlblBvcnQpOwogICAgICAg
ICAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIk1vZGU9IiArIChpbnQpQ29uZmlnLk1vZGUpOwog
ICAgICAgICAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIkVncmVzcz0iICsgKGludClDb25maWcu
RWdyZXNzKTsKICAgICAgICAgICAgICAgICAgICBzYi5BcHBlbmRMaW5lKCJTZWNvbmRhcnlJZk5h
bWU9IiArIChDb25maWcuU2Vjb25kYXJ5SWZOYW1lID8/ICIiKSk7CiAgICAgICAgICAgICAgICAg
ICAgc2IuQXBwZW5kTGluZSgiVXBzdHJlYW1Ib3N0PSIgKyAoQ29uZmlnLlVwc3RyZWFtSG9zdCA/
PyAiIikpOwogICAgICAgICAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIlVwc3RyZWFtUG9ydD0i
ICsgQ29uZmlnLlVwc3RyZWFtUG9ydCk7CiAgICAgICAgICAgICAgICAgICAgc2IuQXBwZW5kTGlu
ZSgiVXBzdHJlYW1Vc2VyPSIgKyAoQ29uZmlnLlVwc3RyZWFtVXNlciA/PyAiIikpOwogICAgICAg
ICAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoIlVwc3RyZWFtUGFzcz0iICsgKENvbmZpZy5VcHN0
cmVhbVBhc3MgPz8gIiIpKTsKICAgICAgICAgICAgICAgICAgICBzYi5BcHBlbmRMaW5lKCJBdXRv
UHJvYmVXYWY9IiArIENvbmZpZy5BdXRvUHJvYmVXYWYpOwogICAgICAgICAgICAgICAgICAgIHNi
LkFwcGVuZExpbmUoIkF1dG9Tc3RwRmFsbGJhY2s9IiArIENvbmZpZy5BdXRvU3N0cEZhbGxiYWNr
KTsKICAgICAgICAgICAgICAgICAgICBzYi5BcHBlbmRMaW5lKCJBdXRvRHluYW1pY010dT0iICsg
Q29uZmlnLkF1dG9EeW5hbWljTXR1KTsKICAgICAgICAgICAgICAgICAgICBzYi5BcHBlbmRMaW5l
KCJEcGlTcGxpdE9uRGlyZWN0PSIgKyBDb25maWcuRHBpU3BsaXRPbkRpcmVjdCk7CiAgICAgICAg
ICAgICAgICAgICAgRmlsZS5Xcml0ZUFsbFRleHQoX2NmZ1BhdGgsIHNiLlRvU3RyaW5nKCksIEVu
Y29kaW5nLlVURjgpOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgY2F0Y2ggeyB9
CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHB1YmxpYyB2b2lkIExvYWREYigpCiAg
ICAgICAgewogICAgICAgICAgICB0cnkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYg
KCFGaWxlLkV4aXN0cyhfZGJQYXRoKSkgcmV0dXJuOwogICAgICAgICAgICAgICAgZm9yZWFjaCAo
c3RyaW5nIGxpbmUgaW4gRmlsZS5SZWFkQWxsTGluZXMoX2RiUGF0aCwgRW5jb2RpbmcuVVRGOCkp
CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgc3RyaW5nW10gcCA9IGxpbmUu
U3BsaXQoJ1x0Jyk7CiAgICAgICAgICAgICAgICAgICAgaWYgKHAuTGVuZ3RoIDwgNCkgY29udGlu
dWU7CiAgICAgICAgICAgICAgICAgICAgaW50IGFjdDsKICAgICAgICAgICAgICAgICAgICBib29s
IG1sb2NrOwogICAgICAgICAgICAgICAgICAgIGxvbmcgdHM7CiAgICAgICAgICAgICAgICAgICAg
aWYgKCFpbnQuVHJ5UGFyc2UocFsxXSwgb3V0IGFjdCkpIGNvbnRpbnVlOwogICAgICAgICAgICAg
ICAgICAgIGJvb2wuVHJ5UGFyc2UocFsyXSwgb3V0IG1sb2NrKTsKICAgICAgICAgICAgICAgICAg
ICBsb25nLlRyeVBhcnNlKHAuTGVuZ3RoID49IDUgPyBwWzRdIDogIjAiLCBvdXQgdHMpOwogICAg
ICAgICAgICAgICAgICAgIERvbWFpblJlY29yZCByZWMgPSBuZXcgRG9tYWluUmVjb3JkKCk7CiAg
ICAgICAgICAgICAgICAgICAgcmVjLkhvc3QgPSBwWzBdLlRyaW0oKS5Ub0xvd2VySW52YXJpYW50
KCk7CiAgICAgICAgICAgICAgICAgICAgcmVjLkFjdGlvbiA9IChSb3V0ZUFjdGlvbilhY3Q7CiAg
ICAgICAgICAgICAgICAgICAgcmVjLk1hbnVhbExvY2sgPSBtbG9jazsKICAgICAgICAgICAgICAg
ICAgICByZWMuUmVhc29uID0gcFszXTsKICAgICAgICAgICAgICAgICAgICByZWMuVXBkYXRlZFV0
YyA9IHRzOwogICAgICAgICAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1wdHkocmVj
Lkhvc3QpKSBfZG9tYWluc1tyZWMuSG9zdF0gPSByZWM7CiAgICAgICAgICAgICAgICB9CiAgICAg
ICAgICAgIH0KICAgICAgICAgICAgY2F0Y2ggeyB9CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMg
dm9pZCBTYXZlRGIoKQogICAgICAgIHsKICAgICAgICAgICAgbG9jayAoX3N0YXRlTG9jaykKICAg
ICAgICAgICAgewogICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAg
ICAgICAgICAgICAgaWYgKF9kb21haW5zLkNvdW50ID4gODAwMCkKICAgICAgICAgICAgICAgICAg
ICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGZvcmVhY2ggKEtleVZhbHVlUGFpcjxzdHJpbmcs
IERvbWFpblJlY29yZD4ga3YgaW4gX2RvbWFpbnMpCiAgICAgICAgICAgICAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChrdi5WYWx1ZS5BY3Rpb24gPT0gUm91dGVB
Y3Rpb24uRGlyZWN0ICYmICFrdi5WYWx1ZS5NYW51YWxMb2NrKQogICAgICAgICAgICAgICAgICAg
ICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIERvbWFpblJlY29yZCBk
dW1teTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBfZG9tYWlucy5UcnlSZW1vdmUo
a3YuS2V5LCBvdXQgZHVtbXkpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAg
ICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgfQoKICAgICAgICAgICAgICAg
ICAgICBTdHJpbmdCdWlsZGVyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoKTsKICAgICAgICAgICAg
ICAgICAgICBmb3JlYWNoIChEb21haW5SZWNvcmQgciBpbiBfZG9tYWlucy5WYWx1ZXMuT3JkZXJC
eShkZWxlZ2F0ZSAoRG9tYWluUmVjb3JkIHgpIHsgcmV0dXJuIHguSG9zdDsgfSkpCiAgICAgICAg
ICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBpZiAoci5BY3Rpb24gIT0gUm91
dGVBY3Rpb24uRGlyZWN0IHx8IHIuTWFudWFsTG9jaykKICAgICAgICAgICAgICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCJ7MH1cdHsxfVx0
ezJ9XHR7M31cdHs0fVxyXG4iLCByLkhvc3QsIChpbnQpci5BY3Rpb24sIHIuTWFudWFsTG9jaywg
KHIuUmVhc29uID8/ICIiKS5SZXBsYWNlKCJcdCIsICIgIiksIHIuVXBkYXRlZFV0Yyk7CiAgICAg
ICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAg
ICAgICAgRmlsZS5Xcml0ZUFsbFRleHQoX2RiUGF0aCwgc2IuVG9TdHJpbmcoKSwgRW5jb2Rpbmcu
VVRGOCk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBjYXRjaCB7IH0KICAgICAg
ICAgICAgfQogICAgICAgIH0KCiAgICAgICAgcHVibGljIHZvaWQgU3RhcnQoKQogICAgICAgIHsK
ICAgICAgICAgICAgX3J1bm5pbmcgPSB0cnVlOwogICAgICAgICAgICBfbGlzdGVuZXIgPSBuZXcg
VGNwTGlzdGVuZXIoSVBBZGRyZXNzLkxvb3BiYWNrLCBDb25maWcuTGlzdGVuUG9ydCk7CiAgICAg
ICAgICAgIF9saXN0ZW5lci5TdGFydCg1MTIpOwogICAgICAgICAgICBXaW5Qcm94eUd1YXJkLkFw
cGx5KENvbmZpZy5Nb2RlLCBDb25maWcuTGlzdGVuUG9ydCk7CgogICAgICAgICAgICBOZXR3b3Jr
Q2hhbmdlLk5ldHdvcmtBZGRyZXNzQ2hhbmdlZCArPSBPbk5ldHdvcmtDaGFuZ2VkOwogICAgICAg
ICAgICBOZXR3b3JrQ2hhbmdlLk5ldHdvcmtBdmFpbGFiaWxpdHlDaGFuZ2VkICs9IE9uTmV0d29y
a0F2YWlsYWJpbGl0eUNoYW5nZWQ7CgogICAgICAgICAgICBGaXJlQW5kRm9yZ2V0KFRhc2suUnVu
KGRlbGVnYXRlIHsgQWNjZXB0TG9vcCgpOyB9KSk7CiAgICAgICAgICAgIEZpcmVBbmRGb3JnZXQo
VGFzay5SdW4oZGVsZWdhdGUgeyBBdXRvbm9tb3VzV2F0Y2hkb2dMb29wKCk7IH0pKTsKICAgICAg
ICB9CgogICAgICAgIHB1YmxpYyB2b2lkIFN0b3AoKQogICAgICAgIHsKICAgICAgICAgICAgX3J1
bm5pbmcgPSBmYWxzZTsKICAgICAgICAgICAgdHJ5IHsgTmV0d29ya0NoYW5nZS5OZXR3b3JrQWRk
cmVzc0NoYW5nZWQgLT0gT25OZXR3b3JrQ2hhbmdlZDsgfSBjYXRjaCB7IH0KICAgICAgICAgICAg
dHJ5IHsgTmV0d29ya0NoYW5nZS5OZXR3b3JrQXZhaWxhYmlsaXR5Q2hhbmdlZCAtPSBPbk5ldHdv
cmtBdmFpbGFiaWxpdHlDaGFuZ2VkOyB9IGNhdGNoIHsgfQogICAgICAgICAgICB0cnkgeyBpZiAo
X2xpc3RlbmVyICE9IG51bGwpIF9saXN0ZW5lci5TdG9wKCk7IH0gY2F0Y2ggeyB9CiAgICAgICAg
ICAgIFdpblByb3h5R3VhcmQuUmVzdG9yZSgpOwogICAgICAgICAgICBTYXZlQ29uZmlnKCk7CiAg
ICAgICAgICAgIFNhdmVEYigpOwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSB2b2lkIE9uTmV0
d29ya0NoYW5nZWQob2JqZWN0IHNlbmRlciwgRXZlbnRBcmdzIGUpCiAgICAgICAgewogICAgICAg
ICAgICBGaXJlQW5kRm9yZ2V0KFRhc2suUnVuKGRlbGVnYXRlIHsgSGFuZGxlTmV0d29ya1RvcG9s
b2d5Q2hhbmdlKCJOZXR3b3JrQWRkcmVzc0NoYW5nZWQiKTsgfSkpOwogICAgICAgIH0KCiAgICAg
ICAgcHJpdmF0ZSB2b2lkIE9uTmV0d29ya0F2YWlsYWJpbGl0eUNoYW5nZWQob2JqZWN0IHNlbmRl
ciwgTmV0d29ya0F2YWlsYWJpbGl0eUV2ZW50QXJncyBlKQogICAgICAgIHsKICAgICAgICAgICAg
aWYgKGUuSXNBdmFpbGFibGUpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIEZpcmVBbmRG
b3JnZXQoVGFzay5SdW4oZGVsZWdhdGUgeyBIYW5kbGVOZXR3b3JrVG9wb2xvZ3lDaGFuZ2UoIk5l
dHdvcmtBdmFpbGFibGUiKTsgfSkpOwogICAgICAgICAgICB9CiAgICAgICAgfQoKICAgICAgICBw
cml2YXRlIHZvaWQgSGFuZGxlTmV0d29ya1RvcG9sb2d5Q2hhbmdlKHN0cmluZyB0cmlnZ2VyKQog
ICAgICAgIHsKICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIFRo
cmVhZC5TbGVlcCgyNTAwKTsKICAgICAgICAgICAgICAgIGlmICghX3J1bm5pbmcpIHJldHVybjsK
ICAgICAgICAgICAgICAgIHN0cmluZyBuZXdTaWcgPSBTeXN0ZW1Ub29scy5HZXRQcmltYXJ5R2F0
ZXdheVNpZ25hdHVyZSgpOwogICAgICAgICAgICAgICAgaWYgKCFzdHJpbmcuSXNOdWxsT3JFbXB0
eShuZXdTaWcpICYmIG5ld1NpZyAhPSBfbGFzdEdhdGV3YXlTaWcpCiAgICAgICAgICAgICAgICB7
CiAgICAgICAgICAgICAgICAgICAgX2xhc3RHYXRld2F5U2lnID0gbmV3U2lnOwogICAgICAgICAg
ICAgICAgICAgIGlmIChDb25maWcuQXV0b0R5bmFtaWNNdHUpCiAgICAgICAgICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgICAgICAgICBpbnQgbSA9IFN5c3RlbVRvb2xzLkFwcGx5RHluYW1p
Y1BhdGhNdHUoKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKG0gPiAwKSBMb2dFdmVudCgi
U1lTVEVNIiwgMCwgIkFVVE8tTVRVIiwgdHJpZ2dlciArICIgLT4gTG9ja2VkIFBhdGggTVRVPSIg
KyBtKTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgZm9yZWFjaCAo
S2V5VmFsdWVQYWlyPHN0cmluZywgRG9tYWluUmVjb3JkPiBrdiBpbiBfZG9tYWlucykKICAgICAg
ICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmICgha3YuVmFsdWUuTWFu
dWFsTG9jayAmJiBrdi5WYWx1ZS5BY3Rpb24gPT0gUm91dGVBY3Rpb24uRGlyZWN0KQogICAgICAg
ICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBEb21haW5SZWNv
cmQgZHVtbXk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBfZG9tYWlucy5UcnlSZW1vdmUo
a3YuS2V5LCBvdXQgZHVtbXkpOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAg
ICAgICAgICAgfQogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgRW5zdXJlQ2xlYW5F
Z3Jlc3NBdXRvbm9tb3VzKGZhbHNlKTsKICAgICAgICAgICAgfQogICAgICAgICAgICBjYXRjaCB7
IH0KICAgICAgICB9CgogICAgICAgIHByaXZhdGUgYXN5bmMgdm9pZCBBdXRvbm9tb3VzV2F0Y2hk
b2dMb29wKCkKICAgICAgICB7CiAgICAgICAgICAgIHRyeSB7IGF3YWl0IFRhc2suRGVsYXkoMTUw
MCkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOyB9IGNhdGNoIHsgcmV0dXJuOyB9CiAgICAgICAgICAg
IEVuc3VyZUNsZWFuRWdyZXNzQXV0b25vbW91cyhmYWxzZSk7CgogICAgICAgICAgICB3aGlsZSAo
X3J1bm5pbmcpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHRyeSB7IGF3YWl0IFRhc2su
RGVsYXkoNDUwMDApLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsgfSBjYXRjaCB7IGJyZWFrOyB9CiAg
ICAgICAgICAgICAgICBpZiAoIV9ydW5uaW5nKSBicmVhazsKICAgICAgICAgICAgICAgIHRyeQog
ICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIGlmIChDb25maWcuTW9kZSAhPSBQ
cm94eU1vZGUuRGlyZWN0T25seSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAg
ICAgICAgICAgIFdpblByb3h5R3VhcmQuQXBwbHkoQ29uZmlnLk1vZGUsIENvbmZpZy5MaXN0ZW5Q
b3J0KTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgRW5zdXJlQ2xl
YW5FZ3Jlc3NBdXRvbm9tb3VzKGZhbHNlKTsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAg
ICAgIGNhdGNoIHsgfQogICAgICAgICAgICB9CiAgICAgICAgfQoKICAgICAgICBwdWJsaWMgc3Ry
aW5nIEVuc3VyZUNsZWFuRWdyZXNzQXV0b25vbW91cyhib29sIGZvcmNlUm90YXRlU3N0cCkKICAg
ICAgICB7CiAgICAgICAgICAgIGlmIChfd2F0Y2hkb2dCdXN5KSByZXR1cm4gIkVncmVzcyB3YXRj
aGRvZyBhbHJlYWR5IHJ1bm5pbmcuIjsKICAgICAgICAgICAgbG9jayAoX2VncmVzc0xvY2spCiAg
ICAgICAgICAgIHsKICAgICAgICAgICAgICAgIF93YXRjaGRvZ0J1c3kgPSB0cnVlOwogICAgICAg
ICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgaWYgKENv
bmZpZy5FZ3Jlc3MgPT0gRWdyZXNzVHlwZS5EaXJlY3RPbmx5KQogICAgICAgICAgICAgICAgICAg
IHsKICAgICAgICAgICAgICAgICAgICAgICAgX2FjdGl2ZU5pYyA9IG51bGw7CiAgICAgICAgICAg
ICAgICAgICAgICAgIF9sYXN0U3RhdHVzTXNnID0gIkRpcmVjdC1Pbmx5IG1vZGUgKG5vIGJ5cGFz
cyBlZ3Jlc3MpLiI7CiAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybiBfbGFzdFN0YXR1c01z
ZzsKICAgICAgICAgICAgICAgICAgICB9CgogICAgICAgICAgICAgICAgICAgIGlmIChDb25maWcu
RWdyZXNzID09IEVncmVzc1R5cGUuU29ja3M1IHx8IENvbmZpZy5FZ3Jlc3MgPT0gRWdyZXNzVHlw
ZS5IdHRwQ29ubmVjdCkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAg
ICAgIF9sYXN0U3RhdHVzTXNnID0gc3RyaW5nLkZvcm1hdCgiQ3VzdG9tIHswfSBlZ3Jlc3MgYWN0
aXZlICh7MX06ezJ9KS4iLCBDb25maWcuRWdyZXNzLCBDb25maWcuVXBzdHJlYW1Ib3N0LCBDb25m
aWcuVXBzdHJlYW1Qb3J0KTsKICAgICAgICAgICAgICAgICAgICAgICAgcmV0dXJuIF9sYXN0U3Rh
dHVzTXNnOwogICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgTGlzdDxT
ZWNvbmRhcnlOaWNJbmZvPiBuaWNzID0gU3lzdGVtVG9vbHMuRGlzY292ZXJTZWNvbmRhcnlJbnRl
cmZhY2VzKCk7CiAgICAgICAgICAgICAgICAgICAgU2Vjb25kYXJ5TmljSW5mbyBwaG9uZU5pYyA9
IG5pY3MuRmlyc3RPckRlZmF1bHQoZGVsZWdhdGUgKFNlY29uZGFyeU5pY0luZm8gbikgeyByZXR1
cm4gbi5Jc1Bob25lT3JVc2I7IH0pOwogICAgICAgICAgICAgICAgICAgIGlmIChwaG9uZU5pYyAh
PSBudWxsKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgU3lz
dGVtVG9vbHMuRW5zdXJlSGlnaE1ldHJpY0lzb2xhdGlvbihwaG9uZU5pYyk7CiAgICAgICAgICAg
ICAgICAgICAgICAgIF9hY3RpdmVOaWMgPSBwaG9uZU5pYzsKICAgICAgICAgICAgICAgICAgICAg
ICAgX2FjdGl2ZVJlbGF5SG9zdCA9ICIiOwogICAgICAgICAgICAgICAgICAgICAgICBfbGFzdFN0
YXR1c01zZyA9IHN0cmluZy5Gb3JtYXQoIlplcm8tQVBJIEppby9VU0IgTklDIGlzb2xhdGVkIGF0
IG1ldHJpYyA5MDAwOiB7MH0gKHsxfSkuIE5vcm1hbCBzaXRlcyA9IEJTTkwsIGJsb2NrZWQgc2l0
ZXMgPSBKaW8uIiwgcGhvbmVOaWMuTmFtZSwgcGhvbmVOaWMuSVB2NCk7CiAgICAgICAgICAgICAg
ICAgICAgICAgIHJldHVybiBfbGFzdFN0YXR1c01zZzsKICAgICAgICAgICAgICAgICAgICB9Cgog
ICAgICAgICAgICAgICAgICAgIGlmIChDb25maWcuRWdyZXNzID09IEVncmVzc1R5cGUuSW50ZXJm
YWNlQmluZCAmJiAhc3RyaW5nLklzTnVsbE9yV2hpdGVTcGFjZShDb25maWcuU2Vjb25kYXJ5SWZO
YW1lKSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIFNlY29u
ZGFyeU5pY0luZm8gY2hvc2VuID0gbmljcy5GaXJzdE9yRGVmYXVsdChkZWxlZ2F0ZSAoU2Vjb25k
YXJ5TmljSW5mbyBuKSB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICByZXR1cm4gbi5OYW1l
LkVxdWFscyhDb25maWcuU2Vjb25kYXJ5SWZOYW1lLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJ
Z25vcmVDYXNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgICAg
ICAgICAgIGlmIChjaG9zZW4gIT0gbnVsbCkKICAgICAgICAgICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgICAgICAgICAgU3lzdGVtVG9vbHMuRW5zdXJlSGlnaE1ldHJpY0lzb2xh
dGlvbihjaG9zZW4pOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgX2FjdGl2ZU5pYyA9IGNo
b3NlbjsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIF9sYXN0U3RhdHVzTXNnID0gc3RyaW5n
LkZvcm1hdCgiSXNvbGF0ZWQgc2Vjb25kYXJ5IE5JQyBhY3RpdmU6IHswfSAoezF9LCBtZXRyaWMg
OTAwMCkuIiwgY2hvc2VuLk5hbWUsIGNob3Nlbi5JUHY0KTsKICAgICAgICAgICAgICAgICAgICAg
ICAgICAgIHJldHVybiBfbGFzdFN0YXR1c01zZzsKICAgICAgICAgICAgICAgICAgICAgICAgfQog
ICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgaWYgKENvbmZpZy5FZ3Jl
c3MgPT0gRWdyZXNzVHlwZS5BdXRvICYmIENvbmZpZy5BdXRvU3N0cEZhbGxiYWNrKQogICAgICAg
ICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgU2Vjb25kYXJ5TmljSW5mbyBl
eGlzdGluZ1ZwbiA9IG5pY3MuRmlyc3RPckRlZmF1bHQoZGVsZWdhdGUgKFNlY29uZGFyeU5pY0lu
Zm8gbikgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgcmV0dXJuIG4uTmFtZS5FcXVhbHMo
Ik5ldEZvcmdlLVNwbGl0IiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdub3JlQ2FzZSkgfHwg
bi5Jc1ZwbjsKICAgICAgICAgICAgICAgICAgICAgICAgfSk7CiAgICAgICAgICAgICAgICAgICAg
ICAgIGlmIChleGlzdGluZ1ZwbiAhPSBudWxsICYmICFmb3JjZVJvdGF0ZVNzdHApCiAgICAgICAg
ICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGRvdWJsZSBtYnBz
OwogICAgICAgICAgICAgICAgICAgICAgICAgICAgaW50IHR0ZmI7CiAgICAgICAgICAgICAgICAg
ICAgICAgICAgICBpZiAoU3lzdGVtVG9vbHMuVmVyaWZ5TmljQ29ubmVjdGl2aXR5QW5kU3BlZWQo
ZXhpc3RpbmdWcG4sIG91dCBtYnBzLCBvdXQgdHRmYikpCiAgICAgICAgICAgICAgICAgICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgU3lzdGVtVG9vbHMuRW5zdXJl
SGlnaE1ldHJpY0lzb2xhdGlvbihleGlzdGluZ1Zwbik7CiAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgX2FjdGl2ZU5pYyA9IGV4aXN0aW5nVnBuOwogICAgICAgICAgICAgICAgICAgICAg
ICAgICAgICAgIHJldHVybiBfbGFzdFN0YXR1c01zZzsKICAgICAgICAgICAgICAgICAgICAgICAg
ICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1w
dHkoX2FjdGl2ZVJlbGF5SG9zdCkpIF9iYWRSZWxheXMuQWRkKF9hY3RpdmVSZWxheUhvc3QpOwog
ICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChmb3Jj
ZVJvdGF0ZVNzdHAgJiYgIXN0cmluZy5Jc051bGxPckVtcHR5KF9hY3RpdmVSZWxheUhvc3QpKQog
ICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBfYmFk
UmVsYXlzLkFkZChfYWN0aXZlUmVsYXlIb3N0KTsKICAgICAgICAgICAgICAgICAgICAgICAgfQog
ICAgICAgICAgICAgICAgICAgICAgICBpZiAoX2JhZFJlbGF5cy5Db3VudCA+IDI1KSBfYmFkUmVs
YXlzLkNsZWFyKCk7CgogICAgICAgICAgICAgICAgICAgICAgICBTZWNvbmRhcnlOaWNJbmZvIG5l
d05pYzsKICAgICAgICAgICAgICAgICAgICAgICAgc3RyaW5nIHJlbGF5VXNlZDsKICAgICAgICAg
ICAgICAgICAgICAgICAgc3RyaW5nIG1zZyA9IFN5c3RlbVRvb2xzLkRpYWxJc29sYXRlZFNwbGl0
U3N0cCgiIiwgX2JhZFJlbGF5cywgb3V0IG5ld05pYywgb3V0IHJlbGF5VXNlZCk7CiAgICAgICAg
ICAgICAgICAgICAgICAgIF9hY3RpdmVOaWMgPSBuZXdOaWM7CiAgICAgICAgICAgICAgICAgICAg
ICAgIF9hY3RpdmVSZWxheUhvc3QgPSByZWxheVVzZWQgPz8gIiI7CiAgICAgICAgICAgICAgICAg
ICAgICAgIF9sYXN0U3RhdHVzTXNnID0gbXNnOwogICAgICAgICAgICAgICAgICAgICAgICBMb2dF
dmVudCgiRUdSRVNTIiwgMCwgKG5ld05pYyAhPSBudWxsID8gIlNQTElULVNTVFAiIDogIkRJUkVD
VC1GQUxMQkFDSyIpLCBtc2cpOwogICAgICAgICAgICAgICAgICAgICAgICByZXR1cm4gbXNnOwog
ICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgX2FjdGl2ZU5pYyA9IG51
bGw7CiAgICAgICAgICAgICAgICAgICAgX2xhc3RTdGF0dXNNc2cgPSAiTm8gc2Vjb25kYXJ5IGJ5
cGFzcyBlZ3Jlc3MgYWN0aXZlOyBkaXJlY3QgQlNOTCArIERQSS1TcGxpdCBhY3RpdmUuIjsKICAg
ICAgICAgICAgICAgICAgICByZXR1cm4gX2xhc3RTdGF0dXNNc2c7CiAgICAgICAgICAgICAgICB9
CiAgICAgICAgICAgICAgICBmaW5hbGx5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAg
ICAgICAgX3dhdGNoZG9nQnVzeSA9IGZhbHNlOwogICAgICAgICAgICAgICAgfQogICAgICAgICAg
ICB9CiAgICAgICAgfQoKICAgICAgICBwcml2YXRlIGFzeW5jIHZvaWQgQWNjZXB0TG9vcCgpCiAg
ICAgICAgewogICAgICAgICAgICB3aGlsZSAoX3J1bm5pbmcpCiAgICAgICAgICAgIHsKICAgICAg
ICAgICAgICAgIFRjcENsaWVudCBjbGllbnQgPSBudWxsOwogICAgICAgICAgICAgICAgYm9vbCBm
YWlsZWQgPSBmYWxzZTsKICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgIGNsaWVudCA9IGF3YWl0IF9saXN0ZW5lci5BY2NlcHRUY3BDbGllbnRB
c3luYygpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICBjbGllbnQu
Tm9EZWxheSA9IHRydWU7CiAgICAgICAgICAgICAgICAgICAgY2xpZW50LlJlY2VpdmVCdWZmZXJT
aXplID0gMjYyMTQ0OwogICAgICAgICAgICAgICAgICAgIGNsaWVudC5TZW5kQnVmZmVyU2l6ZSA9
IDI2MjE0NDsKICAgICAgICAgICAgICAgICAgICBUY3BDbGllbnQgY2FwdHVyZWQgPSBjbGllbnQ7
CiAgICAgICAgICAgICAgICAgICAgVGhyZWFkUG9vbC5RdWV1ZVVzZXJXb3JrSXRlbShkZWxlZ2F0
ZSB7IEZpcmVBbmRGb3JnZXQoSGFuZGxlQ2xpZW50QXN5bmMoY2FwdHVyZWQpKTsgfSk7CiAgICAg
ICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBjYXRjaAogICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgIGlmIChjbGllbnQgIT0gbnVsbCkgeyB0cnkgeyBjbGllbnQuQ2xvc2Uo
KTsgfSBjYXRjaCB7IH0gfQogICAgICAgICAgICAgICAgICAgIGlmICghX3J1bm5pbmcpIGJyZWFr
OwogICAgICAgICAgICAgICAgICAgIGZhaWxlZCA9IHRydWU7CiAgICAgICAgICAgICAgICB9CiAg
ICAgICAgICAgICAgICBpZiAoZmFpbGVkKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAg
ICAgICAgIHRyeSB7IGF3YWl0IFRhc2suRGVsYXkoNTApLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsg
fSBjYXRjaCB7IGJyZWFrOyB9CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAg
ICB9CgogICAgICAgIHByaXZhdGUgdm9pZCBMb2dFdmVudChzdHJpbmcgaG9zdCwgaW50IHBvcnQs
IHN0cmluZyBwYXRoLCBzdHJpbmcgbm90ZSkKICAgICAgICB7CiAgICAgICAgICAgIFRyYWZmaWNF
dmVudCBldiA9IG5ldyBUcmFmZmljRXZlbnQoKTsKICAgICAgICAgICAgZXYuVGltZSA9IERhdGVU
aW1lLk5vdy5Ub1N0cmluZygiSEg6bW06c3MiKTsKICAgICAgICAgICAgZXYuSG9zdCA9IGhvc3Q7
CiAgICAgICAgICAgIGV2LlBvcnQgPSBwb3J0OwogICAgICAgICAgICBldi5QYXRoID0gcGF0aDsK
ICAgICAgICAgICAgZXYuTm90ZSA9IG5vdGU7CiAgICAgICAgICAgIF9ldmVudHMuRW5xdWV1ZShl
dik7CiAgICAgICAgICAgIFRyYWZmaWNFdmVudCB0cmFzaDsKICAgICAgICAgICAgd2hpbGUgKF9l
dmVudHMuQ291bnQgPiA4MCkgX2V2ZW50cy5UcnlEZXF1ZXVlKG91dCB0cmFzaCk7CiAgICAgICAg
fQoKICAgICAgICBwcml2YXRlIHN0YXRpYyBzdHJpbmcgR2V0QXBleERvbWFpbihzdHJpbmcgaG9z
dCkKICAgICAgICB7CiAgICAgICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShob3N0KSkg
cmV0dXJuICIiOwogICAgICAgICAgICBJUEFkZHJlc3MgaXA7CiAgICAgICAgICAgIGlmIChJUEFk
ZHJlc3MuVHJ5UGFyc2UoaG9zdCwgb3V0IGlwKSkgcmV0dXJuIGhvc3Q7CiAgICAgICAgICAgIHN0
cmluZ1tdIHBhcnRzID0gaG9zdC5Ub0xvd2VySW52YXJpYW50KCkuU3BsaXQoJy4nKTsKICAgICAg
ICAgICAgaWYgKHBhcnRzLkxlbmd0aCA8PSAyKSByZXR1cm4gaG9zdC5Ub0xvd2VySW52YXJpYW50
KCk7CiAgICAgICAgICAgIHN0cmluZyB0bGQgPSBwYXJ0c1twYXJ0cy5MZW5ndGggLSAxXTsKICAg
ICAgICAgICAgc3RyaW5nIHNsZCA9IHBhcnRzW3BhcnRzLkxlbmd0aCAtIDJdOwogICAgICAgICAg
ICBpZiAoKHNsZCA9PSAiY28iIHx8IHNsZCA9PSAiY29tIiB8fCBzbGQgPT0gIm9yZyIgfHwgc2xk
ID09ICJuZXQiIHx8IHNsZCA9PSAiZ292IiB8fCBzbGQgPT0gImFjIikgJiYgcGFydHMuTGVuZ3Ro
ID49IDMgJiYgdGxkLkxlbmd0aCA9PSAyKQogICAgICAgICAgICAgICAgcmV0dXJuIHBhcnRzW3Bh
cnRzLkxlbmd0aCAtIDNdICsgIi4iICsgc2xkICsgIi4iICsgdGxkOwogICAgICAgICAgICByZXR1
cm4gc2xkICsgIi4iICsgdGxkOwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSBSb3V0ZUFjdGlv
biBMb29rdXBBY3Rpb24oc3RyaW5nIGhvc3QsIG91dCBib29sIGtub3duKQogICAgICAgIHsKICAg
ICAgICAgICAga25vd24gPSBmYWxzZTsKICAgICAgICAgICAgc3RyaW5nIGggPSBob3N0LlRvTG93
ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAgRG9tYWluUmVjb3JkIHJlYzsKICAgICAgICAgICAg
aWYgKF9kb21haW5zLlRyeUdldFZhbHVlKGgsIG91dCByZWMpKQogICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICBrbm93biA9IHRydWU7CiAgICAgICAgICAgICAgICByZXR1cm4gcmVjLkFjdGlv
bjsKICAgICAgICAgICAgfQogICAgICAgICAgICBzdHJpbmcgYXBleCA9IEdldEFwZXhEb21haW4o
aCk7CiAgICAgICAgICAgIGlmICghc3RyaW5nLklzTnVsbE9yRW1wdHkoYXBleCkgJiYgYXBleCAh
PSBoICYmIF9kb21haW5zLlRyeUdldFZhbHVlKGFwZXgsIG91dCByZWMpKQogICAgICAgICAgICB7
CiAgICAgICAgICAgICAgICBpZiAocmVjLkFjdGlvbiAhPSBSb3V0ZUFjdGlvbi5EaXJlY3QgfHwg
cmVjLk1hbnVhbExvY2spCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAga25v
d24gPSB0cnVlOwogICAgICAgICAgICAgICAgICAgIHJldHVybiByZWMuQWN0aW9uOwogICAgICAg
ICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIHJldHVybiBDb25maWcuRHBpU3Bs
aXRPbkRpcmVjdCA/IFJvdXRlQWN0aW9uLkRwaVNwbGl0IDogUm91dGVBY3Rpb24uRGlyZWN0Owog
ICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSBib29sIElzRWdyZXNzUmVhZHkoKQogICAgICAgIHsK
ICAgICAgICAgICAgaWYgKENvbmZpZy5FZ3Jlc3MgPT0gRWdyZXNzVHlwZS5EaXJlY3RPbmx5KSBy
ZXR1cm4gZmFsc2U7CiAgICAgICAgICAgIGlmIChDb25maWcuRWdyZXNzID09IEVncmVzc1R5cGUu
U29ja3M1IHx8IENvbmZpZy5FZ3Jlc3MgPT0gRWdyZXNzVHlwZS5IdHRwQ29ubmVjdCkKICAgICAg
ICAgICAgICAgIHJldHVybiAhc3RyaW5nLklzTnVsbE9yV2hpdGVTcGFjZShDb25maWcuVXBzdHJl
YW1Ib3N0KSAmJiBDb25maWcuVXBzdHJlYW1Qb3J0ID4gMDsKICAgICAgICAgICAgcmV0dXJuIF9h
Y3RpdmVOaWMgIT0gbnVsbDsKICAgICAgICB9CgogICAgICAgIHByaXZhdGUgdm9pZCBQcm9tb3Rl
RG9tYWluKHN0cmluZyBob3N0LCBSb3V0ZUFjdGlvbiBhY3Rpb24sIHN0cmluZyByZWFzb24sIGJv
b2wgbWFudWFsKQogICAgICAgIHsKICAgICAgICAgICAgc3RyaW5nIGggPSBob3N0LlRvTG93ZXJJ
bnZhcmlhbnQoKTsKICAgICAgICAgICAgRG9tYWluUmVjb3JkIGV4aXN0aW5nOwogICAgICAgICAg
ICBpZiAoIW1hbnVhbCAmJiBfZG9tYWlucy5UcnlHZXRWYWx1ZShoLCBvdXQgZXhpc3RpbmcpICYm
IGV4aXN0aW5nLk1hbnVhbExvY2spIHJldHVybjsKCiAgICAgICAgICAgIERvbWFpblJlY29yZCBy
ZWMgPSBuZXcgRG9tYWluUmVjb3JkKCk7CiAgICAgICAgICAgIHJlYy5Ib3N0ID0gaDsKICAgICAg
ICAgICAgcmVjLkFjdGlvbiA9IGFjdGlvbjsKICAgICAgICAgICAgcmVjLlJlYXNvbiA9IHJlYXNv
bjsKICAgICAgICAgICAgcmVjLk1hbnVhbExvY2sgPSBtYW51YWw7CiAgICAgICAgICAgIHJlYy5V
cGRhdGVkVXRjID0gRGF0ZVRpbWUuVXRjTm93LlRpY2tzOwogICAgICAgICAgICBfZG9tYWluc1to
XSA9IHJlYzsKCiAgICAgICAgICAgIGlmIChhY3Rpb24gPT0gUm91dGVBY3Rpb24uQnlwYXNzKQog
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBzdHJpbmcgYXBleCA9IEdldEFwZXhEb21haW4o
aCk7CiAgICAgICAgICAgICAgICBEb21haW5SZWNvcmQgYXBleEV4OwogICAgICAgICAgICAgICAg
aWYgKCFzdHJpbmcuSXNOdWxsT3JFbXB0eShhcGV4KSAmJiBhcGV4ICE9IGggJiYgKCFfZG9tYWlu
cy5UcnlHZXRWYWx1ZShhcGV4LCBvdXQgYXBleEV4KSB8fCAhYXBleEV4Lk1hbnVhbExvY2spKQog
ICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIERvbWFpblJlY29yZCBhciA9IG5l
dyBEb21haW5SZWNvcmQoKTsKICAgICAgICAgICAgICAgICAgICBhci5Ib3N0ID0gYXBleDsKICAg
ICAgICAgICAgICAgICAgICBhci5BY3Rpb24gPSBSb3V0ZUFjdGlvbi5CeXBhc3M7CiAgICAgICAg
ICAgICAgICAgICAgYXIuUmVhc29uID0gcmVhc29uICsgIiAodmlhICIgKyBoICsgIikiOwogICAg
ICAgICAgICAgICAgICAgIGFyLk1hbnVhbExvY2sgPSBtYW51YWw7CiAgICAgICAgICAgICAgICAg
ICAgYXIuVXBkYXRlZFV0YyA9IHJlYy5VcGRhdGVkVXRjOwogICAgICAgICAgICAgICAgICAgIF9k
b21haW5zW2FwZXhdID0gYXI7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0KICAgICAg
ICAgICAgU2F2ZURiKCk7CiAgICAgICAgfQoKICAgICAgICBwcml2YXRlIHZvaWQgVHJpZ2dlckFz
eW5jV2FmU2hhZG93UHJvYmUoc3RyaW5nIGhvc3QpCiAgICAgICAgewogICAgICAgICAgICBpZiAo
IUNvbmZpZy5BdXRvUHJvYmVXYWYpIHJldHVybjsKICAgICAgICAgICAgc3RyaW5nIGggPSBob3N0
LlRvTG93ZXJJbnZhcmlhbnQoKTsKICAgICAgICAgICAgSVBBZGRyZXNzIGlwOwogICAgICAgICAg
ICBpZiAoSVBBZGRyZXNzLlRyeVBhcnNlKGgsIG91dCBpcCkpIHJldHVybjsKICAgICAgICAgICAg
aWYgKGggPT0gImxvY2FsaG9zdCIgfHwgaC5FbmRzV2l0aCgiLmxvY2FsIikpIHJldHVybjsKICAg
ICAgICAgICAgaWYgKCFfcHJvYmluZy5UcnlBZGQoaCwgMSkpIHJldHVybjsKCiAgICAgICAgICAg
IEZpcmVBbmRGb3JnZXQoVGFzay5SdW4oZGVsZWdhdGUKICAgICAgICAgICAgewogICAgICAgICAg
ICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgSHR0cFdlYlJl
cXVlc3QgcmVxID0gKEh0dHBXZWJSZXF1ZXN0KVdlYlJlcXVlc3QuQ3JlYXRlKCJodHRwczovLyIg
KyBoICsgIi8iKTsKICAgICAgICAgICAgICAgICAgICByZXEuUHJveHkgPSBudWxsOwogICAgICAg
ICAgICAgICAgICAgIHJlcS5BdXRvbWF0aWNEZWNvbXByZXNzaW9uID0gRGVjb21wcmVzc2lvbk1l
dGhvZHMuR1ppcCB8IERlY29tcHJlc3Npb25NZXRob2RzLkRlZmxhdGU7CiAgICAgICAgICAgICAg
ICAgICAgcmVxLk1ldGhvZCA9ICJHRVQiOwogICAgICAgICAgICAgICAgICAgIHJlcS5UaW1lb3V0
ID0gMzUwMDsKICAgICAgICAgICAgICAgICAgICByZXEuUmVhZFdyaXRlVGltZW91dCA9IDM1MDA7
CiAgICAgICAgICAgICAgICAgICAgcmVxLkFsbG93QXV0b1JlZGlyZWN0ID0gdHJ1ZTsKICAgICAg
ICAgICAgICAgICAgICByZXEuTWF4aW11bUF1dG9tYXRpY1JlZGlyZWN0aW9ucyA9IDM7CiAgICAg
ICAgICAgICAgICAgICAgcmVxLlVzZXJBZ2VudCA9ICJNb3ppbGxhLzUuMCAoV2luZG93cyBOVCAx
MC4wOyBXaW42NDsgeDY0KSBBcHBsZVdlYktpdC81MzcuMzYgKEtIVE1MLCBsaWtlIEdlY2tvKSBD
aHJvbWUvMTMxLjAuMC4wIFNhZmFyaS81MzcuMzYiOwoKICAgICAgICAgICAgICAgICAgICBpbnQg
c3RhdHVzQ29kZSA9IDA7CiAgICAgICAgICAgICAgICAgICAgc3RyaW5nIGJvZHlTbmlwcGV0ID0g
IiI7CiAgICAgICAgICAgICAgICAgICAgc3RyaW5nIHhDYWNoZSA9ICIiOwoKICAgICAgICAgICAg
ICAgICAgICB0cnkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAg
IHVzaW5nIChIdHRwV2ViUmVzcG9uc2UgcmVzcCA9IChIdHRwV2ViUmVzcG9uc2UpcmVxLkdldFJl
c3BvbnNlKCkpCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAg
ICAgICAgIHN0YXR1c0NvZGUgPSAoaW50KXJlc3AuU3RhdHVzQ29kZTsKICAgICAgICAgICAgICAg
ICAgICAgICAgICAgIHhDYWNoZSA9IHJlc3AuSGVhZGVyc1siWC1DYWNoZSJdID8/ICIiOwogICAg
ICAgICAgICAgICAgICAgICAgICAgICAgYm9keVNuaXBwZXQgPSBSZWFkQm91bmRlZFRleHQocmVz
cC5HZXRSZXNwb25zZVN0cmVhbSgpLCAyNDU3Nik7CiAgICAgICAgICAgICAgICAgICAgICAgIH0K
ICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgY2F0Y2ggKFdlYkV4Y2Vw
dGlvbiB3ZXgpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBI
dHRwV2ViUmVzcG9uc2UgZXJyUmVzcCA9IHdleC5SZXNwb25zZSBhcyBIdHRwV2ViUmVzcG9uc2U7
CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChlcnJSZXNwICE9IG51bGwpCiAgICAgICAgICAg
ICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHVzaW5nIChlcnJSZXNw
KQogICAgICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAg
ICAgICAgIHN0YXR1c0NvZGUgPSAoaW50KWVyclJlc3AuU3RhdHVzQ29kZTsKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgICB4Q2FjaGUgPSBlcnJSZXNwLkhlYWRlcnNbIlgtQ2FjaGUiXSA/
PyAiIjsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBib2R5U25pcHBldCA9IFJlYWRC
b3VuZGVkVGV4dChlcnJSZXNwLkdldFJlc3BvbnNlU3RyZWFtKCksIDI0NTc2KTsKICAgICAgICAg
ICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAg
ICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgYm9vbCBoYXJkQmxvY2tlZCA9IGZhbHNl
OwogICAgICAgICAgICAgICAgICAgIHN0cmluZyByZWFzb24gPSAiQ2xlYW4gSFRUUCAiICsgc3Rh
dHVzQ29kZTsKCiAgICAgICAgICAgICAgICAgICAgaWYgKHN0YXR1c0NvZGUgPT0gNDAzIHx8IHN0
YXR1c0NvZGUgPT0gNDUxIHx8IHN0YXR1c0NvZGUgPT0gNTAzKQogICAgICAgICAgICAgICAgICAg
IHsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKFdhZkhhcmRCbG9ja1JlZ2V4LklzTWF0Y2go
Ym9keVNuaXBwZXQpKQogICAgICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAg
ICAgICAgICAgICBoYXJkQmxvY2tlZCA9IHRydWU7CiAgICAgICAgICAgICAgICAgICAgICAgICAg
ICByZWFzb24gPSAiQXV0by1XQUYgQmxvY2sgKEhUVFAgIiArIHN0YXR1c0NvZGUgKyAiKSI7CiAg
ICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgZWxzZSBpZiAo
eENhY2hlLkluZGV4T2YoIkVycm9yIGZyb20gY2xvdWRmcm9udCIsIFN0cmluZ0NvbXBhcmlzb24u
T3JkaW5hbElnbm9yZUNhc2UpID49IDApCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAg
ICAgICAgICAgICAgICAgICAgICAgIGhhcmRCbG9ja2VkID0gdHJ1ZTsKICAgICAgICAgICAgICAg
ICAgICAgICAgICAgIHJlYXNvbiA9ICJBdXRvLUNsb3VkRnJvbnQgNDAzIjsKICAgICAgICAgICAg
ICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAg
aWYgKGhhcmRCbG9ja2VkKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAg
ICAgICAgUHJvbW90ZURvbWFpbihoLCBSb3V0ZUFjdGlvbi5CeXBhc3MsIHJlYXNvbiwgZmFsc2Up
OwogICAgICAgICAgICAgICAgICAgICAgICBJbnRlcmxvY2tlZC5JbmNyZW1lbnQocmVmIF9hdXRv
RGV0ZWN0ZWRDb3VudCk7CiAgICAgICAgICAgICAgICAgICAgICAgIExvZ0V2ZW50KGgsIDQ0Mywg
IkFVVE8tTEVBUk4iLCByZWFzb24gKyAiIC0+IEJZUEFTUyBsb2NrZWQiKTsKICAgICAgICAgICAg
ICAgICAgICAgICAgaWYgKCFJc0VncmVzc1JlYWR5KCkpIEZpcmVBbmRGb3JnZXQoVGFzay5SdW4o
ZGVsZWdhdGUgeyBFbnN1cmVDbGVhbkVncmVzc0F1dG9ub21vdXMoZmFsc2UpOyB9KSk7CiAgICAg
ICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKHN0YXR1c0NvZGUg
PiAwKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgUHJvbW90
ZURvbWFpbihoLCBSb3V0ZUFjdGlvbi5EaXJlY3QsIHJlYXNvbiwgZmFsc2UpOwogICAgICAgICAg
ICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIGNhdGNoIHsgfQog
ICAgICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgIGJ5dGUgZHVtbXk7CiAgICAgICAgICAgICAgICAgICAgX3Byb2JpbmcuVHJ5UmVtb3ZlKGgs
IG91dCBkdW1teSk7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0pKTsKICAgICAgICB9
CgogICAgICAgIHByaXZhdGUgc3RhdGljIHN0cmluZyBSZWFkQm91bmRlZFRleHQoU3RyZWFtIHN0
cmVhbSwgaW50IG1heEJ5dGVzKQogICAgICAgIHsKICAgICAgICAgICAgaWYgKHN0cmVhbSA9PSBu
dWxsKSByZXR1cm4gIiI7CiAgICAgICAgICAgIGJ5dGVbXSBidWYgPSBuZXcgYnl0ZVs0MDk2XTsK
ICAgICAgICAgICAgaW50IHRvdGFsID0gMDsKICAgICAgICAgICAgdXNpbmcgKE1lbW9yeVN0cmVh
bSBtcyA9IG5ldyBNZW1vcnlTdHJlYW0oKSkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
aW50IG47CiAgICAgICAgICAgICAgICB3aGlsZSAodG90YWwgPCBtYXhCeXRlcyAmJiAobiA9IHN0
cmVhbS5SZWFkKGJ1ZiwgMCwgTWF0aC5NaW4oYnVmLkxlbmd0aCwgbWF4Qnl0ZXMgLSB0b3RhbCkp
KSA+IDApCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgbXMuV3JpdGUoYnVm
LCAwLCBuKTsKICAgICAgICAgICAgICAgICAgICB0b3RhbCArPSBuOwogICAgICAgICAgICAgICAg
fQogICAgICAgICAgICAgICAgcmV0dXJuIEVuY29kaW5nLlVURjguR2V0U3RyaW5nKG1zLlRvQXJy
YXkoKSk7CiAgICAgICAgICAgIH0KICAgICAgICB9CgogICAgICAgIHByaXZhdGUgYXN5bmMgVGFz
ayBIYW5kbGVDbGllbnRBc3luYyhUY3BDbGllbnQgY2xpZW50KQogICAgICAgIHsKICAgICAgICAg
ICAgdXNpbmcgKGNsaWVudCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgdHJ5CiAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgY2xpZW50LlJlY2VpdmVUaW1lb3V0ID0g
MzAwMDA7CiAgICAgICAgICAgICAgICAgICAgY2xpZW50LlNlbmRUaW1lb3V0ID0gMzAwMDA7CiAg
ICAgICAgICAgICAgICAgICAgTmV0d29ya1N0cmVhbSBjbGllbnRTdHJlYW0gPSBjbGllbnQuR2V0
U3RyZWFtKCk7CgogICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBoZWFkZXJCdWYgPSBuZXcgYnl0
ZVsxNjM4NF07CiAgICAgICAgICAgICAgICAgICAgaW50IGhlYWRlckxlbiA9IDA7CiAgICAgICAg
ICAgICAgICAgICAgaW50IGhlYWRlckVuZCA9IC0xOwogICAgICAgICAgICAgICAgICAgIHdoaWxl
IChoZWFkZXJMZW4gPCBoZWFkZXJCdWYuTGVuZ3RoKQogICAgICAgICAgICAgICAgICAgIHsKICAg
ICAgICAgICAgICAgICAgICAgICAgaW50IHIgPSBhd2FpdCBjbGllbnRTdHJlYW0uUmVhZEFzeW5j
KGhlYWRlckJ1ZiwgaGVhZGVyTGVuLCBoZWFkZXJCdWYuTGVuZ3RoIC0gaGVhZGVyTGVuKS5Db25m
aWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChyIDw9IDApIHJl
dHVybjsKICAgICAgICAgICAgICAgICAgICAgICAgaGVhZGVyTGVuICs9IHI7CiAgICAgICAgICAg
ICAgICAgICAgICAgIGhlYWRlckVuZCA9IEZpbmRIZWFkZXJFbmQoaGVhZGVyQnVmLCBoZWFkZXJM
ZW4pOwogICAgICAgICAgICAgICAgICAgICAgICBpZiAoaGVhZGVyRW5kID49IDApIGJyZWFrOwog
ICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICBpZiAoaGVhZGVyRW5kIDwg
MCkgcmV0dXJuOwoKICAgICAgICAgICAgICAgICAgICBzdHJpbmcgaGVhZGVyVGV4dCA9IEVuY29k
aW5nLkFTQ0lJLkdldFN0cmluZyhoZWFkZXJCdWYsIDAsIGhlYWRlckVuZCk7CiAgICAgICAgICAg
ICAgICAgICAgc3RyaW5nW10gbGluZXMgPSBoZWFkZXJUZXh0LlNwbGl0KG5ldyBzdHJpbmdbXSB7
ICJcclxuIiB9LCBTdHJpbmdTcGxpdE9wdGlvbnMuTm9uZSk7CiAgICAgICAgICAgICAgICAgICAg
aWYgKGxpbmVzLkxlbmd0aCA9PSAwKSByZXR1cm47CiAgICAgICAgICAgICAgICAgICAgc3RyaW5n
W10gcmVxTGluZSA9IGxpbmVzWzBdLlNwbGl0KCcgJyk7CiAgICAgICAgICAgICAgICAgICAgaWYg
KHJlcUxpbmUuTGVuZ3RoIDwgMykgcmV0dXJuOwoKICAgICAgICAgICAgICAgICAgICBzdHJpbmcg
bWV0aG9kID0gcmVxTGluZVswXS5Ub1VwcGVySW52YXJpYW50KCk7CiAgICAgICAgICAgICAgICAg
ICAgc3RyaW5nIHRhcmdldCA9IHJlcUxpbmVbMV07CgogICAgICAgICAgICAgICAgICAgIGlmICht
ZXRob2QgIT0gIkNPTk5FQ1QiICYmICh0YXJnZXQuU3RhcnRzV2l0aCgiLyIpIHx8IHRhcmdldC5T
dGFydHNXaXRoKCJodHRwOi8vMTI3LjAuMC4xIiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdu
b3JlQ2FzZSkgfHwgdGFyZ2V0LlN0YXJ0c1dpdGgoImh0dHA6Ly9sb2NhbGhvc3QiLCBTdHJpbmdD
b21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkpCiAgICAgICAgICAgICAgICAgICAgewogICAg
ICAgICAgICAgICAgICAgICAgICBzdHJpbmcgcGF0aEFuZFF1ZXJ5ID0gdGFyZ2V0OwogICAgICAg
ICAgICAgICAgICAgICAgICBpZiAodGFyZ2V0LlN0YXJ0c1dpdGgoImh0dHA6Ly8iLCBTdHJpbmdD
b21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkKICAgICAgICAgICAgICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgICAgICAgICAgICAgVXJpIHU7CiAgICAgICAgICAgICAgICAgICAgICAg
ICAgICBpZiAoVXJpLlRyeUNyZWF0ZSh0YXJnZXQsIFVyaUtpbmQuQWJzb2x1dGUsIG91dCB1KSkg
cGF0aEFuZFF1ZXJ5ID0gdS5QYXRoQW5kUXVlcnk7CiAgICAgICAgICAgICAgICAgICAgICAgIH0K
ICAgICAgICAgICAgICAgICAgICAgICAgaW50IGJvZHlTdGFydCA9IGhlYWRlckVuZCArIDQ7CiAg
ICAgICAgICAgICAgICAgICAgICAgIGludCBjb250ZW50TGVuID0gRXh0cmFjdENvbnRlbnRMZW5n
dGgobGluZXMpOwogICAgICAgICAgICAgICAgICAgICAgICBzdHJpbmcgcmVxQm9keSA9ICIiOwog
ICAgICAgICAgICAgICAgICAgICAgICBpZiAoY29udGVudExlbiA+IDAgJiYgY29udGVudExlbiA8
PSA2NTUzNikKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAg
ICAgICAgYnl0ZVtdIGJBcnIgPSBuZXcgYnl0ZVtjb250ZW50TGVuXTsKICAgICAgICAgICAgICAg
ICAgICAgICAgICAgIGludCBhbHJlYWR5ID0gTWF0aC5NaW4oaGVhZGVyTGVuIC0gYm9keVN0YXJ0
LCBjb250ZW50TGVuKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChhbHJlYWR5ID4g
MCkgQnVmZmVyLkJsb2NrQ29weShoZWFkZXJCdWYsIGJvZHlTdGFydCwgYkFyciwgMCwgYWxyZWFk
eSk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBpbnQgZ290ID0gYWxyZWFkeTsKICAgICAg
ICAgICAgICAgICAgICAgICAgICAgIHdoaWxlIChnb3QgPCBjb250ZW50TGVuKQogICAgICAgICAg
ICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGludCBy
ciA9IGF3YWl0IGNsaWVudFN0cmVhbS5SZWFkQXN5bmMoYkFyciwgZ290LCBjb250ZW50TGVuIC0g
Z290KS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICAgaWYgKHJyIDw9IDApIGJyZWFrOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIGdv
dCArPSBycjsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAg
ICAgICAgICAgIHJlcUJvZHkgPSBFbmNvZGluZy5VVEY4LkdldFN0cmluZyhiQXJyLCAwLCBnb3Qp
OwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgIGF3YWl0
IEhhbmRsZUxvY2FsQ29udHJvbEFzeW5jKGNsaWVudFN0cmVhbSwgbWV0aG9kLCBwYXRoQW5kUXVl
cnksIHJlcUJvZHkpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAg
ICAgcmV0dXJuOwogICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgc3Ry
aW5nIGRzdEhvc3Q7CiAgICAgICAgICAgICAgICAgICAgaW50IGRzdFBvcnQ7CiAgICAgICAgICAg
ICAgICAgICAgaWYgKG1ldGhvZCA9PSAiQ09OTkVDVCIpCiAgICAgICAgICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgICAgICAgICBQYXJzZUhvc3RQb3J0KHRhcmdldCwgNDQzLCBvdXQgZHN0
SG9zdCwgb3V0IGRzdFBvcnQpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAg
ICAgICBlbHNlCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBV
cmkgdTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKCFVcmkuVHJ5Q3JlYXRlKHRhcmdldCwg
VXJpS2luZC5BYnNvbHV0ZSwgb3V0IHUpKSByZXR1cm47CiAgICAgICAgICAgICAgICAgICAgICAg
IGRzdEhvc3QgPSB1Lkhvc3Q7CiAgICAgICAgICAgICAgICAgICAgICAgIGRzdFBvcnQgPSB1LlBv
cnQgPiAwID8gdS5Qb3J0IDogODA7CiAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAg
ICAgICAgIGlmIChzdHJpbmcuSXNOdWxsT3JFbXB0eShkc3RIb3N0KSkgcmV0dXJuOwoKICAgICAg
ICAgICAgICAgICAgICBib29sIGtub3duOwogICAgICAgICAgICAgICAgICAgIFJvdXRlQWN0aW9u
IGFjdGlvbiA9IExvb2t1cEFjdGlvbihkc3RIb3N0LCBvdXQga25vd24pOwogICAgICAgICAgICAg
ICAgICAgIGlmICgha25vd24gJiYgZHN0UG9ydCA9PSA0NDMpCiAgICAgICAgICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgICAgICAgICBUcmlnZ2VyQXN5bmNXYWZTaGFkb3dQcm9iZShkc3RI
b3N0KTsKICAgICAgICAgICAgICAgICAgICB9CgogICAgICAgICAgICAgICAgICAgIGJvb2wgdXNl
QnlwYXNzID0gKGFjdGlvbiA9PSBSb3V0ZUFjdGlvbi5CeXBhc3MgJiYgSXNFZ3Jlc3NSZWFkeSgp
KTsKICAgICAgICAgICAgICAgICAgICBib29sIHVzZURwaVNwbGl0ID0gKCF1c2VCeXBhc3MgJiYg
YWN0aW9uID09IFJvdXRlQWN0aW9uLkRwaVNwbGl0ICYmIGRzdFBvcnQgPT0gNDQzKTsKCiAgICAg
ICAgICAgICAgICAgICAgVGNwQ2xpZW50IHVwc3RyZWFtID0gbnVsbDsKICAgICAgICAgICAgICAg
ICAgICBzdHJpbmcgcGF0aFRhZyA9ICJESVJFQ1QiOwogICAgICAgICAgICAgICAgICAgIHN0cmlu
ZyBlcnJEZXRhaWwgPSBudWxsOwoKICAgICAgICAgICAgICAgICAgICB0cnkKICAgICAgICAgICAg
ICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmICh1c2VCeXBhc3MpCiAgICAgICAg
ICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHVwc3RyZWFtID0g
YXdhaXQgRGlhbEJ5cGFzc1Vwc3RyZWFtQXN5bmMoZHN0SG9zdCwgZHN0UG9ydCkuQ29uZmlndXJl
QXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgcGF0aFRhZyA9IChfYWN0
aXZlTmljICE9IG51bGwgJiYgX2FjdGl2ZU5pYy5Jc1Bob25lT3JVc2IpID8gIkJZUEFTUyhKSU8v
VVNCKSIgOiAiQllQQVNTKCIgKyBDb25maWcuRWdyZXNzICsgIikiOwogICAgICAgICAgICAgICAg
ICAgICAgICAgICAgSW50ZXJsb2NrZWQuSW5jcmVtZW50KHJlZiBfYnlwYXNzQ291bnQpOwogICAg
ICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgICAgIGVsc2UKICAgICAg
ICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgdXBzdHJlYW0g
PSBhd2FpdCBEaWFsRGlyZWN0QXN5bmMoZHN0SG9zdCwgZHN0UG9ydCwgNTUwMCkuQ29uZmlndXJl
QXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgcGF0aFRhZyA9IHVzZURw
aVNwbGl0ID8gIkRQSS1TUExJVCIgOiAiRElSRUNUIjsKICAgICAgICAgICAgICAgICAgICAgICAg
ICAgIGlmICh1c2VEcGlTcGxpdCkgSW50ZXJsb2NrZWQuSW5jcmVtZW50KHJlZiBfZHBpU3BsaXRD
b3VudCk7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBlbHNlIEludGVybG9ja2VkLkluY3Jl
bWVudChyZWYgX2RpcmVjdENvdW50KTsKICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAg
ICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICBjYXRjaCAoRXhjZXB0aW9uIGV4KQog
ICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgZXJyRGV0YWlsID0g
ZXguTWVzc2FnZTsKICAgICAgICAgICAgICAgICAgICB9CgogICAgICAgICAgICAgICAgICAgIGlm
ICh1cHN0cmVhbSA9PSBudWxsKQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAg
ICAgICAgICAgaWYgKCF1c2VCeXBhc3MgJiYgSXNFZ3Jlc3NSZWFkeSgpKQogICAgICAgICAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICB0cnkKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICB1cHN0cmVh
bSA9IGF3YWl0IERpYWxCeXBhc3NVcHN0cmVhbUFzeW5jKGRzdEhvc3QsIGRzdFBvcnQpLkNvbmZp
Z3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBwYXRoVGFn
ID0gIkFVVE8tRkFJTE9WRVItQllQQVNTIjsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg
ICBJbnRlcmxvY2tlZC5JbmNyZW1lbnQocmVmIF9ieXBhc3NDb3VudCk7CiAgICAgICAgICAgICAg
ICAgICAgICAgICAgICAgICAgUHJvbW90ZURvbWFpbihkc3RIb3N0LCBSb3V0ZUFjdGlvbi5CeXBh
c3MsICJEaXJlY3QgVENQIGJsb2NrICgiICsgZXJyRGV0YWlsICsgIikiLCBmYWxzZSk7CiAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgICAgTG9nRXZlbnQoZHN0SG9zdCwgZHN0UG9ydCwgcGF0
aFRhZywgIkRpcmVjdCBmYWlsZWQ7IGF1dG8tcm91dGVkIHZpYSBjbGVhbiBlZ3Jlc3MiKTsKICAg
ICAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgICAgIGNh
dGNoIChFeGNlcHRpb24gZXgyKQogICAgICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAg
ICAgICAgICAgICAgICAgICAgICAgICAgIFNlbmRTaW1wbGVIdHRwKGNsaWVudFN0cmVhbSwgNTAy
LCAiQmFkIEdhdGV3YXkiLCAiRGlyZWN0IGFuZCBieXBhc3MgZmFpbGVkOiAiICsgZXgyLk1lc3Nh
Z2UpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAg
ICAgICAgICAgICBlbHNlIGlmICh1c2VCeXBhc3MpCiAgICAgICAgICAgICAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgICAgICAgICAg
ICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHVwc3RyZWFtID0gYXdhaXQgRGlh
bERpcmVjdEFzeW5jKGRzdEhvc3QsIGRzdFBvcnQsIDYwMDApLkNvbmZpZ3VyZUF3YWl0KGZhbHNl
KTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBwYXRoVGFnID0gIkZBTExCQUNLLURJ
UkVDVCI7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgTG9nRXZlbnQoZHN0SG9zdCwg
ZHN0UG9ydCwgcGF0aFRhZywgIkJ5cGFzcyBmYWlsZWQgKCIgKyBlcnJEZXRhaWwgKyAiKTsgZmVs
bCBiYWNrIHRvIERpcmVjdCIpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAg
ICAgICAgICAgICAgICAgICAgICAgY2F0Y2gKICAgICAgICAgICAgICAgICAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBTZW5kU2ltcGxlSHR0cChjbGllbnRTdHJl
YW0sIDUwMiwgIkJhZCBHYXRld2F5IiwgIkJ5cGFzcyBhbmQgZGlyZWN0IGNvbm5lY3Rpb24gZmFp
bGVkLiIpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAg
ICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAg
ICAgICAgICAgICAgICBlbHNlCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgIFNlbmRTaW1wbGVIdHRwKGNsaWVudFN0cmVhbSwgNTAyLCAiQmFkIEdh
dGV3YXkiLCAiRGlyZWN0IGNvbm5lY3Rpb24gZmFpbGVkOiAiICsgZXJyRGV0YWlsKTsKICAgICAg
ICAgICAgICAgICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAgICAgICAgICAgICAgfQog
ICAgICAgICAgICAgICAgICAgIH0KCiAgICAgICAgICAgICAgICAgICAgdXNpbmcgKHVwc3RyZWFt
KQogICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgdXBzdHJlYW0u
Tm9EZWxheSA9IHRydWU7CiAgICAgICAgICAgICAgICAgICAgICAgIHVwc3RyZWFtLlJlY2VpdmVC
dWZmZXJTaXplID0gMjYyMTQ0OwogICAgICAgICAgICAgICAgICAgICAgICB1cHN0cmVhbS5TZW5k
QnVmZmVyU2l6ZSA9IDI2MjE0NDsKICAgICAgICAgICAgICAgICAgICAgICAgTmV0d29ya1N0cmVh
bSB1cFN0cmVhbSA9IHVwc3RyZWFtLkdldFN0cmVhbSgpOwoKICAgICAgICAgICAgICAgICAgICAg
ICAgaWYgKG1ldGhvZCA9PSAiQ09OTkVDVCIpCiAgICAgICAgICAgICAgICAgICAgICAgIHsKICAg
ICAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBva1Jlc3AgPSBFbmNvZGluZy5BU0NJSS5H
ZXRCeXRlcygiSFRUUC8xLjEgMjAwIENvbm5lY3Rpb24gRXN0YWJsaXNoZWRcclxuUHJveHktQWdl
bnQ6IE5ldEZvcmdlLzIuMFxyXG5cclxuIik7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBh
d2FpdCBjbGllbnRTdHJlYW0uV3JpdGVBc3luYyhva1Jlc3AsIDAsIG9rUmVzcC5MZW5ndGgpLkNv
bmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGlmIChwYXRo
VGFnICE9ICJESVJFQ1QiKSBMb2dFdmVudChkc3RIb3N0LCBkc3RQb3J0LCBwYXRoVGFnLCAiQ29u
bmVjdGVkIik7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBhd2FpdCBTcGxpY2VCaWRpcmVj
dGlvbmFsQXN5bmMoY2xpZW50LCB1cHN0cmVhbSwgY2xpZW50U3RyZWFtLCB1cFN0cmVhbSwgdXNl
RHBpU3BsaXQpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAg
fQogICAgICAgICAgICAgICAgICAgICAgICBlbHNlCiAgICAgICAgICAgICAgICAgICAgICAgIHsK
ICAgICAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSByZXdyaXR0ZW4gPSBSZXdyaXRlSHR0
cFJlcXVlc3QoaGVhZGVyQnVmLCBoZWFkZXJMZW4sIGhlYWRlckVuZCwgbGluZXMpOwogICAgICAg
ICAgICAgICAgICAgICAgICAgICAgYXdhaXQgdXBTdHJlYW0uV3JpdGVBc3luYyhyZXdyaXR0ZW4s
IDAsIHJld3JpdHRlbi5MZW5ndGgpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAg
ICAgICAgICAgICAgICAgIGF3YWl0IFNwbGljZUJpZGlyZWN0aW9uYWxBc3luYyhjbGllbnQsIHVw
c3RyZWFtLCBjbGllbnRTdHJlYW0sIHVwU3RyZWFtLCBmYWxzZSkuQ29uZmlndXJlQXdhaXQoZmFs
c2UpOwogICAgICAgICAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICAgICAgfQogICAg
ICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgY2F0Y2ggeyB9CiAgICAgICAgICAgIH0KICAg
ICAgICB9CgogICAgICAgIHByaXZhdGUgYXN5bmMgVGFzazxUY3BDbGllbnQ+IERpYWxEaXJlY3RB
c3luYyhzdHJpbmcgaG9zdCwgaW50IHBvcnQsIGludCB0aW1lb3V0TXMpCiAgICAgICAgewogICAg
ICAgICAgICBJUEFkZHJlc3NbXSBhZGRycyA9IGF3YWl0IERucy5HZXRIb3N0QWRkcmVzc2VzQXN5
bmMoaG9zdCkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICBJUEFkZHJlc3MgdGFy
Z2V0SXAgPSBudWxsOwogICAgICAgICAgICBmb3JlYWNoIChJUEFkZHJlc3MgYSBpbiBhZGRycykK
ICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKGEuQWRkcmVzc0ZhbWlseSA9PSBBZGRy
ZXNzRmFtaWx5LkludGVyTmV0d29yaykgeyB0YXJnZXRJcCA9IGE7IGJyZWFrOyB9CiAgICAgICAg
ICAgIH0KICAgICAgICAgICAgaWYgKHRhcmdldElwID09IG51bGwgJiYgYWRkcnMuTGVuZ3RoID4g
MCkgdGFyZ2V0SXAgPSBhZGRyc1swXTsKICAgICAgICAgICAgaWYgKHRhcmdldElwID09IG51bGwp
IHRocm93IG5ldyBTb2NrZXRFeGNlcHRpb24oMTEwMDEpOwoKICAgICAgICAgICAgVGNwQ2xpZW50
IHRjcCA9IG5ldyBUY3BDbGllbnQodGFyZ2V0SXAuQWRkcmVzc0ZhbWlseSk7CiAgICAgICAgICAg
IHRjcC5Ob0RlbGF5ID0gdHJ1ZTsKICAgICAgICAgICAgVGFzayBjdCA9IHRjcC5Db25uZWN0QXN5
bmModGFyZ2V0SXAsIHBvcnQpOwogICAgICAgICAgICBpZiAoYXdhaXQgVGFzay5XaGVuQW55KGN0
LCBUYXNrLkRlbGF5KHRpbWVvdXRNcykpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKSAhPSBjdCkKICAg
ICAgICAgICAgewogICAgICAgICAgICAgICAgdHJ5IHsgdGNwLkNsb3NlKCk7IH0gY2F0Y2ggeyB9
CiAgICAgICAgICAgICAgICB0aHJvdyBuZXcgVGltZW91dEV4Y2VwdGlvbigiRGlyZWN0IGNvbm5l
Y3QgdGltZW91dCIpOwogICAgICAgICAgICB9CiAgICAgICAgICAgIGF3YWl0IGN0LkNvbmZpZ3Vy
ZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgcmV0dXJuIHRjcDsKICAgICAgICB9CgogICAgICAg
IHByaXZhdGUgYXN5bmMgVGFzazxUY3BDbGllbnQ+IERpYWxCeXBhc3NVcHN0cmVhbUFzeW5jKHN0
cmluZyBkc3RIb3N0LCBpbnQgZHN0UG9ydCkKICAgICAgICB7CiAgICAgICAgICAgIGlmIChDb25m
aWcuRWdyZXNzID09IEVncmVzc1R5cGUuQXV0byB8fCBDb25maWcuRWdyZXNzID09IEVncmVzc1R5
cGUuSW50ZXJmYWNlQmluZCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgU2Vjb25kYXJ5
TmljSW5mbyBuaWMgPSBfYWN0aXZlTmljOwogICAgICAgICAgICAgICAgaWYgKG5pYyA9PSBudWxs
KSB0aHJvdyBuZXcgSW52YWxpZE9wZXJhdGlvbkV4Y2VwdGlvbigiTm8gc2Vjb25kYXJ5IE5JQyBh
Y3RpdmUiKTsKCiAgICAgICAgICAgICAgICBJUEFkZHJlc3NbXSBhZGRycyA9IGF3YWl0IERucy5H
ZXRIb3N0QWRkcmVzc2VzQXN5bmMoZHN0SG9zdCkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAg
ICAgICAgICAgICAgSVBBZGRyZXNzIHRhcmdldElwID0gbnVsbDsKICAgICAgICAgICAgICAgIGZv
cmVhY2ggKElQQWRkcmVzcyBhIGluIGFkZHJzKQogICAgICAgICAgICAgICAgewogICAgICAgICAg
ICAgICAgICAgIGlmIChhLkFkZHJlc3NGYW1pbHkgPT0gQWRkcmVzc0ZhbWlseS5JbnRlck5ldHdv
cmspIHsgdGFyZ2V0SXAgPSBhOyBicmVhazsgfQogICAgICAgICAgICAgICAgfQogICAgICAgICAg
ICAgICAgaWYgKHRhcmdldElwID09IG51bGwpIHRocm93IG5ldyBTb2NrZXRFeGNlcHRpb24oMTEw
MDEpOwoKICAgICAgICAgICAgICAgIFRjcENsaWVudCB0Y3AgPSBuZXcgVGNwQ2xpZW50KEFkZHJl
c3NGYW1pbHkuSW50ZXJOZXR3b3JrKTsKICAgICAgICAgICAgICAgIHRjcC5Ob0RlbGF5ID0gdHJ1
ZTsKICAgICAgICAgICAgICAgIGlmICghTmF0aXZlV2luMzIuQmluZFNvY2tldFRvSW50ZXJmYWNl
KHRjcC5DbGllbnQsIG5pYy5JZkluZGV4LCBuaWMuSVB2NCkpCiAgICAgICAgICAgICAgICB7CiAg
ICAgICAgICAgICAgICAgICAgdGNwLkNsb3NlKCk7CiAgICAgICAgICAgICAgICAgICAgdGhyb3cg
bmV3IEludmFsaWRPcGVyYXRpb25FeGNlcHRpb24oIklQX1VOSUNBU1RfSUYgYmluZCBmYWlsZWQg
b24gIiArIG5pYy5OYW1lKTsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIFRhc2sg
Y3QgPSB0Y3AuQ29ubmVjdEFzeW5jKHRhcmdldElwLCBkc3RQb3J0KTsKICAgICAgICAgICAgICAg
IGlmIChhd2FpdCBUYXNrLldoZW5BbnkoY3QsIFRhc2suRGVsYXkoODAwMCkpLkNvbmZpZ3VyZUF3
YWl0KGZhbHNlKSAhPSBjdCkKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICB0
cnkgeyB0Y3AuQ2xvc2UoKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgICAgICAgICB0aHJvdyBu
ZXcgVGltZW91dEV4Y2VwdGlvbigiTklDLWJvdW5kIGNvbm5lY3QgdGltZW91dCIpOwogICAgICAg
ICAgICAgICAgfQogICAgICAgICAgICAgICAgYXdhaXQgY3QuQ29uZmlndXJlQXdhaXQoZmFsc2Up
OwogICAgICAgICAgICAgICAgcmV0dXJuIHRjcDsKICAgICAgICAgICAgfQogICAgICAgICAgICBl
bHNlIGlmIChDb25maWcuRWdyZXNzID09IEVncmVzc1R5cGUuU29ja3M1KQogICAgICAgICAgICB7
CiAgICAgICAgICAgICAgICBUY3BDbGllbnQgdGNwID0gYXdhaXQgRGlhbERpcmVjdEFzeW5jKENv
bmZpZy5VcHN0cmVhbUhvc3QsIENvbmZpZy5VcHN0cmVhbVBvcnQsIDYwMDApLkNvbmZpZ3VyZUF3
YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgIHRyeQogICAgICAgICAgICAgICAgewogICAgICAg
ICAgICAgICAgICAgIE5ldHdvcmtTdHJlYW0gcyA9IHRjcC5HZXRTdHJlYW0oKTsKICAgICAgICAg
ICAgICAgICAgICBib29sIGhhc0F1dGggPSAhc3RyaW5nLklzTnVsbE9yRW1wdHkoQ29uZmlnLlVw
c3RyZWFtVXNlcik7CiAgICAgICAgICAgICAgICAgICAgYnl0ZVtdIGhlbGxvID0gaGFzQXV0aCA/
IG5ldyBieXRlW10geyA1LCAyLCAwLCAyIH0gOiBuZXcgYnl0ZVtdIHsgNSwgMSwgMCB9OwogICAg
ICAgICAgICAgICAgICAgIGF3YWl0IHMuV3JpdGVBc3luYyhoZWxsbywgMCwgaGVsbG8uTGVuZ3Ro
KS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgYnl0ZVtdIGhSZXNw
ID0gYXdhaXQgUmVhZEV4YWN0QXN5bmMocywgMikuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAg
ICAgICAgICAgICAgICAgIGlmIChoUmVzcFswXSAhPSA1IHx8IGhSZXNwWzFdID09IDB4RkYpIHRo
cm93IG5ldyBJT0V4Y2VwdGlvbigiU09DS1M1IGF1dGggcmVqZWN0ZWQiKTsKCiAgICAgICAgICAg
ICAgICAgICAgaWYgKGhSZXNwWzFdID09IDIpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAg
ICAgICAgICAgICAgICAgICBieXRlW10gdSA9IEVuY29kaW5nLlVURjguR2V0Qnl0ZXMoQ29uZmln
LlVwc3RyZWFtVXNlciA/PyAiIik7CiAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBwID0g
RW5jb2RpbmcuVVRGOC5HZXRCeXRlcyhDb25maWcuVXBzdHJlYW1QYXNzID8/ICIiKTsKICAgICAg
ICAgICAgICAgICAgICAgICAgYnl0ZVtdIGF1dGggPSBuZXcgYnl0ZVszICsgdS5MZW5ndGggKyBw
Lkxlbmd0aF07CiAgICAgICAgICAgICAgICAgICAgICAgIGF1dGhbMF0gPSAxOyBhdXRoWzFdID0g
KGJ5dGUpdS5MZW5ndGg7CiAgICAgICAgICAgICAgICAgICAgICAgIEJ1ZmZlci5CbG9ja0NvcHko
dSwgMCwgYXV0aCwgMiwgdS5MZW5ndGgpOwogICAgICAgICAgICAgICAgICAgICAgICBhdXRoWzIg
KyB1Lkxlbmd0aF0gPSAoYnl0ZSlwLkxlbmd0aDsKICAgICAgICAgICAgICAgICAgICAgICAgQnVm
ZmVyLkJsb2NrQ29weShwLCAwLCBhdXRoLCAzICsgdS5MZW5ndGgsIHAuTGVuZ3RoKTsKICAgICAg
ICAgICAgICAgICAgICAgICAgYXdhaXQgcy5Xcml0ZUFzeW5jKGF1dGgsIDAsIGF1dGguTGVuZ3Ro
KS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBh
UmVzcCA9IGF3YWl0IFJlYWRFeGFjdEFzeW5jKHMsIDIpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsK
ICAgICAgICAgICAgICAgICAgICAgICAgaWYgKGFSZXNwWzFdICE9IDApIHRocm93IG5ldyBJT0V4
Y2VwdGlvbigiU09DS1M1IGxvZ2luIGZhaWxlZCIpOwogICAgICAgICAgICAgICAgICAgIH0KCiAg
ICAgICAgICAgICAgICAgICAgYnl0ZVtdIGhvc3RCeXRlcyA9IEVuY29kaW5nLkFTQ0lJLkdldEJ5
dGVzKGRzdEhvc3QpOwogICAgICAgICAgICAgICAgICAgIGJ5dGVbXSByZXEgPSBuZXcgYnl0ZVs3
ICsgaG9zdEJ5dGVzLkxlbmd0aF07CiAgICAgICAgICAgICAgICAgICAgcmVxWzBdID0gNTsgcmVx
WzFdID0gMTsgcmVxWzJdID0gMDsgcmVxWzNdID0gMzsgcmVxWzRdID0gKGJ5dGUpaG9zdEJ5dGVz
Lkxlbmd0aDsKICAgICAgICAgICAgICAgICAgICBCdWZmZXIuQmxvY2tDb3B5KGhvc3RCeXRlcywg
MCwgcmVxLCA1LCBob3N0Qnl0ZXMuTGVuZ3RoKTsKICAgICAgICAgICAgICAgICAgICByZXFbNSAr
IGhvc3RCeXRlcy5MZW5ndGhdID0gKGJ5dGUpKChkc3RQb3J0ID4+IDgpICYgMHhGRik7CiAgICAg
ICAgICAgICAgICAgICAgcmVxWzYgKyBob3N0Qnl0ZXMuTGVuZ3RoXSA9IChieXRlKShkc3RQb3J0
ICYgMHhGRik7CiAgICAgICAgICAgICAgICAgICAgYXdhaXQgcy5Xcml0ZUFzeW5jKHJlcSwgMCwg
cmVxLkxlbmd0aCkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwoKICAgICAgICAgICAgICAgICAgICBi
eXRlW10gY0hlYWQgPSBhd2FpdCBSZWFkRXhhY3RBc3luYyhzLCA0KS5Db25maWd1cmVBd2FpdChm
YWxzZSk7CiAgICAgICAgICAgICAgICAgICAgaWYgKGNIZWFkWzFdICE9IDApIHRocm93IG5ldyBJ
T0V4Y2VwdGlvbigiU09DS1M1IGNvbm5lY3QgZXJyb3IgIiArIGNIZWFkWzFdKTsKICAgICAgICAg
ICAgICAgICAgICBpZiAoY0hlYWRbM10gPT0gMSkgYXdhaXQgUmVhZEV4YWN0QXN5bmMocywgNiku
Q29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgIGVsc2UgaWYgKGNIZWFk
WzNdID09IDQpIGF3YWl0IFJlYWRFeGFjdEFzeW5jKHMsIDE4KS5Db25maWd1cmVBd2FpdChmYWxz
ZSk7CiAgICAgICAgICAgICAgICAgICAgZWxzZSBpZiAoY0hlYWRbM10gPT0gMykKICAgICAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGJ5dGVbXSBsZW5CID0gYXdhaXQg
UmVhZEV4YWN0QXN5bmMocywgMSkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAg
ICAgICAgICAgICBhd2FpdCBSZWFkRXhhY3RBc3luYyhzLCBsZW5CWzBdICsgMikuQ29uZmlndXJl
QXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICBy
ZXR1cm4gdGNwOwogICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAgY2F0Y2gKICAgICAg
ICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICB0cnkgeyB0Y3AuQ2xvc2UoKTsgfSBjYXRj
aCB7IH0KICAgICAgICAgICAgICAgICAgICB0aHJvdzsKICAgICAgICAgICAgICAgIH0KICAgICAg
ICAgICAgfQogICAgICAgICAgICBlbHNlIGlmIChDb25maWcuRWdyZXNzID09IEVncmVzc1R5cGUu
SHR0cENvbm5lY3QpCiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIFRjcENsaWVudCB0Y3Ag
PSBhd2FpdCBEaWFsRGlyZWN0QXN5bmMoQ29uZmlnLlVwc3RyZWFtSG9zdCwgQ29uZmlnLlVwc3Ry
ZWFtUG9ydCwgNjAwMCkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgdHJ5
CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgTmV0d29ya1N0cmVhbSBzID0g
dGNwLkdldFN0cmVhbSgpOwogICAgICAgICAgICAgICAgICAgIFN0cmluZ0J1aWxkZXIgc2IgPSBu
ZXcgU3RyaW5nQnVpbGRlcigpOwogICAgICAgICAgICAgICAgICAgIHNiLkFwcGVuZEZvcm1hdCgi
Q09OTkVDVCB7MH06ezF9IEhUVFAvMS4xXHJcbkhvc3Q6IHswfTp7MX1cclxuIiwgZHN0SG9zdCwg
ZHN0UG9ydCk7CiAgICAgICAgICAgICAgICAgICAgaWYgKCFzdHJpbmcuSXNOdWxsT3JFbXB0eShD
b25maWcuVXBzdHJlYW1Vc2VyKSkKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAg
ICAgICAgICAgIHN0cmluZyBjcmVkID0gQ29udmVydC5Ub0Jhc2U2NFN0cmluZyhFbmNvZGluZy5V
VEY4LkdldEJ5dGVzKENvbmZpZy5VcHN0cmVhbVVzZXIgKyAiOiIgKyAoQ29uZmlnLlVwc3RyZWFt
UGFzcyA/PyAiIikpKTsKICAgICAgICAgICAgICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCJQ
cm94eS1BdXRob3JpemF0aW9uOiBCYXNpYyB7MH1cclxuIiwgY3JlZCk7CiAgICAgICAgICAgICAg
ICAgICAgfQogICAgICAgICAgICAgICAgICAgIHNiLkFwcGVuZCgiXHJcbiIpOwogICAgICAgICAg
ICAgICAgICAgIGJ5dGVbXSByZXFCID0gRW5jb2RpbmcuQVNDSUkuR2V0Qnl0ZXMoc2IuVG9TdHJp
bmcoKSk7CiAgICAgICAgICAgICAgICAgICAgYXdhaXQgcy5Xcml0ZUFzeW5jKHJlcUIsIDAsIHJl
cUIuTGVuZ3RoKS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgYnl0
ZVtdIHJlc3BCdWYgPSBuZXcgYnl0ZVs0MDk2XTsKICAgICAgICAgICAgICAgICAgICBpbnQgZ290
ID0gMDsKICAgICAgICAgICAgICAgICAgICB3aGlsZSAoZ290IDwgcmVzcEJ1Zi5MZW5ndGgpCiAg
ICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICBpbnQgciA9IGF3YWl0
IHMuUmVhZEFzeW5jKHJlc3BCdWYsIGdvdCwgcmVzcEJ1Zi5MZW5ndGggLSBnb3QpLkNvbmZpZ3Vy
ZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKHIgPD0gMCkgdGhyb3cg
bmV3IElPRXhjZXB0aW9uKCJVcHN0cmVhbSBIVFRQIGNsb3NlZCIpOwogICAgICAgICAgICAgICAg
ICAgICAgICBnb3QgKz0gcjsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKEZpbmRIZWFkZXJF
bmQocmVzcEJ1ZiwgZ290KSA+PSAwKSBicmVhazsKICAgICAgICAgICAgICAgICAgICB9CiAgICAg
ICAgICAgICAgICAgICAgc3RyaW5nIGZpcnN0TGluZSA9IEVuY29kaW5nLkFTQ0lJLkdldFN0cmlu
ZyhyZXNwQnVmLCAwLCBNYXRoLk1pbihnb3QsIDY0KSk7CiAgICAgICAgICAgICAgICAgICAgaWYg
KGZpcnN0TGluZS5JbmRleE9mKCIgMjAwIiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsKSA8IDAp
CiAgICAgICAgICAgICAgICAgICAgICAgIHRocm93IG5ldyBJT0V4Y2VwdGlvbigiVXBzdHJlYW0g
SFRUUCByZWplY3RlZDogIiArIGZpcnN0TGluZS5UcmltKCkpOwogICAgICAgICAgICAgICAgICAg
IHJldHVybiB0Y3A7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBjYXRjaAogICAg
ICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHRyeSB7IHRjcC5DbG9zZSgpOyB9IGNh
dGNoIHsgfQogICAgICAgICAgICAgICAgICAgIHRocm93OwogICAgICAgICAgICAgICAgfQogICAg
ICAgICAgICB9CiAgICAgICAgICAgIHRocm93IG5ldyBJbnZhbGlkT3BlcmF0aW9uRXhjZXB0aW9u
KCJObyBieXBhc3MgZWdyZXNzIGNvbmZpZ3VyZWQiKTsKICAgICAgICB9CgogICAgICAgIHByaXZh
dGUgc3RhdGljIGFzeW5jIFRhc2s8Ynl0ZVtdPiBSZWFkRXhhY3RBc3luYyhTdHJlYW0gcywgaW50
IGNvdW50KQogICAgICAgIHsKICAgICAgICAgICAgYnl0ZVtdIGJ1ZiA9IG5ldyBieXRlW2NvdW50
XTsKICAgICAgICAgICAgaW50IGdvdCA9IDA7CiAgICAgICAgICAgIHdoaWxlIChnb3QgPCBjb3Vu
dCkKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaW50IHIgPSBhd2FpdCBzLlJlYWRBc3lu
YyhidWYsIGdvdCwgY291bnQgLSBnb3QpLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAg
ICAgICAgIGlmIChyIDw9IDApIHRocm93IG5ldyBFbmRPZlN0cmVhbUV4Y2VwdGlvbigpOwogICAg
ICAgICAgICAgICAgZ290ICs9IHI7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgcmV0dXJuIGJ1
ZjsKICAgICAgICB9CgogICAgICAgIHByaXZhdGUgc3RhdGljIGFzeW5jIFRhc2sgU3BsaWNlQmlk
aXJlY3Rpb25hbEFzeW5jKFRjcENsaWVudCBjbGllbnQsIFRjcENsaWVudCB1cHN0cmVhbSwgTmV0
d29ya1N0cmVhbSBjbGllbnRTdHJlYW0sIE5ldHdvcmtTdHJlYW0gdXBTdHJlYW0sIGJvb2wgc3Bs
aXRGaXJzdFRsc0NsaWVudEhlbGxvKQogICAgICAgIHsKICAgICAgICAgICAgVGFzayBjMnUgPSBU
YXNrLlJ1bihhc3luYyBkZWxlZ2F0ZQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBieXRl
W10gYnVmID0gbmV3IGJ5dGVbMTMxMDcyXTsKICAgICAgICAgICAgICAgIGJvb2wgZmlyc3QgPSB0
cnVlOwogICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAg
ICAgICAgd2hpbGUgKHRydWUpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgICAgICBpbnQgbiA9IGF3YWl0IGNsaWVudFN0cmVhbS5SZWFkQXN5bmMoYnVmLCAwLCBidWYu
TGVuZ3RoKS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgICAgICAgICAgICAgICAgIGlm
IChuIDw9IDApIGJyZWFrOwogICAgICAgICAgICAgICAgICAgICAgICBpZiAoZmlyc3QgJiYgc3Bs
aXRGaXJzdFRsc0NsaWVudEhlbGxvICYmIG4gPiAxMCAmJiBidWZbMF0gPT0gMHgxNiAmJiBidWZb
MV0gPT0gMHgwMykKICAgICAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAg
ICAgICAgICAgZmlyc3QgPSBmYWxzZTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIGF3YWl0
IHVwU3RyZWFtLldyaXRlQXN5bmMoYnVmLCAwLCAyKS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAg
ICAgICAgICAgICAgICAgICAgICAgICAgICBhd2FpdCB1cFN0cmVhbS5GbHVzaEFzeW5jKCkuQ29u
ZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgYXdhaXQgdXBT
dHJlYW0uV3JpdGVBc3luYyhidWYsIDIsIG4gLSAyKS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAg
ICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgICAgICAgICAgZWxzZQogICAg
ICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBmaXJzdCA9
IGZhbHNlOwogICAgICAgICAgICAgICAgICAgICAgICAgICAgYXdhaXQgdXBTdHJlYW0uV3JpdGVB
c3luYyhidWYsIDAsIG4pLkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAg
ICAgICAgfQogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAg
ICAgICAgIGNhdGNoIHsgfQogICAgICAgICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAg
ewogICAgICAgICAgICAgICAgICAgIHRyeSB7IHVwc3RyZWFtLkNsaWVudC5TaHV0ZG93bihTb2Nr
ZXRTaHV0ZG93bi5TZW5kKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAg
ICAgfSk7CgogICAgICAgICAgICBUYXNrIHUyYyA9IFRhc2suUnVuKGFzeW5jIGRlbGVnYXRlCiAg
ICAgICAgICAgIHsKICAgICAgICAgICAgICAgIGJ5dGVbXSBidWYgPSBuZXcgYnl0ZVsxMzEwNzJd
OwogICAgICAgICAgICAgICAgdHJ5CiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAg
ICAgd2hpbGUgKHRydWUpCiAgICAgICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAg
ICAgICBpbnQgbiA9IGF3YWl0IHVwU3RyZWFtLlJlYWRBc3luYyhidWYsIDAsIGJ1Zi5MZW5ndGgp
LkNvbmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgICAgICAgICAgaWYgKG4gPD0g
MCkgYnJlYWs7CiAgICAgICAgICAgICAgICAgICAgICAgIGF3YWl0IGNsaWVudFN0cmVhbS5Xcml0
ZUFzeW5jKGJ1ZiwgMCwgbikuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAg
ICAgIH0KICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAgIGNhdGNoIHsgfQogICAgICAg
ICAgICAgICAgZmluYWxseQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHRy
eSB7IGNsaWVudC5DbGllbnQuU2h1dGRvd24oU29ja2V0U2h1dGRvd24uU2VuZCk7IH0gY2F0Y2gg
eyB9CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgIH0pOwoKICAgICAgICAgICAgYXdhaXQg
VGFzay5XaGVuQWxsKGMydSwgdTJjKS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAgICAgICAgfQoK
ICAgICAgICBwcml2YXRlIHN0YXRpYyBpbnQgRmluZEhlYWRlckVuZChieXRlW10gYnVmLCBpbnQg
bGVuKQogICAgICAgIHsKICAgICAgICAgICAgZm9yIChpbnQgaSA9IDA7IGkgPD0gbGVuIC0gNDsg
aSsrKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpZiAoYnVmW2ldID09IDEzICYmIGJ1
ZltpICsgMV0gPT0gMTAgJiYgYnVmW2kgKyAyXSA9PSAxMyAmJiBidWZbaSArIDNdID09IDEwKSBy
ZXR1cm4gaTsKICAgICAgICAgICAgfQogICAgICAgICAgICByZXR1cm4gLTE7CiAgICAgICAgfQoK
ICAgICAgICBwcml2YXRlIHN0YXRpYyBpbnQgRXh0cmFjdENvbnRlbnRMZW5ndGgoc3RyaW5nW10g
bGluZXMpCiAgICAgICAgewogICAgICAgICAgICBmb3JlYWNoIChzdHJpbmcgbCBpbiBsaW5lcykK
ICAgICAgICAgICAgewogICAgICAgICAgICAgICAgaWYgKGwuU3RhcnRzV2l0aCgiQ29udGVudC1M
ZW5ndGg6IiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdub3JlQ2FzZSkpCiAgICAgICAgICAg
ICAgICB7CiAgICAgICAgICAgICAgICAgICAgaW50IHY7CiAgICAgICAgICAgICAgICAgICAgaWYg
KGludC5UcnlQYXJzZShsLlN1YnN0cmluZygxNSkuVHJpbSgpLCBvdXQgdikpIHJldHVybiB2Owog
ICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIHJldHVybiAwOwogICAg
ICAgIH0KCiAgICAgICAgcHJpdmF0ZSBzdGF0aWMgdm9pZCBQYXJzZUhvc3RQb3J0KHN0cmluZyB0
YXJnZXQsIGludCBkZWZhdWx0UG9ydCwgb3V0IHN0cmluZyBob3N0LCBvdXQgaW50IHBvcnQpCiAg
ICAgICAgewogICAgICAgICAgICBob3N0ID0gIiI7CiAgICAgICAgICAgIHBvcnQgPSBkZWZhdWx0
UG9ydDsKICAgICAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPckVtcHR5KHRhcmdldCkpIHJldHVy
bjsKICAgICAgICAgICAgaW50IGlkeCA9IHRhcmdldC5MYXN0SW5kZXhPZignOicpOwogICAgICAg
ICAgICBpZiAoaWR4ID4gMCAmJiB0YXJnZXRbMF0gIT0gJ1snKQogICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICBob3N0ID0gdGFyZ2V0LlN1YnN0cmluZygwLCBpZHgpLlRyaW0oKTsKICAgICAg
ICAgICAgICAgIGludCBwOwogICAgICAgICAgICAgICAgaWYgKGludC5UcnlQYXJzZSh0YXJnZXQu
U3Vic3RyaW5nKGlkeCArIDEpLCBvdXQgcCkgJiYgcCA+IDAgJiYgcCA8PSA2NTUzNSkgcG9ydCA9
IHA7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgZWxzZQogICAgICAgICAgICB7CiAgICAgICAg
ICAgICAgICBob3N0ID0gdGFyZ2V0LlRyaW0oKTsKICAgICAgICAgICAgfQogICAgICAgIH0KCiAg
ICAgICAgcHJpdmF0ZSBzdGF0aWMgYnl0ZVtdIFJld3JpdGVIdHRwUmVxdWVzdChieXRlW10gcmF3
LCBpbnQgdG90YWxMZW4sIGludCBoZWFkZXJFbmQsIHN0cmluZ1tdIGxpbmVzKQogICAgICAgIHsK
ICAgICAgICAgICAgc3RyaW5nW10gcGFydHMgPSBsaW5lc1swXS5TcGxpdCgnICcpOwogICAgICAg
ICAgICBVcmkgdTsKICAgICAgICAgICAgc3RyaW5nIG9yaWdpblBhdGggPSBwYXJ0c1sxXTsKICAg
ICAgICAgICAgaWYgKFVyaS5UcnlDcmVhdGUocGFydHNbMV0sIFVyaUtpbmQuQWJzb2x1dGUsIG91
dCB1KSkgb3JpZ2luUGF0aCA9IHUuUGF0aEFuZFF1ZXJ5OwogICAgICAgICAgICBTdHJpbmdCdWls
ZGVyIHNiID0gbmV3IFN0cmluZ0J1aWxkZXIoKTsKICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0
KCJ7MH0gezF9IHsyfVxyXG4iLCBwYXJ0c1swXSwgb3JpZ2luUGF0aCwgcGFydHNbMl0pOwogICAg
ICAgICAgICBmb3IgKGludCBpID0gMTsgaSA8IGxpbmVzLkxlbmd0aDsgaSsrKQogICAgICAgICAg
ICB7CiAgICAgICAgICAgICAgICBpZiAobGluZXNbaV0uU3RhcnRzV2l0aCgiUHJveHktQ29ubmVj
dGlvbjoiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgY29udGludWU7CiAg
ICAgICAgICAgICAgICBpZiAobGluZXNbaV0uU3RhcnRzV2l0aCgiUHJveHktQXV0aG9yaXphdGlv
bjoiLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgY29udGludWU7CiAgICAg
ICAgICAgICAgICBzYi5BcHBlbmQobGluZXNbaV0pLkFwcGVuZCgiXHJcbiIpOwogICAgICAgICAg
ICB9CiAgICAgICAgICAgIHNiLkFwcGVuZCgiXHJcbiIpOwogICAgICAgICAgICBieXRlW10gaGVh
ZEIgPSBFbmNvZGluZy5BU0NJSS5HZXRCeXRlcyhzYi5Ub1N0cmluZygpKTsKICAgICAgICAgICAg
aW50IGJvZHlPZmYgPSBoZWFkZXJFbmQgKyA0OwogICAgICAgICAgICBpbnQgYm9keVJlbSA9IHRv
dGFsTGVuIC0gYm9keU9mZjsKICAgICAgICAgICAgaWYgKGJvZHlSZW0gPD0gMCkgcmV0dXJuIGhl
YWRCOwogICAgICAgICAgICBieXRlW10gZnVsbCA9IG5ldyBieXRlW2hlYWRCLkxlbmd0aCArIGJv
ZHlSZW1dOwogICAgICAgICAgICBCdWZmZXIuQmxvY2tDb3B5KGhlYWRCLCAwLCBmdWxsLCAwLCBo
ZWFkQi5MZW5ndGgpOwogICAgICAgICAgICBCdWZmZXIuQmxvY2tDb3B5KHJhdywgYm9keU9mZiwg
ZnVsbCwgaGVhZEIuTGVuZ3RoLCBib2R5UmVtKTsKICAgICAgICAgICAgcmV0dXJuIGZ1bGw7CiAg
ICAgICAgfQoKICAgICAgICBwcml2YXRlIHN0YXRpYyB2b2lkIFNlbmRTaW1wbGVIdHRwKFN0cmVh
bSBzLCBpbnQgY29kZSwgc3RyaW5nIHN0YXR1cywgc3RyaW5nIGJvZHksIHN0cmluZyBjb250ZW50
VHlwZSA9ICJ0ZXh0L3BsYWluOyBjaGFyc2V0PXV0Zi04IikKICAgICAgICB7CiAgICAgICAgICAg
IHRyeQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBieXRlW10gYiA9IEVuY29kaW5nLlVU
RjguR2V0Qnl0ZXMoYm9keSA/PyAiIik7CiAgICAgICAgICAgICAgICBzdHJpbmcgaGRyID0gc3Ry
aW5nLkZvcm1hdCgKICAgICAgICAgICAgICAgICAgICAiSFRUUC8xLjEgezB9IHsxfVxyXG5Db250
ZW50LVR5cGU6IHsyfVxyXG5Db250ZW50LUxlbmd0aDogezN9XHJcbkNhY2hlLUNvbnRyb2w6IG5v
LXN0b3JlXHJcbkNvbm5lY3Rpb246IGNsb3NlXHJcblxyXG4iLAogICAgICAgICAgICAgICAgICAg
IGNvZGUsIHN0YXR1cywgY29udGVudFR5cGUsIGIuTGVuZ3RoKTsKICAgICAgICAgICAgICAgIGJ5
dGVbXSBoYiA9IEVuY29kaW5nLkFTQ0lJLkdldEJ5dGVzKGhkcik7CiAgICAgICAgICAgICAgICBz
LldyaXRlKGhiLCAwLCBoYi5MZW5ndGgpOwogICAgICAgICAgICAgICAgcy5Xcml0ZShiLCAwLCBi
Lkxlbmd0aCk7CiAgICAgICAgICAgIH0KICAgICAgICAgICAgY2F0Y2ggeyB9CiAgICAgICAgfQoK
ICAgICAgICBwcml2YXRlIHN0YXRpYyBEaWN0aW9uYXJ5PHN0cmluZywgc3RyaW5nPiBQYXJzZUZv
cm0oc3RyaW5nIGJvZHkpCiAgICAgICAgewogICAgICAgICAgICBEaWN0aW9uYXJ5PHN0cmluZywg
c3RyaW5nPiBkaWN0ID0gbmV3IERpY3Rpb25hcnk8c3RyaW5nLCBzdHJpbmc+KFN0cmluZ0NvbXBh
cmVyLk9yZGluYWxJZ25vcmVDYXNlKTsKICAgICAgICAgICAgaWYgKHN0cmluZy5Jc051bGxPckVt
cHR5KGJvZHkpKSByZXR1cm4gZGljdDsKICAgICAgICAgICAgZm9yZWFjaCAoc3RyaW5nIHBhaXIg
aW4gYm9keS5TcGxpdCgnJicpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpbnQgZXEg
PSBwYWlyLkluZGV4T2YoJz0nKTsKICAgICAgICAgICAgICAgIGlmIChlcSA8PSAwKSBjb250aW51
ZTsKICAgICAgICAgICAgICAgIHN0cmluZyBrID0gVXJpLlVuZXNjYXBlRGF0YVN0cmluZyhwYWly
LlN1YnN0cmluZygwLCBlcSkuUmVwbGFjZSgnKycsICcgJykpOwogICAgICAgICAgICAgICAgc3Ry
aW5nIHYgPSBVcmkuVW5lc2NhcGVEYXRhU3RyaW5nKHBhaXIuU3Vic3RyaW5nKGVxICsgMSkuUmVw
bGFjZSgnKycsICcgJykpOwogICAgICAgICAgICAgICAgZGljdFtrXSA9IHY7CiAgICAgICAgICAg
IH0KICAgICAgICAgICAgcmV0dXJuIGRpY3Q7CiAgICAgICAgfQoKICAgICAgICBwcml2YXRlIHN0
YXRpYyBzdHJpbmcgSHRtbEVuYyhzdHJpbmcgcykKICAgICAgICB7CiAgICAgICAgICAgIHJldHVy
biBzdHJpbmcuSXNOdWxsT3JFbXB0eShzKSA/ICIiIDogV2ViVXRpbGl0eS5IdG1sRW5jb2RlKHMp
OwogICAgICAgIH0KCiAgICAgICAgcHJpdmF0ZSBzdHJpbmcgR2VuZXJhdGVQYWNTY3JpcHQoKQog
ICAgICAgIHsKICAgICAgICAgICAgU3RyaW5nQnVpbGRlciBzYiA9IG5ldyBTdHJpbmdCdWlsZGVy
KCk7CiAgICAgICAgICAgIHNiLkFwcGVuZExpbmUoImZ1bmN0aW9uIEZpbmRQcm94eUZvclVSTCh1
cmwsIGhvc3QpIHsiKTsKICAgICAgICAgICAgc2IuQXBwZW5kTGluZSgiICBob3N0ID0gaG9zdC50
b0xvd2VyQ2FzZSgpOyIpOwogICAgICAgICAgICBzYi5BcHBlbmRMaW5lKCIgIGlmIChpc1BsYWlu
SG9zdE5hbWUoaG9zdCkgfHwgc2hFeHBNYXRjaChob3N0LCAnMTI3LionKSB8fCBzaEV4cE1hdGNo
KGhvc3QsICcxOTIuMTY4LionKSB8fCBzaEV4cE1hdGNoKGhvc3QsICcxMC4qJykpIHJldHVybiAn
RElSRUNUJzsiKTsKICAgICAgICAgICAgZm9yZWFjaCAoRG9tYWluUmVjb3JkIHIgaW4gX2RvbWFp
bnMuVmFsdWVzKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBpZiAoci5BY3Rpb24gPT0g
Um91dGVBY3Rpb24uQnlwYXNzIHx8IHIuQWN0aW9uID09IFJvdXRlQWN0aW9uLkRwaVNwbGl0KQog
ICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIHN0cmluZyBzYWZlID0gci5Ib3N0
LlJlcGxhY2UoIiciLCAiIik7CiAgICAgICAgICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCIg
IGlmIChob3N0ID09PSAnezB9JyB8fCBkbnNEb21haW5Jcyhob3N0LCAnLnswfScpKSByZXR1cm4g
J1BST1hZIDEyNy4wLjAuMTp7MX07IERJUkVDVCc7XHJcbiIsIHNhZmUsIENvbmZpZy5MaXN0ZW5Q
b3J0KTsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgICAgICBzYi5BcHBl
bmRMaW5lKCIgIHJldHVybiAnRElSRUNUJzsiKTsKICAgICAgICAgICAgc2IuQXBwZW5kTGluZSgi
fSIpOwogICAgICAgICAgICByZXR1cm4gc2IuVG9TdHJpbmcoKTsKICAgICAgICB9CgogICAgICAg
IHByaXZhdGUgYXN5bmMgVGFzayBIYW5kbGVMb2NhbENvbnRyb2xBc3luYyhOZXR3b3JrU3RyZWFt
IHN0cmVhbSwgc3RyaW5nIG1ldGhvZCwgc3RyaW5nIHBhdGgsIHN0cmluZyBib2R5KQogICAgICAg
IHsKICAgICAgICAgICAgaWYgKHBhdGguU3RhcnRzV2l0aCgiL2hlYWx0aCIsIFN0cmluZ0NvbXBh
cmlzb24uT3JkaW5hbElnbm9yZUNhc2UpKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBz
dHJpbmcgaiA9IHN0cmluZy5Gb3JtYXQoInt7XCJzdGF0dXNcIjpcIm9rXCIsXCJwb3J0XCI6ezB9
LFwibW9kZVwiOlwiezF9XCIsXCJhZG1pblwiOnsyfSxcImRpcmVjdFwiOnszfSxcImJ5cGFzc1wi
Ons0fSxcImVncmVzc1wiOlwiezV9XCJ9fSIsCiAgICAgICAgICAgICAgICAgICAgQ29uZmlnLkxp
c3RlblBvcnQsIENvbmZpZy5Nb2RlLCBTeXN0ZW1Ub29scy5Jc0FkbWluKCkgPyAidHJ1ZSIgOiAi
ZmFsc2UiLAogICAgICAgICAgICAgICAgICAgIEludGVybG9ja2VkLlJlYWQocmVmIF9kaXJlY3RD
b3VudCksIEludGVybG9ja2VkLlJlYWQocmVmIF9ieXBhc3NDb3VudCksCiAgICAgICAgICAgICAg
ICAgICAgX2FjdGl2ZU5pYyAhPSBudWxsID8gX2FjdGl2ZU5pYy5OYW1lIDogQ29uZmlnLkVncmVz
cy5Ub1N0cmluZygpKTsKICAgICAgICAgICAgICAgIFNlbmRTaW1wbGVIdHRwKHN0cmVhbSwgMjAw
LCAiT0siLCBqLCAiYXBwbGljYXRpb24vanNvbiIpOwogICAgICAgICAgICAgICAgcmV0dXJuOwog
ICAgICAgICAgICB9CgogICAgICAgICAgICBpZiAocGF0aC5TdGFydHNXaXRoKCIvcHJveHkucGFj
IiwgU3RyaW5nQ29tcGFyaXNvbi5PcmRpbmFsSWdub3JlQ2FzZSkpCiAgICAgICAgICAgIHsKICAg
ICAgICAgICAgICAgIFNlbmRTaW1wbGVIdHRwKHN0cmVhbSwgMjAwLCAiT0siLCBHZW5lcmF0ZVBh
Y1NjcmlwdCgpLCAiYXBwbGljYXRpb24veC1ucy1wcm94eS1hdXRvY29uZmlnIik7CiAgICAgICAg
ICAgICAgICByZXR1cm47CiAgICAgICAgICAgIH0KCiAgICAgICAgICAgIGlmIChtZXRob2QgPT0g
IlBPU1QiKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBEaWN0aW9uYXJ5PHN0cmluZywg
c3RyaW5nPiBmb3JtID0gUGFyc2VGb3JtKGJvZHkpOwogICAgICAgICAgICAgICAgc3RyaW5nIHRv
azsKICAgICAgICAgICAgICAgIGlmICghZm9ybS5UcnlHZXRWYWx1ZSgiY3NyZiIsIG91dCB0b2sp
IHx8IHRvayAhPSBfY3NyZlRva2VuKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgIFNlbmRTaW1wbGVIdHRwKHN0cmVhbSwgNDAzLCAiRm9yYmlkZGVuIiwgIkludmFsaWQgQ1NS
RiB0b2tlbi4iKTsKICAgICAgICAgICAgICAgICAgICByZXR1cm47CiAgICAgICAgICAgICAgICB9
CgogICAgICAgICAgICAgICAgaWYgKHBhdGggPT0gIi9hcGkvbW9kZSIpCiAgICAgICAgICAgICAg
ICB7CiAgICAgICAgICAgICAgICAgICAgaW50IG07CiAgICAgICAgICAgICAgICAgICAgaWYgKGZv
cm0uQ29udGFpbnNLZXkoIm1vZGUiKSAmJiBpbnQuVHJ5UGFyc2UoZm9ybVsibW9kZSJdLCBvdXQg
bSkgJiYgbSA+PSAwICYmIG0gPD0gMikKICAgICAgICAgICAgICAgICAgICB7CiAgICAgICAgICAg
ICAgICAgICAgICAgIENvbmZpZy5Nb2RlID0gKFByb3h5TW9kZSltOwogICAgICAgICAgICAgICAg
ICAgICAgICBDb25maWcuQXV0b1Byb2JlV2FmID0gZm9ybS5Db250YWluc0tleSgiYXV0b3Byb2Jl
Iik7CiAgICAgICAgICAgICAgICAgICAgICAgIENvbmZpZy5BdXRvU3N0cEZhbGxiYWNrID0gZm9y
bS5Db250YWluc0tleSgiYXV0b3NzdHAiKTsKICAgICAgICAgICAgICAgICAgICAgICAgQ29uZmln
LkF1dG9EeW5hbWljTXR1ID0gZm9ybS5Db250YWluc0tleSgiYXV0b210dSIpOwogICAgICAgICAg
ICAgICAgICAgICAgICBDb25maWcuRHBpU3BsaXRPbkRpcmVjdCA9IGZvcm0uQ29udGFpbnNLZXko
ImRwaXNwbGl0Iik7CiAgICAgICAgICAgICAgICAgICAgICAgIFNhdmVDb25maWcoKTsKICAgICAg
ICAgICAgICAgICAgICAgICAgV2luUHJveHlHdWFyZC5BcHBseShDb25maWcuTW9kZSwgQ29uZmln
Lkxpc3RlblBvcnQpOwogICAgICAgICAgICAgICAgICAgICAgICBfbGFzdFN0YXR1c01zZyA9ICJN
b2RlIHNhdmVkIC0+ICIgKyBDb25maWcuTW9kZTsKICAgICAgICAgICAgICAgICAgICB9CiAgICAg
ICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBlbHNlIGlmIChwYXRoID09ICIvYXBpL2VncmVz
cyIpCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgaW50IGVnOwogICAgICAg
ICAgICAgICAgICAgIGlmIChmb3JtLkNvbnRhaW5zS2V5KCJlZ3Jlc3MiKSAmJiBpbnQuVHJ5UGFy
c2UoZm9ybVsiZWdyZXNzIl0sIG91dCBlZykgJiYgZWcgPj0gMCAmJiBlZyA8PSA0KQogICAgICAg
ICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgQ29uZmlnLkVncmVzcyA9IChF
Z3Jlc3NUeXBlKWVnOwogICAgICAgICAgICAgICAgICAgICAgICBDb25maWcuU2Vjb25kYXJ5SWZO
YW1lID0gZm9ybS5Db250YWluc0tleSgiaWZuYW1lIikgPyBmb3JtWyJpZm5hbWUiXS5UcmltKCkg
OiAiIjsKICAgICAgICAgICAgICAgICAgICAgICAgQ29uZmlnLlVwc3RyZWFtSG9zdCA9IGZvcm0u
Q29udGFpbnNLZXkoInVob3N0IikgPyBmb3JtWyJ1aG9zdCJdLlRyaW0oKSA6ICIiOwogICAgICAg
ICAgICAgICAgICAgICAgICBpbnQgdXA7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChmb3Jt
LkNvbnRhaW5zS2V5KCJ1cG9ydCIpICYmIGludC5UcnlQYXJzZShmb3JtWyJ1cG9ydCJdLCBvdXQg
dXApICYmIHVwID4gMCAmJiB1cCA8PSA2NTUzNSkgQ29uZmlnLlVwc3RyZWFtUG9ydCA9IHVwOwog
ICAgICAgICAgICAgICAgICAgICAgICBDb25maWcuVXBzdHJlYW1Vc2VyID0gZm9ybS5Db250YWlu
c0tleSgidXVzZXIiKSA/IGZvcm1bInV1c2VyIl0uVHJpbSgpIDogIiI7CiAgICAgICAgICAgICAg
ICAgICAgICAgIENvbmZpZy5VcHN0cmVhbVBhc3MgPSBmb3JtLkNvbnRhaW5zS2V5KCJ1cGFzcyIp
ID8gZm9ybVsidXBhc3MiXSA6ICIiOwogICAgICAgICAgICAgICAgICAgICAgICBTYXZlQ29uZmln
KCk7CiAgICAgICAgICAgICAgICAgICAgICAgIF9sYXN0U3RhdHVzTXNnID0gYXdhaXQgVGFzay5S
dW4oZGVsZWdhdGUgeyByZXR1cm4gRW5zdXJlQ2xlYW5FZ3Jlc3NBdXRvbm9tb3VzKGZhbHNlKTsg
fSkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAg
ICAgICAgIH0KICAgICAgICAgICAgICAgIGVsc2UgaWYgKHBhdGggPT0gIi9hcGkvZG9tYWluIikK
ICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICBzdHJpbmcgZG9tID0gZm9ybS5D
b250YWluc0tleSgiaG9zdCIpID8gZm9ybVsiaG9zdCJdLlRyaW0oKS5Ub0xvd2VySW52YXJpYW50
KCkgOiAiIjsKICAgICAgICAgICAgICAgICAgICBkb20gPSBSZWdleC5SZXBsYWNlKGRvbSwgQCJe
aHR0cHM/Oi8vIiwgIiIpOwogICAgICAgICAgICAgICAgICAgIGludCBzbCA9IGRvbS5JbmRleE9m
KCcvJyk7CiAgICAgICAgICAgICAgICAgICAgaWYgKHNsID4gMCkgZG9tID0gZG9tLlN1YnN0cmlu
ZygwLCBzbCk7CiAgICAgICAgICAgICAgICAgICAgaW50IGFjdDsKICAgICAgICAgICAgICAgICAg
ICBpZiAoIXN0cmluZy5Jc051bGxPckVtcHR5KGRvbSkgJiYgZm9ybS5Db250YWluc0tleSgiYWN0
aW9uIikgJiYgaW50LlRyeVBhcnNlKGZvcm1bImFjdGlvbiJdLCBvdXQgYWN0KSkKICAgICAgICAg
ICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgICAgIGlmIChhY3QgPT0gOTkpCiAgICAg
ICAgICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIERvbWFpblJl
Y29yZCByZW07CiAgICAgICAgICAgICAgICAgICAgICAgICAgICBfZG9tYWlucy5UcnlSZW1vdmUo
ZG9tLCBvdXQgcmVtKTsKICAgICAgICAgICAgICAgICAgICAgICAgICAgIFNhdmVEYigpOwogICAg
ICAgICAgICAgICAgICAgICAgICAgICAgX2xhc3RTdGF0dXNNc2cgPSAiUmVtb3ZlZCBkb21haW4g
cnVsZTogIiArIGRvbTsKICAgICAgICAgICAgICAgICAgICAgICAgfQogICAgICAgICAgICAgICAg
ICAgICAgICBlbHNlIGlmIChhY3QgPj0gMCAmJiBhY3QgPD0gMikKICAgICAgICAgICAgICAgICAg
ICAgICAgewogICAgICAgICAgICAgICAgICAgICAgICAgICAgUHJvbW90ZURvbWFpbihkb20sIChS
b3V0ZUFjdGlvbilhY3QsICJNYW51YWwgTG9jayIsIHRydWUpOwogICAgICAgICAgICAgICAgICAg
ICAgICAgICAgX2xhc3RTdGF0dXNNc2cgPSAiTG9ja2VkICIgKyBkb20gKyAiIC0+ICIgKyAoKFJv
dXRlQWN0aW9uKWFjdCk7CiAgICAgICAgICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgICAg
ICAgICB9CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBlbHNlIGlmIChwYXRoID09
ICIvYXBpL3JvdGF0ZS1lZ3Jlc3MiKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAg
ICAgIF9sYXN0U3RhdHVzTXNnID0gYXdhaXQgVGFzay5SdW4oZGVsZWdhdGUgeyByZXR1cm4gRW5z
dXJlQ2xlYW5FZ3Jlc3NBdXRvbm9tb3VzKHRydWUpOyB9KS5Db25maWd1cmVBd2FpdChmYWxzZSk7
CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBlbHNlIGlmIChwYXRoID09ICIvYXBp
L3JlcGFpci1zdGFjayIpCiAgICAgICAgICAgICAgICB7CiAgICAgICAgICAgICAgICAgICAgX2xh
c3RTdGF0dXNNc2cgPSBhd2FpdCBUYXNrLlJ1bihkZWxlZ2F0ZSB7IHJldHVybiBTeXN0ZW1Ub29s
cy5BcHBseVBlYWtQbGF0Zm9ybVR1bmluZygpOyB9KS5Db25maWd1cmVBd2FpdChmYWxzZSk7CiAg
ICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBlbHNlIGlmIChwYXRoID09ICIvYXBpL3Jl
c3RvcmUtc3RhY2siKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIF9sYXN0
U3RhdHVzTXNnID0gYXdhaXQgVGFzay5SdW4oZGVsZWdhdGUgeyByZXR1cm4gU3lzdGVtVG9vbHMu
UmVzdG9yZVBsYXRmb3JtRGVmYXVsdHMoKTsgfSkuQ29uZmlndXJlQXdhaXQoZmFsc2UpOwogICAg
ICAgICAgICAgICAgfQoKICAgICAgICAgICAgICAgIGJ5dGVbXSByZWRpciA9IEVuY29kaW5nLkFT
Q0lJLkdldEJ5dGVzKCJIVFRQLzEuMSAzMDMgU2VlIE90aGVyXHJcbkxvY2F0aW9uOiAvXHJcbkNv
bnRlbnQtTGVuZ3RoOiAwXHJcbkNvbm5lY3Rpb246IGNsb3NlXHJcblxyXG4iKTsKICAgICAgICAg
ICAgICAgIGF3YWl0IHN0cmVhbS5Xcml0ZUFzeW5jKHJlZGlyLCAwLCByZWRpci5MZW5ndGgpLkNv
bmZpZ3VyZUF3YWl0KGZhbHNlKTsKICAgICAgICAgICAgICAgIHJldHVybjsKICAgICAgICAgICAg
fQoKICAgICAgICAgICAgU2VuZFNpbXBsZUh0dHAoc3RyZWFtLCAyMDAsICJPSyIsIFJlbmRlckRh
c2hib2FyZEh0bWwoKSwgInRleHQvaHRtbDsgY2hhcnNldD11dGYtOCIpOwogICAgICAgIH0KCiAg
ICAgICAgcHJpdmF0ZSBzdHJpbmcgUmVuZGVyRGFzaGJvYXJkSHRtbCgpCiAgICAgICAgewogICAg
ICAgICAgICBMaXN0PFNlY29uZGFyeU5pY0luZm8+IG5pY3MgPSBTeXN0ZW1Ub29scy5EaXNjb3Zl
clNlY29uZGFyeUludGVyZmFjZXMoKTsKICAgICAgICAgICAgU3RyaW5nQnVpbGRlciBzYiA9IG5l
dyBTdHJpbmdCdWlsZGVyKCk7CiAgICAgICAgICAgIHNiLkFwcGVuZCgiPCFkb2N0eXBlIGh0bWw+
PGh0bWw+PGhlYWQ+PG1ldGEgY2hhcnNldD0ndXRmLTgnPjx0aXRsZT5OZXRGb3JnZSBHb2xkIE1h
c3RlciB2Mi4wPC90aXRsZT48c3R5bGU+Iik7CiAgICAgICAgICAgIHNiLkFwcGVuZCgiYm9keXtm
b250LWZhbWlseTpTZWdvZSBVSSxDb25zb2xhcyxzYW5zLXNlcmlmO2JhY2tncm91bmQ6IzBkMTEx
Nztjb2xvcjojZTZlZGYzO21hcmdpbjowO3BhZGRpbmc6MThweDtmb250LXNpemU6MTNweH0iKTsK
ICAgICAgICAgICAgc2IuQXBwZW5kKCJoMXttYXJnaW46MCAwIDhweDtmb250LXNpemU6MThweDtj
b2xvcjojNThhNmZmfWgye2ZvbnQtc2l6ZToxNHB4O2NvbG9yOiM3OWMwZmY7bWFyZ2luOjAgMCAx
MHB4fSIpOwogICAgICAgICAgICBzYi5BcHBlbmQoIi5ncmlke2Rpc3BsYXk6Z3JpZDtncmlkLXRl
bXBsYXRlLWNvbHVtbnM6MWZyIDFmcjtnYXA6MTRweDttYXJnaW4tdG9wOjEycHh9LmNhcmR7YmFj
a2dyb3VuZDojMTYxYjIyO2JvcmRlcjoxcHggc29saWQgIzMwMzYzZDtib3JkZXItcmFkaXVzOjhw
eDtwYWRkaW5nOjE0cHh9Iik7CiAgICAgICAgICAgIHNiLkFwcGVuZCgiLm9re2NvbG9yOiMzZmI5
NTB9Lndhcm57Y29sb3I6I2QyOTkyMn0uYmFubmVye2JhY2tncm91bmQ6IzFmMjkzNztib3JkZXIt
bGVmdDo0cHggc29saWQgIzU4YTZmZjtwYWRkaW5nOjEwcHg7Ym9yZGVyLXJhZGl1czo0cHg7d2hp
dGUtc3BhY2U6cHJlLXdyYXA7Zm9udC1mYW1pbHk6Q29uc29sYXMsbW9ub3NwYWNlfSIpOwogICAg
ICAgICAgICBzYi5BcHBlbmQoImlucHV0LHNlbGVjdHtiYWNrZ3JvdW5kOiMwZDExMTc7Y29sb3I6
I2U2ZWRmMztib3JkZXI6MXB4IHNvbGlkICMzMDM2M2Q7cGFkZGluZzo1cHggOHB4O2JvcmRlci1y
YWRpdXM6NHB4O21hcmdpbjoycHh9Iik7CiAgICAgICAgICAgIHNiLkFwcGVuZCgiYnV0dG9ue2Jh
Y2tncm91bmQ6IzIzODYzNjtjb2xvcjojZmZmO2JvcmRlcjowO3BhZGRpbmc6NnB4IDEycHg7Ym9y
ZGVyLXJhZGl1czo0cHg7Y3Vyc29yOnBvaW50ZXI7Zm9udC13ZWlnaHQ6NjAwO21hcmdpbjoycHh9
YnV0dG9uLnNlY3tiYWNrZ3JvdW5kOiMzMDM2M2R9YnV0dG9uLnJlZHtiYWNrZ3JvdW5kOiNkYTM2
MzN9Iik7CiAgICAgICAgICAgIHNiLkFwcGVuZCgidGFibGV7d2lkdGg6MTAwJTtib3JkZXItY29s
bGFwc2U6Y29sbGFwc2U7Zm9udC1zaXplOjEycHh9dGQsdGh7dGV4dC1hbGlnbjpsZWZ0O3BhZGRp
bmc6NXB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICMyMTI2MmR9Iik7CiAgICAgICAgICAgIHNi
LkFwcGVuZCgiPC9zdHlsZT48L2hlYWQ+PGJvZHk+Iik7CiAgICAgICAgICAgIHNiLkFwcGVuZEZv
cm1hdCgiPGgxPk5ldEZvcmdlIEdvbGQgTWFzdGVyIHYyLjAgLSBBdXRvbm9tb3VzIEluc3RhbGwt
T25jZSBFbmdpbmUgKDEyNy4wLjAuMTp7MH0pPC9oMT4iLCBDb25maWcuTGlzdGVuUG9ydCk7CiAg
ICAgICAgICAgIHNiLkFwcGVuZEZvcm1hdCgiPGRpdiBjbGFzcz0nYmFubmVyJz57MH08L2Rpdj4i
LCBIdG1sRW5jKF9sYXN0U3RhdHVzTXNnKSk7CgogICAgICAgICAgICBzYi5BcHBlbmQoIjxkaXYg
Y2xhc3M9J2dyaWQnPiIpOwogICAgICAgICAgICBzYi5BcHBlbmQoIjxkaXYgY2xhc3M9J2NhcmQn
PjxoMj4xLiBBdXRvbm9tb3VzIEVuZ2luZSArIENvdW50ZXJzPC9oMj4iKTsKICAgICAgICAgICAg
c2IuQXBwZW5kRm9ybWF0KCI8cD5EaXJlY3QgKFJhdyBJU1ApOiA8YiBjbGFzcz0nb2snPnswfTwv
Yj4gfCBCeXBhc3NlZDogPGIgY2xhc3M9J3dhcm4nPnsxfTwvYj4gfCBEUEktU3BsaXQ6IDxiPnsy
fTwvYj4gfCBBdXRvLUxlYXJuZWQ6IDxiPnszfTwvYj4gfCBBZG1pbjogPGI+ezR9PC9iPjwvcD4i
LAogICAgICAgICAgICAgICAgSW50ZXJsb2NrZWQuUmVhZChyZWYgX2RpcmVjdENvdW50KSwgSW50
ZXJsb2NrZWQuUmVhZChyZWYgX2J5cGFzc0NvdW50KSwgSW50ZXJsb2NrZWQuUmVhZChyZWYgX2Rw
aVNwbGl0Q291bnQpLCBJbnRlcmxvY2tlZC5SZWFkKHJlZiBfYXV0b0RldGVjdGVkQ291bnQpLCBT
eXN0ZW1Ub29scy5Jc0FkbWluKCkgPyAiWUVTIiA6ICJOTyIpOwogICAgICAgICAgICBzYi5BcHBl
bmRGb3JtYXQoIjxmb3JtIG1ldGhvZD0nUE9TVCcgYWN0aW9uPScvYXBpL21vZGUnPjxpbnB1dCB0
eXBlPSdoaWRkZW4nIG5hbWU9J2NzcmYnIHZhbHVlPSd7MH0nPiIsIF9jc3JmVG9rZW4pOwogICAg
ICAgICAgICBzYi5BcHBlbmQoIk1vZGU6IDxzZWxlY3QgbmFtZT0nbW9kZSc+Iik7CiAgICAgICAg
ICAgIHNiLkFwcGVuZEZvcm1hdCgiPG9wdGlvbiB2YWx1ZT0nMCd7MH0+QWRhcHRpdmUgKERpcmVj
dC1GaXJzdCArIFVubGltaXRlZCBBdXRvIFdBRiBMZWFybik8L29wdGlvbj4iLCBDb25maWcuTW9k
ZSA9PSBQcm94eU1vZGUuQWRhcHRpdmUgPyAiIHNlbGVjdGVkIiA6ICIiKTsKICAgICAgICAgICAg
c2IuQXBwZW5kRm9ybWF0KCI8b3B0aW9uIHZhbHVlPScxJ3swfT5TdHJpY3QgUEFDIChPbmx5IEJ5
cGFzcyBsaXN0IHRvdWNoZXMgcHJveHkpPC9vcHRpb24+IiwgQ29uZmlnLk1vZGUgPT0gUHJveHlN
b2RlLlN0cmljdFBhYyA/ICIgc2VsZWN0ZWQiIDogIiIpOwogICAgICAgICAgICBzYi5BcHBlbmRG
b3JtYXQoIjxvcHRpb24gdmFsdWU9JzInezB9PkRpcmVjdCBPbmx5IChQYXVzZWQpPC9vcHRpb24+
IiwgQ29uZmlnLk1vZGUgPT0gUHJveHlNb2RlLkRpcmVjdE9ubHkgPyAiIHNlbGVjdGVkIiA6ICIi
KTsKICAgICAgICAgICAgc2IuQXBwZW5kKCI8L3NlbGVjdD48YnI+Iik7CiAgICAgICAgICAgIHNi
LkFwcGVuZEZvcm1hdCgiPGxhYmVsPjxpbnB1dCB0eXBlPSdjaGVja2JveCcgbmFtZT0nYXV0b3By
b2JlJ3swfT4gQXV0byBTaGFkb3ctUHJvYmUgdW5zZWVuIGRvbWFpbnMgZm9yIFdBRiBibG9ja3M8
L2xhYmVsPjxicj4iLCBDb25maWcuQXV0b1Byb2JlV2FmID8gIiBjaGVja2VkIiA6ICIiKTsKICAg
ICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8bGFiZWw+PGlucHV0IHR5cGU9J2NoZWNrYm94JyBu
YW1lPSdhdXRvc3N0cCd7MH0+IEF1dG8tbWFpbnRhaW4gaXNvbGF0ZWQgU3BsaXQtU1NUUCB3aGVu
IEppbyBVU0IgdW5wbHVnZ2VkPC9sYWJlbD48YnI+IiwgQ29uZmlnLkF1dG9Tc3RwRmFsbGJhY2sg
PyAiIGNoZWNrZWQiIDogIiIpOwogICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjxsYWJlbD48
aW5wdXQgdHlwZT0nY2hlY2tib3gnIG5hbWU9J2F1dG9tdHUnezB9PiBBdXRvIHJlLXByb2JlIFBh
dGggTVRVIG9uIFdpLUZpIC8gSVNQIGNoYW5nZTwvbGFiZWw+PGJyPiIsIENvbmZpZy5BdXRvRHlu
YW1pY010dSA/ICIgY2hlY2tlZCIgOiAiIik7CiAgICAgICAgICAgIHNiLkFwcGVuZEZvcm1hdCgi
PGxhYmVsPjxpbnB1dCB0eXBlPSdjaGVja2JveCcgbmFtZT0nZHBpc3BsaXQnezB9PiBUTFMgQ2xp
ZW50SGVsbG8gRFBJLVNwbGl0IG9uIERpcmVjdCBzb2NrZXRzPC9sYWJlbD48YnI+IiwgQ29uZmln
LkRwaVNwbGl0T25EaXJlY3QgPyAiIGNoZWNrZWQiIDogIiIpOwogICAgICAgICAgICBzYi5BcHBl
bmQoIjxidXR0b24gdHlwZT0nc3VibWl0Jz5TYXZlIE1vZGU8L2J1dHRvbj48L2Zvcm0+PC9kaXY+
Iik7CgogICAgICAgICAgICBzYi5BcHBlbmQoIjxkaXYgY2xhc3M9J2NhcmQnPjxoMj4yLiBTZWxm
LUhlYWxpbmcgQ2xlYW4gRWdyZXNzIChCbG9ja2VkIFNpdGVzIE9ubHkpPC9oMj4iKTsKICAgICAg
ICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8cD5BY3RpdmUgQ2xlYW4gRWdyZXNzOiA8Yj57MH08L2I+
PC9wPiIsIF9hY3RpdmVOaWMgIT0gbnVsbCA/IEh0bWxFbmMoX2FjdGl2ZU5pYy5OYW1lICsgIiAo
IiArIF9hY3RpdmVOaWMuSVB2NCArICIsIGlmPSIgKyBfYWN0aXZlTmljLklmSW5kZXggKyAiKSIp
IDogSHRtbEVuYyhDb25maWcuRWdyZXNzLlRvU3RyaW5nKCkpKTsKICAgICAgICAgICAgc2IuQXBw
ZW5kRm9ybWF0KCI8Zm9ybSBtZXRob2Q9J1BPU1QnIGFjdGlvbj0nL2FwaS9lZ3Jlc3MnPjxpbnB1
dCB0eXBlPSdoaWRkZW4nIG5hbWU9J2NzcmYnIHZhbHVlPSd7MH0nPiIsIF9jc3JmVG9rZW4pOwog
ICAgICAgICAgICBzYi5BcHBlbmQoIkVncmVzczogPHNlbGVjdCBuYW1lPSdlZ3Jlc3MnPiIpOwog
ICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjxvcHRpb24gdmFsdWU9JzAnezB9PkF1dG8gKEpp
byBVU0IgUGhvbmUgZmlyc3QgLT4gSXNvbGF0ZWQgU3BsaXQtU1NUUCBmYWxsYmFjayk8L29wdGlv
bj4iLCBDb25maWcuRWdyZXNzID09IEVncmVzc1R5cGUuQXV0byA/ICIgc2VsZWN0ZWQiIDogIiIp
OwogICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjxvcHRpb24gdmFsdWU9JzEnezB9PlNwZWNp
ZmljIFNlY29uZGFyeSBOSUMgKElQX1VOSUNBU1RfSUYpPC9vcHRpb24+IiwgQ29uZmlnLkVncmVz
cyA9PSBFZ3Jlc3NUeXBlLkludGVyZmFjZUJpbmQgPyAiIHNlbGVjdGVkIiA6ICIiKTsKICAgICAg
ICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8b3B0aW9uIHZhbHVlPScyJ3swfT5TT0NLUzUgUHJveHkg
KFByaXZhdGUgVlBTIC8gQURCKTwvb3B0aW9uPiIsIENvbmZpZy5FZ3Jlc3MgPT0gRWdyZXNzVHlw
ZS5Tb2NrczUgPyAiIHNlbGVjdGVkIiA6ICIiKTsKICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0
KCI8b3B0aW9uIHZhbHVlPSczJ3swfT5IVFRQIENPTk5FQ1QgUHJveHk8L29wdGlvbj4iLCBDb25m
aWcuRWdyZXNzID09IEVncmVzc1R5cGUuSHR0cENvbm5lY3QgPyAiIHNlbGVjdGVkIiA6ICIiKTsK
ICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8b3B0aW9uIHZhbHVlPSc0J3swfT5Ob25lIChE
aXJlY3QgKyBEUEktU3BsaXQgb25seSk8L29wdGlvbj4iLCBDb25maWcuRWdyZXNzID09IEVncmVz
c1R5cGUuRGlyZWN0T25seSA/ICIgc2VsZWN0ZWQiIDogIiIpOwogICAgICAgICAgICBzYi5BcHBl
bmQoIjwvc2VsZWN0Pjxicj4iKTsKICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCJOSUMgTmFt
ZTogPGlucHV0IG5hbWU9J2lmbmFtZScgdmFsdWU9J3swfScgcGxhY2Vob2xkZXI9J2F1dG8nPiB8
IFByb3h5OiA8aW5wdXQgbmFtZT0ndWhvc3QnIHZhbHVlPSd7MX0nIHBsYWNlaG9sZGVyPSdob3N0
Jz46PGlucHV0IG5hbWU9J3Vwb3J0JyB2YWx1ZT0nezJ9JyBzdHlsZT0nd2lkdGg6NjBweCc+PGJy
PiIsIEh0bWxFbmMoQ29uZmlnLlNlY29uZGFyeUlmTmFtZSksIEh0bWxFbmMoQ29uZmlnLlVwc3Ry
ZWFtSG9zdCksIENvbmZpZy5VcHN0cmVhbVBvcnQpOwogICAgICAgICAgICBzYi5BcHBlbmRGb3Jt
YXQoIkF1dGggVXNlcjogPGlucHV0IG5hbWU9J3V1c2VyJyB2YWx1ZT0nezB9JyBzdHlsZT0nd2lk
dGg6OTBweCc+IFBhc3M6IDxpbnB1dCBuYW1lPSd1cGFzcycgdHlwZT0ncGFzc3dvcmQnIHZhbHVl
PSd7MX0nIHN0eWxlPSd3aWR0aDo5MHB4Jz48YnI+IiwgSHRtbEVuYyhDb25maWcuVXBzdHJlYW1V
c2VyKSwgSHRtbEVuYyhDb25maWcuVXBzdHJlYW1QYXNzKSk7CiAgICAgICAgICAgIHNiLkFwcGVu
ZCgiPGJ1dHRvbiB0eXBlPSdzdWJtaXQnPkFwcGx5IEVncmVzczwvYnV0dG9uPjwvZm9ybT4iKTsK
ICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8Zm9ybSBtZXRob2Q9J1BPU1QnIGFjdGlvbj0n
L2FwaS9yb3RhdGUtZWdyZXNzJyBzdHlsZT0nZGlzcGxheTppbmxpbmUnPjxpbnB1dCB0eXBlPSdo
aWRkZW4nIG5hbWU9J2NzcmYnIHZhbHVlPSd7MH0nPjxidXR0b24gY2xhc3M9J3NlYycgdHlwZT0n
c3VibWl0Jz5Sb3RhdGUgLyBSZS1TY2FuIEVncmVzcyBOb3c8L2J1dHRvbj48L2Zvcm0+IiwgX2Nz
cmZUb2tlbik7CiAgICAgICAgICAgIGlmIChuaWNzLkNvdW50ID4gMCkKICAgICAgICAgICAgewog
ICAgICAgICAgICAgICAgc2IuQXBwZW5kKCI8cCBzdHlsZT0nZm9udC1zaXplOjExcHg7Y29sb3I6
IzhiOTQ5ZSc+RGV0ZWN0ZWQgU2Vjb25kYXJ5IE5JQ3M6ICIpOwogICAgICAgICAgICAgICAgZm9y
ZWFjaCAoU2Vjb25kYXJ5TmljSW5mbyBuIGluIG5pY3MpIHNiLkFwcGVuZEZvcm1hdCgiW3swfTog
ezF9IGlmPXsyfV0gIiwgSHRtbEVuYyhuLk5hbWUpLCBuLklQdjQsIG4uSWZJbmRleCk7CiAgICAg
ICAgICAgICAgICBzYi5BcHBlbmQoIjwvcD4iKTsKICAgICAgICAgICAgfQogICAgICAgICAgICBz
Yi5BcHBlbmQoIjwvZGl2PiIpOwoKICAgICAgICAgICAgc2IuQXBwZW5kKCI8ZGl2IGNsYXNzPSdj
YXJkJz48aDI+My4gTGVhcm5lZCBEb21haW4gVGFibGUgKFVubGltaXRlZCAtIFplcm8gSGFyZGNv
ZGluZyk8L2gyPiIpOwogICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjxmb3JtIG1ldGhvZD0n
UE9TVCcgYWN0aW9uPScvYXBpL2RvbWFpbic+PGlucHV0IHR5cGU9J2hpZGRlbicgbmFtZT0nY3Ny
ZicgdmFsdWU9J3swfSc+IiwgX2NzcmZUb2tlbik7CiAgICAgICAgICAgIHNiLkFwcGVuZCgiPGlu
cHV0IG5hbWU9J2hvc3QnIHBsYWNlaG9sZGVyPSdhbnktZG9tYWluLmNvbScgcmVxdWlyZWQ+IDxz
ZWxlY3QgbmFtZT0nYWN0aW9uJz48b3B0aW9uIHZhbHVlPScxJz5CWVBBU1M8L29wdGlvbj48b3B0
aW9uIHZhbHVlPScwJz5ESVJFQ1Q8L29wdGlvbj48b3B0aW9uIHZhbHVlPScyJz5EUEktU1BMSVQ8
L29wdGlvbj48b3B0aW9uIHZhbHVlPSc5OSc+REVMRVRFPC9vcHRpb24+PC9zZWxlY3Q+IDxidXR0
b24gdHlwZT0nc3VibWl0Jz5TZXQgUnVsZTwvYnV0dG9uPjwvZm9ybT4iKTsKICAgICAgICAgICAg
c2IuQXBwZW5kKCI8dGFibGU+PHRyPjx0aD5Eb21haW48L3RoPjx0aD5Sb3V0ZTwvdGg+PHRoPlJl
YXNvbjwvdGg+PC90cj4iKTsKICAgICAgICAgICAgZm9yZWFjaCAoRG9tYWluUmVjb3JkIHIgaW4g
X2RvbWFpbnMuVmFsdWVzLldoZXJlKGRlbGVnYXRlIChEb21haW5SZWNvcmQgeCkgeyByZXR1cm4g
eC5BY3Rpb24gIT0gUm91dGVBY3Rpb24uRGlyZWN0IHx8IHguTWFudWFsTG9jazsgfSkuT3JkZXJC
eShkZWxlZ2F0ZSAoRG9tYWluUmVjb3JkIHgpIHsgcmV0dXJuIHguSG9zdDsgfSkuVGFrZSg1MCkp
CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIHNiLkFwcGVuZEZvcm1hdCgiPHRyPjx0ZD57
MH08L3RkPjx0ZD48Yj57MX08L2I+PC90ZD48dGQ+ezJ9PC90ZD48L3RyPiIsIEh0bWxFbmMoci5I
b3N0KSwgci5BY3Rpb24sIEh0bWxFbmMoci5SZWFzb24pKTsKICAgICAgICAgICAgfQogICAgICAg
ICAgICBzYi5BcHBlbmQoIjwvdGFibGU+PC9kaXY+Iik7CgogICAgICAgICAgICBzYi5BcHBlbmQo
IjxkaXYgY2xhc3M9J2NhcmQnPjxoMj40LiBXaW4xMSAyNjMwMCArIFJUTDg4MjJDRSBTdGFjayBD
b250cm9scyArIExpdmUgTG9nPC9oMj4iKTsKICAgICAgICAgICAgc2IuQXBwZW5kRm9ybWF0KCI8
Zm9ybSBtZXRob2Q9J1BPU1QnIGFjdGlvbj0nL2FwaS9yZXBhaXItc3RhY2snIHN0eWxlPSdkaXNw
bGF5OmlubGluZSc+PGlucHV0IHR5cGU9J2hpZGRlbicgbmFtZT0nY3NyZicgdmFsdWU9J3swfSc+
PGJ1dHRvbiB0eXBlPSdzdWJtaXQnPlJlLUFwcGx5IFBlYWsgU3RhY2sgVHVuaW5nPC9idXR0b24+
PC9mb3JtPiIsIF9jc3JmVG9rZW4pOwogICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjxmb3Jt
IG1ldGhvZD0nUE9TVCcgYWN0aW9uPScvYXBpL3Jlc3RvcmUtc3RhY2snIHN0eWxlPSdkaXNwbGF5
OmlubGluZSc+PGlucHV0IHR5cGU9J2hpZGRlbicgbmFtZT0nY3NyZicgdmFsdWU9J3swfSc+PGJ1
dHRvbiBjbGFzcz0ncmVkJyB0eXBlPSdzdWJtaXQnPlJlc3RvcmUgU3RvY2sgV2luZG93cyBEZWZh
dWx0czwvYnV0dG9uPjwvZm9ybT4iLCBfY3NyZlRva2VuKTsKICAgICAgICAgICAgc2IuQXBwZW5k
KCI8dGFibGU+PHRyPjx0aD5UaW1lPC90aD48dGg+SG9zdDwvdGg+PHRoPlBhdGg8L3RoPjx0aD5O
b3RlPC90aD48L3RyPiIpOwogICAgICAgICAgICBmb3JlYWNoIChUcmFmZmljRXZlbnQgZXYgaW4g
X2V2ZW50cy5Ub0FycmF5KCkuUmV2ZXJzZSgpLlRha2UoMjApKQogICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICBzYi5BcHBlbmRGb3JtYXQoIjx0cj48dGQ+ezB9PC90ZD48dGQ+ezF9OnsyfTwv
dGQ+PHRkPjxiPnszfTwvYj48L3RkPjx0ZD57NH08L3RkPjwvdHI+IiwgZXYuVGltZSwgSHRtbEVu
Yyhldi5Ib3N0KSwgZXYuUG9ydCwgSHRtbEVuYyhldi5QYXRoKSwgSHRtbEVuYyhldi5Ob3RlKSk7
CiAgICAgICAgICAgIH0KICAgICAgICAgICAgc2IuQXBwZW5kKCI8L3RhYmxlPjwvZGl2PiIpOwog
ICAgICAgICAgICBzYi5BcHBlbmQoIjwvZGl2PjwvYm9keT48L2h0bWw+Iik7CiAgICAgICAgICAg
IHJldHVybiBzYi5Ub1N0cmluZygpOwogICAgICAgIH0KICAgIH0KCiAgICBpbnRlcm5hbCBzZWFs
ZWQgY2xhc3MgVHJheUhvc3QgOiBBcHBsaWNhdGlvbkNvbnRleHQKICAgIHsKICAgICAgICBwcml2
YXRlIHJlYWRvbmx5IE5ldEZvcmdlQ29yZSBfY29yZTsKICAgICAgICBwcml2YXRlIHJlYWRvbmx5
IE5vdGlmeUljb24gX3RyYXk7CiAgICAgICAgcHJpdmF0ZSByZWFkb25seSBTeXN0ZW0uV2luZG93
cy5Gb3Jtcy5UaW1lciBfdGlwVGltZXI7CgogICAgICAgIHB1YmxpYyBUcmF5SG9zdChOZXRGb3Jn
ZUNvcmUgY29yZSkKICAgICAgICB7CiAgICAgICAgICAgIF9jb3JlID0gY29yZTsKICAgICAgICAg
ICAgQ29udGV4dE1lbnVTdHJpcCBtZW51ID0gbmV3IENvbnRleHRNZW51U3RyaXAoKTsKICAgICAg
ICAgICAgbWVudS5JdGVtcy5BZGQoIk9wZW4gRGFzaGJvYXJkICgxMjcuMC4wLjE6IiArIGNvcmUu
Q29uZmlnLkxpc3RlblBvcnQgKyAiKSIsIG51bGwsIGRlbGVnYXRlIHsKICAgICAgICAgICAgICAg
IHRyeSB7IFByb2Nlc3MuU3RhcnQoImh0dHA6Ly8xMjcuMC4wLjE6IiArIF9jb3JlLkNvbmZpZy5M
aXN0ZW5Qb3J0ICsgIi8iKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgfSk7CiAgICAgICAgICAg
IG1lbnUuSXRlbXMuQWRkKCJSb3RhdGUgLyBSZS1TY2FuIENsZWFuIEVncmVzcyIsIG51bGwsIGRl
bGVnYXRlIHsKICAgICAgICAgICAgICAgIFRhc2suUnVuKGRlbGVnYXRlIHsgX2NvcmUuRW5zdXJl
Q2xlYW5FZ3Jlc3NBdXRvbm9tb3VzKHRydWUpOyB9KTsKICAgICAgICAgICAgfSk7CiAgICAgICAg
ICAgIG1lbnUuSXRlbXMuQWRkKCJQYXVzZSAvIFJlc3VtZSAoRGlyZWN0IE9ubHkpIiwgbnVsbCwg
ZGVsZWdhdGUgewogICAgICAgICAgICAgICAgX2NvcmUuQ29uZmlnLk1vZGUgPSAoX2NvcmUuQ29u
ZmlnLk1vZGUgPT0gUHJveHlNb2RlLkRpcmVjdE9ubHkpID8gUHJveHlNb2RlLkFkYXB0aXZlIDog
UHJveHlNb2RlLkRpcmVjdE9ubHk7CiAgICAgICAgICAgICAgICBfY29yZS5TYXZlQ29uZmlnKCk7
CiAgICAgICAgICAgICAgICBXaW5Qcm94eUd1YXJkLkFwcGx5KF9jb3JlLkNvbmZpZy5Nb2RlLCBf
Y29yZS5Db25maWcuTGlzdGVuUG9ydCk7CiAgICAgICAgICAgIH0pOwogICAgICAgICAgICBtZW51
Lkl0ZW1zLkFkZChuZXcgVG9vbFN0cmlwU2VwYXJhdG9yKCkpOwogICAgICAgICAgICBtZW51Lkl0
ZW1zLkFkZCgiRXhpdCBOZXRGb3JnZSAoUmVzdG9yZXMgUHJveHkpIiwgbnVsbCwgZGVsZWdhdGUg
ewogICAgICAgICAgICAgICAgU2h1dGRvd25BbmRFeGl0KCk7CiAgICAgICAgICAgIH0pOwoKICAg
ICAgICAgICAgX3RyYXkgPSBuZXcgTm90aWZ5SWNvbigpOwogICAgICAgICAgICBfdHJheS5JY29u
ID0gU3lzdGVtSWNvbnMuU2hpZWxkOwogICAgICAgICAgICBfdHJheS5UZXh0ID0gX2NvcmUuR2V0
VHJheVRvb2x0aXAoKTsKICAgICAgICAgICAgX3RyYXkuQ29udGV4dE1lbnVTdHJpcCA9IG1lbnU7
CiAgICAgICAgICAgIF90cmF5LlZpc2libGUgPSB0cnVlOwogICAgICAgICAgICBfdHJheS5Eb3Vi
bGVDbGljayArPSBkZWxlZ2F0ZSB7CiAgICAgICAgICAgICAgICB0cnkgeyBQcm9jZXNzLlN0YXJ0
KCJodHRwOi8vMTI3LjAuMC4xOiIgKyBfY29yZS5Db25maWcuTGlzdGVuUG9ydCArICIvIik7IH0g
Y2F0Y2ggeyB9CiAgICAgICAgICAgIH07CgogICAgICAgICAgICBfdGlwVGltZXIgPSBuZXcgU3lz
dGVtLldpbmRvd3MuRm9ybXMuVGltZXIoKTsKICAgICAgICAgICAgX3RpcFRpbWVyLkludGVydmFs
ID0gNTAwMDsKICAgICAgICAgICAgX3RpcFRpbWVyLlRpY2sgKz0gZGVsZWdhdGUgewogICAgICAg
ICAgICAgICAgdHJ5IHsgX3RyYXkuVGV4dCA9IF9jb3JlLkdldFRyYXlUb29sdGlwKCk7IH0gY2F0
Y2ggeyB9CiAgICAgICAgICAgIH07CiAgICAgICAgICAgIF90aXBUaW1lci5TdGFydCgpOwoKICAg
ICAgICAgICAgU3lzdGVtRXZlbnRzLlNlc3Npb25FbmRpbmcgKz0gZGVsZWdhdGUgeyBTaHV0ZG93
bkFuZEV4aXQoKTsgfTsKICAgICAgICB9CgogICAgICAgIHB1YmxpYyB2b2lkIFNodXRkb3duQW5k
RXhpdCgpCiAgICAgICAgewogICAgICAgICAgICB0cnkgeyBfdGlwVGltZXIuU3RvcCgpOyBfdGlw
VGltZXIuRGlzcG9zZSgpOyB9IGNhdGNoIHsgfQogICAgICAgICAgICB0cnkgeyBfdHJheS5WaXNp
YmxlID0gZmFsc2U7IF90cmF5LkRpc3Bvc2UoKTsgfSBjYXRjaCB7IH0KICAgICAgICAgICAgdHJ5
IHsgX2NvcmUuU3RvcCgpOyB9IGNhdGNoIHsgfQogICAgICAgICAgICBFeGl0VGhyZWFkKCk7CiAg
ICAgICAgfQogICAgfQoKICAgIGludGVybmFsIHN0YXRpYyBjbGFzcyBQcm9ncmFtCiAgICB7CiAg
ICAgICAgcHJpdmF0ZSBzdGF0aWMgTXV0ZXggX3NpbmdsZXRvbjsKICAgICAgICBwcml2YXRlIHN0
YXRpYyBOZXRGb3JnZUNvcmUgX2NvcmU7CgogICAgICAgIFtTVEFUaHJlYWRdCiAgICAgICAgcHVi
bGljIHN0YXRpYyBpbnQgTWFpbihzdHJpbmdbXSBhcmdzKQogICAgICAgIHsKICAgICAgICAgICAg
VGhyZWFkUG9vbC5TZXRNaW5UaHJlYWRzKDEyOCwgMTI4KTsKICAgICAgICAgICAgdHJ5IHsgU2Vy
dmljZVBvaW50TWFuYWdlci5TZWN1cml0eVByb3RvY29sID0gU2VjdXJpdHlQcm90b2NvbFR5cGUu
VGxzMTIgfCAoU2VjdXJpdHlQcm90b2NvbFR5cGUpMTIyODg7IH0KICAgICAgICAgICAgY2F0Y2gg
eyBTZXJ2aWNlUG9pbnRNYW5hZ2VyLlNlY3VyaXR5UHJvdG9jb2wgPSBTZWN1cml0eVByb3RvY29s
VHlwZS5UbHMxMjsgfQogICAgICAgICAgICBTZXJ2aWNlUG9pbnRNYW5hZ2VyLkRlZmF1bHRDb25u
ZWN0aW9uTGltaXQgPSAyNTY7CiAgICAgICAgICAgIFNlcnZpY2VQb2ludE1hbmFnZXIuRXhwZWN0
MTAwQ29udGludWUgPSBmYWxzZTsKCiAgICAgICAgICAgIGlmIChhcmdzICE9IG51bGwgJiYgYXJn
cy5MZW5ndGggPiAwKQogICAgICAgICAgICB7CiAgICAgICAgICAgICAgICBzdHJpbmcgY21kID0g
YXJnc1swXS5Ub0xvd2VySW52YXJpYW50KCk7CiAgICAgICAgICAgICAgICBpZiAoY21kID09ICIt
LXR1bmUtcGxhdGZvcm0iKQogICAgICAgICAgICAgICAgewogICAgICAgICAgICAgICAgICAgIFN5
c3RlbVRvb2xzLkRpc2Nvbm5lY3RMZWdhY3lGdWxsVHVubmVscygpOwogICAgICAgICAgICAgICAg
ICAgIFN5c3RlbVRvb2xzLkFwcGx5UGVha1BsYXRmb3JtVHVuaW5nKCk7CiAgICAgICAgICAgICAg
ICAgICAgcmV0dXJuIDA7CiAgICAgICAgICAgICAgICB9CiAgICAgICAgICAgICAgICBpZiAoY21k
ID09ICItLXJlc3RvcmUtYWxsIikKICAgICAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgICAg
ICBXaW5Qcm94eUd1YXJkLkNhcHR1cmVPcmlnaW5hbCgpOwogICAgICAgICAgICAgICAgICAgIFdp
blByb3h5R3VhcmQuQXBwbHkoUHJveHlNb2RlLkRpcmVjdE9ubHksIDE4MDgwKTsKICAgICAgICAg
ICAgICAgICAgICBTeXN0ZW1Ub29scy5EaXNjb25uZWN0TGVnYWN5RnVsbFR1bm5lbHMoKTsKICAg
ICAgICAgICAgICAgICAgICBTeXN0ZW1Ub29scy5EaXNjb25uZWN0U3BsaXRTc3RwKCk7CiAgICAg
ICAgICAgICAgICAgICAgU3lzdGVtVG9vbHMuUmVzdG9yZVBsYXRmb3JtRGVmYXVsdHMoKTsKICAg
ICAgICAgICAgICAgICAgICByZXR1cm4gMDsKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAg
fQoKICAgICAgICAgICAgYm9vbCBjcmVhdGVkTmV3OwogICAgICAgICAgICBfc2luZ2xldG9uID0g
bmV3IE11dGV4KHRydWUsICJMb2NhbFxcTmV0Rm9yZ2VfR29sZE1hc3Rlcl92MiIsIG91dCBjcmVh
dGVkTmV3KTsKICAgICAgICAgICAgaWYgKCFjcmVhdGVkTmV3KQogICAgICAgICAgICB7CiAgICAg
ICAgICAgICAgICByZXR1cm4gMDsKICAgICAgICAgICAgfQoKICAgICAgICAgICAgU3lzdGVtVG9v
bHMuRGlzY29ubmVjdExlZ2FjeUZ1bGxUdW5uZWxzKCk7CiAgICAgICAgICAgIF9jb3JlID0gbmV3
IE5ldEZvcmdlQ29yZSgpOwoKICAgICAgICAgICAgQXBwRG9tYWluLkN1cnJlbnREb21haW4uUHJv
Y2Vzc0V4aXQgKz0gZGVsZWdhdGUgeyB0cnkgeyBfY29yZS5TdG9wKCk7IH0gY2F0Y2ggeyBXaW5Q
cm94eUd1YXJkLlJlc3RvcmUoKTsgfSB9OwogICAgICAgICAgICBBcHBEb21haW4uQ3VycmVudERv
bWFpbi5VbmhhbmRsZWRFeGNlcHRpb24gKz0gZGVsZWdhdGUgeyB0cnkgeyBfY29yZS5TdG9wKCk7
IH0gY2F0Y2ggeyBXaW5Qcm94eUd1YXJkLlJlc3RvcmUoKTsgfSB9OwoKICAgICAgICAgICAgdHJ5
CiAgICAgICAgICAgIHsKICAgICAgICAgICAgICAgIF9jb3JlLlN0YXJ0KCk7CiAgICAgICAgICAg
IH0KICAgICAgICAgICAgY2F0Y2gKICAgICAgICAgICAgewogICAgICAgICAgICAgICAgV2luUHJv
eHlHdWFyZC5SZXN0b3JlKCk7CiAgICAgICAgICAgICAgICByZXR1cm4gMTsKICAgICAgICAgICAg
fQoKICAgICAgICAgICAgQXBwbGljYXRpb24uRW5hYmxlVmlzdWFsU3R5bGVzKCk7CiAgICAgICAg
ICAgIEFwcGxpY2F0aW9uLlNldENvbXBhdGlibGVUZXh0UmVuZGVyaW5nRGVmYXVsdChmYWxzZSk7
CiAgICAgICAgICAgIEFwcGxpY2F0aW9uLlJ1bihuZXcgVHJheUhvc3QoX2NvcmUpKTsKICAgICAg
ICAgICAgdHJ5IHsgX3NpbmdsZXRvbi5SZWxlYXNlTXV0ZXgoKTsgfSBjYXRjaCB7IH0KICAgICAg
ICAgICAgcmV0dXJuIDA7CiAgICAgICAgfQogICAgfQp9Cg==
'@

function Install-R13AccessDaemon {
    Assert-R13Admin 'InstallAccessDaemon'
    Write-R13Log 'ACT' '=== ACCESS DAEMON BUILD+INSTALL (2022 parity: embedded C# -> csc.exe -> autostart -> live health) ==='
    $dir = Split-Path $script:DaemonExe -Parent
    $srcPath = Join-Path $dir 'NetForge.cs'
    $exePath = $script:DaemonExe
    $csc = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $dir 'Backup') -Force | Out-Null

    # [1/6] Stop previous instances & legacy full-tunnel VPNs (2022 step 1).
    Get-Process -Name 'NetForge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 600
    foreach ($vpn in @('NetFix', 'CF-Only', 'NetForge-Split')) {
        $rd = Invoke-R13Native 'rasdial.exe' ("`"{0}`" /disconnect" -f $vpn)
        Write-R13Log 'ACT' ("rasdial {0} /disconnect exit={1}" -f $vpn, $rd.ExitCode)
    }
    foreach ($vpn in @('NetFix', 'CF-Only')) {
        try { Remove-VpnConnection -Name $vpn -Force -ErrorAction Stop; Write-R13Log 'OK' ("Removed legacy VPN connection {0}" -f $vpn) }
        catch { Write-R13Log 'SKIP' ("Remove-VpnConnection {0}: {1}" -f $vpn, $_.Exception.Message) }
    }

    # Backup bundle before touching NIC/AFD/TCP keys (Reach13 bundle superset
    # of the 2022 .reg exports; also exports the same AFD/Tcpip keys).
    $bundle = Export-R13Backup 'before-InstallAccessDaemon'
    Write-R13Log 'OK' ("Backup bundle: {0}" -f $bundle)

    # [2/6] Write embedded audited Gold Master C# source.
    $csBytes = [Convert]::FromBase64String(($script:NetForgeCsBase64 -replace '\s', ''))
    [IO.File]::WriteAllBytes($srcPath, $csBytes)
    Write-R13Log 'OK' ("Wrote {0} ({1} bytes, sha256 {2})" -f $srcPath, $csBytes.Length, (Get-FileHash $srcPath -Algorithm SHA256).Hash.ToLower())

    # [3/6] Compile standalone silent winexe with built-in csc.exe.
    if (-not (Test-Path $csc)) {
        Write-R13Log 'ERR' ("Built-in .NET 4.8 compiler not found at {0}. Daemon build aborted; existing exe (if any) left untouched." -f $csc)
        return $false
    }
    $buildOut = & $csc /nologo /target:winexe /platform:x64 /optimize+ "/r:System.dll" "/r:System.Core.dll" "/r:System.Windows.Forms.dll" "/r:System.Drawing.dll" "/out:$exePath" $srcPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-R13Log 'ERR' ("COMPILE FAILED (exit {0}): {1}" -f $LASTEXITCODE, (($buildOut | Out-String) -replace "`r|`n", ' '))
        return $false
    }
    if ($buildOut) { Write-R13Log 'ACT' ("csc output: {0}" -f (($buildOut | Out-String) -replace "`r|`n", ' ').Trim()) }
    Write-R13Log 'OK' ("Compiled {0} ({1:N1} KB)" -f $exePath, ((Get-Item $exePath).Length / 1024))

    # [4/6] Peak platform tuning: daemon --tune-platform (2022) AND Reach13's
    # guarded equivalents (driver anti-stall 16 keys + platform tuning).
    $tune = Invoke-R13Native $exePath '--tune-platform'
    Write-R13Log 'ACT' ("--tune-platform exit={0} output: {1}" -f $tune.ExitCode, (($tune.Output -replace "`r|`n", ' ').Trim()))
    Apply-R13DriverAntiStall
    Apply-R13PlatformTuning

    # Stale desktop shortcut cleanup (2022 parity, cosmetic).
    $lnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'NetForge.lnk'
    if (Test-Path $lnk) { Remove-Item $lnk -Force -ErrorAction SilentlyContinue; Write-R13Log 'ACT' 'Removed stale Desktop\NetForge.lnk (tray daemon needs no shortcut).' }

    # [5/6] Permanent autostart task + start (Reach13 daemon-care module).
    Install-R13DaemonTask

    # [6/6] Live health audit (2022 parity block + Reach13 status fields).
    $health = 'FAIL'
    for ($i = 0; $i -lt 5; $i++) {
        try {
            $resp = Invoke-WebRequest -Uri $script:DaemonHealthUrl -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop
            if ($resp.StatusCode -ge 200 -and $resp.StatusCode -lt 300) { $health = [string]$resp.Content; if ($health.Length -gt 160) { $health = $health.Substring(0, 160) }; break }
        } catch { Start-Sleep -Seconds 2 }
    }
    $st = Get-R13DaemonStatus
    Write-R13Log 'ACT' '================ GOLD MASTER LIVE AUDIT ================'
    Write-R13Log 'ACT' ("Binary         : {0} ({1:N1} KB, silent winexe)" -f $exePath, ((Get-Item $exePath).Length / 1024))
    Write-R13Log 'ACT' ("Daemon Running : {0} (pid {1})" -f $st.process_running, $st.pid)
    Write-R13Log 'ACT' ("Health API     : {0}" -f $health)
    Write-R13Log 'ACT' ("Auto-Start     : Task '{0}' installed={1}" -f $script:DaemonTaskName, $st.task_installed)
    Write-R13Log 'ACT' ("Dashboard      : http://127.0.0.1:18080/ (optional - you never need to open it)")
    Write-R13Log 'ACT' '========================================================='
    if ($st.health_ok) { Write-R13Log 'OK' 'ACCESS DAEMON LIVE: proxy/DPI-split/SSTP layer running.'; return $true }
    Write-R13Log 'WARN' 'Daemon compiled/installed but health check did not pass yet - check tray icon; DaemonStatus will track it daily.'
    return $false
}

function Uninstall-R13AccessDaemon {
    # 2022 parity: task delete + process stop + exe --restore-all.
    # Installed files (NetForge.exe/.cs/config) are kept, exactly like the
    # original Uninstall-NetForge.cmd; delete C:\NetForge manually to purge.
    Assert-R13Admin 'UninstallAccessDaemon'
    Write-R13Log 'ACT' 'UNINSTALL ACCESS DAEMON: removing autostart task, stopping process, restoring platform defaults...'
    try { Uninstall-R13DaemonTask } catch { Write-R13Log 'WARN' ("Task removal: " + $_.Exception.Message) }
    Get-Process -Name 'NetForge' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 500
    if (Test-Path $script:DaemonExe) {
        $r = Invoke-R13Native $script:DaemonExe '--restore-all'
        Write-R13Log 'ACT' ("--restore-all exit={0} output: {1}" -f $r.ExitCode, (($r.Output -replace "`r|`n", ' ').Trim()))
    } else { Write-R13Log 'SKIP' ("No daemon exe at {0}; nothing to restore." -f $script:DaemonExe) }
    Write-R13Log 'OK' 'Access daemon uninstalled (task removed, process stopped, platform defaults restored by daemon). Files retained under C:\NetForge.'
}
# ----------------------------------------------------------------------------
# 11-InstallAll.ps1 - ONE-CALL complete install (2022 parity: the original
# script did compile+tune+autostart+start+audit in a single run).
# Reach13 superset sequence, every rung attempted and honestly reported:
#   1. Apply current-band profile (backup-first inside ApplyProfile)
#   2. Access daemon: embed-compile NetForge.exe + autostart + live health
#   3. Watcher task (AC/home-office auto-switching)
#   4. Daily benchmark task (09:00 + logon, AC-guarded remediation)
#   5. XDP+eBPF ladder incl. custom shield load (unless -SkipEbpfXdp)
#   6. Full benchmark vs stock baseline (writes benchmark-*.json)
# -SkipDaemon / -SkipEbpfXdp trim rungs 2/5. Rung failures never abort the
# sequence; the final verdict sets the process exit code via BenchmarkFailed.
# ----------------------------------------------------------------------------

function Invoke-R13InstallAll {
    Assert-R13Admin 'InstallAll'
    Write-R13Log 'ACT' '=== NETFORGE REACH13 ONE-CALL INSTALL (all layers) ==='
    $rungs = New-Object System.Collections.ArrayList
    $script:BenchmarkFailed = $false

    function Add-Rung([string]$Name, [bool]$Ok, [string]$Note) {
        [void]$rungs.Add([ordered]@{ rung = $Name; ok = $Ok; note = $Note })
        if ($Ok) { Write-R13Log 'OK' ("INSTALLALL [{0}] OK :: {1}" -f $Name, $Note) }
        else { Write-R13Log 'ERR' ("INSTALLALL [{0}] FAILED :: {1}" -f $Name, $Note); $script:BenchmarkFailed = $true }
    }

    # Rung 1: profile for the link we are actually on (5 GHz -> Office).
    $link = Get-R13WlanInterfaces
    $band = ''
    if ($link.ContainsKey('Band')) { $band = [string]$link['Band'] }
    $prof = $(if ($band -match '5') { 'Office' } else { 'Home' })
    try {
        $applied = Invoke-R13ApplyProfile $prof
        $vf = 0
        if ($null -ne $applied -and $applied.ContainsKey('VerifyFailures')) { $vf = [int]$applied.VerifyFailures }
        Add-Rung ("Apply{0}" -f $prof) ($vf -eq 0) ("verify failures: {0}; backup: {1}" -f $vf, $applied.Backup)
    } catch { Add-Rung ("Apply{0}" -f $prof) $false $_.Exception.Message }

    # Rung 2: access daemon build + autostart + health (embedded C#, csc.exe).
    if ($SkipDaemon) { Write-R13Log 'SKIP' 'Rung 2 skipped (-SkipDaemon).' }
    else {
        try { $okDaemon = Install-R13AccessDaemon; Add-Rung 'AccessDaemon' ([bool]$okDaemon) 'embedded C# compiled, autostart installed, health probed' }
        catch { Add-Rung 'AccessDaemon' $false $_.Exception.Message }
    }

    # Rung 3+4: automation tasks.
    try { Install-R13WatcherTask; Add-Rung 'WatcherTask' $true 'AC/SSID watcher installed' } catch { Add-Rung 'WatcherTask' $false $_.Exception.Message }
    try { Install-R13BenchmarkTask; Add-Rung 'DailyBenchTask' $true 'daily 09:00 + logon self-check installed' } catch { Add-Rung 'DailyBenchTask' $false $_.Exception.Message }

    # Rung 5: XDP + eBPF ladder (pinned downloads, signature/hash verified).
    if ($SkipEbpfXdp) { Write-R13Log 'SKIP' 'Rung 5 skipped (-SkipEbpfXdp). Custom XDP shield NOT loaded.' }
    else {
        try {
            $eb = Install-R13EbpfXdp
            $loaded = ($null -ne $eb -and [bool]$eb.r13_program_loaded)
            Add-Rung 'EbpfXdpLadder' $loaded 'see rung logs (runtimes + custom program load state in post-state line)'
        } catch { Add-Rung 'EbpfXdpLadder' $false $_.Exception.Message }
    }

    # Rung 6: full self-benchmark (also proves the PC-side checks execute).
    try {
        $bench = Invoke-R13Benchmark
        Add-Rung 'Benchmark' (-not $script:BenchmarkFailed) ("verdict={0} fail={1} warn={2}" -f $bench.verdict, $bench.fail_count, $bench.warn_count)
    } catch { Add-Rung 'Benchmark' $false $_.Exception.Message }

    $failed = @($rungs | Where-Object { -not $_['ok'] })
    Write-R13Log 'ACT' '================ INSTALLALL SUMMARY ================'
    foreach ($r in $rungs) { Write-R13Log 'ACT' ("  [{0}] {1} :: {2}" -f $(if ($r['ok']) { ' OK ' } else { 'FAIL' }), $r['rung'], $r['note']) }
    if ($failed.Count -eq 0) {
        Write-R13Log 'OK' 'INSTALLALL COMPLETE: every layer installed and verified on this machine.'
    } else {
        Write-R13Log 'ERR' ("INSTALLALL INCOMPLETE: {0} rung(s) failed (named above). Re-run InstallAll after fixing that rung - it is idempotent." -f $failed.Count)
        $script:BenchmarkFailed = $true
    }
    return [ordered]@{ stamp = (Get-Date -Format 'yyyyMMdd-HHmmss'); profile = $prof; rungs = $rungs; all_ok = ($failed.Count -eq 0) }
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
    if ($SkipDaemon) { $parts += '-SkipDaemon' }
    if ($SkipEbpfXdp) { $parts += '-SkipEbpfXdp' }
    if ($HomeSsidHint) { $parts += @('-HomeSsidHint', ('"{0}"' -f $HomeSsidHint)) }
    if ($OfficeSsidHint) { $parts += @('-OfficeSsidHint', ('"{0}"' -f $OfficeSsidHint)) }
    $argLine = $parts -join ' '
    Write-R13Log 'ACT' "Mode $Mode needs elevation - relaunching via UAC: powershell.exe $argLine"
    try {
        $proc = Start-Process -FilePath 'powershell.exe' -ArgumentList $argLine -Verb RunAs -Wait -PassThru -ErrorAction Stop
    } catch {
        Write-R13Log 'ERR' ("Elevation was cancelled or denied ({0}). Re-run from Terminal (Admin) if you want this mode." -f $_.Exception.Message)
        exit 1
    }
    $code = $proc.ExitCode
    if ($null -eq $code) { $code = -1 }
    Write-R13Log 'ACT' "Elevated instance finished with exit code $code. Original non-elevated instance exits now."
    exit ([int]$code)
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
    'InstallAccessDaemon'    { Install-R13AccessDaemon | Out-Null }
    'UninstallAccessDaemon'  { Uninstall-R13AccessDaemon }
    'InstallAll'             { Invoke-R13InstallAll | Out-Null }
    'InstallBenchmarkTask'   { Install-R13BenchmarkTask }
    'UninstallBenchmarkTask' { Uninstall-R13BenchmarkTask }
}
Write-R13Log 'ACT' "Done: $Mode"
if ($script:BenchmarkFailed) {
    Write-R13Log 'ERR' 'Benchmark verdict FAIL (see benchmark-*.json). Exit code 1.'
    exit 1
}
exit 0
