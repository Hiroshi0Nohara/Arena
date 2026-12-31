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
