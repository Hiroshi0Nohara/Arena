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
__NETFORGE_CS_B64__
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
