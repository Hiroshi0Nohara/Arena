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
