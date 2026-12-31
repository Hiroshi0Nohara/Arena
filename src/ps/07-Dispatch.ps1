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
