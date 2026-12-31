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

$script:ReleaseVersion = '1.5.2'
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
