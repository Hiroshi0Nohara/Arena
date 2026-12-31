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
