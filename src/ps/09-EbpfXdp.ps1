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
