<#
CG-010 optional read-only Windows agent. Explicitly invoked (or scheduled by an administrator) on a
managed device. Collects: Windows Event Log channel health, Sysmon presence, services, processes
(names only, no command lines) and AV/EDR/firewall status. Changes no security settings and stores no credential. By default opens no network connection;
-ValidateCloudConnectivity explicitly permits the official Defender MAPS connectivity test.
-CollectMdeBinding permits read-only dsregcmd identity collection (only hashed Entra device ID is retained). Output: a cg.telemetry/1 file with one agent.inventory_report
event. No upload performed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [Parameter(Mandatory = $true)][ValidateLength(3, 200)][string]$EnrolledBy,
    [ValidateRange(1, 1440)][int]$ReportIntervalMinutes = 60,
    [switch]$ValidateCloudConnectivity,
    [switch]$CollectMdeBinding
)
$ErrorActionPreference = 'Stop'
$destination = [System.IO.Path]::GetFullPath($OutputPath)
if (Test-Path -LiteralPath $destination) { throw 'Output already exists. Choose a new private file path.' }
if (-not (Test-Path -LiteralPath (Split-Path -Parent $destination) -PathType Container)) { throw 'Output directory must exist and be private.' }
function Get-SafeText([string]$text) { if ($null -eq $text) { return $null }; return ($text -replace '[\x00-\x1F\x7F]', '').Trim() }
function Get-Iso($date) { if ($null -eq $date) { return $null }; return ([datetime]$date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
$now = Get-Date
$since = $now.AddHours(-1)

# Event-log channels: count events in the last hour; access problems are reported, never bypassed.
function Get-Channel([string]$channel, [string]$logName) {
    try {
        $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
        if (-not $log.IsEnabled) { return [ordered]@{ channel = $channel; status = 'disabled'; events_last_hour = $null; last_event_at = $null; reason = "$logName is disabled." } }
        $recent = @(Get-WinEvent -FilterHashtable @{ LogName = $logName; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue)
        $last = Get-WinEvent -LogName $logName -MaxEvents 1 -ErrorAction SilentlyContinue
        return [ordered]@{ channel = $channel; status = 'collected'; events_last_hour = $recent.Count; last_event_at = (Get-Iso $last.TimeCreated); reason = $null }
    } catch [System.UnauthorizedAccessException] {
        return [ordered]@{ channel = $channel; status = 'access-denied'; events_last_hour = $null; last_event_at = $null; reason = "Reading $logName requires administrator or Event Log Readers membership." }
    } catch {
        if ($_.Exception.Message -match 'access|denied|unauthorized') { return [ordered]@{ channel = $channel; status = 'access-denied'; events_last_hour = $null; last_event_at = $null; reason = "Reading $logName requires administrator or Event Log Readers membership." } }
        return [ordered]@{ channel = $channel; status = 'not-installed'; events_last_hour = $null; last_event_at = $null; reason = "$logName is not present on this device." }
    }
}
$channels = @(
    (Get-Channel 'windows-security' 'Security'),
    (Get-Channel 'windows-system' 'System'),
    (Get-Channel 'windows-application' 'Application'),
    (Get-Channel 'sysmon' 'Microsoft-Windows-Sysmon/Operational')
)
$sysmonService = Get-Service -Name 'Sysmon*' -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $sysmonService -and $channels[3].status -ne 'collected') { $channels[3].status = 'not-installed'; $channels[3].reason = 'Sysmon is not installed on this device.' }

# Services and processes (names only).
$services = @(Get-CimInstance -ClassName Win32_Service | Sort-Object Name)
$serviceItems = @($services | Select-Object -First 1000 | ForEach-Object { [ordered]@{ name = (Get-SafeText ([string]$_.Name)); state = ([string]$_.State).ToLower(); start_mode = ([string]$_.StartMode).ToLower() } })
$processes = @(Get-Process | Sort-Object ProcessName, Id)
$processItems = @($processes | Select-Object -First 2000 | ForEach-Object { [ordered]@{ name = (Get-SafeText ([string]$_.ProcessName)); pid = [int]$_.Id } })

# CG-181: independent, optional read-only evidence. A missing cmdlet or unrecognized value stays null.
function Get-OptionalBool($value) { if ($value -is [bool]) { return $value }; return $null }
function Get-OptionalEnum($value, $allowed) { if ($null -eq $value) { return $null }; try { $n = [int]$value; if ($allowed -contains $n) { return $n } } catch {}; return $null }
function Get-MitigationState($value) { switch (([string]$value).ToUpperInvariant()) { 'ON' { return 'on' }; 'OFF' { return 'off' }; 'NOTSET' { return 'default' }; 'NOT SET' { return 'default' }; default { return $null } } }
$windowsProtection = [ordered]@{
    av_service = $null; av_enabled = $null; av_mode = $null; realtime = $null; signatures_age_days = $null; maps_reporting = $null; cloud_connectivity = $null
    edr_sense_service = $null; edr_onboarding_state = $null; entra_device_sha256 = $null; asr_policy = $null; cfa_policy = $null; credential_guard = $null; platform_security = $null; laps_hygiene = $null
    firewall_profiles = [ordered]@{ Domain = $null; Private = $null; Public = $null }
    exploit_mitigations = [ordered]@{ DEP = $null; CFG = $null; BottomUpASLR = $null; HighEntropyASLR = $null; SEHOP = $null; HeapIntegrity = $null }
}
try {
    $status = Get-MpComputerStatus -ErrorAction Stop
    $windowsProtection.av_service = Get-OptionalBool $status.AMServiceEnabled
    $windowsProtection.av_enabled = Get-OptionalBool $status.AntivirusEnabled
    $windowsProtection.realtime = Get-OptionalBool $status.RealTimeProtectionEnabled
    if ($status.AMRunningMode) { $windowsProtection.av_mode = Get-SafeText ([string]$status.AMRunningMode) }
    if ($null -ne $status.AntivirusSignatureAge -and [long]$status.AntivirusSignatureAge -ge 0 -and [long]$status.AntivirusSignatureAge -le 100000) { $windowsProtection.signatures_age_days = [int]$status.AntivirusSignatureAge }
} catch {}
# Opt-in Entra device identity only; do not export raw dsregcmd output, tenant IDs or user info.
if ($CollectMdeBinding) {
    try {
        $ds = New-Object System.Diagnostics.ProcessStartInfo
        $ds.FileName = Join-Path $env:SystemRoot 'System32\dsregcmd.exe'; $ds.Arguments = '/status'
        $ds.UseShellExecute = $false; $ds.CreateNoWindow = $true
        $ds.RedirectStandardOutput = $true; $ds.RedirectStandardError = $true
        $dp = [System.Diagnostics.Process]::Start($ds)
        try {
            $stdout = $dp.StandardOutput.ReadToEndAsync(); $stderr = $dp.StandardError.ReadToEndAsync()
            if ($dp.WaitForExit(20000)) { if ($dp.ExitCode -eq 0) { $registration = $stdout.GetAwaiter().GetResult() } }
            else { $dp.Kill(); $dp.WaitForExit() }
        } finally { $dp.Dispose(); $stdout = $null; $stderr = $null }
        if ($registration -match '(?im)^\s*AzureAdJoined\s*:\s*YES\s*$') {
            $ids = [regex]::Matches($registration, '(?im)^\s*DeviceId\s*:\s*([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\s*$')
            if ($ids.Count -eq 1 -and $ids[0].Groups[1].Value -ne '00000000-0000-0000-0000-000000000000') {
                $deviceId = $ids[0].Groups[1].Value.ToLowerInvariant()
                $hasher = [System.Security.Cryptography.SHA256]::Create()
                try { $windowsProtection.entra_device_sha256 = (($hasher.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('cg-mde-entra/v1|' + $deviceId)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $hasher.Dispose() }
            }
        }
    } catch {} finally { $registration = $null; $deviceId = $null; $ids = $null }
}
try { $pref = Get-MpPreference -ErrorAction Stop; $windowsProtection.maps_reporting = Get-OptionalEnum $pref.MAPSReporting @(0,1,2) } catch {}
# Opt-in diagnostic ONLY. No protection settings change, no scan or file submission.
if ($ValidateCloudConnectivity) {
    $windowsProtection.cloud_connectivity = 'unavailable'
    if ($windowsProtection.maps_reporting -in @(1,2)) {
        try {
            $platformDir = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'
            $exe = Get-ChildItem -LiteralPath $platformDir -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'MpCmdRun.exe' } | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
            if (-not $exe) { $exe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe' }
            if (Test-Path -LiteralPath $exe -PathType Leaf) {
                $info = New-Object System.Diagnostics.ProcessStartInfo
                $info.FileName = $exe; $info.Arguments = '-ValidateMapsConnection'
                $info.UseShellExecute = $false; $info.CreateNoWindow = $true
                $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
                $process = [System.Diagnostics.Process]::Start($info)
                try {
                    $out = $process.StandardOutput.ReadToEndAsync(); $err = $process.StandardError.ReadToEndAsync()
                    if ($process.WaitForExit(60000)) { $windowsProtection.cloud_connectivity = if ($process.ExitCode -eq 0) { 'validated' } else { 'failed' } }
                    else { $windowsProtection.cloud_connectivity = 'timeout'; $process.Kill(); $process.WaitForExit() }
                } finally { $process.Dispose() }
            }
        } catch { $windowsProtection.cloud_connectivity = 'unavailable' }
    }
}

try { $sense = Get-Service -Name Sense -ErrorAction Stop; $windowsProtection.edr_sense_service = switch ([string]$sense.Status) { 'Running' { 'running' }; 'Stopped' { 'stopped' }; default { 'other' } } } catch { if ($_.FullyQualifiedErrorId -match 'NoServiceFoundForGivenName') { $windowsProtection.edr_sense_service = 'not-present' } }
try { $onboard = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' -Name OnboardingState -ErrorAction Stop; $windowsProtection.edr_onboarding_state = Get-OptionalEnum $onboard.OnboardingState @(0,1) } catch {}
try { foreach ($profile in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) { if ($windowsProtection.firewall_profiles.Contains([string]$profile.Name)) { switch ([string]$profile.Enabled) { 'True' { $windowsProtection.firewall_profiles[[string]$profile.Name] = $true }; 'False' { $windowsProtection.firewall_profiles[[string]$profile.Name] = $false } } } } } catch {}
try {
    $m = Get-ProcessMitigation -System -ErrorAction Stop
    $windowsProtection.exploit_mitigations.DEP = Get-MitigationState $m.DEP.Enable
    $windowsProtection.exploit_mitigations.CFG = Get-MitigationState $m.CFG.Enable
    $windowsProtection.exploit_mitigations.BottomUpASLR = Get-MitigationState $m.ASLR.BottomUp
    $windowsProtection.exploit_mitigations.HighEntropyASLR = Get-MitigationState $m.ASLR.HighEntropy
    $windowsProtection.exploit_mitigations.SEHOP = Get-MitigationState $m.SEHOP.Enable
    $windowsProtection.exploit_mitigations.HeapIntegrity = Get-MitigationState $m.Heap.TerminateOnError
} catch {}
# CG-182 ASR inventory, redacted exclusion names and bounded audit events. Read only.
function Get-AsrExclusion($value, $ruleId = $null) {
    if ([string]::IsNullOrWhiteSpace([string]$value)) { return $null }
    $raw = ([string]$value).Trim()
    # Do not export full paths, user directory names, or raw event messages.
    $name = ($raw.TrimEnd([char[]]@('\','/')) -split '[\\/]')[-1]
    $name = Get-SafeText ([string]$name)
    if (-not $name -or $name.Length -gt 255 -or $name -match '[\\/:]') { $name = 'redacted' }
    $hs = [System.Security.Cryptography.SHA256]::Create()
    try { $hex = (($hs.ComputeHash([System.Text.Encoding]::UTF8.GetBytes('cg-asr-exclusion/v1|' + $raw)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $hs.Dispose() }
    $item = [ordered]@{ name = $name; path_sha256 = $hex }
    if ($ruleId) { $item.rule_id = $ruleId }
    return $item
}
$asrStart = $now.AddDays(-7)
$asr = [ordered]@{
    rule_status = 'unavailable'; rules = @(); global_exclusion_status = 'unavailable'; global_exclusions = @()
    per_rule_exclusion_status = 'unavailable'; per_rule_exclusions = @()
    audit_window = [ordered]@{ status = 'unavailable'; start = (Get-Iso $asrStart); end = (Get-Iso $now); events = @(); unassigned_count = 0 }
}
$guidRegex = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
try {
    $p = Get-MpPreference -ErrorAction Stop
    if ($p.PSObject.Properties['AttackSurfaceReductionRules_Ids'] -and $p.PSObject.Properties['AttackSurfaceReductionRules_Actions']) {
        $ruleIds = @($p.AttackSurfaceReductionRules_Ids | Where-Object { $null -ne $_ })
        $actions = @($p.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ })
        $asr.rule_status = 'incomplete'
        if ($ruleIds.Count -eq $actions.Count -and $ruleIds.Count -le 256) {
            $seen = @{}; $valid = $true
            for ($i=0; $i -lt $ruleIds.Count; $i++) {
                $id = ([string]$ruleIds[$i]).ToLowerInvariant()
                if ($id -notmatch $guidRegex -or $seen.ContainsKey($id)) { $valid = $false; continue }
                $seen[$id] = $true
                $mode = switch ([int]$actions[$i]) { 0 {'disabled'}; 1 {'block'}; 2 {'audit'}; 5 {'not-configured'}; 6 {'warn'}; default {'unknown'} }
                $asr.rules += [ordered]@{ id=$id; mode=$mode }
            }
            if ($valid) { $asr.rule_status = 'collected' }
        }
    }
    if ($p.PSObject.Properties['AttackSurfaceReductionOnlyExclusions']) {
        $items = @($p.AttackSurfaceReductionOnlyExclusions | Where-Object { $_ })
        $asr.global_exclusion_status = if ($items.Count -le 512) {'collected'} else {'incomplete'}
        $seen = @{}
        foreach ($x in @($items | Select-Object -First 512)) {
            $item = Get-AsrExclusion $x
            if ($item -and -not $seen.ContainsKey($item.path_sha256)) { $seen[$item.path_sha256]=$true; $asr.global_exclusions += $item }
        }
    }
    if ($p.PSObject.Properties['AttackSurfaceReductionRules_RuleSpecificExclusions_Id'] -and $p.PSObject.Properties['AttackSurfaceReductionRules_RuleSpecificExclusions']) {
        $ids = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions_Id | Where-Object { $_ })
        $exclusions = @($p.AttackSurfaceReductionRules_RuleSpecificExclusions | Where-Object { $_ })
        $asr.per_rule_exclusion_status = 'incomplete'
        if ($ids.Count -eq $exclusions.Count -and $ids.Count -le 512) {
            $seen = @{}; $valid = $true
            for ($i=0; $i -lt $ids.Count; $i++) {
                $id = ([string]$ids[$i]).ToLowerInvariant()
                if ($id -notmatch $guidRegex) { $valid=$false; continue }
                # Multiple paths serialized as a pipe or semicolon list are not parsed without vendor evidence.
                if ([string]$exclusions[$i] -match '[|;]') { $valid=$false; continue }
                $item=Get-AsrExclusion $exclusions[$i] $id
                if ($item) { $key=$id+':'+$item.path_sha256; if (-not $seen.ContainsKey($key)) { $seen[$key]=$true; $asr.per_rule_exclusions += $item } }
            }
            if ($valid) { $asr.per_rule_exclusion_status='collected' }
        }
    }
} catch {}
try {
    $logName = 'Microsoft-Windows-Windows Defender/Operational'
    $log = Get-WinEvent -ListLog $logName -ErrorAction Stop
    if ($log.IsEnabled) {
        $asr.audit_window.status='incomplete'
        $oldest = Get-WinEvent -LogName $logName -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($oldest.TimeCreated -le $asrStart) { $asr.audit_window.status='collected' }
        $asrEvents = @()
        try { $asrEvents = @(Get-WinEvent -FilterHashtable @{LogName=$logName; Id=@(1121,1122); StartTime=$asrStart; EndTime=$now} -MaxEvents 2001 -ErrorAction Stop) }
        catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $asr.audit_window.status='incomplete' } }
        if ($asrEvents.Count -gt 2000) { $asr.audit_window.status='incomplete' }
        $counts=@{}
        foreach ($evt in @($asrEvents | Select-Object -First 2000)) {
            try {
                [xml]$xml=$evt.ToXml()
                $ids=@($xml.Event.EventData.Data | Where-Object { $_.Name -in @('ID','RuleId','Rule ID') -and ([string]$_.'#text') -match $guidRegex } | ForEach-Object { ([string]$_.'#text').ToLowerInvariant() } | Select-Object -Unique)
                if ($ids.Count -ne 1) { $asr.audit_window.unassigned_count++; continue }
                $id=$ids[0]
                if (-not $counts.ContainsKey($id)) { if ($counts.Count -ge 256) { $asr.audit_window.unassigned_count++; continue }; $counts[$id]=[ordered]@{rule_id=$id;audit=0;block=0} }
                if ($evt.Id -eq 1122) { $counts[$id].audit++ } else { $counts[$id].block++ }
            } catch { $asr.audit_window.unassigned_count++ }
        }
        $asr.audit_window.events=@($counts.Values)
        if ($asr.audit_window.unassigned_count -gt 0) { $asr.audit_window.status='incomplete' }
    }
} catch {}
$windowsProtection.asr_policy=$asr
# CG-183: configured (additional) protected folders and allowed applications, not a full default-folder list.
$cfa = [ordered]@{mode='unknown';folders_status='unavailable';protected_folders=@();apps_status='unavailable';allowed_apps=@();audit_window=[ordered]@{status='unavailable';start=(Get-Iso $asrStart);end=(Get-Iso $now);audit=0;block=0}}
try {
    $p = Get-MpPreference -ErrorAction Stop
    if ($null -ne $p.EnableControlledFolderAccess) { $cfa.mode = switch ([int]$p.EnableControlledFolderAccess) {0 {'disabled'};1 {'block'};2 {'audit'};3 {'block-disk-only'};4 {'audit-disk-only'};default {'unknown'}} }
    foreach ($pair in @(@{property='ControlledFolderAccessProtectedFolders';status='folders_status';field='protected_folders'},@{property='ControlledFolderAccessAllowedApplications';status='apps_status';field='allowed_apps'})) {
        if ($p.PSObject.Properties[$pair.property]) {
            $items=@($p.($pair.property) | Where-Object { $_ })
            $cfa[$pair.status]=if($items.Count -le 512){'collected'}else{'incomplete'}
            $seen=@{}
            foreach($x in @($items | Select-Object -First 512)) {
                $item=Get-AsrExclusion $x
                if (-not $item) { $cfa[$pair.status]='incomplete'; continue }
                if (-not $seen.ContainsKey($item.path_sha256)) { $seen[$item.path_sha256]=$true; $cfa[$pair.field]+=$item }
            }
        }
    }
} catch {}
try {
    $logName='Microsoft-Windows-Windows Defender/Operational'
    $log=Get-WinEvent -ListLog $logName -ErrorAction Stop
    if ($log.IsEnabled) {
        $cfa.audit_window.status='incomplete'
        $oldest=Get-WinEvent -LogName $logName -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($oldest.TimeCreated -le $asrStart) { $cfa.audit_window.status='collected' }
        $cfaEvents=@()
        try { $cfaEvents=@(Get-WinEvent -FilterHashtable @{LogName=$logName;Id=@(1123,1124);StartTime=$asrStart;EndTime=$now} -MaxEvents 2001 -ErrorAction Stop) }
        catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatchingEventsFound') { $cfa.audit_window.status='incomplete' } }
        if ($cfaEvents.Count -gt 2000) { $cfa.audit_window.status='incomplete' }
        foreach ($evt in @($cfaEvents | Select-Object -First 2000)) { if ($evt.Id -eq 1124){$cfa.audit_window.audit++}else{$cfa.audit_window.block++} }
    }
} catch {}
$windowsProtection.cfa_policy=$cfa
# CG-186: read-only effective VBS/Credential Guard status; never inspect secrets or change policy.
$cg = [ordered]@{status='unavailable';vbs='unknown';configured=$null;running=$null;hardware=[ordered]@{hypervisor_support=$null;secure_boot_support=$null;secure_boot_enabled=$null;memory_integrity_running=$null};os=[ordered]@{caption=$null;version=$null;build=$null;sku=$null};domain_role=$null}
try {
    $dg=Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
    if ($dg) {
        $cg.status='incomplete'
        if ($null -ne $dg.VirtualizationBasedSecurityStatus) { $cg.vbs=switch([int]$dg.VirtualizationBasedSecurityStatus){0{'off'};1{'configured-not-running'};2{'running'};default{'unknown'}} }
        if ($null -ne $dg.SecurityServicesConfigured) {$cg.configured=([int[]]$dg.SecurityServicesConfigured -contains 1)}
        if ($null -ne $dg.SecurityServicesRunning) {$cg.running=([int[]]$dg.SecurityServicesRunning -contains 1);$cg.hardware.memory_integrity_running=([int[]]$dg.SecurityServicesRunning -contains 2)}
        if ($null -ne $dg.AvailableSecurityProperties) {$cg.hardware.hypervisor_support=([int[]]$dg.AvailableSecurityProperties -contains 1);$cg.hardware.secure_boot_support=([int[]]$dg.AvailableSecurityProperties -contains 2)}
        if ($cg.vbs -ne 'unknown' -and $null -ne $cg.configured -and $null -ne $cg.running) {$cg.status='collected'}
    }
} catch {}
try {$cg.hardware.secure_boot_enabled=[bool](Confirm-SecureBootUEFI -ErrorAction Stop)} catch {}
try {$os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop;$cg.os.caption=Get-SafeText ([string]$os.Caption);if ([string]$os.Version -match '^\d+(\.\d+){1,3}$'){$cg.os.version=[string]$os.Version};if ([string]$os.BuildNumber -match '^\d+$'){$cg.os.build=[int]$os.BuildNumber};if ($null -ne $os.OperatingSystemSKU){$cg.os.sku=[int]$os.OperatingSystemSKU}} catch {}
try {$cs=Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop;if ($null -ne $cs.DomainRole -and [int]$cs.DomainRole -in (0..5)){$cg.domain_role=[int]$cs.DomainRole}}catch{}
$windowsProtection.credential_guard=$cg
# CG-187: boot and OS-volume protection metadata; no recovery-password query, key ID, or TPM auth output.
$psb=[ordered]@{secure_boot=[ordered]@{enabled=$cg.hardware.secure_boot_enabled;status='unavailable'};tpm=[ordered]@{status='unavailable';present=$null;ready=$null;enabled=$null;activated=$null;spec_version='unknown'};bitlocker=[ordered]@{status='unavailable';conversion='unknown';protection='unknown';percentage=$null;recovery_protector_count=$null;external_key_protectors=$null}}
if ($null -ne $psb.secure_boot.enabled) {$psb.secure_boot.status='collected'}
try {
    $t=Get-Tpm -ErrorAction Stop
    if ($t) {
        $psb.tpm.status='incomplete'
        foreach($pair in @(@{field='present';property='TpmPresent'},@{field='ready';property='TpmReady'},@{field='enabled';property='TpmEnabled'},@{field='activated';property='TpmActivated'})) {if ($null -ne $t.($pair.property)) {$psb.tpm[$pair.field]=[bool]$t.($pair.property)}}
        if ($null -ne $psb.tpm.present) {$psb.tpm.status='collected'}
    }
} catch {}
try {$tpmInfo=Get-CimInstance -ClassName Win32_Tpm -Namespace 'root\CIMV2\Security\MicrosoftTpm' -ErrorAction Stop;if ($tpmInfo -and ([string]$tpmInfo.SpecVersion) -match '^(1\.2|2\.0)(,|$)') {$psb.tpm.spec_version=$Matches[1]}}catch{}
try {
    $systemDrive=([string]$env:SystemDrive).ToUpperInvariant()
    if ($systemDrive -match '^[A-Z]:$') {
        $vol=Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$systemDrive'" -ErrorAction Stop
        if ($vol) {
            $psb.bitlocker.status='incomplete'
            try {$p=Invoke-CimMethod -InputObject $vol -MethodName GetProtectionStatus -ErrorAction Stop;if($p.ReturnValue -eq 0){$psb.bitlocker.protection=switch([int]$p.ProtectionStatus){0{'off'};1{'on'};default{'unknown'}}}}catch{}
            try {$c=Invoke-CimMethod -InputObject $vol -MethodName GetConversionStatus -ErrorAction Stop;if($c.ReturnValue -eq 0){$psb.bitlocker.conversion=switch([int]$c.ConversionStatus){0{'fully-decrypted'};1{'fully-encrypted'};2{'encrypting'};3{'decrypting'};4{'encryption-paused'};5{'decryption-paused'};default{'unknown'}};if($null -ne $c.EncryptionPercentage -and [int]$c.EncryptionPercentage -in (0..100)){$psb.bitlocker.percentage=[int]$c.EncryptionPercentage};if(($psb.bitlocker.conversion -eq 'fully-encrypted' -and $psb.bitlocker.percentage -ne 100) -or ($psb.bitlocker.conversion -eq 'fully-decrypted' -and $psb.bitlocker.percentage -ne 0)){$psb.bitlocker.conversion='unknown'}}}catch{}
            foreach($pair in @(@{type=3;field='recovery_protector_count'},@{type=2;field='external_key_protectors'})){
                try{$k=Invoke-CimMethod -InputObject $vol -MethodName GetKeyProtectors -Arguments @{KeyProtectorType=[uint32]$pair.type} -ErrorAction Stop;if($k.ReturnValue -eq 0){$n=@($k.VolumeKeyProtectorID | Where-Object {$_}).Count;if($n -le 64){$psb.bitlocker[$pair.field]=$n}}}catch{}
            }
            if ($psb.bitlocker.conversion -ne 'unknown' -and $psb.bitlocker.protection -ne 'unknown' -and $null -ne $psb.bitlocker.percentage -and $null -ne $psb.bitlocker.recovery_protector_count -and $null -ne $psb.bitlocker.external_key_protectors){$psb.bitlocker.status='collected'}
        }
    }
} catch {}
$windowsProtection.platform_security=$psb
# CG-191 Native LAPS: evaluate highest-precedence policy only; never retrieve credentials.
$lapsPolicy=[ordered]@{status='unavailable';source='unknown';backup_target='unknown';age_days=$null}
try {
    $lapsRoots=@(
        @{source='csp';path='HKLM:\Software\Microsoft\Policies\LAPS'},
        @{source='gpo';path='HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'},
        @{source='local';path='HKLM:\Software\Microsoft\Windows\CurrentVersion\LAPS\Config'},
        @{source='legacy';path='HKLM:\Software\Policies\Microsoft Services\AdmPwd'}
    )
    $lapsPolicy.status='not-configured';$lapsPolicy.source='none'
    foreach($root in $lapsRoots){
        # A provider/permission error stops evaluation; do not fall through to weaker policy.
        if (-not (Test-Path -LiteralPath $root.path -ErrorAction Stop)){continue}
        $key=Get-Item -LiteralPath $root.path -ErrorAction Stop
        $names=@($key.GetValueNames())
        if($names.Count -eq 0){continue}
        $lapsPolicy.source=$root.source
        if($root.source -eq 'legacy'){$lapsPolicy.status='legacy-only';break}
        $lapsPolicy.status='incomplete'
        $target=0
        if($names -contains 'BackupDirectory'){$target=$key.GetValue('BackupDirectory')}
        if($target -isnot [int] -or $target -notin (0..2)){break}
        if($target -eq 0){$lapsPolicy.backup_target='disabled';$lapsPolicy.status='collected';break}
        $age=30
        if($names -contains 'PasswordAgeDays'){$age=$key.GetValue('PasswordAgeDays')}
        if($age -isnot [int] -or $age -lt 1 -or $age -gt 365 -or ($target -eq 1 -and $age -lt 7)){break}
        $lapsPolicy.backup_target=$(if($target -eq 1){'entra'}else{'ad'})
        $lapsPolicy.age_days=$age;$lapsPolicy.status='collected';break
    }
} catch {$lapsPolicy=[ordered]@{status='unavailable';source='unknown';backup_target='unknown';age_days=$null}}
$lapsEnd=$now.ToUniversalTime();$lapsStart=$lapsEnd.AddDays(-90)
$lapsWindow=[ordered]@{status='unavailable';start=$lapsStart.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');end=$lapsEnd.ToString('yyyy-MM-ddTHH:mm:ss.fffZ');events=@()}
$lapsIds=@(10003,10004,10005,10018,10020,10021,10022,10023,10029)
try {
    $channel=Get-WinEvent -ListLog 'Microsoft-Windows-LAPS/Operational' -ErrorAction Stop
    if($channel.IsEnabled){
        $hits=@()
        try {
            # Do not evaluate Message, ToXml() or Properties (can carry identity/credential details).
            $hits=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-LAPS/Operational';Id=$lapsIds;StartTime=$lapsStart;EndTime=$lapsEnd} -MaxEvents 2000 -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{id=[int]$_.Id;at=$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')}
            })
            $lapsWindow.status=$(if($hits.Count -ge 2000){'incomplete'}else{'collected'})
        } catch {
            if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$lapsWindow.status='collected'}else{$lapsWindow.status='unavailable'}
            $hits=@()
        }
        foreach($group in @($hits | Group-Object id)){
            $lapsWindow.events+=@{id=[int]$group.Name;count=[int]$group.Count;latest_at=($group.Group | Sort-Object at -Descending | Select-Object -First 1).at}
        }
    }
} catch {}
$windowsProtection.laps_hygiene=@{policy=$lapsPolicy;event_window=$lapsWindow}
# Protection status from Windows Security Center and Defender.
$products = @()
try {
    foreach ($p in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)) {
        $hex = '{0:X6}' -f [int]$p.productState
        $state = switch ($hex.Substring(2, 2)) { '10' { 'on' } '11' { 'on' } '00' { 'off' } '01' { 'snoozed' } default { 'unknown' } }
        $products += [ordered]@{ name = (Get-SafeText ([string]$p.displayName)); type = 'av'; state = $state; signatures_age_days = $null; realtime = $null }
    }
} catch { }
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $defender = [ordered]@{ name = 'Microsoft Defender Antivirus'; type = 'av'; state = $(if ($mp.AMServiceEnabled -and $mp.AntivirusEnabled) { 'on' } else { 'off' }); signatures_age_days = [int]$mp.AntivirusSignatureAge; realtime = [bool]$mp.RealTimeProtectionEnabled }
    $products = @($products | Where-Object { $_.name -notmatch 'Defender' }) + $defender
} catch { }
try {
    foreach ($f in @(Get-NetFirewallProfile -ErrorAction Stop)) { $products += [ordered]@{ name = "Windows Firewall ($($f.Name))"; type = 'firewall'; state = $(if ($f.Enabled) { 'on' } else { 'off' }); signatures_age_days = $null; realtime = $null } }
} catch { }

$hostName = [System.Net.Dns]::GetHostName()
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' } | ForEach-Object { $_.IPAddress } | Select-Object -Unique)
$sha = [System.Security.Cryptography.SHA256]::Create()
$hostKey = (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($hostName + '|windows')) | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 24)
$export = [ordered]@{
    schema_version = 'cg.telemetry/1'
    events = @([ordered]@{
        event_id = 'agent-' + [guid]::NewGuid().ToString()
        kind = 'agent.inventory_report'
        observed_at = (Get-Iso $now)
        asset = [ordered]@{ external_id = 'managed-' + $hostKey; hostname = $hostName; os_family = 'windows'; device_type = 'workstation'; addresses = $addresses }
        details = [ordered]@{
            agent_id = 'cg-agent-windows-' + $hostKey; agent_version = '1.0.0'; platform = 'windows'
            enrollment = [ordered]@{ mode = 'optional'; enrolled_by_ref = $EnrolledBy; report_interval_minutes = $ReportIntervalMinutes }
            channels = $channels
            services = [ordered]@{ total = $services.Count; running = @($services | Where-Object { $_.State -eq 'Running' }).Count; items = $serviceItems }
            processes = [ordered]@{ total = $processes.Count; items = $processItems }
            protection = $products
            windows_protection = $windowsProtection
        }
    })
}
[System.IO.File]::WriteAllText($destination, ($export | ConvertTo-Json -Depth 12 -Compress), (New-Object System.Text.UTF8Encoding($false)))
Write-Output ('Agent report written: {0} services, {1} processes, {2} protection products. No upload performed.' -f $services.Count, $processes.Count, $products.Count)
