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
    edr_sense_service = $null; edr_onboarding_state = $null; entra_device_sha256 = $null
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
[System.IO.File]::WriteAllText($destination, ($export | ConvertTo-Json -Depth 8 -Compress), (New-Object System.Text.UTF8Encoding($false)))
Write-Output ('Agent report written: {0} services, {1} processes, {2} protection products. No upload performed.' -f $services.Count, $processes.Count, $products.Count)
