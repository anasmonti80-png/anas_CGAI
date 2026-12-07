<#
CG-181 disposable-runner lab ONLY. Proves that real-time protection actually acts, not only that it is reported on:
writes the industry-standard EICAR anti-malware test file (harmless by design) and records whether Microsoft Defender
detected it and removed it. The test string is assembled at run time so this script itself is not a detection.
Refuses to run anywhere except a GitHub-hosted runner.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Refused: this lab script runs only on a disposable GitHub-hosted runner.' }
# GitHub runner images exclude whole drives from Defender scanning. On this disposable runner only, the exclusions that
# cover the test folder are lifted for the duration of the test and put back afterwards; their count is recorded.
$dir = Join-Path $env:SystemDrive ('cg181-eicar-' + [guid]::NewGuid().ToString('N')); New-Item -ItemType Directory -Path $dir | Out-Null
$exclusions = @((Get-MpPreference).ExclusionPath | Where-Object { $_ })
$coveringExclusions = @($exclusions | Where-Object { $dir.StartsWith($_.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase) })
$lifted = @()
foreach ($e in $coveringExclusions) { try { Remove-MpPreference -ExclusionPath $e; $lifted += $e } catch { } }
Start-Sleep -Seconds 5
$path = Join-Path $dir 'eicar-test.txt'
$parts = @('X5O!P%@AP[4\PZX54(P^)7CC)7}$', 'EICAR-STANDARD-ANTIVIRUS', '-TEST-FILE!$H+H*')
$start = (Get-Date).ToUniversalTime()
$writeError = $null
try { [System.IO.File]::WriteAllText($path, ($parts -join '')) } catch { $writeError = $_.Exception.Message }
$detected = $null
for ($i = 0; $i -lt 30 -and -not $detected; $i++) {
  Start-Sleep -Seconds 2
  # Opening the file triggers the on-access scan if the write itself was not scanned yet.
  if (Test-Path -LiteralPath $path) { try { $null = [System.IO.File]::ReadAllText($path) } catch { } }
  $detected = Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime.ToUniversalTime() -ge $start.AddSeconds(-5) -and ($_.Resources -join ' ') -like "*$($dir | Split-Path -Leaf)*" } | Select-Object -First 1
}
# Remediation (quarantine) can finish a few seconds after detection: wait up to 60 seconds for the file to go.
$removedAfterSeconds = $null
if ($detected) { for ($j = 0; $j -lt 30; $j++) { if (-not (Test-Path -LiteralPath $path)) { $removedAfterSeconds = $j * 2; break }; Start-Sleep -Seconds 2 } }
$final = if ($detected) { Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.DetectionID -eq $detected.DetectionID } | Select-Object -First 1 } else { $null }
foreach ($e in $lifted) { try { Add-MpPreference -ExclusionPath $e } catch { } }
$threat = if ($detected) { Get-MpThreat -ThreatID $detected.ThreatID -ErrorAction SilentlyContinue } else { $null }
$result = [ordered]@{ written_at = $start.ToString('o'); test_folder_on_system_drive = $true; exclusion_path_count = $exclusions.Count; exclusions_covering_test_folder = $coveringExclusions.Count; exclusions_lifted_during_test = $lifted.Count; write_error = $writeError; file_still_present = (Test-Path -LiteralPath $path);
  detected = [bool]$detected; threat_name = if ($threat) { [string]$threat.ThreatName } else { $null }; action_success = if ($detected) { [bool]$detected.ActionSuccess } else { $null };
  detection_time = if ($detected) { $detected.InitialDetectionTime.ToUniversalTime().ToString('o') } else { $null }; detection_source = if ($detected) { [int]$detected.DetectionSourceTypeID } else { $null }; removed_after_seconds = $removedAfterSeconds;
  threat_status_id = if ($final) { [int]$final.ThreatStatusID } else { $null }; cleaning_action_id = if ($final) { [int]$final.CleaningActionID } else { $null }; remediation_time = if ($final -and $final.RemediationTime) { $final.RemediationTime.ToUniversalTime().ToString('o') } else { $null } }
$result | ConvertTo-Json -Compress | Out-File -LiteralPath $OutputPath -Encoding utf8
$result | ConvertTo-Json -Compress
