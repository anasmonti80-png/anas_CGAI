<#
CG-181 disposable-runner lab ONLY. Turns on Microsoft Defender Antivirus real-time protection and cloud-delivered
protection (MAPS) on a throwaway GitHub-hosted Windows runner that is destroyed after the job, updates the security
intelligence, and records the before and after state. It refuses to run anywhere except GitHub Actions. It is never part
of the product and never runs on a customer or owner device.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$OutputPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted') { throw 'Refused: this lab script runs only on a disposable GitHub-hosted runner.' }
function Snap { $s = Get-MpComputerStatus; $p = Get-MpPreference
  [ordered]@{ at = (Get-Date).ToUniversalTime().ToString('o'); AMServiceEnabled = $s.AMServiceEnabled; AntivirusEnabled = $s.AntivirusEnabled; RealTimeProtectionEnabled = $s.RealTimeProtectionEnabled; AMRunningMode = [string]$s.AMRunningMode;
    IsTamperProtected = $s.IsTamperProtected; AntivirusSignatureAge = $s.AntivirusSignatureAge; AntivirusSignatureVersion = $s.AntivirusSignatureVersion; MAPSReporting = [int]$p.MAPSReporting; SubmitSamplesConsent = [int]$p.SubmitSamplesConsent; DisableRealtimeMonitoring = $p.DisableRealtimeMonitoring } }
$result = [ordered]@{ before = (Snap); steps = @() }
try { Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples; $result.steps += 'Set-MpPreference: ok' } catch { $result.steps += "Set-MpPreference: $($_.Exception.Message)" }
try { Update-MpSignature -UpdateSource MicrosoftUpdateServer; $result.steps += 'Update-MpSignature: ok' } catch { $result.steps += "Update-MpSignature: $($_.Exception.Message)" }
Start-Sleep -Seconds 10
$result.after = Snap
$result | ConvertTo-Json -Depth 5 -Compress | Out-File -LiteralPath $OutputPath -Encoding utf8
$result | ConvertTo-Json -Depth 5 -Compress
