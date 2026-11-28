#requires -Version 5.1
param([Parameter(Mandatory=$true)][ValidateSet('defender_status','defender_quick_scan')][string]$Action)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
if ($Action -eq 'defender_status') {
    $s = Get-MpComputerStatus -ErrorAction Stop
    [ordered]@{antivirus_enabled=$s.AntivirusEnabled;real_time=$s.RealTimeProtectionEnabled;
        signature_version=$s.AntivirusSignatureVersion;quick_scan_age_days=$s.QuickScanAge} |
        ConvertTo-Json -Compress
} else {
    Start-MpScan -ScanType QuickScan -ErrorAction Stop
    Write-Output 'Defender quick-scan command returned successfully. Review Defender events 1000 and 1001 for scan history.'
}
