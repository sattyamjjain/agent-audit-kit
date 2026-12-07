<#
AgentAuditKit: Microsoft Intune Remediations, remediation script (docs/fleet.md).

Intune runs it when aak-detect.ps1 exits 1. AgentAuditKit does not change a
user's agent configs from a management script: what to remove or fix is the
user's decision. This script runs the same inventory and scan as the detection
script and also writes the scan as one self-contained HTML page,
%LOCALAPPDATA%\agent-audit-kit\report.html, for the user or the help desk to act
on. It prints one line for Intune:

    AgentAuditKit: N servers, M critical; report in %LOCALAPPDATA%\agent-audit-kit\report.html

and exits 0 once the files are written, 1 with "AgentAuditKit: error: REASON"
otherwise. Intune then runs the detection script again, which reports the device
"with issues" until the CRITICAL findings are gone.

Same settings as aak-detect.ps1: the signed-in user's context, 64-bit
PowerShell, $AakSha256 set, UTF-8 without a byte order mark.
#>

$ErrorActionPreference = 'Stop'

# ---- settings: set $AakSha256 before you upload the script ----------------------
$AakBin = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'agent-audit-kit\aak.exe'
$AakSha256 = ''
$OutDir = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'agent-audit-kit'

# ---- shared with deploy/mdm/intune/aak-detect.ps1: tests/test_fleet_scripts.py keeps them identical
function Stop-Aak([string]$Reason) {
    Write-Output "AgentAuditKit: error: $Reason"
    exit 1
}

# True when Everyone, Authenticated Users, Users or Interactive may change $Path.
function Test-OpenToOthers([string]$Path) {
    $open = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4')
    $write = [long][Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
    $inheritOnly = [int][Security.AccessControl.PropagationFlags]::InheritOnly
    foreach ($rule in (Get-Acl -LiteralPath $Path).Access) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (([int]$rule.PropagationFlags -band $inheritOnly) -ne 0) { continue }
        if (([long]$rule.FileSystemRights -band $write) -eq 0) { continue }
        try {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            return $true
        }
        if ($open -contains $sid) { return $true }
    }
    return $false
}

# Why the binary must not run, or '' when it may.
function Get-AakProblem {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
        return 'runs as SYSTEM; set "Run this script using the logged-on credentials" to Yes'
    }
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        return 'runs in 32-bit PowerShell; set "Run script in 64-bit PowerShell" to Yes'
    }
    if (-not $AakSha256) { return '$AakSha256 is not set' }
    if (-not (Test-Path -LiteralPath $AakBin -PathType Leaf)) { return "no AgentAuditKit binary at $AakBin" }
    if ([int](Get-Item -LiteralPath $AakBin).Attributes -band [int][IO.FileAttributes]::ReparsePoint) {
        return "$AakBin is a link"
    }
    $binDir = Split-Path -Parent $AakBin
    foreach ($path in @($binDir, (Join-Path $binDir '_internal'), $AakBin)) {
        if ((Test-Path -LiteralPath $path) -and (Test-OpenToOthers $path)) {
            return "other accounts can change $path"
        }
    }
    $actual = (Get-FileHash -LiteralPath $AakBin -Algorithm SHA256).Hash
    if ($actual -ne $AakSha256) { return "$AakBin does not have the SHA-256 in `$AakSha256" }
    return ''
}

# Runs the binary with $Arguments, its stdout written to $Path as UTF-8; returns its exit code.
function Invoke-Aak([string[]]$Arguments, [string]$Path) {
    $ErrorActionPreference = 'Continue'
    $lines = & $AakBin @Arguments 2>$null
    $code = $LASTEXITCODE
    $text = (@($lines) -join "`n") + "`n"
    [IO.File]::WriteAllText($Path, $text, (New-Object Text.UTF8Encoding $false))
    return $code
}

# Inventories and scans this user into $OutDir: the problem ('' for none) and the scan's exit code.
function Invoke-AakScan([string[]]$ExtraArguments) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $code = Invoke-Aak @('discover', '--format', 'json') (Join-Path $OutDir 'inventory.json')
    if ($code -ne 0) { return [pscustomobject]@{ Problem = "aak discover exited $code"; Code = $code } }
    $scanArguments = @('scan', '--machine', '--format', 'json', '--fail-on', 'critical') + $ExtraArguments
    $code = Invoke-Aak $scanArguments (Join-Path $OutDir 'scan.json')
    if ($code -gt 1) { return [pscustomobject]@{ Problem = "aak scan exited $code"; Code = $code } }
    return [pscustomobject]@{ Problem = ''; Code = $code }
}

# "N servers, M critical" from the inventory and the scan report, and whether the scan finished.
function Get-AakSummary {
    $inventory = Get-Content -Raw -LiteralPath (Join-Path $OutDir 'inventory.json') | ConvertFrom-Json
    $scan = Get-Content -Raw -LiteralPath (Join-Path $OutDir 'scan.json') | ConvertFrom-Json
    $text = "$($inventory.summary.mcpServers) servers, $($scan.summary.critical) critical"
    if (-not $scan.summary.complete) { $text += ', scan incomplete' }
    return $text
}
# ---- end of the shared part

try {
    $problem = Get-AakProblem
    if ($problem) { Stop-Aak $problem }
    $report = Join-Path $OutDir 'report.html'
    $run = Invoke-AakScan @('--extra-report', "html=$report")
    if ($run.Problem) { Stop-Aak $run.Problem }
    Write-Output ('AgentAuditKit: ' + (Get-AakSummary) + '; report in %LOCALAPPDATA%\agent-audit-kit\report.html')
    exit 0
} catch {
    Stop-Aak ('unexpected ' + $_.Exception.GetType().Name + '; run the script in PowerShell as the user to see it')
}
