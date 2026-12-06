[CmdletBinding()]
param(
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$ForwardArgs
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir '..\..')).Path
Push-Location $RootDir

try {
  if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '[preflight.ps1] node is required on PATH.'
  }
  if (-not (Get-Command npx -ErrorAction SilentlyContinue)) {
    throw '[preflight.ps1] npx is required on PATH.'
  }
  $Entry = Join-Path $RootDir 'scripts\automation\preflight.ts'
  if (-not (Test-Path $Entry)) {
    throw "[preflight.ps1] Missing entry script: $Entry"
  }

  foreach ($VarName in @('JWT_SECRET', 'AUDIT_ANCHOR_KEY', 'GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_TOKEN_ENCRYPTION_KEY')) {
    $Val = [Environment]::GetEnvironmentVariable($VarName)
    if ([string]::IsNullOrWhiteSpace($Val)) {
      Write-Host "[preflight.ps1] env ${VarName}: UNSET"
    } else {
      Write-Host "[preflight.ps1] env ${VarName}: SET (value redacted)"
    }
  }

  & npx tsx $Entry @ForwardArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  Pop-Location
}
