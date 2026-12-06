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
  if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npx -ErrorAction SilentlyContinue)) {
    throw '[gmail-check.ps1] node and npx are required on PATH.'
  }
  $Entry = Join-Path $RootDir 'scripts\automation\gmailCheck.ts'
  if (-not (Test-Path $Entry)) {
    throw "[gmail-check.ps1] Missing entry script: $Entry"
  }

  foreach ($VarName in @('GMAIL_CLIENT_ID', 'GMAIL_CLIENT_SECRET', 'GMAIL_TOKEN_ENCRYPTION_KEY', 'EMAIL_FROM', 'GOOGLE_OAUTH_REDIRECT_URI')) {
    $Val = [Environment]::GetEnvironmentVariable($VarName)
    if ([string]::IsNullOrWhiteSpace($Val)) {
      Write-Host "[gmail-check.ps1] env ${VarName}: UNSET"
    } else {
      Write-Host "[gmail-check.ps1] env ${VarName}: SET (value redacted)"
    }
  }

  & npx tsx $Entry @ForwardArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  Pop-Location
}
