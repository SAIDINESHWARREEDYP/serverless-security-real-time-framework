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
    throw '[cloudflare-check.ps1] node and npx are required on PATH.'
  }
  foreach ($Cfg in @('wrangler.jsonc', 'wrangler.admin.jsonc')) {
    if (-not (Test-Path (Join-Path $RootDir $Cfg))) {
      throw "[cloudflare-check.ps1] Missing $Cfg"
    }
  }
  foreach ($VarName in @('CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID')) {
    $Val = [Environment]::GetEnvironmentVariable($VarName)
    if ([string]::IsNullOrWhiteSpace($Val)) {
      Write-Host "[cloudflare-check.ps1] env ${VarName}: UNSET (wrangler OAuth session will be checked)"
    } else {
      Write-Host "[cloudflare-check.ps1] env ${VarName}: SET (value redacted)"
    }
  }

  $Entry = Join-Path $RootDir 'scripts\automation\cloudflareCheck.ts'
  & npx tsx $Entry @ForwardArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  Pop-Location
}
