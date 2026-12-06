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
    throw '[backup.ps1] node and npx are required on PATH.'
  }
  foreach ($Cfg in @('wrangler.jsonc', 'wrangler.admin.jsonc')) {
    if (-not (Test-Path (Join-Path $RootDir $Cfg))) {
      throw "[backup.ps1] Missing $Cfg"
    }
  }

  $Entry = Join-Path $RootDir 'scripts\automation\backupAndMigrations.ts'
  & npx tsx $Entry @ForwardArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  Pop-Location
}
