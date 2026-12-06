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
    throw '[verify.ps1] node and npx are required on PATH.'
  }

  $HasUrlFlag = $false
  foreach ($A in $ForwardArgs) {
    if ($A -like '--url=*' -or $A -eq '--url') {
      $HasUrlFlag = $true
      break
    }
  }
  $EnvWorkerUrl = [Environment]::GetEnvironmentVariable('WORKER_URL')
  $EnvAppUrl = [Environment]::GetEnvironmentVariable('APP_URL')
  if (-not $HasUrlFlag -and [string]::IsNullOrWhiteSpace($EnvWorkerUrl) -and [string]::IsNullOrWhiteSpace($EnvAppUrl)) {
    throw '[verify.ps1] Supply --url=https://<worker>.workers.dev or set WORKER_URL / APP_URL.'
  }

  $Entry = Join-Path $RootDir 'scripts\automation\verifyRemote.ts'
  & npx tsx $Entry @ForwardArgs
  if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
  }
} finally {
  Pop-Location
}
