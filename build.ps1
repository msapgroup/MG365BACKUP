$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
go build -trimpath -ldflags '-s -w' -o MG365Backup.exe .
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
Get-FileHash MG365Backup.exe -Algorithm SHA256
