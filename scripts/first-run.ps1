$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
function Run { dotnet @args; if ($LASTEXITCODE) { throw "dotnet $args failed" } }
if (-not (Test-Path dotnet-tools.json)) { Run new tool-manifest }
Run tool install dotnet-ef --version 10.0.14
Run restore
if (-not (Test-Path src/AdminConnect.Storage/Migrations)) {
    Run ef migrations add Initial -p src/AdminConnect.Storage -s src/AdminConnect.App
}
Run build
Run test
Run run --project src/AdminConnect.App
