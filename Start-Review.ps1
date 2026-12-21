param(
    [ValidateSet("Local", "GitHub")]
    [string]$Mode = "Local"
)

$ErrorActionPreference = "Stop"

if ($Mode -eq "GitHub") {

    $dir = Join-Path $PSScriptRoot "tools\github-mcp\v2.3.0"
    $exe = Join-Path $dir "github-mcp-server.exe"
    $manifest = Get-Content (Join-Path $dir "distribution.json") -Raw | ConvertFrom-Json

    if (!(Test-Path -LiteralPath $exe)) {

        Write-Host "Installing GitHub MCP Server..." -ForegroundColor Cyan

        $temp = Join-Path $env:TEMP ("sevc-mcp-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $temp | Out-Null

        try {
            $zip = Join-Path $temp "github-mcp.zip"

            Invoke-WebRequest -UseBasicParsing `
                -Uri $manifest.asset_url `
                -OutFile $zip

            if ((Get-FileHash $zip -Algorithm SHA256).Hash -ine $manifest.published_zip_sha256) {
                throw "ZIP verification failed."
            }

            Expand-Archive -LiteralPath $zip -DestinationPath $temp

            $server = Get-ChildItem $temp -Recurse -File `
                -Filter "github-mcp-server.exe" |
                Select-Object -First 1

            if (!$server) {
                throw "GitHub MCP executable not found."
            }

            if ((Get-FileHash $server.FullName -Algorithm SHA256).Hash -ine $manifest.executable_sha256) {
                throw "Executable verification failed."
            }

            Copy-Item -LiteralPath $server.FullName -Destination $exe

            Write-Host "GitHub MCP installed successfully." -ForegroundColor Green
        }
        finally {
            Remove-Item -LiteralPath $temp -Recurse -Force
        }
    }

    if ((Get-FileHash $exe -Algorithm SHA256).Hash -ine $manifest.executable_sha256) {
        throw "GitHub MCP integrity verification failed."
    }
}

& (Join-Path $PSScriptRoot "Start-SeVC.ps1") -Mode $Mode