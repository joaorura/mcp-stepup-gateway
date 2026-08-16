#Requires -Version 7
<#
    Sobe a stack Docker e SO retorna quando o auth-service responde no
    /healthz. Retornar antes deixa o tunel do host apontando para um
    servico que ainda nao atende -- e o primeiro tool call do dia falha
    sem motivo aparente.

    Rode a partir da raiz do projeto, ou o script resolve sozinho a partir
    de scripts/..
#>
param(
    [string]$ProjectRoot = (Split-Path -Parent $PSScriptRoot),
    [int]$TimeoutSeconds = 120
)
$ErrorActionPreference = 'Stop'
Set-Location $ProjectRoot

docker compose -f docker/docker-compose.yml up -d

$authPort = 9000
$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
while ((Get-Date) -lt $deadline) {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$authPort/healthz" `
             -UseBasicParsing -TimeoutSec 3
        if ($r.StatusCode -eq 200) {
            Write-Output "auth-service pronto"
            exit 0
        }
    } catch { Start-Sleep -Seconds 2 }
}
Write-Error "auth-service nao respondeu em $TimeoutSeconds s"
exit 1
