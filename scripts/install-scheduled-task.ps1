#Requires -Version 7
<#
    Registra a tarefa que sobe a stack no logon. Mesmo padrao do
    enquire-mcp-gateway/scripts/install-scheduled-task.ps1.

    Rode a partir da raiz do projeto, ou o script resolve sozinho a partir
    de scripts/..
#>
param([string]$TaskName = 'MCPStepUpGateway')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Resolucao robusta do pwsh.exe: NAO usar o nome curto 'pwsh.exe' (so
# resolve via PATH de USUARIO nesta maquina, ausente no PATH de MAQUINA que
# o Task Scheduler usa por padrao -- falha muda, nem o log chega a ser
# criado) e NAO hardcodar o caminho versionado de
# 'Program Files\WindowsApps\Microsoft.PowerShell_<versao>_x64__...\pwsh.exe',
# que muda a cada atualizacao do PowerShell 7 via Store.
# O alias em %LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe e o App Execution
# Alias da Store: caminho ESTAVEL que o Windows resolve internamente para a
# instalacao versionada atual. Com fallback para uma instalacao tradicional
# em Program Files\PowerShell\7, caso exista.
function Resolve-PwshPath {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\pwsh.exe'),
        'C:\Program Files\PowerShell\7\pwsh.exe'
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    $joined = $candidates -join ', '
    throw "pwsh.exe nao encontrado em nenhum local conhecido ($joined). Instale o PowerShell 7 ou atualize esta lista."
}
$pwshPath = Resolve-PwshPath

$acao = New-ScheduledTaskAction -Execute $pwshPath `
    -Argument "-NoProfile -WindowStyle Hidden -File `"$root\scripts\start-stack.ps1`""
$gatilho = New-ScheduledTaskTrigger -AtLogOn
$config = New-ScheduledTaskSettingsSet -StartWhenAvailable `
    -DontStopOnIdleEnd -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $acao -Trigger $gatilho `
    -Settings $config -Description 'Sobe o MCP step-up gateway no logon' -Force
Write-Output "tarefa '$TaskName' registrada"
