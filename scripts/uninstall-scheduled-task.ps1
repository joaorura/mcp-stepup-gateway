#Requires -Version 7
<#
    Remove a tarefa agendada registrada por install-scheduled-task.ps1.
    -Confirm:$false porque isto roda sem interacao (ex.: script de
    desinstalacao) -- nao ha usuario ali para responder ao prompt.
#>
param([string]$TaskName = 'MCPStepUpGateway')
$ErrorActionPreference = 'Stop'

if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) {
    Write-Output "tarefa '$TaskName' nao existe, nada a fazer"
    exit 0
}

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Output "tarefa '$TaskName' removida"
