# Crée (ou met à jour) la tâche planifiée quotidienne "Watchtower" pour l'utilisateur courant.
# Elle s'exécute lorsque cet utilisateur a une session ouverte ; une exécution manquée est rattrapée.
param([string]$At = "06:00")
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
$action = New-ScheduledTaskAction -Execute "$root\.venv\Scripts\pythonw.exe" -Argument "-m watchtower run" -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At $At
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName "Watchtower" -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Write-Host "Tâche Watchtower planifiée chaque jour à $At. Journal : $root\data\watchtower.log"
