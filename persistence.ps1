# Define output file
$hostname = $env:COMPUTERNAME
$outputFile = "DFIR_Persistence_Report_$hostname.txt"
$timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

Write-Host "DFIR Persistence Analyzer started at $timestamp" -ForegroundColor Yellow
Write-Host "Author: Darien" -ForegroundColor Red
"DFIR Persistence Analyzer started at $timestamp" | Out-File -FilePath $outputFile -Force

# Helper function to log to console and file
function Log-Output {
    param (
        [string]$Message,
        [string]$Color = "White"
    )
    Write-Host $Message -ForegroundColor $Color
    $Message | Out-File -Append -FilePath $outputFile
}

# 1. Registry Persistence Mechanisms {T}
Log-Output "`n[+] Checking Registry Keys for Persistence Mechanisms..." "Yellow"
$registryPaths = @(
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
    "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
    "HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components",
    "HKCU:\SOFTWARE\Microsoft\Active Setup\Installed Components",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Shell Extensions",
    "HKCU:\Software\Classes\Interface",
    "HKCU:\Software\Classes\CLSID",
    "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"  # AppInit_DLLs
)

foreach ($path in $registryPaths) {
    Log-Output "`nScanning: $path" "Gray"
    try {
        $entries = Get-ItemProperty -Path $path -ErrorAction Stop
        if ($entries.PSObject.Properties.Count -gt 0) {
            Log-Output "[!] Entries found in $($path):" "Red"
            foreach ($entry in $entries.PSObject.Properties) {
                if ($entry.Name -notmatch "PSPath|PSParentPath|PSChildName|PSProvider") {
                    Log-Output "    $($entry.Name) = $($entry.Value)"
                }
            }
        } else {
            Log-Output "[OK] No suspicious entries in $path." "Green"
        }
    } catch {
        Log-Output "[ERROR] Cannot access $path. Permission might be restricted." "Yellow"
    }
}

# 2. Startup Folders
Log-Output "`n[+] Checking Startup Folders..." "Yellow"
$startupPaths = @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
)

foreach ($path in $startupPaths) {
    Log-Output "`nScanning: $path" "Gray"
    Get-ChildItem -Path $path -ErrorAction SilentlyContinue | ForEach-Object {
        Log-Output "[!] Found: $($_.FullName)" "Yellow"
    }
}

# 3. Services with Binary Path Hijacking and Boot-Time Services
Log-Output "`n[+] Enumerating Services for Binary Path Hijacking and Boot-Time Services..." "Yellow"
Get-WmiObject Win32_Service | ForEach-Object {
    if ($_.PathName -match ".exe" -and $_.PathName -match " ") {
        Log-Output "[!] Service with possible binary path hijacking: $($_.Name)" "Red"
        Log-Output "    Path: $($_.PathName)"
    }
    if ($_.StartMode -eq "Boot" -or $_.StartMode -eq "System") {
        Log-Output "[!] Boot-time service detected: $($_.Name)" "Red"
        Log-Output "    StartMode: $($_.StartMode)"
    }
}

# 4. Scheduled Tasks (Boot-Time Triggers + Execute/Arguments Hunting)
Log-Output "`n[+] Checking Scheduled Tasks..." "Yellow"
try {
    $tasks = Get-ScheduledTask
    foreach ($task in $tasks) {
        $bootTriggers = @()

        foreach ($trigger in $task.Triggers) {
            $cimClass = $trigger.CimClass.CimClassName
            if ($cimClass -eq "MSFT_TaskBootTrigger" -or $cimClass -eq "MSFT_TaskLogonTrigger" -or $cimClass -eq "MSFT_TaskStartupTrigger") {
                $bootTriggers += $trigger
            }
        }

        if ($bootTriggers.Count -gt 0) {
            $runLevel = $task.Principal.RunLevel
            $taskName = $task.TaskName
            $taskPath = $task.TaskPath
            $author = $task.Principal.UserId

            Log-Output "[!] Scheduled task with startup/logon trigger detected:" "Red"
            Log-Output "    TaskName : $taskName"
            Log-Output "    TaskPath : $taskPath"
            Log-Output "    Author   : $author"
            Log-Output "    RunLevel : $runLevel"

            foreach ($trigger in $bootTriggers) {
                Log-Output "        TriggerClass: $($trigger.CimClass.CimClassName)"
            }

            foreach ($action in $task.Actions) {
                Log-Output "        Execute : $($action.Execute)"
                if ($action.Arguments) {
                    Log-Output "        Arguments: $($action.Arguments)"
                }
            }

            if ($runLevel -eq "Highest") {
                Log-Output "    [!!] Task runs with elevated privileges (RunLevel = Highest)" "Red"
            }
        }
    }
} catch {
    Log-Output "[ERROR] Failed to retrieve scheduled tasks." "Yellow"
}

# 5. WMI Persistence (Including All Components)
Log-Output "`n[+] Checking WMI Persistence..." "Yellow"

try {
    $wmiFilters   = @(Get-CimInstance -Namespace "root\subscription" -ClassName "__EventFilter" -ErrorAction Stop)
    $baseConsumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "__EventConsumer" -ErrorAction Stop)

    # Silently try subclasses; ignore errors if class missing
    $cmdConsumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "CommandLineEventConsumer" -ErrorAction SilentlyContinue)
    $scriptConsumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "ActiveScriptEventConsumer" -ErrorAction SilentlyContinue)
    $logConsumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "LogFileEventConsumer" -ErrorAction SilentlyContinue)
    $ntlogConsumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "NTEventLogEventConsumer" -ErrorAction SilentlyContinue)

    $bindings     = @(Get-CimInstance -Namespace "root\subscription" -ClassName "__FilterToConsumerBinding" -ErrorAction Stop)

    # === Event Filters ===
    if ($wmiFilters.Count -gt 0) {
        Log-Output "[!] WMI Event Filters found:" "Red"
        foreach ($filter in $wmiFilters) {
            Log-Output "  Name: $($filter.Name) | Query: $($filter.Query)"
        }
    } else {
        Log-Output "[-] No WMI Event Filters found." "Green"
    }

    # === Suspicious Filter Triggers ===
    $suspiciousTriggers = @("Win32_Process", "Win32_LogonSession", "Win32_ComputerSystem", "__InstanceModificationEvent")
    $suspiciousMatches = @()

    foreach ($filter in $wmiFilters) {
        foreach ($trigger in $suspiciousTriggers) {
            if ($filter.Query -like "*$trigger*") {
                $suspiciousMatches += "  Suspicious Trigger: $($filter.Name) | Match: $trigger"
            }
        }
    }

    if ($suspiciousMatches.Count -gt 0) {
        Log-Output "[!] Suspicious EventFilter triggers detected:" "Magenta"
        $suspiciousMatches | ForEach-Object { Log-Output $_ }
    } else {
        Log-Output "[-] No suspicious EventFilter triggers detected." "Green"
    }

    # === Event Consumers (base) ===
    if ($baseConsumers.Count -gt 0) {
        Log-Output "[!] WMI Event Consumers (generic) found:" "Red"
        foreach ($c in $baseConsumers) {
            Log-Output "  Type: $($c.__CLASS) (Name = $($c.Name))"
        }
    } else {
        Log-Output "[-] No WMI Event Consumers (generic) found." "Green"
    }

    # === Event Consumers (detailed subclasses) ===
    foreach ($c in $cmdConsumers) {
        Log-Output "  [CommandLineEventConsumer] $($c.Name): $($c.CommandLineTemplate)"
    }
    foreach ($c in $scriptConsumers) {
        $snippet = if ($c.ScriptText) { $c.ScriptText.Substring(0, [Math]::Min($c.ScriptText.Length, 60)) + "..." } else { "<empty>" }
        Log-Output "  [ActiveScriptEventConsumer] $($c.Name): $snippet"
    }
    foreach ($c in $logConsumers) {
        Log-Output "  [LogFileEventConsumer] $($c.Name): $($c.LogFileName)"
    }
    foreach ($c in $ntlogConsumers) {
        Log-Output "  [NTEventLogEventConsumer] $($c.Name): SourceName = $($c.SourceName)"
    }

    # === Filter-to-Consumer Bindings ===
    if ($bindings.Count -gt 0) {
        Log-Output "[!] WMI Filter-to-Consumer Bindings found:" "Red"
        foreach ($binding in $bindings) {
            $filterRef = $binding.Filter -replace '^.*Name="', '' -replace '"$', ''
            $consumerRef = $binding.Consumer -replace '^.*Name="', '' -replace '"$', ''
            $filterType = ($binding.Filter -split ":")[0] -replace "^.*\\", ""
            $consumerType = ($binding.Consumer -split ":")[0] -replace "^.*\\", ""
            Log-Output "  Filter: $filterType (Name = `"$filterRef`") => Consumer: $consumerType (Name = `"$consumerRef`")"
        }
    } else {
        Log-Output "[-] No WMI Filter-to-Consumer Bindings found." "Green"
    }

} catch {
    Log-Output "[ERROR] Failed to query WMI persistence components: $_" "Yellow"
}

# 6. PowerShell Profiles
Log-Output "`n[+] Checking PowerShell Profiles..." "Yellow"
$psProfiles = @(
    "$HOME\Documents\WindowsPowerShell\Profile.ps1",
    "$PSHOME\Profile.ps1"
)
foreach ($profile in $psProfiles) {
    if (Test-Path $profile) {
        Log-Output "[!] Found PowerShell profile: $profile" "Yellow"
        Get-Content $profile | Out-String | Log-Output
    } else {
        Log-Output "[OK] No PowerShell profile found at $profile." "Green"
    }
}

# Completion
Log-Output "`n[+] DFIR Persistence Analysis Completed!" "Green"
Log-Output "Results saved to: $outputFile" "Green"
