# PowerShell-Persistence-Hunt
#### A comprehensive guide on various persistence mechanisms used by adversaries. ([TA003](https://www.google.com/search?q=TA003&oq=TA&gs_lcrp=EgZjaHJvbWUqBggAEEUYOzIGCAAQRRg7MgcIARAAGIAEMgYIAhBFGDkyBwgDEAAYgAQyDQgEEAAYgwEYsQMYgAQyBggFEEUYPDIGCAYQRRg8MgYIBxBFGDzSAQc3ODVqMGo0qAIAsAIA&sourceid=chrome&ie=UTF-8))
---
## 1. Registry Persistence Mechanisms
### Technique: Boot or Logon Autostart Execution (T1547)
#### Registry Run Keys / Startup Folder (T1547.001):
```HKLM:\Software\Microsoft\Windows\CurrentVersion\Run```

```HKCU:\Software\Microsoft\Windows\CurrentVersion\Run```

```HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce```

```HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce```
#### Winlogon Helper DLLs (T1547.004):
```HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify```
#### Userinit Modification (T1547.004):
```HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit```
#### Active Setup (T1547.005):
```HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components```
```HKCU:\SOFTWARE\Microsoft\Active Setup\Installed Components```
#### AppInit DLLs (T1547.010):
```HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows (AppInit_DLLs)```
### Technique: Image File Execution Options Injection (T1546.012)
```HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options```
```HKCU:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options```
### Technique: Component Object Model (COM) Hijacking (T1546.015)
```HKCU:\Software\Classes\Interface```
```HKCU:\Software\Classes\CLSID```
### Technique: Shell Extensions (T1546.016)
```HKLM:\Software\Microsoft\Windows\CurrentVersion\Shell Extensions```
## 2. Startup Folders
### Technique: Boot or Logon Autostart Execution (T1547)
#### Registry Run Keys / Startup Folder (T1547.001):
```$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup```
```C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup```
- Includes detection of .lnk files (shortcut files) in these folders.

## 3. Services
### Technique: System Services (T1569)
#### Service Execution (T1569.002):
- Lists all services with potential binary path hijacking (e.g., spaces in PathName values).
#### Boot or Logon Autostart Execution (T1547):
- Detects services configured with StartMode = Boot or StartMode = System.
## 4. Scheduled Tasks
### Technique: Scheduled Task/Job (T1053.005)
- Identifies tasks with the following triggers:
```MSFT_TaskBootTrigger (Boot-time trigger)```
```MSFT_TaskLogonTrigger (Logon trigger)```
```MSFT_TaskStartupTrigger (Startup trigger)```
- Logs task details, including:
- Execute: Executable path
- Arguments: Command-line arguments
- RunLevel: Privilege level
- Flags tasks running with elevated privileges (RunLevel = Highest).

## 5. WMI Persistence
### Technique: Event Triggered Execution (T1546)
#### WMI Event Subscription (T1546.003):
- Detects WMI components:

```Event Filters: __EventFilter```
```Event Consumers: CommandLine, ActiveScript, LogFile, NTEventLog```
```Filter-to-Consumer Bindings: __FilterToConsumerBinding```
- Flags suspicious WMI EventFilter triggers:

- Examples: ```Win32_Process```, ```Win32_LogonSession```, ```__InstanceModificationEvent```
## 6. PowerShell Profiles
### Technique: Boot or Logon Initialization Scripts (T1037.005)
- Scans for Profile.ps1 files in:

```$HOME\Documents\WindowsPowerShell\Profile.ps1```
```$PSHOME\Profile.ps1```
- Logs their content for malicious commands or scripts.
