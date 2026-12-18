# LAB USE ONLY #

# Unquoted Service Path Vulnerability Demonstration Script

# Step 1: Create the vulnerable folder and copy cmd.exe to simulate the legitimate app
$folderPath = "C:\My Vulnerable App"
$appPath = "$folderPath\myapp.exe"

# Create folder
if (!(Test-Path $folderPath)) {
    New-Item -Path $folderPath -ItemType Directory -Force
}

# Copy cmd.exe as a placeholder for the vulnerable app
Copy-Item -Path "C:\Windows\System32\cmd.exe" -Destination $appPath -Force

# Step 2: Create the vulnerable service using SC with unquoted path
$serviceName = "VulnService"
$binPath = "C:\My Vulnerable App\myapp.exe"
$displayName = "Vulnerable Unquoted Path Service"

sc.exe create $serviceName binPath= "$binPath" start= auto DisplayName= "$displayName"

# Step 3: Validate service entry was created in registry
Start-Sleep -Seconds 2
Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName" | Select-Object ImagePath