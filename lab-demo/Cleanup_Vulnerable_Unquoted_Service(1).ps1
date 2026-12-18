
# --------------------------------------------
# For lab use only. Cleans up the vulnerable service environment.
# --------------------------------------------

Write-Host "[*] Stopping service if running..." -ForegroundColor Yellow
sc.exe stop VulnService | Out-Null

Write-Host "[*] Deleting service..." -ForegroundColor Yellow
sc.exe delete VulnService | Out-Null

Write-Host "[*] Removing test application folder..." -ForegroundColor Cyan
Remove-Item -Path "C:\My Vulnerable App" -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "[*] Removing test payload 'C:\My.exe' if exists..." -ForegroundColor Cyan
Remove-Item -Path "C:\My.exe" -Force -ErrorAction SilentlyContinue

Write-Host "`n[+] Cleanup complete. System restored to baseline." -ForegroundColor Green
