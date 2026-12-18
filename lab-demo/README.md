# lab-demo-unquoted-service-paths
In this lab-based demonstration, we walk through a realistic exploitation scenario involving a common misconfiguration on Windows systems, unquoted service paths. This vulnerability can allow local privilege escalation by abusing how Windows handles file paths for services with spaces and no quotation marks.

# Demo Highlights:

## Vulnerability Simulation
We create a vulnerable Windows service using an unquoted path, allowing us to simulate how misconfigured services can be hijacked by placing a malicious executable in a predictable location.
## Email Delivery Vector
Watch how an attacker uses social engineering to deliver a malicious .exe via a hyperlink embedded in a phishing email, pointing to a hosted payload on the attacker's Kali Linux Apache server.
## Reverse Shell Capture
Once the user clicks the link and downloads the .exe, the attacker's Meterpreter listener catches a reverse shell, demonstrating how easily this misconfiguration can be exploited.
## Attacker Perspective
We show how an attacker uses PowerShell, sc.exe, and msfvenom to set up and weaponize the exploit, along with post-exploitation steps like hiding the binary and clearing logs with clearev.
## Blue Team Remediation
The demo ends with a detailed walkthrough on how to identify and fix unquoted service paths using a PowerShell remediation script, making this a great learning moment for defenders as well.

# Tools Used:
Kali Linux (Metasploit, Apache, msfvenom);
Windows 11 VM (Victim Machine);
PowerShell;
Meterpreter

# Learning Objectives:
-Understand how unquoted service paths work and why they're dangerous ;
-Learn how attackers exploit this misconfiguration to gain SYSTEM-level access ;
-Practice defensive detection and remediation steps in a home lab environment
