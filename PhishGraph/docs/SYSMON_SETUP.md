# Sysmon (optional, advanced)
Sysmon records events. It does not decide what is malicious and it is not a full API-call trace.
1. Download Sysmon from Microsoft Sysinternals (https://learn.microsoft.com/sysinternals/downloads/sysmon).
2. Installing it changes your system. Do this only on a test machine or VM, with permission, using a config you reviewed.
3. Open PowerShell **as Administrator**, start the app, then press "Read Sysmon log" on the Windows Monitoring page.
PhishGraph only READS the log (Event IDs 1, 3, 7, 11, 13, 22). Never run unknown malware on your own PC: use an isolated VM or Windows Sandbox.
