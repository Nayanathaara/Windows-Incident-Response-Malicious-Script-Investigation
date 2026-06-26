# Incident Response Report

## Incident Information

| Field                     | Value                                         |
| ------------------------- | --------------------------------------------- |
| Incident Title            | Suspicious Windows Batch Script Investigation |
| Incident ID               | IR-2026-001                                   |
| Status                    | Closed                                        |
| Analyst                   | Nayanathaara                                        |

# Executive Summary

The investigation confirmed successful execution of the simulated reconnaissance activity that align with MITRE ATT&CK Discovery techniques. A detailed mapping of the observed behavior is provided in the **MITRE ATT&CK** Mapping section of this report. No evidence of persistence mechanisms, privilege escalation, credential theft, lateral movement, or external network communication was identified. Based on the available evidence, the activity was assessed as simulated host reconnaissance performed within a controlled lab environment.

## Incident Scope

### Affected Endpoint

| Item             | Details        |
| ---------------- | -------------- |
| Operating System | Windows 11     |
| Endpoint Role    | Workstation    |
| Host Monitoring  | Sysmon         |
| Log Source       | Windows Sysmon |

### Investigation Environment

| Item                  | Details                                                  |
| --------------------- | -------------------------------------------------------- |
| SIEM Platform         | Splunk Enterprise                                        |
| SIEM Host             | Ubuntu Server Virtual Machine                            |
| Log Collection Method | Sysmon logs exported and ingested into Splunk |

### Evidence Examined

The investigation focused on the following sources of evidence:

* Windows Sysmon process creation events
* PowerShell command-line activity
* Parent-child process relationships
* Batch script contents
* Files generated under **`C:\Temp\CollectedData`**
* Splunk search results


# Investigation

## 1. Initial Detection

**Objective**

The objective of this phase was to identify suspicious endpoint activity using  Sysmon telemetry that had been ingested into Splunk Enterprise.

**Investigation**

A review of the imported Sysmon logs identified several process creation events associated with common Windows reconnaissance commands.

Observed processes included:

- `whoami.exe`
- `systeminfo.exe`
- `ipconfig.exe`

These native Windows utilities are frequently used to enumerate information about a host during the discovery phase of an intrusion.

![Splunk Host Reconnaissance Search](Screenshots/Splunk/HostRecon_SearchResults.png)

**Figure 1.** Splunk search results identifying execution of multiple Windows reconnaissance commands.

**Analysis**

The identified process creation events occurred within a short time window and were executed on the same endpoint, suggesting they were part of a single activity rather than unrelated user actions.Hence the investigation proceeded by examining the associated Sysmon process creation events to determine:

- Which process launched the commands?
- Whether additional commands of the same nature were executed?

**Detection Query**

The following Splunk search was used to identify execution of common Windows reconnaissance commands:

![Host Reconnaissance Detection](Screenshots/Splunk/HostRecon_Detection.png)

**Figure 2.** Splunk search identifying execution of common Windows reconnaissance commands.

## 2. Process Execution Analysis

**Objective**

The objective of this phase was to determine how the detected reconnaissance commands were executed and identify the originating process responsible for the activity.

**Investigation**

Following the initial detection in Splunk, the corresponding Sysmon **Event ID 1** process creation records were reviewed to examine process metadata and execution details.

The Sysmon events confirmed execution of multiple native Windows utilities, including:

| Command | Purpose | 
|---------|---------|
| `whoami` | Identify current user |
| `hostname` | Obtain hostname | 
| `ipconfig /all` | Network configuration | 
| `systeminfo` | System information | 
| `tasklist` | Running processes | 
| `net user` | Local user enumeration | 

Review of the event details showed that each command was launched by **cmd.exe**, which in turn was executing the batch script **Invoice_Update_2026.pdf.bat**.

![Sysmon Process Creation Event](Screenshots/Sysmon/ipconfig_sysmon.png)

**Figure 3.** Sysmon Event ID 1 showing execution of `ipconfig.exe` and the originating parent process.

**Evidence**

The Sysmon events provided several important pieces of evidence:

- Parent Image: `C:\Windows\System32\cmd.exe`
- Parent Command Line:

```text
cmd.exe /c "C:\Users\nayan\Downloads\Invoice_Update_2026.pdf.bat"
```

**Analysis**

The parent process information confirmed that the reconnaissance commands were not manually executed by the user. Instead, they were launched automatically by the batch script **Invoice_Update_2026.pdf.bat**.
This established the batch script as the origin of the observed activity and provided the basis for the next phase of the investigation, which involved examining the script contents to determine its behavior.

## 3. Static Analysis of Invoice_Update_2026.pdf.bat

**Objective**

Following identification of the originating process, the objective of this phase was to examine the contents of the batch script to understand its functionality and determine the purpose of the observed command executions.

**Investigation**

The batch script **Invoice_Update_2026.pdf.bat** was recovered from the endpoint and reviewed manually.
Static analysis revealed that the script executed several native Windows commands to gather information about the endpoint before writing the results to a temporary directory.

![Batch Script](Screenshots/Script.png)

**Figure 4.** Contents of the recovered batch script.

**Analysis**

The commands contained within the script are commonly associated with host reconnaissance. Collectively, they provide information about the operating system, user context, network configuration, running processes, and local accounts.

The investigation also confirmed that the output of each reconnaissance command was redirected to text files stored under **`C:\Temp\CollectedData`**, allowing the collected information to be reviewed after execution.

**Investigation Decision**

Based on the observed behavior, the next phase of the investigation focused on examining the files generated by the script to verify the collected information and assess the impact on the endpoint.

## 4. Artifact Analysis

**Objective**

The objective of this phase was to identify and examine the artifacts generated during execution of the batch script.

**Investigation**

Static analysis of the batch script indicated that the output from each reconnaissance command was redirected to text files within the temp directory:

A review of the endpoint confirmed that the directory had been created successfully and contained multiple files generated during script execution.

![Collected Artifacts](Screenshots/CollectedDataFolder.png)

**Figure 5.** Artifacts generated by the batch script and stored under **`C:\Temp\CollectedData`**.

**Artifact Review**

The generated artifacts included:

| Artifact | Description |
|-----------|-------------|
| `user.txt` | Logged-on user information collected using `whoami`. |
| `host.txt` | Computer hostname collected using `hostname`. |
| `network.txt` | Network configuration collected using `ipconfig /all`. |
| `system.txt` | Operating system and hardware information collected using `systeminfo`. |
| `tasks.txt` | Running processes collected using `tasklist`. |
| `accounts.txt` | Local user account information collected using `net user`. |

Representative artifacts were reviewed to verify that the script successfully collected endpoint information.

![Artifact Contents](Screenshots/network_txt.png)

**Figure 6.** Example of information collected by the reconnaissance script.

**Analysis**

Review of the generated artifacts confirmed that the batch script successfully collected information about the Windows endpoint.

**Investigation Decision**

The investigation confirmed that the observed activity was limited to host reconnaissance and local information gathering. The final phase of the investigation focused on assessing the overall impact of the activity and documenting the incident findings.

## 5. Investigation Findings

The investigation successfully reconstructed the sequence of events using Sysmon telemetry and supporting endpoint artifacts.

The following findings were confirmed:

- A suspicious batch script named **Invoice_Update_2026.pdf.bat** was executed on the Windows 11 endpoint.
- The batch script launched multiple native Windows reconnaissance commands.
- The executed commands collected user, host, network, system, process, and local account information.
- The collected information was written to **`C:\Temp\CollectedData`**.
- Sysmon successfully recorded process creation events for all observed commands.
- Parent-child process analysis confirmed that the reconnaissance commands originated from the batch script through **cmd.exe**.
- The script also launched PowerShell, which started Notepad to generate additional endpoint telemetry.
- Sysmon logs were successfully ingested into Splunk Enterprise and used to reconstruct the activity.

## 6. Impact Assessment

### Confidentiality 

**Low**

The script collected basic host information including user details, operating system information, network configuration, running processes, and local user accounts. No sensitive user documents, credentials, browser data, or security tokens were accessed.

### Integrity

**None**

The investigation found no evidence that system files, registry settings, or application configurations were modified.

### Availability

**None**

The simulated activity did not interrupt normal system operation or impact service availability.

### Overall Assessment

The observed activity was limited to host reconnaissance within a controlled lab environment. The behavior is consistent with the discovery phase of an attack, during which an adversary gathers information about the target system before attempting additional actions.

No malicious persistence, privilege escalation, or post-exploitation behavior was observed.

## 7. MITRE ATT&CK Mapping

| Technique ID | Technique | Evidence |
|--------------|-----------|----------|
| T1033 | System Owner/User Discovery | `whoami` |
| T1082 | System Information Discovery | `systeminfo` |
| T1016 | System Network Configuration Discovery | `ipconfig /all` |
| T1057 | Process Discovery | `tasklist` |
| T1087.001 | Local Account Discovery | `net user` |
| T1059.003 | Windows Command Shell | Batch script execution (`cmd.exe`) |
| T1059.001 | PowerShell | `powershell Start-Process notepad.exe` |

## 8. Recommendations

Based on the investigation, the following defensive measures are recommended:

- Develop Splunk detection queries/Alert Rules for suspicious command execution patterns.
- Monitor unusual parent-child process relationships involving PowerShell and Command Prompt.
- Review newly created files within temporary directories for signs of reconnaissance or staging activity.
- Maintain endpoint telemetry to support forensic investigations and incident response.

## 9. Conclusion

This investigation demonstrated a structured incident response workflow using Sysmon telemetry and Splunk Enterprise within a home lab environment.

Starting from an initial Splunk detection, the investigation reconstructed the execution sequence, identified the originating batch script, analyzed its behavior, examined the generated artifacts, and assessed the overall impact on the endpoint.

Although the activity represented a controlled simulation rather than a real intrusion, the investigation closely followed the methodology used during endpoint investigations in a Security Operations Center (SOC). The project provided practical experience in process analysis, evidence collection, endpoint forensics, and incident documentation using Windows Sysmon and Splunk Enterprise.