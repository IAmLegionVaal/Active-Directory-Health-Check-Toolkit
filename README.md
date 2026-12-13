# Active Directory Health Check Toolkit

A PowerShell toolkit for L2/L3 Active Directory health review and selected guarded domain-controller repairs.

## Diagnostic script

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\AD_Health_Check_Toolkit.ps1
```

## Repair script

Preview a repair:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\AD_Health_Repair_Toolkit.ps1 -SyncReplication -DryRun
```

Examples:

```powershell
.\AD_Health_Repair_Toolkit.ps1 -SyncReplication
.\AD_Health_Repair_Toolkit.ps1 -RegisterDns
.\AD_Health_Repair_Toolkit.ps1 -RestartNetlogon
.\AD_Health_Repair_Toolkit.ps1 -RestartDns
.\AD_Health_Repair_Toolkit.ps1 -RestartKdc
```

## What the repair does

- Runs only on a domain controller.
- Synchronises Active Directory replication with `repadmin /syncall`.
- Registers domain-controller DNS records and refreshes Netlogon registration.
- Restarts the selected Netlogon, DNS Server or Kerberos KDC service.
- Captures `dcdiag`, replication and service evidence before and after repair.
- Supports `-DryRun`, confirmation prompts, logs and clear exit codes.

## Safety

Replication and directory-service changes can affect the entire domain. Run targeted actions only after reviewing the diagnostic report and confirming healthy DNS, time synchronisation and backups. The tool does not delete directory objects, seize FSMO roles or alter sites and subnets.

## Author

Dewald Pretorius — L2 IT Support Engineer

## Advanced domain health

```powershell
.\Invoke-AdvancedADHealth.ps1 -Server dc01.contoso.example -OutputPath C:\SecureReports -IncludeSpnAudit
```

Trusts, site topology, DNS SRV, TCP reachability, replication failures, DFS directory metadata and repadmin backup metadata. Optional domain ACL, duplicate SPNs, DHCP scopes and Windows LAPS extended-rights inventory. TCP results do not validate LDAP bind or TLS certificates; DFS and backup metadata do not verify replication or restore readiness. SPN scan is domain scoped; ACL and LAPS inventory are not effective-access calculations.

Requires Windows PowerShell 5.1, RSAT ActiveDirectory and appropriate read permissions; optional checks may require additional Microsoft modules. Reports contain sensitive directory metadata; use an access-controlled local output folder and do not commit reports. The script returns exit code 2 if a collected check errors; terminating prerequisites fail separately. `Collected` means evidence was retrieved, not that a check passed. Omitted optional checks are not assessed. Existing audit and repair entry points are unchanged.

Design inspiration: [ADEssentials](https://github.com/EvotecIT/ADEssentials). This implementation uses native Microsoft cmdlets; no upstream source or automatic third-party installation is included.

Validation: run in an authorised Windows AD lab with a reachable DC and repeat with denied access/unreachable DC. Review partial error reporting and confirm no directory changes. Live AD validation is required before production use.
