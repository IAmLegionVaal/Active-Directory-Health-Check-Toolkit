#requires -Version 5.1
<#
.SYNOPSIS
    Collect advanced domain health and security evidence.
.DESCRIPTION
    Original read-only diagnostic. Reports contain sensitive directory metadata. Store securely.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Server,
    [ValidateRange(100,10000)][int]$TcpTimeoutMs = 1500,
    [string]$DhcpServer,
    [string]$LapsOu,
    [switch]$IncludeDomainAcl,
    [switch]$IncludeSpnAudit,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPath
)

$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory -ErrorAction Stop
$run = Join-Path $OutputPath ('AD-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $run -Force | Out-Null
$results = [ordered]@{}
function Invoke-Check {
    param([string]$Name,[scriptblock]$Check)
    try {
        $data = @(& $Check)
        $results[$Name] = [ordered]@{ Status = 'Collected'; Count = $data.Count; Data = $data; Error = $null }
    } catch {
        $results[$Name] = [ordered]@{ Status = 'Error'; Count = 0; Data = @(); Error = $_.Exception.Message }
        Write-Warning ('{0}: {1}' -f $Name,$_.Exception.Message)
    }
}
function Complete-Report {
    $report = [ordered]@{ GeneratedUtc = [datetime]::UtcNow.ToString('o'); Server = $Server; Checks = $results }
    $report | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath (Join-Path $run 'report.json') -Encoding UTF8
    $rows = foreach ($name in $results.Keys) {
        $item = $results[$name]
        if ($item.Count -gt 0) {
            $item.Data | Export-Csv -LiteralPath (Join-Path $run ($name + '.csv')) -NoTypeInformation -Encoding UTF8
        }
        [pscustomobject]@{ Check = $name; Status = $item.Status; Count = $item.Count; Error = $item.Error }
    }
    $rows | ConvertTo-Html -Title 'AD diagnostic evidence' -PreContent '<h1>AD diagnostic evidence</h1><p>Collected is not a health verdict. Review the JSON and CSV evidence.</p>' | Set-Content -LiteralPath (Join-Path $run 'summary.html') -Encoding UTF8
    Write-Host ('Reports saved to: ' + $run)
    if (@($results.Values | Where-Object { $_.Status -eq 'Error' }).Count -gt 0) { exit 2 }
}

$domain = Get-ADDomain -Server $Server
$dcs = @(Get-ADDomainController -Filter * -Server $Server)
Invoke-Check 'domain' { $domain | Select-Object DNSRoot,DomainMode,PDCEmulator,RIDMaster,InfrastructureMaster }
Invoke-Check 'forest' { Get-ADForest -Server $Server | Select-Object Name,ForestMode,SchemaMaster,DomainNamingMaster }
Invoke-Check 'controllers' { $dcs | Select-Object HostName,Site,IPv4Address,IsGlobalCatalog,IsReadOnly,OperatingSystem }
Invoke-Check 'trusts' { Get-ADTrust -Filter * -Server $Server | Select-Object Name,Direction,TrustType,ForestTransitive,SelectiveAuthentication,SIDFilteringQuarantined,SIDFilteringForestAware }
Invoke-Check 'sites' { Get-ADReplicationSite -Filter * -Server $Server | Select-Object Name,DistinguishedName }
Invoke-Check 'subnets' { Get-ADReplicationSubnet -Filter * -Server $Server | Select-Object Name,Site }
Invoke-Check 'site_links' { Get-ADReplicationSiteLink -Filter * -Server $Server | Select-Object Name,Cost,ReplicationFrequencyInMinutes,@{n='Sites';e={$_.SitesIncluded -join ';'}} }
Invoke-Check 'dns_srv' { Resolve-DnsName -Name ('_ldap._tcp.dc._msdcs.' + $domain.DNSRoot) -Type SRV -DnsOnly | Select-Object Name,NameTarget,Port,Priority,Weight }
Invoke-Check 'tcp_connectivity' {
    foreach ($dc in $dcs) {
        $ports = @(88,135,389,445,464,636)
        if ($dc.IsGlobalCatalog) { $ports += 3268,3269 }
        foreach ($port in $ports) {
            $client = New-Object System.Net.Sockets.TcpClient
            $connected = $false
            $detail = $null
            try {
                $task = $client.ConnectAsync($dc.HostName,$port)
                $connected = $task.Wait($TcpTimeoutMs) -and $client.Connected
                if (-not $connected) { $detail = 'Connection timeout' }
            } catch { $detail = $_.Exception.GetBaseException().Message }
            finally { $client.Dispose() }
            [pscustomobject]@{ DC=$dc.HostName; Port=$port; TcpReachable=$connected; Detail=$detail }
        }
    }
}
Invoke-Check 'replication_failures' { Get-ADReplicationFailure -Target $domain.DNSRoot -Scope Domain -Server $Server | Select-Object Server,Partner,FailureCount,FirstFailureTime,LastError }
Invoke-Check 'dfs_metadata' {
    Get-ADObject -LDAPFilter '(|(objectClass=msDFSR-ReplicationGroup)(objectClass=msDFS-NamespaceAnchor))' -SearchBase $domain.DistinguishedName -Server $Server | Select-Object Name,ObjectClass,DistinguishedName
}
Invoke-Check 'backup_metadata' {
    $lines = & repadmin.exe /showbackup $Server 2>&1
    if ($LASTEXITCODE -ne 0) { throw ('repadmin failed: ' + ($lines -join ' ')) }
    [pscustomobject]@{ Server=$Server; Output=($lines -join [Environment]::NewLine) }
}
if ($IncludeSpnAudit) {
    Invoke-Check 'duplicate_spns' {
        $index = @{}
        Get-ADObject -LDAPFilter '(servicePrincipalName=*)' -SearchBase $domain.DistinguishedName -Server $Server -Properties servicePrincipalName -ResultPageSize 500 | ForEach-Object {
            foreach ($spn in $_.servicePrincipalName) {
                if (-not $index.ContainsKey($spn)) { $index[$spn] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
                [void]$index[$spn].Add($_.DistinguishedName)
            }
        }
        foreach ($key in $index.Keys) {
            if ($index[$key].Count -gt 1) { [pscustomobject]@{ SPN=$key; Count=$index[$key].Count; Objects=($index[$key] -join ';') } }
        }
    }
}
if ($IncludeDomainAcl) {
    Invoke-Check 'domain_acl' {
        $obj = Get-ADObject -Identity $domain.DistinguishedName -Server $Server -Properties nTSecurityDescriptor
        if ($null -eq $obj.nTSecurityDescriptor) { throw 'Security descriptor unavailable' }
        $obj.nTSecurityDescriptor.Access | Select-Object IdentityReference,ActiveDirectoryRights,AccessControlType,ObjectType,InheritedObjectType,IsInherited,InheritanceType
    }
}
if ($DhcpServer) {
    Invoke-Check 'dhcp_scopes' {
        Import-Module DhcpServer -ErrorAction Stop
        Get-DhcpServerv4Scope -ComputerName $DhcpServer | Select-Object ScopeId,Name,State,StartRange,EndRange,SubnetMask
    }
}
if ($LapsOu) {
    Invoke-Check 'laps_extended_rights' {
        Import-Module LAPS -ErrorAction Stop
        Find-LapsADExtendedRights -Identity $LapsOu -DomainController $Server | Select-Object ObjectDN,@{n='ExtendedRightHolders';e={$_.ExtendedRightHolders -join ';'}}
    }
}
Complete-Report
