"""Network faults that Windows itself recorded in the last days."""
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from .findings import CRITICAL, INFO, WARNING, Finding
from .i18n import t
from .system import as_list, powershell_json

logger = logging.getLogger(__name__)

DAYS = 7

_SCRIPT = r"""
$since = (Get-Date).AddDays(-__DAYS__)
$rows = New-Object Collections.ArrayList
$unreadable = New-Object Collections.ArrayList
function Read-Events($filter) {
  try { Get-WinEvent -FilterHashtable ($filter + @{ StartTime = $since }) -MaxEvents 1000 -ErrorAction Stop }
  catch { if ($_.FullyQualifiedErrorId -notmatch 'NoMatching') { [void]$unreadable.Add("$($filter.LogName)") } }
}
function Add-Row($kind, $time, $name, $reason, $code) {
  [void]$rows.Add([pscustomobject]@{ kind = $kind; time = $time; name = "$name"; reason = "$reason"; code = "$code" })
}
foreach ($e in Read-Events @{ LogName = 'Microsoft-Windows-WLAN-AutoConfig/Operational'; Id = 8002, 8003, 11006 }) {
  $d = @{}; ([xml]$e.ToXml()).Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
  $reason = if ($d.FailureReason) { $d.FailureReason } else { $d.Reason }
  Add-Row "wlan_$($e.Id)" $e.TimeCreated $d.SSID $reason $d.ReasonCode
}
$system = @{ 'Tcpip' = 4199, 4227, 4231; 'Microsoft-Windows-DNS-Client' = 1014
  'Microsoft-Windows-NDIS' = 10317, 10400; 'Microsoft-Windows-WLAN-AutoConfig' = 10003 }
foreach ($e in Read-Events @{ LogName = 'System'; Id = 4199, 4227, 4231, 1014, 10317, 10400, 10003 }) {
  if ($system[$e.ProviderName] -contains $e.Id) { Add-Row "system_$($e.Id)" $e.TimeCreated '' '' $e.Id }
}
foreach ($e in Read-Events @{ LogName = 'Microsoft-Windows-Dhcp-Client/Admin'; Id = 1001, 1002, 1003, 1005, 1007 }) {
  Add-Row 'dhcp' $e.TimeCreated '' '' $e.Id
}
$services = @(Get-NetAdapter | Where-Object HardwareInterface |
  ForEach-Object { [IO.Path]::GetFileNameWithoutExtension("$($_.DriverFileName)") } | Sort-Object -Unique)
foreach ($e in Read-Events @{ LogName = 'System'; Level = 1, 2, 3 }) {
  if ($services -contains $e.ProviderName) {
    if ($e.Level -le 2) { Add-Row 'driver_error' $e.TimeCreated $e.ProviderName '' $e.Id }
    elseif ($e.Id -eq 27) { Add-Row 'link_down' $e.TimeCreated $e.ProviderName '' $e.Id }
  }
}
[ordered]@{
  unreadable = @($unreadable | Sort-Object -Unique)
  groups = @($rows | Group-Object kind, name, reason, code | ForEach-Object {
    $last = $_.Group | Sort-Object time -Descending | Select-Object -First 1
    [ordered]@{ kind = $last.kind; name = $last.name; reason = $last.reason; code = $last.code
      count = $_.Count; last = $last.time.ToString('s') } })
}
"""

# WLAN reason 0 means the driver dropped the link; others are user or policy actions.
_DRIVER_DISCONNECT = '0'
_MANY_DISCONNECTS = 5


def read_events(days: int = DAYS) -> Dict[str, Any]:
    """Grouped fault events. Raises PowerShellError when the query fails."""
    data = powershell_json(_SCRIPT.replace('__DAYS__', str(days)), timeout=45)
    return {'groups': as_list(data.get('groups')), 'unreadable': as_list(data.get('unreadable'))}


def _when(group: Dict) -> str:
    stamp = datetime.fromisoformat(group['last']).strftime('%Y-%m-%d %H:%M')
    return t('{count} times, last: {stamp}', count=group['count'], stamp=stamp)


def _merge_wlan(groups: List[Dict]) -> List[Dict]:
    """One entry per network and kind of fault, listing all of its reasons."""
    merged: Dict[tuple, Dict] = {}
    for group in groups:
        entry = merged.setdefault((group['kind'], group['name']), {**group, 'count': 0, 'reason': ''})
        entry['count'] += group['count']
        entry['last'] = max(entry['last'], group['last'])
        reason = f"{group['reason'].strip().rstrip('.')} ({group['count']})"
        entry['reason'] += ('; ' if entry['reason'] else '') + reason
    return list(merged.values())


def _wlan_finding(group: Dict, current_ssid: Optional[str]) -> Finding:
    detail = f"{_when(group)}\n{group['reason']}"
    if group['kind'] == 'wlan_8002':
        return Finding(
            'history', WARNING if group['count'] >= 3 else INFO,
            t('Wi-Fi connection failed: {name}', name=group['name']),
            detail,
            t('You are connected now. If it repeats, forget the network, join again and update the driver.')
            if group['name'] == current_ssid else
            t('If you no longer use this network, forget it so Windows stops trying to join.'))
    if group['kind'] == 'wlan_11006':
        return Finding(
            'history', WARNING,
            t('Wi-Fi security handshake failed: {name}', name=group['name']),
            detail, t('Enter the Wi-Fi password again.'))
    many = group['count'] >= _MANY_DISCONNECTS
    return Finding(
        'history', WARNING if many else INFO,
        t('Link dropped by the driver: {name}', name=group['name']),
        detail,
        t('Sleep and leaving range also log this. If it happens during use, update the driver and turn off Wi-Fi '
          'power saving.') if many else '')


def _system_finding(group: Dict) -> Finding:
    texts = {
        'system_4199': (CRITICAL,
                        t('IP address conflict'),
                        t('Another device used the same IP. Switch manual IPs to automatic and restart the router.')),
        'system_4227': (WARNING,
                        t('Outgoing ports ran out'),
                        t('A program opens too many connections. Check torrent or server software.')),
        'system_1014': (WARNING if group['count'] >= 5 else INFO,
                        t('DNS server timed out'),
                        t('Run the DNS benchmark in the speed menu.')),
        'system_10400': (WARNING,
                         t('Network adapter reset itself'),
                         t('Update or reinstall the network driver.')),
        'system_10003': (WARNING,
                         t('Wi-Fi driver module stopped unexpectedly'),
                         t('Update the Wi-Fi driver.')),
        'dhcp': (WARNING if group['count'] >= 3 else INFO,
                 t('Could not get an IP address (event {code})', code=group['code']),
                 t('If it repeats, restart the router.')),
        'driver_error': (WARNING,
                         t('Network driver error: {name} (event {code})', name=group['name'], code=group['code']),
                         t('Update the network driver.')),
        'link_down': (WARNING if group['count'] >= _MANY_DISCONNECTS else INFO,
                      t('Cable link dropped'),
                      t('Try another cable and router port.')),
    }
    aliases = {'system_4231': 'system_4227', 'system_10317': 'system_10400'}
    severity, title, fix = texts[aliases.get(group['kind'], group['kind'])]
    return Finding('history', severity, title, _when(group), fix)


def findings_from_events(data: Dict[str, Any], current_ssid: Optional[str] = None) -> List[Finding]:
    wlan_groups = [g for g in data['groups'] if g['kind'].startswith('wlan_')
                   and not (g['kind'] == 'wlan_8003' and g['code'] != _DRIVER_DISCONNECT)]
    found = [_wlan_finding(g, current_ssid) for g in _merge_wlan(wlan_groups)]
    found += [_system_finding(g) for g in data['groups'] if not g['kind'].startswith('wlan_')]
    for log in data['unreadable']:
        found.append(Finding('history', INFO,
                             t('Could not read log: {log}', log=log),
                             t('Faults in it are not listed.')))
    return found
