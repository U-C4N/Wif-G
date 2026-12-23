"""One read-only picture of the Windows network configuration.

Diagnostics, driver checks and speed options all start from the same facts,
so they are collected in a single PowerShell run.
"""
import logging
import re
import subprocess
from typing import Any, Dict, Optional

from .system import NO_WINDOW, as_list, powershell_json, text_mode

logger = logging.getLogger(__name__)

WIFI_POWER_SUBGROUP = '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1'
WIFI_POWER_SETTING = '12bbebe6-58d6-4636-95bb-3217ef867c1a'

_SCRIPT = r"""
function Attempt($block) { try { & $block } catch { $null } }
function Describe($a) {
  [ordered]@{
    name = $a.Name; description = $a.InterfaceDescription; status = "$($a.Status)"
    index = $a.ifIndex; guid = "$($a.InterfaceGuid)"; speed_bps = [int64]$a.Speed
    media = "$($a.PhysicalMediaType)"; hardware = [bool]$a.HardwareInterface
    driver_version = $a.DriverVersionString; driver_date = "$($a.DriverDate)"
    driver_provider = $a.DriverProvider; device_id = $a.PnPDeviceID
    service = [IO.Path]::GetFileNameWithoutExtension("$($a.DriverFileName)")
  }
}
$all = @(Get-NetAdapter)
$route = Attempt { Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction Stop |
  Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 }
$active = if ($route) { $all | Where-Object ifIndex -eq $route.ifIndex | Select-Object -First 1 }
$tcpip = 'HKLM:\SYSTEM\CurrentControlSet\Services\{0}\Parameters\Interfaces\{1}'
$inet = Attempt { Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' }
$result = [ordered]@{
  adapters = @($all | Where-Object { $_.HardwareInterface -and "$($_.Status)" -ne 'Not Present' } |
    ForEach-Object { Describe $_ })
  active = $(if ($active) { Describe $active })
  gateway = $(if ($route) { $route.NextHop })
  addresses = @(Attempt { Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' } |
    ForEach-Object { [ordered]@{ index = $_.InterfaceIndex; ip = $_.IPAddress } } })
  ipv6 = $(if ($active) { [bool](Attempt { Get-NetIPAddress -InterfaceIndex $active.ifIndex -AddressFamily IPv6 |
    Where-Object { $_.IPAddress -match '^[23]' } }) } else { $false })
  proxy = [ordered]@{ enabled = [bool]$inet.ProxyEnable; server = $inet.ProxyServer; script = $inet.AutoConfigURL }
  tcp_autotuning = Attempt { "$((Get-NetTCPSetting -SettingName Internet).AutoTuningLevelLocal)" }
  offload = Attempt { $o = Get-NetOffloadGlobalSetting
    [ordered]@{ rss = "$($o.ReceiveSideScaling)"; rsc = "$($o.ReceiveSegmentCoalescing)" } }
  delivery_mode = Attempt { "$((Get-DOConfig).DownloadMode)" }
  delivery_policy = Attempt { (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization').DODownloadMode }
  driver_policy_blocked = [bool](Attempt {
    (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate').ExcludeWUDriversInQualityUpdate })
  manufacturer = Attempt { (Get-CimInstance Win32_ComputerSystem).Manufacturer }
  problem_devices = @(Attempt { Get-CimInstance Win32_PnPEntity -Filter 'ConfigManagerErrorCode <> 0' |
    ForEach-Object { [ordered]@{ name = $_.Name; code = $_.ConfigManagerErrorCode
      device_class = $_.PNPClass; device_id = $_.DeviceID } } })
}
if ($active) {
  $i = $active.ifIndex
  $result.dns = @(Attempt { (Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4).ServerAddresses })
  $result.dns_static = Attempt { (Get-ItemProperty ($tcpip -f 'Tcpip', $active.InterfaceGuid)).NameServer }
  $result.dns_static_v6 = Attempt { (Get-ItemProperty ($tcpip -f 'Tcpip6', $active.InterfaceGuid)).NameServer }
  $result.mtu = Attempt { (Get-NetIPInterface -InterfaceIndex $i -AddressFamily IPv4).NlMtu }
  $result.stats = Attempt { $s = Get-NetAdapterStatistics -Name $active.Name
    [ordered]@{ packets = [int64]($s.ReceivedUnicastPackets + $s.SentUnicastPackets)
      errors = [int64]($s.ReceivedPacketErrors + $s.OutboundPacketErrors)
      drops = [int64]($s.ReceivedDiscardedPackets + $s.OutboundDiscardedPackets) } }
  $result.properties = @(Attempt { Get-NetAdapterAdvancedProperty -Name $active.Name | ForEach-Object {
    [ordered]@{ keyword = $_.RegistryKeyword; name = $_.DisplayName; value = "$($_.RegistryValue)"
      display = $_.DisplayValue; valid = @($_.ValidRegistryValues | ForEach-Object { "$_" })
      labels = @($_.ValidDisplayValues) } } })
}
$result
"""


def collect() -> Dict[str, Any]:
    """Read the current configuration. Raises PowerShellError on failure."""
    state = powershell_json(_SCRIPT, timeout=60)
    for key in ('adapters', 'addresses', 'problem_devices', 'dns', 'properties'):
        state[key] = [item for item in as_list(state.get(key)) if item]
    state['wifi_power'] = read_wifi_power()
    return state


def is_wifi(adapter: Optional[Dict]) -> bool:
    return bool(adapter) and '802.11' in (adapter.get('media') or '')


def find_property(state: Dict, *keywords: str) -> Optional[Dict]:
    """Advanced adapter property by registry keyword (labels are localized)."""
    wanted = {k.lower() for k in keywords}
    return next((p for p in state['properties'] if (p['keyword'] or '').lower() in wanted), None)


def read_wifi_power() -> Optional[Dict[str, int]]:
    """Wi-Fi power saving level (0 = full speed) on mains and on battery."""
    try:
        proc = subprocess.run(
            ['powercfg', '/query', 'SCHEME_CURRENT', WIFI_POWER_SUBGROUP, WIFI_POWER_SETTING],
            capture_output=True, timeout=10, creationflags=NO_WINDOW, **text_mode())
    except (OSError, subprocess.SubprocessError) as e:
        logger.debug("powercfg failed: %s", e)
        return None
    # The last two hex numbers are the mains and battery values in any language.
    values = re.findall(r'0x([0-9a-fA-F]{8})', proc.stdout)
    if len(values) < 2:
        return None
    return {'ac': int(values[-2], 16), 'dc': int(values[-1], 16)}
