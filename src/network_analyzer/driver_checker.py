"""Installed network drivers, faulty devices and pending driver updates."""
import logging
from dataclasses import dataclass
from datetime import date
from typing import Any, Dict, List, Optional

from .findings import CRITICAL, INFO, OK, WARNING, Finding
from .i18n import mark, t
from .system import as_list, powershell_json

logger = logging.getLogger(__name__)

OLD_DRIVER_DAYS = 2 * 365
OPTIONAL_UPDATES_URI = 'ms-settings:windowsupdate-optionalupdates'

# Windows Update decides which drivers fit this machine, so a match here is a
# real, installable update rather than a guess from the driver's age.
# Hardware ids are compared ordinally: on Turkish Windows "pci" and "PCI" differ
# in a culture-aware comparison, which is what a PowerShell hashtable does.
_UPDATE_SCRIPT = r"""
$searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$found = $searcher.Search("IsInstalled=0 and Type='Driver'")
if ($found.ResultCode -notin 2, 3) { throw "Windows Update result code $($found.ResultCode)" }
$drivers = @(if ($found.Updates.Count) { Get-CimInstance Win32_PnPSignedDriver | Where-Object HardWareID })
[ordered]@{ updates = @($found.Updates | ForEach-Object {
  $id = "$($_.DriverHardwareID)"
  $current = $drivers | Where-Object { $id -and $_.HardWareID.StartsWith($id, 'OrdinalIgnoreCase') } | Select-Object -First 1
  [ordered]@{
    title = $_.Title; device_class = "$($_.DriverClass)"; model = "$($_.DriverModel)"
    provider = "$($_.DriverProvider)"; hardware_id = "$($_.DriverHardwareID)"; hidden = [bool]$_.IsHidden
    date = $(if ($_.DriverVerDate) { ([datetime]$_.DriverVerDate).ToString('yyyy-MM-dd') })
    installed_version = $current.DriverVersion
    installed_date = $(if ($current.DriverDate) { ([datetime]$current.DriverDate).ToString('yyyy-MM-dd') })
  } }) }
"""

_VENDOR_PAGES = {
    'intel': 'https://www.intel.com/content/www/us/en/support/detect.html',
    'killer': 'https://www.intel.com/content/www/us/en/support/detect.html',
    'realtek': 'https://www.realtek.com/Download/List?cate_id=584',
    'asus': 'https://www.asus.com/support/download-center/',
    'lenovo': 'https://pcsupport.lenovo.com/',
    'dell': 'https://www.dell.com/support/home/',
    'hewlett': 'https://support.hp.com/drivers',
    'hp': 'https://support.hp.com/drivers',
    'acer': 'https://www.acer.com/support/',
    'micro-star': 'https://www.msi.com/support/download',
    'msi': 'https://www.msi.com/support/download',
}

_PROBLEM_CODES = {
    10: mark('Device cannot start'),
    22: mark('Device is disabled'),
    28: mark('No driver installed'),
    31: mark('Driver could not be loaded'),
    39: mark('Driver is corrupt or missing'),
    43: mark('Device reported a fault and stopped'),
    52: mark('Driver signature is not valid'),
}
_CODE_DISABLED = 22
_CODE_NOT_CONNECTED = 45


@dataclass
class DriverUpdate:
    title: str
    device_class: str
    model: str
    provider: str
    date: Optional[str]
    installed_version: Optional[str]
    installed_date: Optional[str]
    hidden: bool

    @property
    def is_network(self) -> bool:
        return self.device_class.lower().startswith('net')


def find_updates(timeout: float = 90) -> List[DriverUpdate]:
    """Ask Windows Update for newer drivers, network ones first.

    Raises PowerShellError when the search fails; no answer is not "up to date".
    """
    data = powershell_json(_UPDATE_SCRIPT, timeout=timeout)
    updates = [DriverUpdate(
        title=u['title'], device_class=u['device_class'], model=u['model'], provider=u['provider'],
        date=u['date'], installed_version=u['installed_version'],
        installed_date=u['installed_date'], hidden=u['hidden'],
    ) for u in as_list(data['updates'])]
    return sorted(updates, key=lambda u: (not u.is_network, u.title))


def vendor_page(*names: Optional[str]) -> Optional[str]:
    """Official driver page for the first recognised vendor name."""
    for name in names:
        words = (name or '').lower().replace('(', ' ').split()
        for vendor, url in _VENDOR_PAGES.items():
            if any(word.startswith(vendor) for word in words):
                return url
    return None


def driver_age_days(adapter: Dict[str, Any], today: Optional[date] = None) -> Optional[int]:
    """Age of the driver, or None where the date carries no information.

    Drivers built into Windows all carry the placeholder date 2006-06-21.
    """
    if (adapter.get('driver_provider') or '').startswith('Microsoft'):
        return None
    try:
        released = date.fromisoformat((adapter.get('driver_date') or '')[:10])
    except ValueError:
        return None
    return ((today or date.today()) - released).days


def check_installed(state: Dict[str, Any]) -> List[Finding]:
    """Judge installed network drivers and devices with a fault code."""
    found = []
    for device in state['problem_devices']:
        code = device['code']
        is_network = device['device_class'] == 'Net'
        if code == _CODE_NOT_CONNECTED or (code == _CODE_DISABLED and not is_network):
            continue
        name = device['name'] or device['device_id']
        reason = t(_PROBLEM_CODES.get(code, mark('Device Manager reports a fault')))
        severity = INFO if code == _CODE_DISABLED else (CRITICAL if is_network else WARNING)
        found.append(Finding(
            'driver', severity, f'{name}: {reason}',
            t('Device Manager code: {code}', code=code),
            t('Enable it in Device Manager.')
            if code == _CODE_DISABLED else
            t('Reinstall the driver from the vendor page.')))

    for adapter in state['adapters']:
        age = driver_age_days(adapter)
        label = f"{adapter['description']} {adapter['driver_version'] or '?'}"
        if age is not None and age > OLD_DRIVER_DAYS:
            found.append(Finding(
                'driver', WARNING,
                t('Old network driver: {label}', label=label),
                t('Date: {date} ({years} years ago)', date=adapter['driver_date'], years=age // 365),
                vendor_page(adapter['driver_provider'], state.get('manufacturer'))
                or t('Update it from the vendor page.')))
        elif not any(d['device_id'] == adapter['device_id'] for d in state['problem_devices']):
            found.append(Finding('driver', OK, label,
                                 t('Date: {date}', date=adapter['driver_date'])))
    if state['driver_policy_blocked']:
        found.append(Finding(
            'driver', WARNING,
            t('Driver updates through Windows Update are blocked by policy'),
            'ExcludeWUDriversInQualityUpdate = 1',
            t('Follow driver updates on the vendor page.')))
    return found


def findings_from_updates(updates: List[DriverUpdate]) -> List[Finding]:
    visible = [u for u in updates if not u.hidden]
    if not visible:
        return [Finding('driver', OK, t('Windows Update has no pending drivers'))]
    return [Finding(
        'driver', WARNING if u.is_network else INFO,
        t('Driver update available: {title}', title=u.title),
        t('New: {new}, installed: {installed} ({installed_date})',
          new=u.date or '?', installed=u.installed_version or '?', installed_date=u.installed_date or '?'),
        t('Open Windows Update from the drivers menu to install it.')) for u in visible]
