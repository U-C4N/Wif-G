"""Speed options for Windows: measured, reversible and verified.

Every setting is written by one function that takes a value. Applying calls it
with the target value, undoing calls it with the value saved beforehand. Only
values are saved, never commands: the backup file is writable without
administrator rights but is used by an elevated process.
"""
import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from . import icmp, snapshot, wlan
from .channel_analyzer import WiFiChannelAnalyzer
from .dns_analyzer import DNSBenchmark, benchmark_dns, validate_ip
from .i18n import t
from .system import PowerShellError, is_admin, powershell_json

logger = logging.getLogger(__name__)

BACKUP_PATH = os.path.join(os.path.expanduser('~'), '.wifg', 'speed_backup.json')

RECOMMENDED = 'recommended'
OPTIONAL = 'optional'
OPTIMAL = 'optimal'

# primary -> (name, secondary)
PUBLIC_DNS = {
    '1.1.1.1': ('Cloudflare', '1.0.0.1'),
    '8.8.8.8': ('Google', '8.8.4.4'),
    '9.9.9.9': ('Quad9', '149.112.112.112'),
    '208.67.222.222': ('OpenDNS', '208.67.220.220'),
    '94.140.14.14': ('AdGuard', '94.140.15.15'),
}
DNS_MIN_GAIN_MS = 5
DNS_MIN_GAIN_RATIO = 0.2
USABLE_5GHZ_DBM = -70
CHANNEL_MIN_GAIN = 20
RECONNECT_SECONDS = 20

_GUID = re.compile(r'^\{[0-9A-Fa-f-]{36}\}$')
_KEYWORD = re.compile(r'^\*?\w+$')
_AUTOTUNING_LEVELS = ('disabled', 'highlyrestricted', 'restricted', 'normal', 'experimental')


@dataclass
class SpeedOption:
    id: str
    title: str
    why: str
    current: str
    target: str
    status: str
    value: Any = None
    old_value: Any = None
    needs_admin: bool = True


@dataclass
class ApplyResult:
    title: str
    success: bool
    message: str


@dataclass
class SpeedReport:
    options: List[SpeedOption]
    tips: List[str]
    dns: List[DNSBenchmark]


# -- setters: value -> PowerShell ------------------------------------------ #
def _guid(value: str) -> str:
    if not _GUID.match(value):
        raise ValueError(f'bad adapter id: {value!r}')
    return value


def _adapter(guid: str) -> str:
    return (f"$a = Get-NetAdapter | Where-Object InterfaceGuid -eq '{_guid(guid)}'; "
            "if (-not $a) { throw 'Adapter not found' }; ")


def _set_dns(value: Dict) -> str:
    v4 = [ip for ip in value['v4'] if validate_ip(ip)]
    v6 = [ip for ip in value.get('v6', []) if re.fullmatch(r'[0-9A-Fa-f:]+', ip)]
    script = _adapter(value['guid'])
    if not v4:
        script += 'Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses; '
    servers = v4 + ([] if v4 else v6)
    if servers:
        quoted = ','.join(f"'{ip}'" for ip in servers)
        script += f'Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @({quoted}); '
    return script + 'Clear-DnsClientCache'


def _set_wifi_power(value: Dict) -> str:
    base = f'{snapshot.WIFI_POWER_SUBGROUP} {snapshot.WIFI_POWER_SETTING}'
    return (f"powercfg /setacvalueindex SCHEME_CURRENT {base} {int(value['ac'])}; "
            f"powercfg /setdcvalueindex SCHEME_CURRENT {base} {int(value['dc'])}; "
            'powercfg /setactive SCHEME_CURRENT; '
            "if ($LASTEXITCODE) { throw 'powercfg failed' }")


def _set_property(value: Dict) -> str:
    keyword, setting = value['keyword'], str(value['value'])
    if not _KEYWORD.match(keyword) or not re.fullmatch(r'\w*', setting):
        raise ValueError('bad adapter property')
    return (_adapter(value['guid']) + 'Set-NetAdapterAdvancedProperty -Name $a.Name '
            f"-RegistryKeyword '{keyword}' -RegistryValue '{setting}'")


def _set_autotuning(value: str) -> str:
    if value.lower() not in _AUTOTUNING_LEVELS:
        raise ValueError('bad auto-tuning level')
    return (f'netsh interface tcp set global autotuninglevel={value.lower()} | Out-Null; '
            "if ($LASTEXITCODE) { throw 'netsh failed' }")


def _set_offload(value: Dict) -> str:
    modes = {key: 'Enabled' if value[key] == 'Enabled' else 'Disabled' for key in ('rss', 'rsc')}
    return (f"Set-NetOffloadGlobalSetting -ReceiveSideScaling {modes['rss']} "
            f"-ReceiveSegmentCoalescing {modes['rsc']}")


def _set_mtu(value: Dict) -> str:
    return (_adapter(value['guid']) + 'netsh interface ipv4 set subinterface $a.ifIndex '
            f"mtu={int(value['mtu'])} store=persistent | Out-Null; if ($LASTEXITCODE) {{ throw 'netsh failed' }}")


def _set_delivery(value: Optional[int]) -> str:
    key = "'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\DeliveryOptimization'"
    if value is None:
        return f'Remove-ItemProperty {key} -Name DODownloadMode'
    return (f'if (-not (Test-Path {key})) {{ New-Item {key} -Force | Out-Null }}; '
            f'Set-ItemProperty {key} -Name DODownloadMode -Type DWord -Value {int(value)}')


_SETTERS: Dict[str, Callable[[Any], str]] = {
    'dns': _set_dns,
    'wifi_power': _set_wifi_power,
    'wifi_band': _set_property,
    'wifi_width': _set_property,
    'wifi_mode': _set_property,
    'tcp_autotuning': _set_autotuning,
    'offload': _set_offload,
    'mtu': _set_mtu,
    'delivery': _set_delivery,
}


def _is_active(option: SpeedOption, state: Dict) -> bool:
    """Does the freshly read state show the option's target value?"""
    if option.id == 'dns':
        return state['dns'][:len(option.value['v4'])] == option.value['v4']
    if option.id == 'mtu':
        return state.get('mtu') == option.value['mtu']
    if option.id.startswith('wifi_') and option.id != 'wifi_power':
        prop = snapshot.find_property(state, option.value['keyword'])
        return bool(prop) and prop['value'] == option.value['value']
    key = {'delivery': 'delivery_policy'}.get(option.id, option.id)
    return state.get(key) == option.value


# -- building the option list ----------------------------------------------- #
def _dns_option(state: Dict, dns: List[DNSBenchmark]) -> Optional[SpeedOption]:
    adapter = state['active']
    current_ips = state['dns']
    public = [d for d in dns if d.ip in PUBLIC_DNS and d.median_ms is not None and not d.failed]
    if not public:
        return None
    best = min(public, key=lambda d: d.median_ms)
    current = next((d for d in dns if current_ips and d.ip == current_ips[0]), None)
    current_ms = current.median_ms if current else None
    gain = (current_ms - best.median_ms) if current_ms is not None else None
    worthwhile = gain is None or (gain >= DNS_MIN_GAIN_MS and gain >= current_ms * DNS_MIN_GAIN_RATIO)
    name, secondary = PUBLIC_DNS[best.ip]
    speed = f'{current_ms} ms' if current_ms is not None else t('no answer')
    static = re.split(r'[,\s]+', state.get('dns_static') or '')
    static_v6 = re.split(r'[,\s]+', state.get('dns_static_v6') or '')
    return SpeedOption(
        'dns', t('Fastest DNS server'),
        t('Sites start loading sooner. Download speed stays the same.'),
        f"{', '.join(current_ips) or '-'} ({speed})", f'{name} {best.ip} ({best.median_ms} ms)',
        RECOMMENDED if worthwhile and best.ip not in current_ips else OPTIMAL,
        value={'guid': adapter['guid'], 'v4': [best.ip, secondary]},
        old_value={'guid': adapter['guid'], 'v4': [ip for ip in static if ip],
                   'v6': [ip for ip in static_v6 if ip]})


def _wifi_power_option(state: Dict) -> Optional[SpeedOption]:
    power = state.get('wifi_power')
    if not power:
        return None
    levels = [t('full speed'), t('low saving'),
              t('medium saving'), t('maximum saving')]

    def label(level: int) -> str:
        return levels[level] if level < len(levels) else str(level)

    status = RECOMMENDED if power['ac'] else (OPTIONAL if power['dc'] else OPTIMAL)
    return SpeedOption(
        'wifi_power', t('Turn off Wi-Fi power saving'),
        t('Fewer latency spikes and dropouts. Uses a little more battery.'),
        t('plugged in: {plugged}, battery: {battery}', plugged=label(power['ac']), battery=label(power['dc'])),
        t('always full speed'), status,
        value={'ac': 0, 'dc': 0}, old_value=dict(power), needs_admin=False)


def _property_option(state: Dict, option_id: str, prop: Dict, value: str, title: str,
                     why: str, status: str) -> SpeedOption:
    labels = dict(zip(prop['valid'], prop['labels']))
    guid = state['active']['guid']
    return SpeedOption(
        option_id, title, why, labels.get(prop['value'], prop['value']), labels.get(value, value), status,
        value={'guid': guid, 'keyword': prop['keyword'], 'value': value},
        old_value={'guid': guid, 'keyword': prop['keyword'], 'value': prop['value']})


def _five_ghz_value(prop: Dict) -> Optional[str]:
    """Registry value whose label prefers 5 GHz only (labels are localized)."""
    for value, label in zip(prop['valid'], prop['labels']):
        bands = re.findall(r'(\d(?:[.,]\d)?)\s*G', label)
        if [band.replace(',', '.') for band in bands] in (['5'], ['5.0'], ['5.2']):
            return value
    return None


def _wifi_options(state: Dict, link: Optional[wlan.WifiConnection],
                  networks: List[wlan.WifiNetwork]) -> List[SpeedOption]:
    options = []
    band = next((p for p in state['properties']
                 if re.search(r'prefer.*band|band.*prefer', p['keyword'] or '', re.I)), None)
    five = _five_ghz_value(band) if band else None
    usable = link and any(n.ssid == link.ssid and n.band == '5GHz' and n.rssi >= USABLE_5GHZ_DBM
                          for n in networks)
    if five is not None and link and (usable or link.band == '5GHz'):
        status = OPTIMAL if band['value'] == five else (
            RECOMMENDED if link.band == '2.4GHz' else OPTIONAL)
        options.append(_property_option(
            state, 'wifi_band', band, five, t('Prefer the 5 GHz band'),
            t('Avoids falling back to slow 2.4 GHz. Wi-Fi drops for a few seconds.'), status))

    width = snapshot.find_property(state, 'ChannelWidth52')
    if width and len(width['valid']) > 1:
        options.append(_property_option(
            state, 'wifi_width', width, width['valid'][-1], t('5 GHz channel width'),
            t('A channel fixed to 20 MHz at least halves Wi-Fi speed.'),
            OPTIMAL if width['value'] == width['valid'][-1] else RECOMMENDED))

    mode = snapshot.find_property(state, 'IEEE11nMode')
    if mode and len(mode['valid']) > 1:
        options.append(_property_option(
            state, 'wifi_mode', mode, mode['valid'][-1], t('Newest Wi-Fi standard'),
            t('A card fixed to an older standard cannot reach full speed.'),
            OPTIMAL if mode['value'] == mode['valid'][-1] else RECOMMENDED))
    return options


def _system_options(state: Dict, path_mtu: Optional[int]) -> List[SpeedOption]:
    options = []
    tuning = state.get('tcp_autotuning')
    if tuning:
        options.append(SpeedOption(
            'tcp_autotuning', t('TCP receive window'),
            t('If off, downloads on fast lines slow down a lot.'),
            tuning, 'Normal', OPTIMAL if tuning == 'Normal' else RECOMMENDED,
            value='Normal', old_value=tuning))
    offload = state.get('offload')
    if offload:
        good = offload == {'rss': 'Enabled', 'rsc': 'Enabled'}
        options.append(SpeedOption(
            'offload', t('Spread network load over cores (RSS/RSC)'),
            t('Avoids a CPU bottleneck at high speed.'),
            f"RSS {offload['rss']}, RSC {offload['rsc']}", 'RSS Enabled, RSC Enabled',
            OPTIMAL if good else RECOMMENDED,
            value={'rss': 'Enabled', 'rsc': 'Enabled'}, old_value=dict(offload)))
    mtu = state.get('mtu')
    if mtu and path_mtu and mtu <= 1500:
        guid = state['active']['guid']
        options.append(SpeedOption(
            'mtu', t('Match packet size to the line (MTU)'),
            t('Avoids split packets. The gain is small, but it can fix sites that hang.'),
            str(mtu), str(min(path_mtu, mtu)), OPTIONAL if path_mtu < mtu else OPTIMAL,
            value={'guid': guid, 'mtu': path_mtu}, old_value={'guid': guid, 'mtu': mtu}))
    delivery = state.get('delivery_mode')
    if delivery:
        shares = delivery == 'Internet'
        options.append(SpeedOption(
            'delivery', t('Stop sharing updates over the internet'),
            t('Windows can use your upload to send updates to strangers\' PCs.'),
            delivery, 'Lan', RECOMMENDED if shares else OPTIMAL,
            value=1, old_value=state.get('delivery_policy')))
    return options


def _tips(state: Dict, link: Optional[wlan.WifiConnection], networks: List[wlan.WifiNetwork]) -> List[str]:
    tips = []
    wired = next((a for a in state['adapters'] if '802.3' in a['media'] and a['status'] != 'Up'), None)
    if link and wired:
        tips.append(t('You have an unused wired port ({adapter}). A cable to the router is the fastest and most '
                      'stable option.',
                      adapter=wired['description']))
    if link and link.rssi is not None and link.rssi < USABLE_5GHZ_DBM:
        tips.append(t('Weak signal ({signal} dBm). Moving closer helps more than any setting.', signal=link.rssi))
    if link and networks:
        analyzer = WiFiChannelAnalyzer(own_ssid=link.ssid)
        analyzer.load_networks(networks)
        best = analyzer.better_channel(link.channel, link.band, CHANNEL_MIN_GAIN)
        if best:
            tips.append(t('{band} channel {channel} is crowded. Choose channel {best} on the router.',
                          band=link.band, channel=link.channel, best=best))
    return tips


class SpeedOptimizer:
    def __init__(self, backup_path: str = BACKUP_PATH, extra_dns: Optional[List[str]] = None):
        self._backup_path = backup_path
        self._extra_dns = [ip for ip in extra_dns or [] if validate_ip(ip)]

    def analyze(self, on_step: Callable[[str], None] = lambda text: None) -> SpeedReport:
        """Measure and list the options. Changes nothing."""
        on_step(t('Reading settings and measuring packet size'))
        with ThreadPoolExecutor(max_workers=1) as pool:
            path_mtu = pool.submit(icmp.discover_path_mtu, '1.1.1.1')
            state = snapshot.collect()
            mtu = path_mtu.result()
        if not state['active']:
            return SpeedReport([], [t('Connect to a network first.')], [])

        on_step(t('Racing the DNS servers'))
        servers = {ip: name for ip, (name, _) in PUBLIC_DNS.items()}
        for ip in [*state['dns'], *self._extra_dns]:
            servers.setdefault(ip, t('Current') if ip in state['dns'] else ip)
        dns = benchmark_dns(servers)

        link, networks = None, []
        if snapshot.is_wifi(state['active']):
            # Last, because scanning disturbs every other measurement.
            on_step(t('Scanning nearby Wi-Fi channels'))
            try:
                link = wlan.current_connection()
                networks = wlan.scan_networks()
            except wlan.WlanAccessDenied as e:
                logger.debug("%s", e)

        options = [_dns_option(state, dns)]
        if snapshot.is_wifi(state['active']):
            options += [_wifi_power_option(state), *_wifi_options(state, link, networks)]
        options += _system_options(state, mtu)
        order = {RECOMMENDED: 0, OPTIONAL: 1, OPTIMAL: 2}
        return SpeedReport(sorted((o for o in options if o), key=lambda o: order[o.status]),
                           _tips(state, link, networks), dns)

    def apply(self, option: SpeedOption) -> ApplyResult:
        """Save the old value, change the setting and report the outcome."""
        if option.needs_admin and not is_admin():
            return ApplyResult(option.title, False, t('Administrator rights needed'))
        script = _SETTERS[option.id](option.value)
        backup = self._load_backup()
        # Keep the oldest value, so undo returns to the state before Wif-G.
        added = option.id not in backup
        if added:
            backup[option.id] = {'title': option.title, 'value': option.old_value,
                                 'time': datetime.now().isoformat(timespec='seconds')}
            self._save_backup(backup)
        try:
            powershell_json(script + '; $null', timeout=60)
        except PowerShellError as e:
            if added:
                del backup[option.id]
                self._save_backup(backup)
            return ApplyResult(option.title, False, str(e).splitlines()[0])
        return ApplyResult(option.title, True, f'{option.current} → {option.target}')

    def verify(self, options: List[SpeedOption]) -> List[SpeedOption]:
        """Read the settings again; return the options that did not take effect."""
        deadline = time.monotonic() + RECONNECT_SECONDS
        state = snapshot.collect()
        # Changing an adapter property restarts the adapter.
        while not state['active'] and time.monotonic() < deadline:
            time.sleep(1)
            state = snapshot.collect()
        if not state['active']:
            return options
        return [option for option in options if not _is_active(option, state)]

    def undoable(self) -> Dict[str, Dict]:
        return self._load_backup()

    def undo(self, option_id: str) -> ApplyResult:
        """Put back the value saved before the first change."""
        backup = self._load_backup()
        entry = backup[option_id]
        try:
            powershell_json(_SETTERS[option_id](entry['value']) + '; $null', timeout=60)
        except (PowerShellError, ValueError, KeyError, TypeError) as e:
            return ApplyResult(entry['title'], False, str(e).splitlines()[0])
        del backup[option_id]
        self._save_backup(backup)
        return ApplyResult(entry['title'], True, t('restored'))

    def _load_backup(self) -> Dict[str, Dict]:
        try:
            with open(self._backup_path, encoding='utf-8') as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        return {key: value for key, value in data.items() if key in _SETTERS}

    def _save_backup(self, backup: Dict[str, Dict]) -> None:
        os.makedirs(os.path.dirname(self._backup_path), exist_ok=True)
        # Replaced in one step: a half-written file would lose the way back.
        temporary = self._backup_path + '.tmp'
        with open(temporary, 'w', encoding='utf-8') as f:
            json.dump(backup, f, ensure_ascii=False, indent=2)
        os.replace(temporary, self._backup_path)
