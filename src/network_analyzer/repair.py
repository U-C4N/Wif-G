"""One-shot Windows network repairs, run only when the user picks one."""
import subprocess
from dataclasses import dataclass
from typing import List

from .i18n import t
from .speed_optimizer import ApplyResult
from .system import NO_WINDOW, is_admin, text_mode


@dataclass
class Repair:
    id: str
    title: str
    when: str
    command: List[str]
    needs_admin: bool = True
    needs_restart: bool = False


def list_repairs() -> List[Repair]:
    return [
        Repair('flush_dns', t('Clear the DNS cache'),
               t('A site stopped opening after it moved'),
               ['ipconfig', '/flushdns'], needs_admin=False),
        Repair('renew_ip', t('Renew the IP address'),
               t('Connected but no internet'),
               ['ipconfig', '/renew']),
        Repair('reset_winsock', t('Reset Winsock'),
               t('Network broke after removing a VPN or antivirus'),
               ['netsh', 'winsock', 'reset'], needs_restart=True),
        Repair('reset_tcpip', t('Reset TCP/IP settings'),
               t('Last resort. Erases manual IP and DNS settings'),
               ['netsh', 'int', 'ip', 'reset'], needs_restart=True),
    ]


def run_repair(repair: Repair) -> ApplyResult:
    if repair.needs_admin and not is_admin():
        return ApplyResult(repair.title, False, t('Administrator rights needed'))
    try:
        proc = subprocess.run(repair.command, capture_output=True, timeout=60,
                              creationflags=NO_WINDOW, **text_mode())
    except (OSError, subprocess.SubprocessError) as e:
        return ApplyResult(repair.title, False, str(e))
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        return ApplyResult(repair.title, False, lines[-1] if lines else f'exit code {proc.returncode}')
    return ApplyResult(repair.title, True,
                       t('done, restart the PC') if repair.needs_restart
                       else t('done'))
