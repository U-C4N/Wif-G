"""Helpers for talking to the operating system."""
import json
import logging
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

IS_WINDOWS = sys.platform == 'win32'
NO_WINDOW = getattr(subprocess, 'CREATE_NO_WINDOW', 0)


class PowerShellError(RuntimeError):
    """A PowerShell query failed, so its answer is unknown (not empty)."""


def console_encoding() -> str:
    """Code page that console tools such as netsh use for piped output."""
    if not IS_WINDOWS:
        return 'utf-8'
    import ctypes
    kernel32 = ctypes.windll.kernel32
    return f'cp{kernel32.GetConsoleOutputCP() or kernel32.GetOEMCP()}'


def text_mode() -> Dict[str, Any]:
    """subprocess arguments that decode console output without crashing.

    Plain ``text=True`` decodes with the ANSI code page (UTF-8 from Python
    3.15 on), which corrupts or rejects names such as "Bağlantısı".
    """
    return {'text': True, 'encoding': console_encoding(), 'errors': 'replace'}


def powershell_json(script: str, timeout: float = 30) -> Any:
    """Run a PowerShell script whose last expression is data; return it parsed.

    Raises PowerShellError when the query itself fails.
    """
    if not IS_WINDOWS:
        raise PowerShellError('PowerShell queries need Windows')

    wrapped = (
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        f"$result = & {{ {script} }}; "
        "ConvertTo-Json -InputObject $result -Depth 6 -Compress"
    )
    try:
        proc = subprocess.run(
            ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', wrapped],
            capture_output=True, encoding='utf-8', errors='replace',
            timeout=timeout, creationflags=NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as e:
        raise PowerShellError(str(e)) from e

    if proc.returncode != 0:
        raise PowerShellError(proc.stderr.strip() or f'exit code {proc.returncode}')
    output = proc.stdout.strip()
    if not output:
        return None
    try:
        # PowerShell writes an expression without a result as {}, not null.
        return json.loads(output, object_hook=lambda value: value or None)
    except ValueError as e:
        raise PowerShellError(f'unreadable answer: {output[:200]}') from e


def as_list(value: Any) -> List[Any]:
    """PowerShell collapses one-item arrays; undo that."""
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def is_admin() -> bool:
    if IS_WINDOWS:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def relaunch_as_admin(extra_args: Optional[List[str]] = None) -> bool:
    """Open a new elevated window running this app. False if the user declined."""
    if not IS_WINDOWS:
        return False
    import ctypes
    script = os.path.abspath(sys.argv[0])
    params = subprocess.list2cmdline([script, *(extra_args or [])])
    code = ctypes.windll.shell32.ShellExecuteW(
        None, 'runas', sys.executable, params, os.path.dirname(script), 1)
    return code > 32
