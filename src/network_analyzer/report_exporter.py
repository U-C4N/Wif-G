"""Saves reports as JSON, HTML or PDF."""
import json
import os
from datetime import datetime
from typing import Any, Dict

from . import report_content, report_html

VERSION = report_content.VERSION


class ReportExporter:
    def __init__(self, output_dir: str = './reports', filename_prefix: str = 'wifg'):
        self._output_dir = output_dir
        self._filename_prefix = filename_prefix
        self._scan_data: Dict[str, Any] = {}

    def set_data(self, key: str, value: Any) -> None:
        self._scan_data[key] = value

    def _new_path(self, extension: str) -> str:
        os.makedirs(self._output_dir, exist_ok=True)
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        return os.path.join(self._output_dir, f'{self._filename_prefix}_{timestamp}.{extension}')

    def export_json(self) -> str:
        path = self._new_path('json')
        report = {
            'report_metadata': {'generated_at': datetime.now().isoformat(),
                                'tool': 'Wif-G Network Analyzer', 'version': VERSION},
            **self._scan_data,
        }
        with open(path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        return path

    def export_html(self) -> str:
        path = self._new_path('html')
        with open(path, 'w', encoding='utf-8') as f:
            f.write(report_html.render(report_content.build(self._scan_data)))
        return path

    def export_pdf(self) -> str:
        from . import report_pdf  # reportlab is slow to import and only needed here

        path = self._new_path('pdf')
        report_pdf.render(report_content.build(self._scan_data), path)
        return path
