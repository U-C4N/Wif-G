#!/usr/bin/env python3
import argparse
import logging
import os
import sys
from dataclasses import asdict

from src.network_analyzer import driver_checker, i18n, snapshot
from src.network_analyzer.app import NetworkAnalyzerEngine
from src.network_analyzer.cli import LOG_DIR, NetworkAnalyzerCLI
from src.network_analyzer.config import get_nested, load_config
from src.network_analyzer.diagnostics import NetworkDiagnostics
from src.network_analyzer.history import ScanHistory
from src.network_analyzer.i18n import t
from src.network_analyzer.speed_optimizer import SpeedOptimizer
from src.network_analyzer.system import IS_WINDOWS

SCANS = ['network', 'dns', 'ports', 'performance', 'security']
WINDOWS_SCANS = ['diagnose', 'speed', 'drivers']


def setup_logging(config: dict, interactive: bool, verbose: bool) -> None:
    log_file = get_nested(config, 'logging', 'file')
    if interactive and not log_file:
        # Log lines on the console would tear the live display apart.
        log_file = os.path.join(LOG_DIR, 'wifg.log')
    if log_file:
        os.makedirs(os.path.dirname(os.path.abspath(log_file)), exist_ok=True)
        handler = logging.FileHandler(log_file, encoding='utf-8')
    else:
        handler = logging.StreamHandler()
    level = 'DEBUG' if verbose else str(get_nested(config, 'logging', 'level', default='WARNING')).upper()
    logging.basicConfig(
        level=getattr(logging, level, logging.WARNING),
        format=get_nested(config, 'logging', 'format', default='%(asctime)s - %(name)s - %(levelname)s - %(message)s'),
        handlers=[handler])


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog='wifg', description='Wif-G - Network diagnosis, speed and security tool')
    parser.add_argument('--interactive', '-i', action='store_true', help='Open the interactive menu')
    parser.add_argument('--open', metavar='SCREEN', help='With -i: open this screen first (e.g. speed)')
    parser.add_argument('--scan-only', choices=SCANS + WINDOWS_SCANS,
                        help='Run one scan; diagnose, speed and drivers need Windows and change nothing')
    parser.add_argument('--export', choices=['json', 'html', 'pdf'], help='Export results')
    parser.add_argument('--export-dir', help='Output directory for reports (default: ./reports)')
    parser.add_argument('--config', help='Path to configuration file (YAML)')
    parser.add_argument('--lang', choices=i18n.LANGUAGES,
                        help='Interface language (default: the one chosen in the menu, else English)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Enable debug output')
    parser.add_argument('--no-optimize', action='store_true', help='Skip optimization suggestions')
    parser.add_argument('--history', action='store_true', help='Show scan history')
    parser.add_argument('--compare', action='store_true', help='Compare this scan with the last saved one')
    parser.add_argument('--save', action='store_true', help='Save scan results to the history database')
    return parser.parse_args()


def show_speed_options(engine: NetworkAnalyzerEngine, cli: NetworkAnalyzerCLI, config: dict) -> None:
    with cli.working(t('Measuring speed options')):
        report = SpeedOptimizer(
            extra_dns=get_nested(config, 'dns_analyzer', 'preferred_dns', default=[])).analyze()
    engine.results.speed_options = [asdict(o) for o in report.options]
    cli.display_speed_options(report)
    cli.print_info(t('To apply: python main.py -i --open speed'))


def run_scan(engine: NetworkAnalyzerEngine, cli: NetworkAnalyzerCLI, scan: str, config: dict) -> None:
    if scan == 'diagnose':
        engine.results.diagnostics = [asdict(f) for f in cli.run_diagnostics(NetworkDiagnostics())]
        return
    if scan == 'speed':
        show_speed_options(engine, cli, config)
        return
    if scan == 'drivers':
        with cli.working(t('Checking drivers and Windows Update')):
            state = snapshot.collect()
            findings = driver_checker.check_installed(state)
            findings += driver_checker.findings_from_updates(driver_checker.find_updates())
        cli.display_drivers(state['adapters'])
        cli.display_driver_findings([f for f in findings if f.is_problem] or findings[-1:])
        return

    with cli.working(t('Scanning network')):
        network = engine.scan_network()
    if scan in ('network', 'security'):
        cli.display_network(network)
    if scan in ('dns', 'security'):
        with cli.working('DNS'):
            dns = engine.scan_dns()
        cli.display_dns(dns)
    if scan in ('performance', 'security'):
        with cli.working(t('Measuring latency, loss and speed')):
            performance = engine.run_performance_tests()
        cli.display_performance(performance)
    if scan in ('ports', 'security'):
        with cli.working(t('Scanning ports')):
            ports = engine.scan_ports()
        cli.display_ports(ports)
    if scan == 'security':
        with cli.working(t('Checking this PC')):
            local = engine.check_local_security()
        cli.display_local_security(local)
        cli.display_security(engine.analyze_security())


def suggest_optimizations(engine: NetworkAnalyzerEngine, cli: NetworkAnalyzerCLI, config: dict) -> None:
    if IS_WINDOWS:
        show_speed_options(engine, cli, config)
        return
    if not cli.display_optimization_plan(engine.get_optimization_plan()) or not sys.stdin.isatty():
        return
    yes = t('Yes').lower()
    answer = input(f"\n{t('Apply these?')} ({yes}/{t('No').lower()}): ").strip().lower()
    if answer in ('y', 'yes', yes[0], yes):
        for result in engine.apply_optimizations():
            show = cli.print_success if result['success'] else cli.print_warning
            show(f"{result['action']}: {result['message']}")


def main() -> int:
    args = parse_args()
    i18n.set_language(args.lang or i18n.preferred_language())
    config = load_config(args.config)
    setup_logging(config, args.interactive, args.verbose)

    if args.interactive:
        from src.network_analyzer.tui import InteractiveApp
        InteractiveApp(config, args.config).run(args.open)
        return 0

    engine = NetworkAnalyzerEngine(config)
    cli = NetworkAnalyzerCLI(engine)
    if args.history:
        cli.display_history(ScanHistory().list_scans())
        return 0
    if args.scan_only in WINDOWS_SCANS and not IS_WINDOWS:
        cli.print_danger(t('This scan only works on Windows'))
        return 2

    cli.print_banner()
    run_scan(engine, cli, args.scan_only or 'security', config)
    if not args.scan_only and not args.no_optimize:
        suggest_optimizations(engine, cli, config)

    if args.compare:
        # Before saving, so the scan is not compared with itself.
        cli.display_comparison(engine.compare_with_last_saved())
    if args.save:
        cli.print_success(t('Saved to history, ID: ') + str(engine.save_to_history()))
    if args.export:
        path = engine.export_report(format=args.export, output_dir=args.export_dir)
        cli.print_success(t('Report: ') + os.path.abspath(path))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print()
        sys.exit(130)
    except Exception as e:
        logging.getLogger(__name__).exception("Error during analysis")
        print(f'{type(e).__name__}: {e}', file=sys.stderr)
        sys.exit(1)
