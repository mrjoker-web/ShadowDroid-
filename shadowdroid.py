#!/usr/bin/env python3
# ================================================================
#   _____ _               _             ____             _     _
#  / ____| |             | |           |  _ \           (_)   | |
# | (___ | |__   __ _  __| | _____      | |_) |_ __ ___  _  __| |
#  \___ \| '_ \ / _` |/ _` |/ _ \ \ /\ / /  _ <| '__/ _ \| |/ _` |
#  ____) | | | | (_| | (_| | (_) \ V  V /| |_) | | | (_) | | (_| |
# |_____/|_| |_|\__,_|\__,_|\___/ \_/\_/ |____/|_|  \___/|_|\__,_|
#
#  ShadowDroid v1.0 — by Mr Joker | Shadow Suite
#  Android ADB Pentest & MDM Audit Tool
#  ⚠  Use only on devices you own or have written authorization.
# ================================================================

import subprocess
import sys
import os
import json
import argparse
import re
import time
from datetime import datetime

# ── ANSI Colors ──────────────────────────────────────────────
class C:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    DIM     = '\033[2m'
    RESET   = '\033[0m'

    @staticmethod
    def disable():
        for attr in ['RED','GREEN','YELLOW','BLUE','MAGENTA','CYAN','WHITE','BOLD','DIM','RESET']:
            setattr(C, attr, '')

# ── Banner ───────────────────────────────────────────────────
BANNER = f"""
{C.GREEN}{C.BOLD}
 _____ _               _             ____             _     _ 
/ ____| |             | |           |  _ \\           (_)   | |
| (___ | |__   __ _  __| | _____      | |_) |_ __ ___  _  __| |
\\___ \\| '_ \\ / _` |/ _` |/ _ \\ \\ /\\ / /  _ <| '__/ _ \\| |/ _` |
____) | | | | (_| | (_| | (_) \\ V  V /| |_) | | | (_) | | (_| |
|_____/|_| |_|\\__,_|\\__,_|\\___/ \\_/\\_/ |____/|_|  \\___/|_|\\__,_|
{C.YELLOW}
         Android ADB Pentest & MDM Audit Tool
{C.RESET}{C.DIM}         v1.0 · Shadow Suite · by Mr Joker · github.com/mrjoker-web
         ⚠  Authorized environments only. Ethical use only.{C.RESET}
"""

# ── ADB wrapper ──────────────────────────────────────────────
class ADB:
    def __init__(self, serial=None):
        self.serial = serial
        self.base   = ['adb'] + (['-s', serial] if serial else [])

    def run(self, *args, timeout=15):
        cmd = self.base + list(args)
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
            return r.stdout.strip(), r.stderr.strip()
        except FileNotFoundError:
            print(f'{C.RED}[!] ADB not found. Install Android Platform Tools.{C.RESET}')
            sys.exit(1)
        except subprocess.TimeoutExpired:
            return '', 'timeout'

    def shell(self, cmd, timeout=15):
        out, err = self.run('shell', cmd, timeout=timeout)
        return out

    def devices(self):
        out, _ = self.run('devices')
        lines = out.splitlines()[1:]
        return [l.split('\t') for l in lines if '\t' in l]

# ── Helpers ──────────────────────────────────────────────────
def separator(title=''):
    width = 64
    if title:
        pad = (width - len(title) - 2) // 2
        print(f'\n{C.DIM}{"─"*pad} {C.BOLD}{C.WHITE}{title}{C.RESET}{C.DIM} {"─"*pad}{C.RESET}')
    else:
        print(f'{C.DIM}{"─"*width}{C.RESET}')

def log(msg, level='info'):
    prefix = {
        'info':  f'{C.CYAN}[*]{C.RESET}',
        'ok':    f'{C.GREEN}[+]{C.RESET}',
        'warn':  f'{C.YELLOW}[!]{C.RESET}',
        'err':   f'{C.RED}[-]{C.RESET}',
        'crit':  f'{C.RED}{C.BOLD}[!!]{C.RESET}',
        'find':  f'{C.MAGENTA}[F]{C.RESET}',
    }.get(level, '[?]')
    print(f'  {prefix} {msg}')

def kv(key, val, color=C.CYAN):
    print(f'  {C.DIM}{key:<30}{C.RESET} {color}{val}{C.RESET}')

# ════════════════════════════════════════════════════════════
# MODULE 1 — DEVICE RECON
# ════════════════════════════════════════════════════════════
def module_recon(adb):
    separator('DEVICE RECON')
    result = {}

    props = {
        'Brand':           'ro.product.brand',
        'Model':           'ro.product.model',
        'Device':          'ro.product.device',
        'Android version': 'ro.build.version.release',
        'API level':       'ro.build.version.sdk',
        'Build ID':        'ro.build.id',
        'Build type':      'ro.build.type',
        'Security patch':  'ro.build.version.security_patch',
        'Fingerprint':     'ro.build.fingerprint',
        'Bootloader':      'ro.bootloader',
        'Baseband':        'gsm.version.baseband',
        'Serial':          'ro.serialno',
        'ABI':             'ro.product.cpu.abi',
    }

    log('Fetching device properties...', 'info')
    for label, prop in props.items():
        val = adb.shell(f'getprop {prop}')
        if val:
            kv(label, val)
            result[label] = val

    # Root check
    separator('ROOT & SECURITY STATE')
    root_check = adb.shell('which su')
    is_rooted  = bool(root_check)
    log(f'Root (su binary): {C.RED+"DETECTED"+C.RESET if is_rooted else C.GREEN+"Not found"+C.RESET}',
        'crit' if is_rooted else 'ok')
    result['rooted'] = is_rooted

    # SELinux
    selinux = adb.shell('getenforce')
    color   = C.GREEN if selinux == 'Enforcing' else C.RED
    log(f'SELinux: {color}{selinux or "unknown"}{C.RESET}',
        'ok' if selinux == 'Enforcing' else 'warn')
    result['selinux'] = selinux

    # ADB over TCP
    adb_tcp = adb.shell('getprop service.adb.tcp.port')
    if adb_tcp and adb_tcp != '-1':
        log(f'ADB over TCP enabled on port {C.RED}{adb_tcp}{C.RESET} — EXPOSURE RISK', 'crit')
        result['adb_tcp_port'] = adb_tcp
    else:
        log('ADB over TCP: disabled', 'ok')

    # USB Debugging
    usb_debug = adb.shell('settings get global adb_enabled')
    log(f'USB Debugging: {C.YELLOW if usb_debug == "1" else C.GREEN}{usb_debug}{C.RESET}',
        'warn' if usb_debug == '1' else 'ok')

    # Unknown sources
    unk_src = adb.shell('settings get secure install_non_market_apps')
    log(f'Unknown sources: {C.RED+"ENABLED"+C.RESET if unk_src == "1" else C.GREEN+"Disabled"+C.RESET}',
        'warn' if unk_src == '1' else 'ok')
    result['unknown_sources'] = unk_src == '1'

    # Developer options
    dev_opts = adb.shell('settings get global development_settings_enabled')
    log(f'Developer options: {C.YELLOW if dev_opts == "1" else C.GREEN}{dev_opts}{C.RESET}',
        'warn' if dev_opts == '1' else 'ok')

    # Encryption
    enc = adb.shell('getprop ro.crypto.state')
    log(f'Disk encryption: {C.GREEN if enc == "encrypted" else C.RED}{enc or "unknown"}{C.RESET}',
        'ok' if enc == 'encrypted' else 'crit')
    result['encryption'] = enc

    # Screen lock
    lock = adb.shell('dumpsys devicepolicy | grep -i "password quality"')
    if lock:
        log(f'Password policy: {C.DIM}{lock[:80]}{C.RESET}', 'info')

    # Battery & uptime
    battery = adb.shell("dumpsys battery | grep level")
    uptime  = adb.shell("cat /proc/uptime | awk '{print $1}'")
    if battery:
        log(f'Battery: {battery.strip()}', 'info')
    if uptime:
        up_secs = float(uptime)
        log(f'Uptime: {int(up_secs//3600)}h {int((up_secs%3600)//60)}m', 'info')

    return result

# ════════════════════════════════════════════════════════════
# MODULE 2 — APP ANALYSIS
# ════════════════════════════════════════════════════════════
DANGEROUS_PERMISSIONS = [
    'READ_SMS', 'SEND_SMS', 'RECEIVE_SMS',
    'READ_CONTACTS', 'WRITE_CONTACTS',
    'READ_CALL_LOG', 'WRITE_CALL_LOG',
    'RECORD_AUDIO', 'CAMERA',
    'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION',
    'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE',
    'PROCESS_OUTGOING_CALLS', 'READ_PHONE_STATE',
    'GET_ACCOUNTS', 'USE_BIOMETRIC',
    'BIND_DEVICE_ADMIN', 'CHANGE_NETWORK_STATE',
]

def get_packages(adb, pkg_filter='-3'):
    """pkg_filter: -3 third-party, -s system, '' all"""
    out = adb.shell(f'pm list packages {pkg_filter}')
    pkgs = [l.replace('package:', '').strip() for l in out.splitlines() if l.startswith('package:')]
    return pkgs

def analyze_app(adb, pkg):
    info = {'package': pkg, 'dangerous_perms': [], 'exported_activities': [], 'flags': {}}

    # Permissions
    dump = adb.shell(f'dumpsys package {pkg}')
    for perm in DANGEROUS_PERMISSIONS:
        if f'android.permission.{perm}' in dump and 'granted=true' in dump:
            info['dangerous_perms'].append(perm)

    # Exported activities (attack surface)
    activities = re.findall(r'(\S+Activity)\s+.*?enabled=true.*?exported=true', dump, re.DOTALL)
    info['exported_activities'] = list(set(activities))

    # Flags
    info['flags']['debuggable']  = 'DEBUGGABLE' in dump
    info['flags']['allow_backup'] = 'ALLOW_BACKUP' in dump
    info['flags']['test_only']   = 'TEST_ONLY' in dump

    return info

def module_apps(adb, full=False):
    separator('APP ANALYSIS')
    result = {'third_party': [], 'findings': []}

    pkgs = get_packages(adb, '-3')
    log(f'Found {C.BOLD}{len(pkgs)}{C.RESET} third-party apps', 'info')

    if not pkgs:
        log('No third-party apps found', 'warn')
        return result

    # List all apps
    print()
    for pkg in pkgs[:50]:  # cap at 50 for display
        print(f'  {C.DIM}•{C.RESET} {pkg}')
    if len(pkgs) > 50:
        log(f'... and {len(pkgs)-50} more (use --full to analyse all)', 'info')

    # Deep analysis
    separator('DEEP APP AUDIT')
    target_pkgs = pkgs if full else pkgs[:20]
    log(f'Deep-analysing {len(target_pkgs)} apps...', 'info')

    for pkg in target_pkgs:
        info = analyze_app(adb, pkg)
        result['third_party'].append(info)
        findings = []

        if info['flags']['debuggable']:
            findings.append(('DEBUGGABLE flag set', 'crit'))
        if info['flags']['allow_backup']:
            findings.append(('Backup allowed (data extractable via ADB)', 'warn'))
        if info['exported_activities']:
            findings.append((f'{len(info["exported_activities"])} exported activity(ies)', 'warn'))
        if len(info['dangerous_perms']) >= 3:
            findings.append((f'{len(info["dangerous_perms"])} dangerous permissions granted', 'warn'))

        if findings:
            print(f'\n  {C.BOLD}{C.YELLOW}{pkg}{C.RESET}')
            for msg, lvl in findings:
                log(msg, lvl)
                result['findings'].append({'package': pkg, 'issue': msg, 'level': lvl})
            if info['dangerous_perms']:
                print(f'  {C.DIM}  Perms: {", ".join(info["dangerous_perms"][:5])}{C.RESET}')

    log(f'Found {C.RED}{len(result["findings"])}{C.RESET} total findings', 'ok')
    return result

# ════════════════════════════════════════════════════════════
# MODULE 3 — DATA DUMP
# ════════════════════════════════════════════════════════════
def module_dump(adb, output_dir):
    separator('DATA DUMP')
    os.makedirs(output_dir, exist_ok=True)
    result = {}

    # ── SMS ──
    log('Extracting SMS...', 'info')
    sms_raw = adb.shell(
        "content query --uri content://sms --projection address,date,body,type "
        "| head -100", timeout=20
    )
    if sms_raw and 'Exception' not in sms_raw:
        sms_file = os.path.join(output_dir, 'sms.txt')
        with open(sms_file, 'w') as f:
            f.write(sms_raw)
        count = sms_raw.count('Row:')
        log(f'SMS extracted: {C.GREEN}{count} messages{C.RESET} → {sms_file}', 'ok')
        result['sms_count'] = count
    else:
        log('SMS: access denied or empty', 'warn')

    # ── Contacts ──
    log('Extracting contacts...', 'info')
    contacts_raw = adb.shell(
        "content query --uri content://contacts/phones --projection display_name,number "
        "| head -200", timeout=20
    )
    if contacts_raw and 'Exception' not in contacts_raw:
        contacts_file = os.path.join(output_dir, 'contacts.txt')
        with open(contacts_file, 'w') as f:
            f.write(contacts_raw)
        count = contacts_raw.count('Row:')
        log(f'Contacts extracted: {C.GREEN}{count} entries{C.RESET} → {contacts_file}', 'ok')
        result['contacts_count'] = count
    else:
        log('Contacts: access denied or empty', 'warn')

    # ── Call log ──
    log('Extracting call log...', 'info')
    calls_raw = adb.shell(
        "content query --uri content://call_log/calls "
        "--projection number,date,duration,type | head -100", timeout=20
    )
    if calls_raw and 'Exception' not in calls_raw:
        calls_file = os.path.join(output_dir, 'call_log.txt')
        with open(calls_file, 'w') as f:
            f.write(calls_raw)
        count = calls_raw.count('Row:')
        log(f'Call log extracted: {C.GREEN}{count} entries{C.RESET} → {calls_file}', 'ok')
        result['calls_count'] = count
    else:
        log('Call log: access denied or empty', 'warn')

    # ── Filesystem recon ──
    separator('FILESYSTEM RECON')
    sensitive_paths = [
        '/sdcard/Download',
        '/sdcard/DCIM',
        '/sdcard/Documents',
        '/data/local/tmp',
        '/sdcard/.config',
        '/sdcard/.ssh',
    ]

    for path in sensitive_paths:
        files = adb.shell(f'ls {path} 2>/dev/null | head -20')
        if files:
            count = len(files.splitlines())
            log(f'{path}: {C.YELLOW}{count} items{C.RESET}', 'find')
            result[f'fs_{path}'] = count

    # ── SharedPreferences / DB files ──
    separator('SENSITIVE FILE SCAN')
    log('Scanning for sensitive files on external storage...', 'info')
    patterns = ['*.db', '*.sqlite', '*.json', '*.xml', '*.key', '*.pem', '*.log']
    for pat in patterns:
        hits = adb.shell(f'find /sdcard -name "{pat}" 2>/dev/null | head -10')
        if hits:
            for h in hits.splitlines():
                log(f'Found: {C.YELLOW}{h}{C.RESET}', 'find')
                result.setdefault('sensitive_files', []).append(h)

    return result

# ════════════════════════════════════════════════════════════
# MODULE 4 — NETWORK ANALYSIS
# ════════════════════════════════════════════════════════════
SUSPICIOUS_PORTS = {
    4444: 'Metasploit default',
    5555: 'ADB over TCP',
    1337: 'Common backdoor',
    9001: 'Tor / C2',
    8888: 'Common proxy',
    3333: 'Common RAT',
}

def module_network(adb):
    separator('NETWORK ANALYSIS')
    result = {}

    # WiFi info
    log('Fetching WiFi info...', 'info')
    wifi = adb.shell('dumpsys wifi | grep -E "mWifiInfo|SSID|BSSID|ipaddr|freq"')
    if wifi:
        for line in wifi.splitlines()[:8]:
            print(f'  {C.DIM}{line.strip()}{C.RESET}')

    # IP addresses
    separator('NETWORK INTERFACES')
    ip_info = adb.shell('ip addr show')
    if ip_info:
        for line in ip_info.splitlines():
            if 'inet ' in line:
                ip = re.search(r'inet (\S+)', line)
                iface = 'unknown'
                if ip:
                    log(f'Interface: {C.GREEN}{ip.group(1)}{C.RESET}', 'ok')
                    result.setdefault('interfaces', []).append(ip.group(1))

    # Active connections
    separator('ACTIVE CONNECTIONS')
    log('Scanning active TCP connections...', 'info')
    netstat = adb.shell('cat /proc/net/tcp 2>/dev/null || netstat -an 2>/dev/null')

    suspicious_found = []
    if netstat:
        # Parse /proc/net/tcp hex ports
        for line in netstat.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4:
                try:
                    local = parts[1]
                    port_hex = local.split(':')[1] if ':' in local else None
                    if port_hex:
                        port = int(port_hex, 16)
                        if port in SUSPICIOUS_PORTS:
                            desc = SUSPICIOUS_PORTS[port]
                            log(f'Suspicious port open: {C.RED}{port}{C.RESET} — {desc}', 'crit')
                            suspicious_found.append({'port': port, 'desc': desc})
                except Exception:
                    pass

    if not suspicious_found:
        log('No suspicious ports detected', 'ok')

    result['suspicious_ports'] = suspicious_found

    # DNS servers
    separator('DNS CONFIGURATION')
    for i in range(1, 3):
        dns = adb.shell(f'getprop net.dns{i}')
        if dns:
            log(f'DNS {i}: {C.CYAN}{dns}{C.RESET}', 'info')
            result[f'dns{i}'] = dns

    # Proxy settings
    http_proxy = adb.shell('settings get global http_proxy')
    if http_proxy and http_proxy != 'null':
        log(f'HTTP Proxy: {C.YELLOW}{http_proxy}{C.RESET} — MITM risk', 'warn')
        result['http_proxy'] = http_proxy
    else:
        log('HTTP Proxy: not set', 'ok')

    # VPN
    vpn = adb.shell('dumpsys connectivity | grep -i vpn | head -5')
    if vpn:
        log(f'VPN detected: {C.YELLOW}{vpn[:80]}{C.RESET}', 'warn')
        result['vpn'] = vpn

    # Listening services via ss/netstat
    separator('LISTENING SERVICES')
    listening = adb.shell('ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null')
    if listening:
        log('Listening TCP services:', 'info')
        for line in listening.splitlines():
            if 'LISTEN' in line or ':' in line:
                print(f'  {C.DIM}{line.strip()}{C.RESET}')
    else:
        log('Could not retrieve listening services', 'warn')

    return result

# ════════════════════════════════════════════════════════════
# MODULE 5 — MDM AUDIT
# ════════════════════════════════════════════════════════════
def module_mdm(adb):
    separator('MDM / ENTERPRISE AUDIT')
    result = {}

    # Device admin apps
    log('Checking device admin apps...', 'info')
    admins = adb.shell('dumpsys device_policy | grep -A2 "Admin:"')
    if admins:
        log(f'Device Admin apps detected:', 'warn')
        for line in admins.splitlines():
            print(f'  {C.YELLOW}  {line.strip()}{C.RESET}')
        result['device_admins'] = admins
    else:
        log('No device admin apps found', 'ok')

    # MDM policies
    separator('ACTIVE POLICIES')
    policies = {
        'Max failed passwords':  'dumpsys device_policy | grep -i "max.*password"',
        'Screen lock timeout':   'settings get secure lock_screen_lock_after_timeout',
        'Camera disabled':       'dumpsys device_policy | grep -i "camera"',
        'Encryption required':   'dumpsys device_policy | grep -i "encrypt"',
        'VPN required':          'dumpsys device_policy | grep -i "vpn"',
    }

    for label, cmd in policies.items():
        val = adb.shell(cmd)
        if val:
            kv(label, val[:80])
            result[label] = val

    # Certificates
    separator('INSTALLED CERTIFICATES')
    log('Checking user-installed CA certificates...', 'info')
    certs = adb.shell('ls /data/misc/user/0/cacerts-added/ 2>/dev/null')
    if certs:
        cert_list = certs.splitlines()
        log(f'{C.RED}{len(cert_list)} user CA certificate(s) installed — MITM risk{C.RESET}', 'crit')
        for cert in cert_list:
            print(f'  {C.RED}  • {cert}{C.RESET}')
        result['user_certs'] = cert_list
    else:
        log('No user-installed CA certificates found', 'ok')

    # Work profile
    work = adb.shell('pm list users | grep -i work')
    if work:
        log(f'Work profile detected: {C.CYAN}{work}{C.RESET}', 'info')
        result['work_profile'] = work

    # Knox (Samsung)
    knox = adb.shell('getprop ro.boot.warranty_bit')
    if knox:
        log(f'Samsung Knox warranty bit: {C.RED if knox != "0" else C.GREEN}{knox}{C.RESET}',
            'warn' if knox != '0' else 'ok')
        result['knox_warranty_bit'] = knox

    return result

# ════════════════════════════════════════════════════════════
# REPORT
# ════════════════════════════════════════════════════════════
def generate_report(results, output_file):
    report = {
        'meta': {
            'tool':    'ShadowDroid v1.0',
            'author':  'Mr Joker — github.com/mrjoker-web',
            'suite':   'Shadow Suite',
            'generated': datetime.now().isoformat(),
        },
        'results': results,
    }
    with open(output_file, 'w') as f:
        json.dump(report, f, indent=2, default=str)
    log(f'Report saved → {C.GREEN}{output_file}{C.RESET}', 'ok')

def print_final_summary(results):
    separator('AUDIT SUMMARY')

    findings = []

    # Recon findings
    recon = results.get('recon', {})
    if recon.get('rooted'):
        findings.append(('Device is ROOTED', 'crit'))
    if recon.get('encryption') != 'encrypted':
        findings.append(('Disk NOT encrypted', 'crit'))
    if recon.get('unknown_sources'):
        findings.append(('Unknown sources enabled', 'warn'))
    if recon.get('adb_tcp_port'):
        findings.append((f'ADB over TCP on port {recon["adb_tcp_port"]}', 'crit'))

    # App findings
    for f in results.get('apps', {}).get('findings', []):
        findings.append((f'{f["package"]}: {f["issue"]}', f['level']))

    # MDM findings
    if results.get('mdm', {}).get('user_certs'):
        n = len(results['mdm']['user_certs'])
        findings.append((f'{n} user CA cert(s) installed — MITM risk', 'crit'))

    # Network findings
    for sp in results.get('network', {}).get('suspicious_ports', []):
        findings.append((f'Suspicious port {sp["port"]} — {sp["desc"]}', 'crit'))

    if not findings:
        log('No critical findings detected — device appears secure', 'ok')
    else:
        print(f'\n  {C.BOLD}Total findings: {C.RED}{len(findings)}{C.RESET}\n')
        for msg, lvl in findings:
            log(msg, lvl)

    print()

# ════════════════════════════════════════════════════════════
# CLI
# ════════════════════════════════════════════════════════════
def parse_args():
    parser = argparse.ArgumentParser(
        prog='shadowdroid',
        description='ShadowDroid v1.0 — Android ADB Pentest & MDM Audit Tool',
        formatter_class=argparse.RawTextHelpFormatter,
        epilog='Examples:\n'
               '  python shadowdroid.py                          # Auto-detect device\n'
               '  python shadowdroid.py -s emulator-5554         # Target specific device\n'
               '  python shadowdroid.py --all -o report.json     # Full audit + export\n'
               '  python shadowdroid.py --recon --network        # Only recon + network\n'
               '  python shadowdroid.py --dump --dump-dir ./out  # Dump data to folder\n'
    )
    parser.add_argument('-s', '--serial',   help='Target device serial (adb devices)')
    parser.add_argument('--all',            action='store_true', help='Run all modules')
    parser.add_argument('--recon',          action='store_true', help='Device recon & security state')
    parser.add_argument('--apps',           action='store_true', help='App analysis & permissions')
    parser.add_argument('--dump',           action='store_true', help='Data dump (SMS, contacts, files)')
    parser.add_argument('--network',        action='store_true', help='Network analysis')
    parser.add_argument('--mdm',            action='store_true', help='MDM/enterprise audit')
    parser.add_argument('--full-apps',      action='store_true', help='Analyse ALL apps (slow)')
    parser.add_argument('--dump-dir',       default='./shadowdroid_dump', help='Output dir for dump')
    parser.add_argument('-o', '--output',   help='Export JSON report to file')
    parser.add_argument('--no-color',       action='store_true', help='Disable colors')
    parser.add_argument('--list-devices',   action='store_true', help='List connected ADB devices')
    return parser.parse_args()

# ════════════════════════════════════════════════════════════
# MAIN
# ════════════════════════════════════════════════════════════
def main():
    args = parse_args()

    if args.no_color:
        C.disable()

    print(BANNER)

    adb = ADB(serial=args.serial)

    # List devices
    if args.list_devices:
        separator('CONNECTED DEVICES')
        devices = adb.devices()
        if not devices:
            log('No devices connected', 'err')
        for serial, state in devices:
            log(f'{C.GREEN}{serial}{C.RESET} — {state}', 'ok')
        return

    # Check device connected
    devices = adb.devices()
    if not devices:
        log('No ADB devices connected. Connect a device and enable USB debugging.', 'err')
        sys.exit(1)

    log(f'Connected devices: {C.GREEN}{len(devices)}{C.RESET}', 'ok')
    for serial, state in devices:
        log(f'  {serial} — {state}', 'info')

    if len(devices) > 1 and not args.serial:
        log('Multiple devices detected. Use -s <serial> to target one.', 'warn')

    # Determine which modules to run
    run_all    = args.all or not any([args.recon, args.apps, args.dump, args.network, args.mdm])
    results    = {}

    if run_all or args.recon:
        results['recon'] = module_recon(adb)

    if run_all or args.apps:
        results['apps'] = module_apps(adb, full=args.full_apps)

    if run_all or args.dump:
        results['dump'] = module_dump(adb, args.dump_dir)

    if run_all or args.network:
        results['network'] = module_network(adb)

    if run_all or args.mdm:
        results['mdm'] = module_mdm(adb)

    # Summary
    print_final_summary(results)

    # Export
    if args.output:
        generate_report(results, args.output)

    separator()
    print(f'\n  {C.DIM}ShadowDroid by Mr Joker · Shadow Suite · github.com/mrjoker-web{C.RESET}\n')

if __name__ == '__main__':
    main()
