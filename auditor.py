"""Read-only Ubuntu security audit with an offline HTML report."""
import argparse
import datetime
import html
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import webbrowser

RULES = [
    ('FW-01', 'Firewall', 20, 'Check UFW status', 'Review your firewall configuration before enabling UFW.'),
    ('SSH-01', 'SSH root login', 20, 'Disable direct SSH root login', 'Set PermitRootLogin no and verify your access before reloading SSH.'),
    ('SSH-02', 'SSH authentication', 15, 'Disable password-based SSH login', 'Configure and test SSH keys before disabling password and keyboard-interactive authentication.'),
    ('ACC-01', 'Root accounts', 15, 'Keep root as the only local UID 0 account', 'Review unexpected UID 0 accounts with an administrator.'),
    ('ACC-02', 'Account passwords', 10, 'Check local interactive account password status', 'Review accounts with no password set and their intended login method.'),
    ('FILE-01', 'System files', 20, 'Protect account files', 'Review ownership and permissions of /etc/passwd and /etc/shadow.'),
]


def command(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=8, env={**os.environ, 'LC_ALL': 'C'}, check=False)
        if result.returncode:
            return None, (result.stderr.strip() or f'Command exited with status {result.returncode}')[:250]
        return result.stdout.strip(), None
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f'{type(exc).__name__}: {exc}'[:250]


def live_evidence():
    evidence = {}
    if platform.system() != 'Linux':
        raise RuntimeError('Live audit requires Ubuntu Linux. Use demo mode on Windows.')
    try:
        os_release = Path('/etc/os-release').read_text()
    except OSError as exc:
        raise RuntimeError(f'Cannot identify Linux distribution: {exc}') from exc
    if 'ID=ubuntu' not in os_release.splitlines():
        raise RuntimeError('Live audit currently supports Ubuntu. Use demo mode on other systems.')
    output, error = command(['ufw', 'status'])
    if error:
        evidence['FW-01'] = ('Unknown', error)
    elif 'Status: active' in output:
        evidence['FW-01'] = ('Pass', 'UFW reports active.')
    elif 'Status: inactive' in output:
        evidence['FW-01'] = ('Fail', 'UFW reports inactive. Other firewall tools may be in use.')
    else:
        evidence['FW-01'] = ('Unknown', 'UFW status could not be interpreted.')

    ssh = shutil.which('sshd') or ('/usr/sbin/sshd' if Path('/usr/sbin/sshd').exists() else None)
    if ssh:
        output, error = command([ssh, '-T'])
        if error:
            evidence['SSH-01'] = evidence['SSH-02'] = ('Unknown', error)
        else:
            values = dict(line.split(None, 1) for line in output.splitlines() if len(line.split(None, 1)) == 2)
            root = values.get('permitrootlogin')
            evidence['SSH-01'] = ('Pass' if root == 'no' else 'Fail' if root else 'Unknown', f'Global PermitRootLogin: {root or "unavailable"}.')
            password, keyboard = values.get('passwordauthentication'), values.get('kbdinteractiveauthentication')
            status = 'Unknown' if not password or not keyboard else 'Pass' if password == keyboard == 'no' else 'Fail'
            evidence['SSH-02'] = (status, f'Global PasswordAuthentication: {password or "unavailable"}; KbdInteractiveAuthentication: {keyboard or "unavailable"}.')
    else:
        output, error = command(['dpkg-query', '-W', '-f=${Status}', 'openssh-server'])
        absent = (not error and output != 'install ok installed') or (error and 'no packages found' in error.lower())
        state = ('N/A', 'OpenSSH server package is absent.') if absent else ('Unknown', 'OpenSSH server presence could not be confirmed.')
        evidence['SSH-01'] = evidence['SSH-02'] = state

    try:
        accounts = [line.split(':') for line in Path('/etc/passwd').read_text().splitlines()]
        if any(len(row) != 7 for row in accounts):
            raise ValueError('Unexpected account file format')
        extra = [row[0] for row in accounts if row[2] == '0' and row[0] != 'root']
        evidence['ACC-01'] = ('Fail' if extra else 'Pass', 'Additional UID 0 accounts: ' + (', '.join(extra) if extra else 'none'))
        shells = set(Path('/etc/shells').read_text().splitlines())
        users = [row[0] for row in accounts if row[6] in shells and not row[6].endswith(('/nologin', '/false'))]
        missing, unavailable = [], []
        for user in users:
            output, error = command(['passwd', '-S', user])
            fields = output.split() if output else []
            if error or len(fields) < 2 or fields[1] not in ('P', 'L', 'NP'):
                unavailable.append(user)
            elif fields[1] == 'NP':
                missing.append(user)
        status = 'Fail' if missing else 'Unknown' if unavailable else 'Pass'
        evidence['ACC-02'] = (status, f'Accounts without a password: {", ".join(missing) or "none"}. Unable to check: {", ".join(unavailable) or "none"}.')
    except (OSError, ValueError) as exc:
        evidence.setdefault('ACC-01', ('Unknown', str(exc)))
        evidence['ACC-02'] = ('Unknown', str(exc))

    details, failures, unknown = [], [], []
    for name in ('/etc/passwd', '/etc/shadow'):
        try:
            info = os.lstat(name)
            mode = stat.S_IMODE(info.st_mode)
            group = __import__('grp').getgrgid(info.st_gid).gr_name
            ok = stat.S_ISREG(info.st_mode) and info.st_uid == 0
            ok = ok and ((mode & 0o022 == 0) if name.endswith('passwd') else (mode & ~0o640 == 0 and group in ('root', 'shadow')))
            details.append(f'{name}: uid {info.st_uid}, group {group}, mode {mode:04o}')
            if not ok:
                failures.append(name)
        except (OSError, KeyError) as exc:
            unknown.append(f'{name}: {exc}')
    evidence['FILE-01'] = ('Fail' if failures else 'Unknown' if unknown else 'Pass', '; '.join(details + unknown + (['Failed: ' + ', '.join(failures)] if failures else [])))
    ports, port_error = command(['ss', '-H', '-lntu'])
    services, service_error = command(['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend', '--no-pager'])
    socket, socket_error = command(['systemctl', 'is-active', 'ssh.socket'])
    inventory = {'Listening sockets': ports or f'Unavailable: {port_error or "none found"}', 'Running services': services or f'Unavailable: {service_error or "none found"}', 'SSH socket': socket or f'Unavailable: {socket_error}'}
    return evidence, inventory


def demo_evidence(after=False):
    data = {rule[0]: ('Pass', 'Sample evidence satisfies this baseline.') for rule in RULES}
    data['SSH-02'] = ('Pass', 'PasswordAuthentication: no; KbdInteractiveAuthentication: no.') if after else ('Fail', 'PasswordAuthentication: yes; KbdInteractiveAuthentication: no.')
    data['ACC-01'] = ('Pass', 'Additional UID 0 accounts: none.')
    data['FILE-01'] = ('Pass', '/etc/passwd: root, mode 0644; /etc/shadow: root:shadow, mode 0640.')
    return data, {'Listening sockets': 'tcp  0.0.0.0:22  (sample)', 'Running services': 'ssh.service  active running  (sample)', 'SSH socket': 'inactive (sample)'}


def assess(evidence):
    applicable = sum(weight for key, _, weight, _, _ in RULES if evidence[key][0] != 'N/A')
    verified = sum(weight for key, _, weight, _, _ in RULES if evidence[key][0] in ('Pass', 'Fail'))
    passed = sum(weight for key, _, weight, _, _ in RULES if evidence[key][0] == 'Pass')
    coverage = 100 * verified // applicable if applicable else None
    score = 100 * passed // verified if verified and coverage >= 80 else None
    override = evidence['ACC-01'][0] == 'Fail' or (evidence['FILE-01'][0] == 'Fail' and '/etc/shadow' in evidence['FILE-01'][1].partition('Failed: ')[2])
    risk = 'High' if override or (score is not None and score < 70) else 'Undetermined' if score is None else 'Medium' if score < 90 else 'Low'
    return score, coverage, risk


def make_report(evidence, inventory, mode):
    score, coverage, risk = assess(evidence)
    esc = lambda value: html.escape(str(value), quote=True)
    rows = []
    for key, title, weight, expected, advice in sorted(RULES, key=lambda r: {'Fail': 0, 'Unknown': 1, 'Pass': 2, 'N/A': 3}[evidence[r[0]][0]]):
        status, observed = evidence[key]
        rows.append(f'<details class="finding"><summary><span class="status {status.lower().replace("/", "")}">{esc(status)}</span><span class="finding-title">{esc(title)}<small>{esc(key)} · {weight} points</small></span><span class="expand">Details +</span></summary><div class="finding-body"><p><b>Expected</b> {esc(expected)}</p><p><b>Observed</b> {esc(observed)}</p>{f"<p><b>What to review</b> {esc(advice)}</p>" if status == "Fail" else ""}</div></details>')
    inv = ''.join(f'<details class="inventory"><summary>{esc(label)}</summary><pre>{esc(value)}</pre></details>' for label, value in inventory.items())
    stamp = datetime.datetime.now().astimezone().strftime('%d %b %Y, %H:%M %Z')
    score_text = str(score) if score is not None else '—'
    coverage_text = f'{coverage}%' if coverage is not None else 'N/A'
    return PAGE.replace('@@MODE@@', esc(mode)).replace('@@TIME@@', esc(stamp)).replace('@@SCORE@@', score_text).replace('@@RISK@@', risk).replace('@@COVERAGE@@', coverage_text).replace('@@ROWS@@', ''.join(rows)).replace('@@INVENTORY@@', inv)


PAGE = '''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Linux Security Audit</title><style>
:root{--ink:#182723;--muted:#596a63;--paper:#f4f5ef;--white:#fff;--line:#d8e0d9;--forest:#183f35;--mint:#d8efdf;--red:#a03927;--amber:#91600a;--font:system-ui,-apple-system,sans-serif}*{box-sizing:border-box}html,body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--font)}.wrap{max-width:1120px;margin:auto;padding:0 28px}header{background:var(--forest);color:var(--white);padding:25px 0 42px}.top{display:flex;justify-content:space-between;gap:20px;align-items:center;border-bottom:1px solid #ffffff40;padding-bottom:20px}.brand{font-size:18px;font-weight:750;letter-spacing:-.03em}.brand span{color:#a9dfba}.mode{font-size:13px;border:1px solid #ffffff70;border-radius:30px;padding:8px 12px}h1{font-size:clamp(32px,5vw,52px);letter-spacing:-.05em;margin:38px 0 8px;line-height:1.05}header p{color:#d4e5d9;margin:0;line-height:1.6}.overview{display:grid;grid-template-columns:1.4fr 1fr 1fr;gap:1px;background:var(--line);border:1px solid var(--line);border-radius:12px;overflow:hidden;margin-top:-22px}.metric{background:var(--white);padding:25px}.metric small,.finding small{display:block;color:var(--muted);font-size:13px}.metric strong{display:block;font-size:32px;letter-spacing:-.05em;margin-top:8px}.metric strong span{font-size:16px;color:var(--muted);font-weight:500}.metric p{color:var(--muted);font-size:13px;margin:7px 0 0}.section-heading{display:flex;justify-content:space-between;align-items:end;gap:20px;margin:45px 0 18px}.section-heading h2{margin:0;font-size:26px;letter-spacing:-.04em}.section-heading p{margin:5px 0 0;color:var(--muted);font-size:14px}.finding,.inventory{background:var(--white);border:1px solid var(--line);border-radius:9px;margin-bottom:9px}.finding summary{cursor:pointer;display:flex;align-items:center;gap:16px;padding:17px 20px;list-style:none}.finding summary::-webkit-details-marker{display:none}.status{font-size:12px;font-weight:700;min-width:70px;text-align:center;padding:7px;border-radius:5px;background:#edf1ee;color:var(--muted)}.pass{background:var(--mint);color:var(--forest)}.fail{background:#fbe5df;color:var(--red)}.unknown{background:#fff0cf;color:var(--amber)}.finding-title{font-weight:700;flex:1}.finding-title small{font-weight:400;margin-top:4px}.expand{color:var(--muted);font-size:13px}.finding-body{border-top:1px solid var(--line);padding:8px 20px 16px 106px;font-size:14px;line-height:1.6}.finding-body b{display:block;color:var(--muted);font-size:12px}.inventory summary{padding:18px 20px;cursor:pointer;font-weight:650}.inventory pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:0 20px 16px;font-size:12px;line-height:1.5;color:var(--muted)}.note{color:var(--muted);font-size:13px;line-height:1.6;margin:25px 0 50px}a{color:inherit}summary:focus-visible{outline:3px solid #b77708;outline-offset:3px}@media(max-width:650px){.wrap{padding:0 18px}.overview{grid-template-columns:1fr}.metric{padding:17px}.metric strong{font-size:26px}.finding summary{gap:10px;padding:14px}.status{min-width:58px}.finding-body{padding:8px 15px}.expand{font-size:0}.expand:after{content:'+';font-size:20px}.top{align-items:flex-start}.mode{text-align:right}}
</style></head><body><header><div class="wrap"><div class="top"><div class="brand"><span>◈</span> Linux Security Audit</div><div class="mode">@@MODE@@</div></div><h1>Security, in plain sight.</h1><p>A read-only review of selected Ubuntu security settings.<br>Generated @@TIME@@</p></div></header><main class="wrap"><section class="overview" aria-label="Audit overview"><div class="metric"><small>Security score</small><strong>@@SCORE@@ <span>/ 100</span></strong><p>Based on verified checks</p></div><div class="metric"><small>Risk level</small><strong>@@RISK@@</strong><p>Against the project baseline</p></div><div class="metric"><small>Audit coverage</small><strong>@@COVERAGE@@</strong><p>Weight of checks verified</p></div></section><div class="section-heading"><div><h2>Audit findings</h2><p>Open a check to see the evidence and guidance.</p></div></div>@@ROWS@@<div class="section-heading"><div><h2>System inventory</h2><p>Listening sockets and services provide context for review.</p></div></div>@@INVENTORY@@<p class="note">Baseline ubuntu-lab-v1. Unknown checks are excluded from the score. Scores are withheld below 80% coverage. An unexpected UID 0 account or an insecure shadow file triggers high risk. SSH results describe the global on-disk configuration; connection-specific rules and loaded settings can differ. Listening sockets do not establish external reachability. This report is a snapshot, not a complete security assessment.</p></main></body></html>'''


def main():
    parser = argparse.ArgumentParser(description='Read-only Ubuntu security auditor')
    parser.add_argument('mode', choices=['scan', 'demo'], help='scan Ubuntu or generate sample reports')
    parser.add_argument('--output', default='audit.html', help='HTML path for a live scan')
    parser.add_argument('--open', action='store_true', help='open the report in your browser')
    args = parser.parse_args()
    try:
        if args.mode == 'scan':
            evidence, inventory = live_evidence()
            targets = [(Path(args.output), evidence, inventory, 'Live Ubuntu audit')]
        else:
            targets = [(Path(f'demo-{name}.html'), *demo_evidence(after), f'Demo sample · {name}') for name, after in [('before', False), ('after', True)]]
        for path, evidence, inventory, mode in targets:
            path.write_text(make_report(evidence, inventory, mode), encoding='utf-8')
            score, coverage, risk = assess(evidence)
            print(f'{path}: score {score if score is not None else "insufficient evidence"}, coverage {coverage if coverage is not None else "N/A"}%, risk {risk}')
        if args.open:
            webbrowser.open(targets[0][0].resolve().as_uri())
    except (RuntimeError, OSError) as exc:
        print(f'Audit error: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
