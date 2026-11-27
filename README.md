# Linux Security Audit

A read-only Ubuntu security checker that generates a local HTML report. It checks a small, documented security baseline and shows the evidence behind each result. Python 3.9 or newer is required. No packages or internet connection are needed.

## Run on Ubuntu 24.04

Open a terminal in this folder and run:

```bash
python3 auditor.py scan --open
```

The report is saved as `audit.html`. Some checks need administrative access. To collect more evidence on a lab machine, run `sudo python3 auditor.py scan`, then open the generated file in your browser as your normal user. Review the source before running any program with administrator privileges. The program does not change system settings.

The live baseline targets Ubuntu 24.04 with UFW, OpenSSH and systemd. Other firewall systems and connection-specific SSH rules require separate review. On WSL the audit describes the Ubuntu environment. Its network and service behavior may differ from a normal Ubuntu machine.

## Run a demo on Windows or Linux

On Windows PowerShell:

```powershell
py auditor.py demo --open
```

On Linux:

```bash
python3 auditor.py demo --open
```

The program creates `demo-before.html` and `demo-after.html` in the current folder. Both use sample data and are labeled accordingly. The before report scores 85 and the after report scores 100. Open the SSH authentication finding to see the change. These files are local and ignored by Git.

## Results

Each check is Pass, Fail, Unknown, or N/A. Unknown means the evidence could not be collected. N/A means a check is confirmed to be inapplicable. Coverage is the weight of verified checks divided by applicable checks. The score is the weight of passed checks divided by verified checks. The score is withheld when coverage falls below 80%. A high-risk override applies to an unexpected UID 0 account or an insecure `/etc/shadow` file. The score is an educational baseline, not a guarantee of security.

Local sockets and running services are listed for review. The tool does not test actual password strength, access other computers, check vulnerabilities, change settings, or transmit data. Report files can contain local account and system details. Review them before sharing.

## Tests

```bash
python3 -m unittest discover -s tests
```

For the project explanation and viva preparation, read [PROJECT_EXPLANATION.md](PROJECT_EXPLANATION.md).
