# Linux Security Audit Tool — team and viva guide

## Project in simple words

Our Python program checks selected security settings on an Ubuntu computer. It looks at the firewall, SSH, user accounts and important file permissions. It also lists listening ports and running services. The result is an HTML report with a score, risk level and explanations.

The tool reads information and creates a report. It does not change system settings. The score covers only the checks in this project, so a high score does not guarantee complete security.

## How it works

1. Run the program on Ubuntu.
2. Python collects system information and compares it with six security rules.
3. The program calculates the score and creates an HTML report.
4. Open the report in a browser to see the findings and evidence.

**Live mode** checks Ubuntu. **Demo mode** uses sample data and runs on Windows or Linux.

## Divide the work

Each person should understand the whole project briefly and prepare their own section in detail.

### Person 1 — Linux and system checks

**Learn:** Ubuntu basics, user accounts, root, file permissions, SSH, ports and services. Learn what `/etc/passwd` and `/etc/shadow` store.

**Study in the code:** `live_evidence()` in `auditor.py`. It collects the firewall, SSH, account, file, port and service information.

**Practice:** Run the live audit on Ubuntu and open one finding. Explain the evidence shown in the report.

**Say during the presentation:** “My part collects information from Ubuntu. For example, we check whether UFW is active and whether extra accounts have root privileges.”

**Prepare viva questions:** 5–12 below.

### Person 2 — Security rules and scoring

**Learn:** What a security audit checks, why each rule matters, how the score and coverage work, and what Pass, Fail, Unknown and N/A mean.

**Study in the code:** `RULES` and `assess()` in `auditor.py`. These define the check weights and calculate the result.

**Practice:** Explain why the sample score changes from 85 to 100. Open the SSH authentication finding in both reports.

**Say during the presentation:** “My part compares the collected information with our rules. Each rule has a weight, and the report shows how much of the audit could be verified.”

**Prepare viva questions:** 13–21 below.

### Person 3 — Python, report and demo

**Learn:** How Python runs the audit, how HTML displays the results, and the difference between live and demo modes.

**Study in the code:** `main()`, `demo_evidence()` and `make_report()` in `auditor.py`.

**Practice:** Generate both demo reports, open them in a browser and show their sample-data labels. Run the unit tests.

**Say during the presentation:** “My part runs the program and generates the HTML report. The Windows demo uses sample data, while live mode checks an Ubuntu system.”

**Prepare viva questions:** 22–30 below.

## Checks and points

| Check | Points |
| --- | ---: |
| UFW firewall status | 20 |
| SSH root login | 20 |
| SSH password authentication settings | 15 |
| Extra local accounts with root privileges | 15 |
| Interactive local accounts without a password set | 10 |
| Ownership and permissions of account files | 20 |

Ports and services are listed for review. They do not directly add or remove points.

## Viva questions and short answers

**Everyone should know questions 1–4.**

1. **What is the aim of the project?** To check selected Ubuntu security settings and show the results in a clear report.
2. **What is a security audit?** A review of a system's settings to identify possible security problems.
3. **Why did you use Python?** It can read system information, run commands and generate a report with its standard library.
4. **Does the tool fix problems?** No. It reports findings and suggests what to review.

### Person 1 — Linux

5. **What is Ubuntu?** A Linux-based operating system.
6. **What is a firewall?** A system that controls network traffic using rules. UFW is an Ubuntu firewall management tool.
7. **What is SSH?** Secure Shell is a way to connect to and manage a computer remotely.
8. **What is root?** The Linux administrator account. An account with UID 0 has root-level privileges.
9. **What is `/etc/passwd`?** A file containing basic local account details, such as usernames and user IDs.
10. **What is `/etc/shadow`?** A protected file containing password information and password aging details.
11. **What are file permissions?** Rules that control who can read, write or execute a file.
12. **Is an open port always unsafe?** No. A service may need it. Its purpose, listening address and firewall rules matter.

### Person 2 — Security and scoring

13. **What does the tool check?** Firewall status, SSH settings, root accounts, account password status and account-file permissions.
14. **How is the score calculated?** Divide the points for passed checks by the points for verified checks, then multiply by 100.
15. **What is coverage?** The percentage of applicable check points that the tool could verify.
16. **What do Pass and Fail mean?** Pass meets the project's rule. Fail means the evidence does not meet it.
17. **What do Unknown and N/A mean?** Unknown means the tool could not verify a check. N/A means the check does not apply.
18. **Why might a check be Unknown?** A command may be missing, access may be denied, or its output may be unclear.
19. **When is the score hidden?** When coverage is below 80%, because too much evidence is missing.
20. **How is risk decided?** A score of 90–100 is Low, 70–89 is Medium, and below 70 is High. An extra UID 0 account or insecure `/etc/shadow` also gives High risk.
21. **Does the tool detect weak passwords?** It checks for accounts reported as having no password set. It does not measure password strength.

### Person 3 — Program and demo

22. **What is the output?** A local HTML report that opens in a web browser.
23. **What is HTML?** A language used to structure the content of a web page.
24. **What is the difference between live and demo modes?** Live mode reads an Ubuntu system. Demo mode uses prepared sample data.
25. **Can it run on Windows?** Yes, demo mode runs on Windows with Python. A live audit requires Ubuntu, including Ubuntu in WSL.
26. **What is WSL?** Windows Subsystem for Linux lets a user run a Linux environment on Windows.
27. **Why does the demo score change from 85 to 100?** The sample changes SSH password authentication to meet the 15-point rule. The other checks pass in both samples.
28. **Where is the report stored?** On the local computer. The program does not send it to a server.
29. **Why might sudo be needed?** Some checks need administrator permission. Without it, they may show Unknown.
30. **How did you test the program?** We ran the included unit tests for scoring, coverage, risk overrides and safe HTML output. A live Ubuntu test should also be performed before presenting.

## Demo commands

Run these from the project folder. Python must be installed.

**Ubuntu live audit**

```bash
python3 auditor.py scan --open
```

**Windows sample demo**

```powershell
py auditor.py demo --open
```

**Linux sample demo**

```bash
python3 auditor.py demo --open
```

Demo mode creates `demo-before.html` and `demo-after.html`. Open both and explain that they use sample data. Show the SSH authentication finding and the score change.
