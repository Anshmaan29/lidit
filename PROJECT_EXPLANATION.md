# Linux Security Audit Tool — simple explanation and viva guide

## Explain the project in one minute

Our project checks selected security settings on an Ubuntu computer. It is written in Python. It collects information about the firewall, SSH, user accounts, important file permissions, listening ports, and running services. It then compares selected settings with our security rules and creates an HTML report.

The report shows a score out of 100, a risk level, and audit coverage. Each finding explains what was expected and what the tool observed. The program only reads information. It does not change the computer's settings.

We can run a real audit on Ubuntu. On Windows, we can show the interface and scoring with sample data. This helps us demonstrate the project even when a Linux computer is unavailable.

## How it works

1. The user starts the program from a terminal.
2. In live mode, Python runs a small set of Linux commands and reads file information.
3. The program compares the results against six security checks.
4. It calculates the score and coverage, then generates an HTML file.
5. The user opens the file in a web browser and expands findings to see details.

The demo mode follows the same scoring and reporting steps using prepared sample information. Its reports clearly say they are samples.

## What the six checks mean

| Check | Simple meaning | Weight |
| --- | --- | ---: |
| Firewall | Is Ubuntu's UFW firewall active? | 20 |
| SSH root login | Is direct remote login as root disabled? | 20 |
| SSH authentication | Are SSH password and keyboard-interactive login disabled? | 15 |
| Root accounts | Is root the only local account with UID 0? | 15 |
| Account passwords | Do interactive local accounts have a password set or a locked password? | 10 |
| Account files | Are `/etc/passwd` and `/etc/shadow` protected by the baseline's ownership and permission rules? | 20 |

The report also lists listening sockets and running services. These give context to the person reviewing the machine.

## Score example

The weights add up to 100. If every check can be verified and SSH password authentication fails, the score is 85. When the setting is changed and all other checks pass, it becomes 100. The demo shows this using sample data.

Coverage tells us how much of the applicable baseline was verified. An inaccessible check becomes Unknown. It is excluded from the score, and its weight lowers coverage. A score is hidden when coverage is below 80%. A confirmed unexpected UID 0 account or insecure `/etc/shadow` makes the risk High even when the score is otherwise high or unavailable.

The risk levels are Low for scores from 90 to 100, Medium for 70 to 89, and High below 70, subject to the high-risk override. These numbers are project rules chosen for this classroom baseline.

## Three-person presentation

- Person 1 explains Ubuntu, the Linux commands, user accounts, permissions, SSH, ports and services.
- Person 2 explains the six security rules, score, coverage, risk levels and suggested actions.
- Person 3 runs the program, opens the report, shows the Windows demo and explains Python and the interface.

## Viva questions and answers

1. **What is the aim of this project?** To check selected Ubuntu security settings and present the results in a clear report.
2. **What is a security audit?** It is a review of settings and evidence to find possible security problems.
3. **Why did you use Python?** It is readable, works on multiple platforms, and can run commands and generate HTML using its standard library.
4. **Which operating system does the live audit support?** Ubuntu. The project targets Ubuntu 24.04.
5. **Does it run on Windows?** Yes, demo mode runs with Python on Windows and uses sample data. A live audit needs Ubuntu, including an Ubuntu environment under WSL.
6. **What is WSL?** Windows Subsystem for Linux lets a user run a Linux environment on Windows. The audit examines that Ubuntu environment.
7. **Does the tool change any settings?** No. It reads settings and writes a report file.
8. **What is a firewall?** A firewall applies rules to network traffic entering or leaving a system.
9. **What is UFW?** UFW is a tool for managing firewall rules on Ubuntu. The program checks whether UFW reports itself active.
10. **Does inactive UFW prove there is no firewall?** No. Another firewall may be in use. The finding states that limitation.
11. **What is SSH?** Secure Shell is commonly used to connect to and manage another computer securely over a network.
12. **Why check SSH root login?** Root has full administrative power. Disabling direct root login can reduce exposure of that powerful account.
13. **What does the SSH authentication check examine?** The global on-disk values of PasswordAuthentication and KbdInteractiveAuthentication.
14. **Can a user immediately disable password authentication?** First set up and test another working login method, such as an SSH key. Otherwise remote access can be lost.
15. **Does the SSH result cover every user and connection?** No. Connection-specific Match rules and the running service's loaded settings can differ from the global on-disk result.
16. **What is a user account?** It is an identity used by a person or service on the computer.
17. **What is UID 0?** UID means user ID. UID 0 has root-level privileges on Linux.
18. **Why check for extra UID 0 accounts?** Extra accounts with root privileges deserve review because they have extensive control over the system.
19. **What is `/etc/passwd`?** It stores basic local account information, including usernames, user IDs, and login shells.
20. **What is `/etc/shadow`?** It stores protected password information and password aging details. Its access must be restricted.
21. **What are file permissions?** They control who can read, write or execute a file.
22. **What does 0640 mean?** The owner can read and write, the group can read, and other users have no permissions.
23. **Does this program read password hashes?** No. It uses account status information and file metadata.
24. **Does it detect a weak password such as a short password?** No. It identifies accounts reported as having no password set. Password strength is outside this version.
25. **What does a locked password mean?** Password authentication for that account is locked. Other login methods can still be relevant.
26. **What is a port?** A port is a numbered endpoint used by a network service.
27. **Is an open port always dangerous?** No. A service may need it. The port, listening address, firewall rules, and purpose all matter.
28. **What does the socket inventory show?** Local listening TCP and available UDP sockets. It does not prove the service is reachable from the internet.
29. **What is a service?** A program managed to provide a function, often running in the background.
30. **What is systemd?** It is a Linux system and service manager. The tool asks systemctl for running service units.
31. **How is the score calculated?** Add the weights of passed checks, divide by the weight of all verified checks, and multiply by 100. The result is rounded down.
32. **What is coverage?** The weight of verified checks divided by the weight of applicable checks, expressed as a percentage.
33. **Why can a check be Unknown?** A command might be unavailable, access might be denied, or the result might be unclear.
34. **What does N/A mean?** It means a rule does not apply. For example, an SSH check is N/A when the tool confirms the OpenSSH server package is absent.
35. **Why hide a score when coverage is low?** Too much information is missing to give a useful numeric result.
36. **Can a system with 100 points still have security problems?** Yes. The score covers only the checks in this project and reflects evidence available at the time.
37. **Why might sudo produce a more complete audit?** Some system information requires administrative access. Without it, affected checks become Unknown.
38. **Is the report sent to a server?** No. It is written locally as an HTML file.
39. **Can the report contain sensitive information?** It can contain local account names and system details. Review it before sharing.
40. **What is HTML?** HyperText Markup Language describes the structure of a web page. A browser displays the generated report.
41. **What is the difference between demo and live mode?** Live mode collects information from Ubuntu. Demo mode uses prepared sample values on Windows or Linux.
42. **How did you test the project?** Run the included unit tests for demo scores, coverage, risk overrides and HTML escaping. Also run the live audit on an Ubuntu test machine and check the findings against its settings.
43. **What is HTML escaping?** It converts special characters into safe text so collected values are displayed as information instead of browser markup.
44. **What are the limits?** The live baseline targets Ubuntu, checks UFW specifically, examines selected settings, and does not perform vulnerability scanning or automatic repair.
45. **What could be added later?** Support for more Linux distributions and firewall systems could be added after their checks are tested carefully.

## How to present the demo

Run `python3 auditor.py scan --open` on Ubuntu to show a real report. Some checks may be Unknown without administrative access. For a predictable classroom example, run `py auditor.py demo --open` on Windows or `python3 auditor.py demo --open` on Linux. Open both generated demo reports and show the SSH authentication finding. Explain that the two reports contain sample data and why their scores differ.
