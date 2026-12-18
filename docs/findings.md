# Findings and tuning backlog

Results of `python -m soclab run` on 24 public attack captures (about 260,000 Windows events).
The first hold-out run is frozen in `reports/holdout_baseline_v1.json` so later tuning can be
compared against it honestly.

## 1. Development set vs hold-out set

| Set | Captures detected | Techniques detected | Alerts outside the expected technique |
|---|---|---|---|
| Development (rules written against it) | 12/12 | 13/13 | 0 |
| Hold-out (never opened while writing) | 7/12 | 4/9 | 5 of 15 |

The development score says the rules do what they were written for. The hold-out score is the
real estimate: three of its techniques have no rule yet by design, and two are variants the rules
do not cover.

## 2. False positives found (review queue)

| Alert | Capture | Verdict | Action |
|---|---|---|---|
| Suspicious Process Access to LSASS, source `C:\WindowsAzure\GuestAgent_*\CollectGuestLogs.exe` (3 alerts) | WMI subscription capture | **False positive.** The Azure guest agent collects logs and opens LSASS. | Add a path-based filter for `C:\WindowsAzure\GuestAgent_*\CollectGuestLogs.exe`. Filter on the full path, not the file name, so a renamed tool cannot hide behind it. |
| Hidden PowerShell with an Encoded Command | WMI subscription capture | **True positive, wrong label.** This is the Empire payload launched by the WMI consumer. | Not a rule problem: the label lists only T1546.003. Add T1059.001 to the expected list. |
| SAM or SYSTEM Hive Export (`reg save HKLM\SYSTEM`) | NTDS from shadow copy | **True positive, related technique.** The attacker needs the SYSTEM hive to decrypt NTDS.dit. | Keep. Correlate with the shadow copy creation (see 3.2). |

## 3. Detection gaps (missed attacks)

### 3.1 Mimikatz `lsadump::sam` (T1003.002), no alert
Mimikatz reads the SAM from memory inside the Empire agent. No new process and no command line,
so every command-line rule is blind to it.
Ideas: Sysmon 10 on LSASS is not involved here; look at registry access to `HKLM\SAM` (Security
4656/4663 with SACL auditing on the SAM key) or EDR telemetry. Document as a known limitation of
command-line detection.

### 3.2 NTDS.dit from a volume shadow copy (T1003.003)
The capture shows `vssadmin create shadow /for=C:` and then a copy with the cmd built-in `copy`,
which creates no process event. Only the related `reg save HKLM\SYSTEM` fired.
Backlog: new rule for `vssadmin create shadow` (and `wmic shadowcopy call create`, `diskshadow`)
on a domain controller, medium severity, correlated with a SYSTEM hive export within minutes.

### 3.3 Techniques without a rule (expected misses)
| Technique | What the capture shows | Rule idea |
|---|---|---|
| T1546.003 WMI event subscription | Sysmon 19/20/21 events (WMI filter, consumer, binding) | Alert on Sysmon 20/21 where the consumer runs a command line |
| T1218.003 CMSTP | `cmstp.exe /s <file>.inf /au` from PowerShell | `cmstp.exe` with `/s` and an INF outside `C:\Windows`, or CMSTP spawning a shell |
| T1037.001 Logon script | `REG ADD HKCU\Environment /v UserInitMprLogonScript` (Sysmon 13) | Registry set on `\Environment\UserInitMprLogonScript` |

## 4. Detection engineering lessons

- **Path separators.** Windows accepts `/` in paths. The first version of the SAM rule only
  matched `\config\sam` and missed `esentutl /y /vss C:\windows/system32/config/SAM`. Fixed by
  matching both separators.
- **Layered rules pay off.** `mshta` running a local HTA file slipped past the inline-script rule,
  but the "mshta spawning a shell" rule caught it.
- **Process-access rules need an allow-list.** The LSASS access rule found Dumpert, Task Manager
  and Mimikatz in the hold-out set, and its only false positives came from one signed agent. That is
  the expected trade-off: broad coverage, small tuning cost.
- **ATT&CK v20 changed IDs.** T1562.004 is revoked; firewall modification is now T1686.003
  (Defense Impairment), and the old Defense Evasion tactic is split into Stealth and Defense
  Impairment. Tags here follow v20.1.
