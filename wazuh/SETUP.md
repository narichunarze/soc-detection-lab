# Running the lab live with Wazuh

Goal: a Windows VM with Sysmon sends its logs to a Wazuh manager running in Docker, the rules in
`local_rules.xml` raise alerts, and Atomic Red Team plays the attacker.

Minimum hardware: 16 GB of RAM (Wazuh single-node needs about 8 GB, the Windows VM 4 GB).

## 1. Wazuh manager (Docker, single node)

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.11
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Dashboard: `https://localhost` (the certificate is self-signed). Change the default passwords
following the "Change the password of Wazuh users" section of the wazuh-docker README before
doing anything else.

Load the lab rules:

```bash
docker cp ../../soc-detection-lab/wazuh/local_rules.xml \
  single-node-wazuh.manager-1:/var/ossec/etc/rules/local_rules.xml
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

(Container names can differ; check with `docker ps`.)

## 2. Windows VM

1. Create a Windows 10/11 VM (VirtualBox or Hyper-V) with a **host-only or NAT network**, no
   shared folders, and take a snapshot named `clean`.
2. Install Sysmon with a community configuration:
   ```powershell
   # https://learn.microsoft.com/sysinternals/downloads/sysmon
   # config: https://github.com/olafhartong/sysmon-modular (sysmonconfig.xml)
   .\Sysmon64.exe -accepteula -i sysmonconfig.xml
   ```
3. Turn on the Security auditing that the built-in rules need:
   ```powershell
   auditpol /set /subcategory:"Other Object Access Events" /success:enable   # 4698 scheduled tasks
   auditpol /set /subcategory:"User Account Management" /success:enable      # 4720 new accounts
   ```
4. Install the Wazuh agent (Dashboard > Agents > Deploy new agent gives the exact command, with
   your manager IP).
5. Tell the agent to read Sysmon. Add to `C:\Program Files (x86)\ossec-agent\ossec.conf`:
   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```
   Then `Restart-Service WazuhSvc`.

## 3. Check a rule without attacking

On the manager, `/var/ossec/bin/wazuh-logtest` accepts a raw event and shows which rule fires.
The quickest live check is the harmless discovery rule:

```powershell
net localgroup Administrators     # should raise rule 100113 (level 3)
```

## 4. Adversary emulation

On the VM, from an elevated PowerShell:

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
```

Windows Defender will block several tests (that is a detection too). For the exercise, add an
exclusion for `C:\AtomicRedTeam` **only on the lab VM**.

```powershell
cd <repo>\atomic
.\Run-Emulation.ps1
```

Copy `emulation_log.csv` and the manager's alerts back to the repo:

```bash
docker cp single-node-wazuh.manager-1:/var/ossec/logs/alerts/alerts.json .
python -m soclab emulation --log atomic/emulation_log.csv --alerts alerts.json
```

The result is `reports/purple_team_report.md`. Revert the VM to the `clean` snapshot afterwards:
the tests leave dumps, accounts and persistence behind if a cleanup fails.
