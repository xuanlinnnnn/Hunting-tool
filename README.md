# Hunting-tool

Detection companion to the [KillChainRail APT Simulation](https://xuanlinnnnn.github.io/KillChainRail_APT_Demo/).
Each detector here maps to one kill-chain stage and MITRE ATT&CK technique demonstrated in that project.

Pure Python standard library, no third-party dependencies.

## Detectors

| File | Technique | What it flags |
|---|---|---|
| `detectors/initial_access.py` | T1566.001 | An Office application (Word/Excel/PowerPoint/Outlook) spawning a shell or scripting host |
| `detectors/persistence.py`    | T1053.005 / T1546.003 | Scheduled tasks outside a known-good baseline or with encoded commands; any WMI event-subscription creation |
| `detectors/lotl.py`           | T1059.001 | PowerShell launched with stealth flags (hidden window, encoded, bypass) and/or an unexpected parent process |
| `detectors/lateral.py`        | T1021.002 | Share access + network logon + remote service creation on the same host/account within a 5-minute window (PsExec-style triplet) |
| `detectors/timestomp.py`      | T1070.006 | `$SI`/`$FN` timestamp divergence, or files sharing an improbable timestamp cluster across unrelated directories |

## Running a detector

Each module is runnable directly against its matching sample data:

```
python detectors/initial_access.py
python detectors/persistence.py
python detectors/lotl.py
python detectors/lateral.py
python detectors/timestomp.py
```

Sample output (`initial_access.py`):

```
Scanned 5 events, 2 alert(s):
  [HIGH] initial_access.office_spawns_shell: winword.exe spawned powershell.exe -- Office processes never legitimately spawn a shell.
  [HIGH] initial_access.office_spawns_shell: excel.exe spawned cmd.exe -- Office processes never legitimately spawn a shell.
```

## Sample data

`sample_data/` holds small, synthetic log sets for each detector — a mix of events
labelled `MALICIOUS` (should be flagged) and `BENIGN` (should not be). No real
telemetry, no real hostnames or accounts.

## Tests

26 unit tests cover both true-positive and true-negative cases per detector, plus
one test per detector that runs the full sample-data file and checks the alert
set matches exactly the events labelled `MALICIOUS`.

```
python -m unittest discover -s tests -t . -v
```

All 26 pass as of the current commit. `lateral.py`'s test suite also documents a
known limitation on purpose: a real PsExec-style triplet spread more than 5
minutes apart will **not** correlate — that's the detector's actual behavior,
not a hidden gap.

## What's intentionally not here

`EDR tamper-alerting & AMSI bypass research` (T1562 / T1027) has no detector in
this repo. Per the companion demo, that stage was scoped as design-and-detection-
readiness only — no working bypass was built to detect against, so building a
detector for it here would be testing against nothing. It stays an open backlog
item rather than a fabricated one.
