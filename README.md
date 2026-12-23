# detection-as-code

![detections](https://github.com/fariselkhatib/detection-as-code/actions/workflows/tests.yml/badge.svg)

Sigma rules with tests. Every rule has to fire on its attack samples, stay quiet on the benign ones, convert to Splunk and Microsoft KQL, and have proper metadata, or CI fails.

The rules cover what I keep seeing between initial access and ransomware going off: staging, exfil, credential dumping, killing backups, clearing logs.

| Rule | Level | ATT&CK |
|---|---|---|
| [rclone copy/sync to a remote](rules/windows/process_creation/proc_creation_win_rclone_cloud_exfil.yml) | high | T1567.002 |
| [password-protected 7z/rar archive](rules/windows/process_creation/proc_creation_win_7zip_password_archive.yml) | medium | T1560.001 |
| [shadow copy delete/resize](rules/windows/process_creation/proc_creation_win_shadow_copy_deletion.yml) | critical | T1490 |
| [LSASS dump via comsvcs](rules/windows/process_creation/proc_creation_win_lsass_dump_comsvcs.yml) | critical | T1003.001 |
| [Office spawning encoded PowerShell](rules/windows/process_creation/proc_creation_win_office_spawns_encoded_powershell.yml) | high | T1059.001, T1566.001 |
| [Domain Admins lookup with net](rules/windows/process_creation/proc_creation_win_domain_admin_group_enum.yml) | low | T1069.002 |
| [scheduled task running from AppData/Temp](rules/windows/process_creation/proc_creation_win_schtasks_user_writable_path.yml) | medium | T1053.005 |
| [Run key added with reg.exe](rules/windows/process_creation/proc_creation_win_reg_run_key_persistence.yml) | medium | T1547.001 |
| [silent AnyDesk / ScreenConnect install](rules/windows/process_creation/proc_creation_win_rmm_silent_install.yml) | high | T1219 |
| [ngrok / cloudflared tunnel started](rules/windows/process_creation/proc_creation_win_tunnel_ngrok_cloudflared.yml) | high | T1572 |
| [Security log cleared (1102)](rules/windows/builtin/win_security_audit_log_cleared.yml) | high | T1070.001 |
| [PsExec service install (7045)](rules/windows/builtin/win_system_psexec_service_install.yml) | medium | T1569.002 |
| [CloudTrail / GuardDuty disabled](rules/cloud/aws/aws_cloudtrail_logging_disabled.yml) | high | T1562.008 |
| [inbox rule to RSS / Conversation History](rules/cloud/m365/m365_exchange_hiding_inbox_rule.yml) | high | T1564.008 |

Converted queries are in [docs/queries.md](docs/queries.md), ATT&CK coverage in [docs/coverage.md](docs/coverage.md). Both are generated, and CI fails if they're out of date.

## How the tests work

Each rule has a fixture in `tests/fixtures/` with `tp` events (must match) and `fp` events (must not). The false positives are the ones that actually bite you: `vssadmin list shadows`, `7z x -p` (extracting, not creating), `rclone --dry-run`, a failed `StopLogging`, a newsletter inbox rule. The true positives include a couple of evasions, like a renamed rclone caught by `OriginalFileName` and rundll32 calling comsvcs by ordinal `#24`.

To check the tests actually catch things, I broke rules on purpose. Shrinking a match list fails the TP test, and removing a filter fails the FP test.

The matching is done by a small Sigma evaluator in `dac/engine.py`. It only supports what these rules use (`contains`, `startswith`, `endswith`, `re`, `all`, `exists`, and/or/not, `1 of`, `all of`) and errors out on anything else, so an unsupported modifier fails CI instead of quietly passing.

```bash
pip install -r requirements.txt
python -m pytest -v
```

Adding a rule: write the yml, add `tests/fixtures/<same name>.json` with at least one `tp` and one `fp`, run `python -m dac.convert && python -m dac.coverage`, then the tests.

## Notes

The fixtures are made up. They prove the logic, not that your field names match. Sysmon, MDE and other EDR exports all differ, so check before deploying.

AWS and M365 rules only convert to Splunk, since the KQL pipelines I'm using don't map those sources. Same for the 7045 rule and Sentinel.

pySigma is pinned on purpose. The backends break across minor versions, so upgrade on a branch and let CI tell you what changed.

FP notes are from experience, not measured alert volume. Run new rules as hunts before alerting on them.

MIT license.
