# Where these captures come from

These six `.evtx.xml` files are Windows event-log captures converted to XML so
LogHawk's reader can parse them without a native EVTX dependency at read time.

- **Source:** [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
  commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` (master, 2023-01-24).
- **Licence:** GNU General Public License v3.0. The upstream repository carries
  it as `LICENSE.GPL`. The captures are redistributed here in converted form
  under that licence; nothing in this repository relicenses them.
- **Conversion:** each `.evtx` was read with `python-evtx` 0.7.4 and every record
  written out as its XML, one per line, with no field dropped. The script is in
  `docs/COMPARISON.md`.
- **The binaries are not committed.** Chainsaw reads `.evtx` and cannot read this
  XML, so the comparison needs the originals. `scripts/fetch_evtx_corpus.py`
  fetches them at the pinned commit above into a gitignored directory and checks
  all six against the MD5 and size they had at that commit, refusing a file that
  differs. That is how the comparison stays reproducible without this repository
  redistributing GPL-3.0 binaries.
- **Verified:** on 2026-12-29 all six binaries were parsed by LogHawk's own EVTX
  reader and gave the same alert counts as these XML files - 1, 1, 1, 1, 5, 1 -
  so the conversion and the binaries are the same captures, not only the same
  names.

Upstream files:

| Capture | Path in the upstream tree |
| --- | --- |
| `4794_DSRM_password_change_t1098.evtx` | `Credential Access/` |
| `CA_DCSync_4662.evtx` | `Credential Access/` |
| `CA_hashdump_4663_4656_lsass_access.evtx` | `Credential Access/` |
| `kerberos_pwd_spray_4771.evtx` | `Credential Access/` |
| `rundll32_cmd_schtask.evtx` | `AutomatedTestingTools/Malware/` |
| `sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx` | `Credential Access/` |
