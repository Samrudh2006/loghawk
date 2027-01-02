"""Dataset download and provenance.

Nothing in this repository ships a generated event. Every log line the engine
is measured on comes from one of the public datasets below, downloaded by this
script and checked against the hash in ``datasets/manifest.json``.

    python datasets/fetch.py --data datasets --verify

Sources
-------
CSIC 2010 HTTP dataset
    Gimenez-Guzman et al., "HTTP dataset CSIC 2010" - 61,065 real HTTP requests
    captured against a web application, 25,065 of them attacks (SQL injection,
    XSS, path traversal, parameter tampering, ...). Mirror used here:
    github.com/march0/CSIC-2010-HTTP-dataset-classificatin-with-TFidf

LogHub / Loglizer HDFS
    Zhu et al., "Loghub: A Large Collection of System Log Datasets for AI-driven
    Log Analytics" (ISSRE 2023). The 100k-line structured sample and the block
    label file come from github.com/logpai/loglizer (data/HDFS).

LogHub OpenSSH
    The OpenSSH sample from github.com/logpai/loghub, captured on an SSH server
    over 28 days. Used as a parser smoke test; it carries no ground truth.

Splunk attack_data
    splunk/attack_data: Windows Security and Sysmon captures produced by running
    the technique in a lab, one directory per ATT&CK technique. The directory
    name is the label.

Linux attack captures
    splunk/attack_data, the same source the Windows captures come from: auditd
    recorded while a technique ran on a lab host. Four of them are the detection
    half of the Linux measurement - T1082 enumeration and lsmod, T1548.003 sudo
    and su, T1053.003 crontab edit.

visiutrgv/visi-detections (benign Linux activity)
    github.com/visiutrgv/visi-detections, Apache-2.0. Five auditd captures from a
    Debian 13 host, the benign run of each attack scenario the lab recorded. The
    lab's attack emulations use stand-ins (copies of /bin/true and /bin/sleep given
    miner-style names and arguments), so the benign capture contains the shapes a
    name-matching rule fires on without anything malicious happening. This is the
    corpus the Linux process-creation false-positive rate is measured on.

Nextron evtx-baseline (benign Windows activity)
    github.com/NextronSystems/evtx-baseline, Apache-2.0, release v0.8.5. Goodware
    evtx logs from trial Windows VMs doing software installation and ordinary
    user work, with Sysmon and the default audit policy on. This is the corpus
    the Windows false-positive rate is measured on. It is large (about 100 MB of
    archives), so it is only fetched when asked for:

        python datasets/fetch.py --only evtx-baseline
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))

CSIC_BASE = (
    "https://raw.githubusercontent.com/march0/CSIC-2010-HTTP-dataset-classificatin-with-TFidf"
    "/master/data/"
)
LOGLIZER_BASE = "https://raw.githubusercontent.com/logpai/loglizer/master/data/HDFS/"
LOGHUB_OPENSSH = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
LOGHUB_LINUX_SYSLOG = "https://raw.githubusercontent.com/logpai/loghub/master/Linux/Linux_2k.log"
# A real internet-facing SSH host's auth.log, published by Elastic as the data for
# their "suspicious login activity" recipe (Apache-2.0). It is the only capture in
# the set where the same address both fails and logs in successfully, which is what
# a false-positive count for the SSH rules needs.
FBSDD_AUTH_LOG = ("https://raw.githubusercontent.com/jtmoon79/super-speedy-syslog-searcher/"
                  "main/logs/FreeBSD13.1/auth.log")
ELASTIC_AUTH_LOG = ("https://raw.githubusercontent.com/elastic/examples/master/"
                    "Machine%20Learning/Security%20Analytics%20Recipes/"
                    "suspicious_login_activity/data/auth.log")
NASA_HTTP = "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz"
ATTACK_BASE = (
    "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
)
# Benign Linux activity, recorded with auditd on Debian 13. The lab recorded its
# attack emulations on the same host with stand-ins - copies of /bin/true and
# /bin/sleep given miner-style names and arguments - so the benign capture holds
# the shapes that make a name-matching rule fire on harmless activity, which is
# the case a false-positive count has to survive.
LINUX_BENIGN_BASE = "https://raw.githubusercontent.com/visiutrgv/visi-detections/main/datasets/"

# (name, url, destination relative to the data directory, format, label)
SOURCES = [
    ("csic-anomalous", CSIC_BASE + "anomalousTrafficTest.txt", "raw/csic/anomalousTrafficTest.txt", "httpraw", "attack"),
    ("csic-normal-test", CSIC_BASE + "normalTrafficTest.txt", "raw/csic/normalTrafficTest.txt", "httpraw", "normal"),
    ("csic-normal-training", CSIC_BASE + "normalTrafficTraining.txt", "raw/csic/normalTrafficTraining.txt", "httpraw", "normal"),
    ("hdfs-100k", LOGLIZER_BASE + "HDFS_100k.log_structured.csv", "raw/hdfs/HDFS_100k.log_structured.csv", "hdfs", ""),
    ("hdfs-labels", LOGLIZER_BASE + "anomaly_label.csv", "raw/hdfs/anomaly_label.csv", "hdfs", ""),
    ("openssh-sample", LOGHUB_OPENSSH, "raw/openssh/OpenSSH_2k.log", "sshd", ""),
    # The first syslog capture in the downloaded set. Syslog-source rules existed
    # with no real syslog to run over: LH-LNX-004 and LH-LNX-005 could not be
    # pinned or measured because every capture was auditd, sshd or Windows. This is
    # two thousand lines of production syslog from loghub's Linux sample, labelled
    # normal. It holds no cron and no account-creation line, so it is a false-positive
    # baseline for the syslog parser, not evidence about those two rules.
    ("loghub-linux-syslog", LOGHUB_LINUX_SYSLOG, "raw/syslog/Linux_2k.log", "syslog", "normal"),
    # Labelled "mixed" rather than normal: one real host, weeks of internet scanning
    # plus the accounts that actually work. A label of "normal" would be a claim about
    # the traffic that the capture does not support.
    ("elastic-auth-suspicious-login", ELASTIC_AUTH_LOG, "raw/elastic/auth.log", "syslog", "mixed"),
    # A real FreeBSD host's auth.log, kept in that repository as a search benchmark.
    # Eighty lines, one LAN client with a stale key that hits the server's attempt
    # limit - which is the only real line in reach of LH-AUTH-006.
    ("freebsd-auth-log", FBSDD_AUTH_LOG, "raw/freebsd/auth.log", "sshd", "normal"),
    # Unseen-data corpus: no rule in this repository was written against it.
    ("nasa-http-jul95", NASA_HTTP, "raw/nasa/NASA_access_log_Jul95.gz", "weblog", ""),
    # Labelled public captures of an authentication bypass, in the two formats
    # that were added to read them. They stay out of the ATT&CK suite because it
    # scores technique coverage per capture, and these two are one request each.
    ("nginx-kv-confluence-cve-2023-22515", ATTACK_BASE + "attack_techniques/T1190/confluence/nginx_plus_kv_confluence.log",
     "raw/external/nginx-kv-confluence.log", "nginxkv", "T1190"),
    ("suricata-teamcity-cve-2024-27198", ATTACK_BASE + "attack_techniques/T1190/jetbrains/teamcity_cve_2024_27198.log",
     "raw/external/suricata-teamcity.json", "suricata", "T1190"),
    # The benign half of visiutrgv/visi-detections (Apache-2.0): five auditd captures
    # from a Debian 13 host, one per attack scenario that lab recorded, each the
    # benign run of that session. This is the corpus scripts/score_linux.py measures
    # the converted linux/process_creation rules on.
    ("benign-auditd-competing-cryptominer-purge", LINUX_BENIGN_BASE + "linux_competing_cryptominer_purge/benign-auditd.log",
     "raw/linux-auditd-benign/linux_competing_cryptominer_purge.log", "auditd", "benign"),
    ("benign-auditd-python-hidden-extensionless-script", LINUX_BENIGN_BASE + "linux_python_hidden_extensionless_script/benign-auditd.log",
     "raw/linux-auditd-benign/linux_python_hidden_extensionless_script.log", "auditd", "benign"),
    ("benign-auditd-selinux-context-change-on-temp-path", LINUX_BENIGN_BASE + "linux_selinux_context_change_on_temp_path/benign-auditd.log",
     "raw/linux-auditd-benign/linux_selinux_context_change_on_temp_path.log", "auditd", "benign"),
    ("benign-auditd-shell-vmware-esxi-version-check", LINUX_BENIGN_BASE + "linux_shell_vmware_esxi_version_check/benign-auditd.log",
     "raw/linux-auditd-benign/linux_shell_vmware_esxi_version_check.log", "auditd", "benign"),
    ("benign-auditd-xmrig-style-miner-execution", LINUX_BENIGN_BASE + "linux_xmrig_style_miner_execution/benign-auditd.log",
     "raw/linux-auditd-benign/linux_xmrig_style_miner_execution.log", "auditd", "benign"),
    # The Linux attack half, from splunk/attack_data. These are the captures the
    # converted linux/process_creation rules are scored for detection on, and they
    # are in the ausearch wall-clock envelope rather than the epoch one, which is
    # how the reader came to learn that envelope. Two of them are a single event;
    # they are kept because leaving them out would make the recall look like it was
    # measured over more activity than it was.
    ("linux-attack-T1082-enumeration", ATTACK_BASE + "attack_techniques/T1082/linux_auditd_enumeration/linux_auditd_enumeration.log",
     "raw/linux-attack/T1082-enumeration.log", "auditd", "T1082"),
    ("linux-attack-T1548.003-sudo-su", ATTACK_BASE + "attack_techniques/T1548.003/linux_auditd_sudo_su/linux_auditd_sudo_su.log",
     "raw/linux-attack/T1548.003-sudo-su.log", "auditd", "T1548.003"),
    ("linux-attack-T1053.003-crontab-edit", ATTACK_BASE + "attack_techniques/T1053.003/linux_auditd_crontab_edit/linux_auditd_crontab_edit.log",
     "raw/linux-attack/T1053.003-crontab-edit.log", "auditd", "T1053.003"),
    ("linux-attack-T1082-lsmod", ATTACK_BASE + "attack_techniques/T1082/linux_auditd_lsmod/linux_auditd_lsmod.log",
     "raw/linux-attack/T1082-lsmod.log", "auditd", "T1082"),
]

ATTACK_SCENARIOS = [
    ("T1021.002", "atomic_red_team/windows-sysmon.log", "windows"),
    # A malicious service install: RemCom Service, %SystemRoot%\\system32\\RemComSvc.exe.
    # The only public 7045 attack capture found, and its image path is system32 - which
    # is why narrowing LH-WIN-007 to user-writable paths would have dropped a real one.
    ("T1543.003", "atomic_red_team/remcom_windows-system.log", "windows", "T1543.003-remcom"),
    # (technique, path under the technique directory, format, file stem).
    # The stem defaults to the technique id; T1003.001 is measured on the Sysmon
    # capture, which is saved with a "-sysmon" suffix so it is not confused with
    # the Security-channel capture for the same technique.
    ("T1003.001", "atomic_red_team/windows-sysmon.log", "windows", "T1003.001-sysmon"),
    ("T1070.001", "windows_event_log_cleared/windows-security.log", "windows"),
    ("T1136.001", "atomic_red_team/windows-security.log", "windows"),
    ("T1098", "dnsadmins_member_added/windows-security.log", "windows"),
    ("T1053.005", "tasksched/windows-security.log", "windows"),
    ("T1543.003", "lateral_movement/windows-security.log", "windows"),
    ("T1059.001", "encoded_powershell/windows-security.log", "windows"),
    ("T1218.005", "atomic_red_team/windows-security.log", "windows"),
    ("T1110.003", "purplesharp_remote_spray/windows-security.log", "windows"),
    ("T1078.002", "account_lockout/windows-security.log", "windows"),
    ("T1558.003", "rubeus/windows-security.log", "windows"),
    ("T1105", "atomic_red_team/windows-security.log", "windows"),
    ("T1003.008", "linux_auditd_access_credential/linux_auditd_access_credential.log", "auditd"),
    # Moved here on 24 Dec 2026: these three were held out until rules were
    # written for them (LH-WIN-032..034). They now belong to the tuned set, where
    # the matrix reports whether the rule fires on the capture it was written on.
    ("T1197", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1548.002", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1553.004", "atomic_red_team/windows-sysmon.log", "windows"),
    # Added 2 Jan 2027 with LH-WIN-037, the DNS rule. Exfiltration was the one
    # class in the matrix with no rule, because no capture in the corpus named
    # T1041, T1048 or T1567 at all. A DNS tunnel is the exfiltration shape a
    # Sysmon DNS log can actually show: 925 queries, one of them a 121-character
    # label. The second is the same technique's Atomic Red Team capture, whose
    # label is 48 characters - a tunnel that stays under the protocol limit, kept
    # because it is the shape a threshold set at 63 octets would miss.
    ("T1048.003", "long_dns_queries/windows-sysmon.log", "windows"),
    ("T1071.004", "long_dns_query/dns-sysmon.log", "windows"),
]


# Techniques reserved as a held-out benchmark. No rule in this repository may
# map to one of them: the point is a number measured on captures the rules were
# never written against, so adding a rule for one of these removes it from the
# benchmark instead of improving the score. tests/test_holdout.py enforces that.
PREVIOUSLY_HELDOUT = [
    # The first held-out set, measured 23 Dec 2026 at 0 of 15 and published with
    # that date. Rules were written for some of these afterwards, so it is no
    # longer a blind set; it is kept here so the old number stays reproducible.
    ("T1003.003", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1018", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1027", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1033", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1047", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1082", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1112", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1482", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1547.001", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1562.001", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1204.002", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1218.010", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1220", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1490", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1569.002", "atomic_red_team/windows-sysmon.log", "windows"),
]


# The second held-out set, frozen 23 Dec 2026. Twelve techniques that no rule in
# this repository targets and that were never used to write one, so the number
# measured here is blind. tests/test_holdout.py enforces the first half of that
# promise; the second half is a discipline, recorded here so it can be checked.
HELDOUT_SCENARIOS = [
    ("T1003.002", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1036.003", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1069.001", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1087.001", "AD_discovery/windows-sysmon.log", "windows"),
    ("T1222.001", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1485", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1546.003", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1550.002", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1562.004", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1218.001", "atomic_red_team/windows-sysmon.log", "windows"),
    ("T1218.007", "atomic_red_team/windows-sysmon.log", "windows"),
]


# Captures used to check a single rule against telemetry the internal suites do
# not carry. They are not part of the ATT&CK coverage suite and not held out;
# they exist so a rule fixture can point at a real event line.
EXTERNAL_SOURCES = [
    (
        "external-T1055",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1055/trickbot_inf/windows-sysmon.log",
        "external/T1055.log",
        "windows",
        "T1055",
    ),
    (
        "external-T1218.004",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1218.004/atomic_red_team/windows-sysmon.log",
        "external/T1218.004.log",
        "windows",
        "T1218.004",
    ),
    # Three captures that four rules were written against (LH-WIN-028..031). They
    # are not in the coverage suite, so they are fetched here and a rule fixture
    # points at a real line in them.
    (
        "external-T1218.010",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1218.010/atomic_red_team/windows-sysmon.log",
        "external/T1218.010.log",
        "windows",
        "T1218.010",
    ),
    (
        "external-T1490",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1490/atomic_red_team/windows-sysmon.log",
        "external/T1490.log",
        "windows",
        "T1490",
    ),
    (
        "external-T1547.001",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1547.001/atomic_red_team/windows-sysmon.log",
        "external/T1547.001.log",
        "windows",
        "T1547.001",
    ),
    # The Linux half of T1105: a download piped straight into an interpreter,
    # which is the shape LH-LNX-006 detects. Linux-Sysmon writes the same Sysmon
    # XML the windows parser reads, so the format is "windows" here.
    (
        "external-T1105-linux",
        "https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/"
        "attack_techniques/T1105/download_to_pipe_exec/download_to_pipe_exec_linux.log",
        "external/T1105-linux.log",
        "windows",
        "T1105",
    ),
    # Apache access logs from a vulnerability scanner against a lab server,
    # December 2016: the encoded path-traversal shapes LH-WEB-020 detects are in
    # here, captured rather than typed. CC BY 4.0, Bas Seyyar et al. 2018.
    (
        "external-acunetix-scans",
        "https://raw.githubusercontent.com/ocatak/apache-http-logs/master/acunetix.txt",
        "external/acunetix-scans.log",
        "weblog",
        "scanner",
    ),
]


def _url(technique: str, relative: str) -> str:
    return "%sattack_techniques/%s/%s" % (ATTACK_BASE, technique, relative)


EVTX_BASELINE_BASE = "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/"
# The version in the URL pins which release this is; the hash pins the bytes. The
# false-positive rate published in the README is measured on exactly these two
# archives, so a re-uploaded release asset - or a truncated download - would move
# a published number without anything noticing. Measured 2026-12-29 on the copies
# the numbers were produced from.
EVTX_BASELINE_ARCHIVES = [
    ("win2022-evtx.tgz", "raw/evtx-baseline/win2022-evtx.tgz",
     "29406757f9761b56372d40550c9bef4eb2bf82ec21ba15115910742b03c4aab2", 27433731),
    ("win10-client.tgz", "raw/evtx-baseline/win10-client.tgz",
     "d48f1b328d48db6c6dfaa9b6e232dbb454d93e833c6e1248efc0faf690b6808e", 70844052),
]


class ArchiveMismatch(Exception):
    """A downloaded corpus archive is not the bytes the numbers were measured on."""


def fetch_evtx_baseline(data_dir: str) -> int:
    """Download and unpack the benign Windows corpus the false-positive rate uses."""
    import tarfile

    root = os.path.join(data_dir, "raw", "evtx-baseline")
    os.makedirs(root, exist_ok=True)
    total = 0
    for name, rel, expected, expected_size in EVTX_BASELINE_ARCHIVES:
        dest = os.path.join(data_dir, rel)
        if not os.path.exists(dest) or os.path.getsize(dest) == 0:
            url = EVTX_BASELINE_BASE + name
            print("%-22s downloading %s" % (name, url))
            total += download(url, dest)
        else:
            print("%-22s present    %s (%d bytes)" % (name, rel, os.path.getsize(dest)))
        # The benign Windows corpus is where the published false-positive rate comes
        # from. A file that is not the pinned archive is deleted rather than unpacked:
        # a corpus that silently changed under a number is worse than a failed fetch.
        actual = sha256(dest)
        size = os.path.getsize(dest) if os.path.exists(dest) else 0
        if actual != expected or size != expected_size:
            if os.path.exists(dest):
                os.remove(dest)
            raise SystemExit(
                "fetch: %s is %d bytes, sha256 %s; the pinned archive is %d bytes, sha256 %s"
                % (name, size, actual, expected_size, expected))
        print("%-22s hash ok    %s" % (name, actual[:12]))
        unpacked = os.path.join(root, name[: -len(".tgz")])
        if not os.path.isdir(unpacked):
            with tarfile.open(dest) as archive:
                archive.extractall(root)
        files = sum(1 for _ in os.scandir(unpacked)) if os.path.isdir(unpacked) else 0
        print("%-22s unpacked   %s (%d files)" % (name, unpacked, files))
    return total


def verify_evtx_baseline(data_dir: str) -> list:
    """Check the two benign-Windows archives against their pinned hashes."""
    problems = []
    for name, rel, expected, expected_size in EVTX_BASELINE_ARCHIVES:
        path = os.path.join(data_dir, rel)
        if not os.path.exists(path):
            problems.append("%s is missing (%s)" % (name, rel))
            continue
        size = os.path.getsize(path)
        actual = sha256(path)
        if size != expected_size or actual != expected:
            problems.append("%s is %d bytes, sha256 %s; the pinned archive is %d bytes, sha256 %s"
                            % (name, size, actual, expected_size, expected))
    return problems


def all_sources():
    entries = list(SOURCES)
    entries.extend(EXTERNAL_SOURCES)
    for technique, relative, fmt in HELDOUT_SCENARIOS:
        entries.append(
            (
                "holdout-%s" % technique,
                _url(technique, relative),
                "holdout/%s.log" % technique,
                fmt,
                technique,
            )
        )
    for scenario in ATTACK_SCENARIOS:
        technique, relative, fmt = scenario[:3]
        stem = scenario[3] if len(scenario) > 3 else technique
        entries.append(
            (
                "attack-%s" % stem,
                _url(technique, relative),
                "attack/%s.log" % stem,
                fmt,
                technique,
            )
        )
    return entries


def sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# A dataset host having a bad minute is not a defect in this repository, and it
# should not paint main red: the run on 2026-12-26 22:51 failed with
# "OSError: [Errno 101] Network is unreachable" on the CSIC mirror five hours
# after the same commit passed. Retry the faults that are worth retrying, and
# fail on the first attempt for the ones that are not.
# A 503 from a raw file host is a blip, not a verdict: on 2026-12-27 GitHub served
# 503 for one CSIC file on three attempts eleven seconds apart and took main red.
# Five attempts over two minutes rides out that class of fault; a 404 still fails at
# once, so a wrong URL is reported as fast as before.
RETRY_ATTEMPTS = 5
RETRY_DELAYS = (5, 15, 30, 60)


def _worth_retrying(exc: BaseException) -> bool:
    """A transport fault is worth another attempt. A 404 is not: the URL is wrong,
    and retrying it only delays the report by ten seconds."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code >= 500 or exc.code == 429
    return isinstance(exc, (urllib.error.URLError, OSError, TimeoutError))


# On 2026-12-27 both the CSIC mirror and ita.ee.lbl.gov were unreachable from the
# runners and took main red with them. ita.ee.lbl.gov still resolves and accepts no
# connection on 80 or 443, so the pinned NASA capture now has an archived copy of the
# same file: 20,676,672 bytes, sha256 199109ed0f273e095da6ccd5fc9dc4cd8bb58daa06d62135e62090fea9d27488,
# identical to the hash in the manifest. Same bytes, so the measurement does not move.
# Every alternate is a copy of the same bytes, and every copy is checked against the manifest hash
# before it is kept: a mirror that serves something else is a failure, not a fallback. The list is
# ordered by how likely each is to answer, and a mirror that answers with the wrong bytes is skipped
# with the digest it served printed, so a reader can see it was tried rather than assume it was not.
MIRRORS = {
    "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz": [
        "https://web.archive.org/web/20230517152439id_/https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz",
        "https://web.archive.org/web/2id_/https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz",
        "http://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz",
    ],
}

# The last-good copy of each corpus, kept as a release asset on this repository. A nightly whose fetch
# fails used to be a nightly that measured nothing, so the numbers moved for reasons that had nothing to
# do with the tool. The fallback keeps the bytes and states their age: a run that used one says so, and
# the date it carries is the date the copy was taken, not today. GitHub is reachable from the runners
# that cannot reach ita.ee.lbl.gov, which is the whole point of storing it here.
LAST_GOOD = {
    "https://ita.ee.lbl.gov/traces/NASA_access_log_Jul95.gz": {
        "url": "https://github.com/Samrudh2006/loghawk/releases/download/dataset-cache-2027-01-02/NASA_access_log_Jul95.gz",
        "sha256": "199109ed0f273e095da6ccd5fc9dc4cd8bb58daa06d62135e62090fea9d27488",
        "fetched_at": "2027-01-02",
    },
}

# A dataset whose own host has stopped serving is a fact about the world, not a bug in this
# repository, and it must not hold a guard run red for weeks. `datasets/absences.json` records that
# fact by name: the dataset, the URL that failed, the date it was checked, why, and what is not being
# checked as a result. The fetch exits 3 - cannot decide - rather than 1, so a documented absence is
# visibly different from a broken download.
ABSENCES = os.path.join(os.path.dirname(HERE), "datasets", "absences.json")


def recorded_absence(name: str) -> dict | None:
    """The recorded absence for this dataset, if one exists."""
    try:
        with open(ABSENCES, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    for entry in data.get("absences") or []:
        if entry.get("dataset") == name:
            return entry
    return None


def download(url: str, dest: str, expected_sha: str | None = None) -> int:
    """Fetch a dataset, trying each mirror in turn and checking every copy against its digest.

    The last source tried is the stored last-good copy, which is on this repository rather than on a
    third party's host. A run that falls back to it still measures the same bytes; what changes is the
    age of the evidence, so the line it prints says which copy it used and when that copy was taken.
    """
    sources = [url] + list(MIRRORS.get(url) or [])
    last_good = LAST_GOOD.get(url)
    if last_good:
        sources.append(last_good["url"])
    failures = []
    for index, source in enumerate(sources):
        if index:
            sys.stderr.write(f"fetch: trying {source}\n")
        try:
            size = _download_with_retries(source, dest)
        except SystemExit as exc:
            failures.append(f"{source}: {exc}")
            continue
        if expected_sha:
            actual = sha256(dest)
            if actual != expected_sha:
                # A mirror that serves different bytes is worse than a mirror that is down: it
                # would put unverified events behind a measured number.
                failures.append(f"{source}: served sha256 {actual}, the manifest pins {expected_sha}")
                sys.stderr.write(f"fetch: {source} served the wrong bytes ({actual}); not keeping it\n")
                try:
                    os.remove(dest)
                except OSError:
                    pass
                continue
        if last_good and source == last_good["url"]:
            print("fetch: %s came from the stored last-good copy fetched %s (%d bytes), not from the "
                  "source; the bytes are the ones the manifest pins, the freshness is %s"
                  % (os.path.basename(dest), last_good["fetched_at"], size, last_good["fetched_at"]))
        elif index:
            sys.stderr.write(f"fetch: {url} came from {source} ({size} bytes), verified against the manifest hash\n")
        return size
    raise SystemExit("fetch: every source failed for %s:\n  %s" % (url, "\n  ".join(failures)))


def _download_with_retries(url: str, dest: str) -> int:
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "loghawk-dataset-fetch"})
    last: BaseException | None = None
    for attempt in range(1, RETRY_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=120) as response, open(dest, "wb") as handle:
                handle.write(response.read())
            if attempt > 1:
                sys.stderr.write(f"fetch: {url} succeeded on attempt {attempt}\n")
            return os.path.getsize(dest)
        except Exception as exc:  # noqa: BLE001 - classified below
            if not _worth_retrying(exc):
                raise
            last = exc
            if attempt < RETRY_ATTEMPTS:
                delay = RETRY_DELAYS[attempt - 1]
                sys.stderr.write(
                    f"fetch: attempt {attempt} of {RETRY_ATTEMPTS} failed for {url} ({exc}); retrying in {delay}s\n"
                )
                time.sleep(delay)
    raise SystemExit(f"fetch: {url} failed on {RETRY_ATTEMPTS} attempts; last error: {last}")


def load_manifest(data_dir: str) -> dict:
    path = os.path.join(data_dir, "manifest.json")
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_manifest(data_dir: str, entries) -> str:
    manifest = {
        "note": "Every file below is a public dataset. Hashes pin the exact bytes the results were measured on.",
        "files": [
            {
                "name": name,
                "url": url,
                "path": rel,
                "format": fmt,
                "label": label,
                "bytes": os.path.getsize(os.path.join(data_dir, rel)),
                "sha256": sha256(os.path.join(data_dir, rel)),
            }
            for name, url, rel, fmt, label in entries
            if os.path.exists(os.path.join(data_dir, rel))
        ],
    }
    path = os.path.join(data_dir, "manifest.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="download the public datasets LogHawk is measured on")
    parser.add_argument("--data", default=os.path.join(os.path.dirname(HERE), "datasets"))
    parser.add_argument("--verify", action="store_true", help="re-check hashes of files already present")
    parser.add_argument("--update-manifest", action="store_true", help="rewrite manifest.json from the files on disk")
    parser.add_argument("--only", default="", help="download only entries whose name contains this string")
    args = parser.parse_args(argv)

    if args.only and "evtx-baseline" in args.only:
        if args.verify:
            problems = verify_evtx_baseline(args.data)
            for problem in problems:
                print("fetch: %s" % problem, file=sys.stderr)
            if problems:
                return 2
            print("both archives match the pinned hashes")
            return 0
        total = fetch_evtx_baseline(args.data)
        print("done, %d bytes downloaded" % total)
        return 0

    entries = all_sources()
    manifest = load_manifest(args.data)
    known = {item["path"]: item["sha256"] for item in manifest.get("files", [])}

    total = 0
    absent = []
    for name, url, rel, fmt, label in entries:
        if args.only and args.only not in name:
            continue
        dest = os.path.join(args.data, rel)
        if os.path.exists(dest) and os.path.getsize(dest) > 0:
            if args.verify and rel in known:
                actual = sha256(dest)
                status = "ok" if actual == known[rel] else "HASH MISMATCH"
                print("%-22s %-10s %s" % (name, status, rel))
            else:
                print("%-22s present    %s (%d bytes)" % (name, rel, os.path.getsize(dest)))
            continue
        print("%-22s downloading %s" % (name, url))
        try:
            size = download(url, dest, expected_sha=known.get(rel))
        except SystemExit as exc:
            absence = recorded_absence(name)
            if not absence:
                raise
            absent.append(absence)
            print("%-22s ABSENT     %s" % (name, rel))
            print("  recorded absence: %s" % absence.get("reason", ""))
            print("  the source that failed: %s" % absence.get("url", url))
            print("  recorded on %s; not checked as a result: %s"
                  % (absence.get("date", "?"), absence.get("unchecked", "?")))
            continue
        total += size
        print("%-22s saved      %s (%d bytes)" % (name, rel, size))

    if args.update_manifest:
        path = write_manifest(args.data, entries)
        print("manifest written to %s" % path)
    print("done, %d bytes downloaded" % total)
    if absent:
        # 3 is "cannot decide": the run did what the data allows, and the absence is named above.
        print("fetch: %d dataset(s) absent by a recorded absence; see datasets/absences.json" % len(absent))
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
