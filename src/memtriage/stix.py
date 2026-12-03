"""Export a case's indicators as a STIX 2.1 bundle.

STIX is the standard JSON format threat-intelligence platforms (MISP, OpenCTI, Microsoft
Sentinel, many SIEMs and EDRs) import indicators from. The bundle holds:

- ``indicator`` objects with STIX patterns: SHA-256 of extracted programs, the file names
  of flagged programs, outside IP addresses they talked to, ``.onion`` domains found in
  their code, malware mutexes, and Run-key values that start programs;
- ``malware`` objects for families memtriage named (YARA rule families, known mutexes,
  MalwareBazaar signatures), linked to their indicators and ATT&CK techniques;
- ``attack-pattern`` objects for the MITRE ATT&CK techniques the evidence suggests;
- a ``report`` that ties it all together, an ``identity`` for memtriage, and a TLP marking.

Only processes at or above a score threshold (default 40, "high") are exported: indicators
get shared and blocked on, so they should be confident. IDs are derived from the content
(UUIDv5), so exporting the same evidence twice gives the same indicator IDs.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

from memtriage import __version__, attack

NAMESPACE = uuid.UUID("5f6b1c1e-3a7d-5e2b-9c4f-6d1e2f3a4b5c")  # memtriage's STIX namespace

# TLP 1.0 marking definitions, as published in the STIX 2.1 specification (section 7.2.1.4).
TLP = {
    "white": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
    "clear": ("marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9", "white"),
    "green": ("marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
    "amber": ("marking-definition--f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
    "red": ("marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
}
TLP_CREATED = "2017-01-20T00:00:00.000Z"

NAME_SIGNALS = {"user_writable_path", "double_extension", "name_lookalike"}
_HIVES = re.compile(r"^.*?\\(ntuser\.dat|usrclass\.dat|software|system|sam|security)"
                    r"(?:\\(.*))?$", re.IGNORECASE)
_ONION = re.compile(r"\b[a-z2-7]{16}(?:[a-z2-7]{40})?\.onion\b", re.IGNORECASE)


def sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, f'{kind}:{key}')}"


def ts(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + \
        f"{value.microsecond // 1000:03d}Z"


def quote(value: str) -> str:
    """A string literal for a STIX pattern."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


# Where Windows registers every scheduled task by name.
TASK_TREE = ("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule"
             "\\TaskCache\\Tree")


def registry_key(hive_path: str) -> str | None:
    """Volatility's hive-file path (``\\??\\C:\\Users\\x\\ntuser.dat\\Software\\...``) as
    the key name Windows tools use (``HKEY_CURRENT_USER\\Software\\...``)."""
    m = _HIVES.match(hive_path or "")
    if not m:
        return None
    hive, rest = m.group(1).lower(), m.group(2) or ""
    root = {"ntuser.dat": "HKEY_CURRENT_USER",
            "usrclass.dat": "HKEY_CURRENT_USER\\Software\\Classes",
            "software": "HKEY_LOCAL_MACHINE\\SOFTWARE",
            "system": "HKEY_LOCAL_MACHINE\\SYSTEM",
            "sam": "HKEY_LOCAL_MACHINE\\SAM",
            "security": "HKEY_LOCAL_MACHINE\\SECURITY"}[hive]
    return root + ("\\" + rest if rest else "")


def _strip_mutex(name: str) -> str:
    for prefix in ("\\BaseNamedObjects\\", "Global\\", "Local\\", "Session\\"):
        name = name.removeprefix(prefix)
    return re.sub(r"^\d+\\BaseNamedObjects\\", "", name)


def _image_time(case_root: Path) -> datetime | None:
    try:
        rows = json.loads((Path(case_root) / "raw" / "info.json").read_text(encoding="utf-8"))
        info = {r.get("Variable"): r.get("Value") for r in rows if isinstance(r, dict)}
        value = (info.get("SystemTime") or "").replace(" ", "T")
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except (OSError, ValueError, TypeError, AttributeError):
        return None


class _Builder:
    def __init__(self, created: str, identity: str, marking: str):
        self.created, self.identity, self.marking = created, identity, marking
        self.objects: dict[str, dict] = {}

    def common(self, kind: str, key: str) -> dict:
        return {"type": kind, "spec_version": "2.1", "id": sid(kind, key),
                "created": self.created, "modified": self.created,
                "created_by_ref": self.identity, "object_marking_refs": [self.marking]}

    def add(self, obj: dict) -> str:
        if obj["id"] in self.objects:  # same indicator from several processes: merge
            old = self.objects[obj["id"]]
            if obj.get("description") and obj["description"] not in old.get("description", ""):
                old["description"] = (old.get("description", "") + "\n" +
                                      obj["description"]).strip()[:4000]
            for phase in obj.get("kill_chain_phases", []):
                if phase not in old.setdefault("kill_chain_phases", []):
                    old["kill_chain_phases"].append(phase)
            return obj["id"]
        self.objects[obj["id"]] = obj
        return obj["id"]

    def relate(self, source: str, rel: str, target: str) -> None:
        r = self.common("relationship", f"{source}|{rel}|{target}")
        r.update(relationship_type=rel, source_ref=source, target_ref=target)
        self.add(r)


def _phases(techniques) -> list[dict]:
    out = []
    for t in techniques:
        for tac in attack.tactics(t):
            phase = {"kill_chain_name": "mitre-attack", "phase_name": tac}
            if phase not in out:
                out.append(phase)
    return out


def _families(finding) -> set[str]:
    fams = set()
    for s in finding.signals:
        ev = s.evidence
        if s.id == "yara_match" and (ev.get("meta") or {}).get("family"):
            fams.add(str(ev["meta"]["family"]))
        elif s.id == "known_mutex" and ev.get("family"):
            fams.add(str(ev["family"]))
        elif s.id == "reputation" and ev.get("provider") == "malwarebazaar":
            fam = ev.get("signature") or ev.get("family")
            if fam:
                fams.add(str(fam))
    return fams


def build_bundle(loaded, min_score: int = 40, tlp: str = "amber",
                 now: datetime | None = None) -> dict:
    """A STIX 2.1 bundle (as a dict) of the case's indicators."""
    if tlp.lower() not in TLP:
        raise ValueError(f"unknown TLP level {tlp!r}: use {', '.join(sorted(TLP))}")
    marking_id, tlp_name = TLP[tlp.lower()]
    created = ts(now or datetime.now(UTC))
    snap, scores = loaded.snapshot, loaded.scores
    image = PureWindowsPath(loaded.manifest.get("image", {}).get("path", "")).name or \
        Path(loaded.root).name
    valid_from = ts(_image_time(loaded.root) or datetime.now(UTC))

    identity_id = sid("identity", "memtriage")
    b = _Builder(created, identity_id, marking_id)
    b.objects[marking_id] = {"type": "marking-definition", "spec_version": "2.1",
                             "id": marking_id, "created": TLP_CREATED,
                             "definition_type": "tlp", "name": f"TLP:{tlp_name.upper()}",
                             "definition": {"tlp": tlp_name}}
    b.objects[identity_id] = {"type": "identity", "spec_version": "2.1", "id": identity_id,
                              "created": "2026-12-02T00:00:00.000Z",
                              "modified": "2026-12-02T00:00:00.000Z",
                              "name": "memtriage", "identity_class": "system",
                              "description": "memtriage Windows memory triage "
                                             f"(version {__version__})."}

    def indicator(key: str, name: str, pattern: str, description: str, kind: str,
                  techniques=()) -> str:
        obj = b.common("indicator", key)
        obj.update(name=name[:250], description=description[:4000],
                   indicator_types=[kind], pattern=pattern, pattern_type="stix",
                   valid_from=valid_from)
        phases = _phases(techniques)
        if phases:
            obj["kill_chain_phases"] = phases
        return b.add(obj)

    malware_ids: dict[str, str] = {}

    def malware(family: str) -> str:
        if family not in malware_ids:
            obj = b.common("malware", family.lower())
            obj.update(name=family, is_family=True)
            malware_ids[family] = b.add(obj)
        return malware_ids[family]

    pattern_ids: dict[str, str] = {}

    def attack_pattern(t: str) -> str:
        if t not in pattern_ids:
            obj = b.common("attack-pattern", t)
            obj.update(name=attack.name(t), external_references=[
                {"source_name": "mitre-attack", "external_id": t, "url": attack.url(t)}])
            phases = _phases([t])
            if phases:
                obj["kill_chain_phases"] = phases
            pattern_ids[t] = b.add(obj)
        return pattern_ids[t]

    rules = (loaded.config or {}).get("rules") or {}
    protected = {n.lower() for n in (rules.get("name_lookalike") or {}).get(
        "protected_names") or ()} | {n.lower() for n in (rules.get("wrong_path") or {}).get(
            "expected_dirs", {}) or ()} | {"system", "lsaiso.exe", "powershell.exe",
                                           "cmd.exe"}
    exported = [f for f in scores.findings if f.score >= min_score]
    for f in exported:
        p = f.process
        who = f"{p.name} (PID {p.pid}, memtriage score {f.score})"
        techniques = sorted({t for s in f.signals for t in s.attack})
        families = _families(f)
        made: list[str] = []

        # The kernel's path first: the PEB path can be spoofed (a fake scvhost.exe claims
        # to be C:\Windows\System32\svchost.exe).
        image_path = p.audit_path or p.path
        # A name only identifies malware when it isn't a real program's name: it ran from
        # a user-writable folder, hid behind a double extension or imitated a system name.
        # A hijacked svchost.exe must never become a "block svchost.exe" indicator.
        name_ok = bool({s.id for s in f.signals} & NAME_SIGNALS)
        fname = PureWindowsPath(image_path).name if image_path else ""
        if not fname and p.name and p.name.lower().endswith(".exe") and len(p.name) < 15:
            fname = p.name  # kernel name (cut at 14 characters, so only when complete)
        if fname.lower() in protected:
            name_ok = False
        if name_ok and fname:
            made.append(indicator(
                f"file-name:{fname.lower()}", f"Program name: {fname}",
                f"[file:name = {quote(fname)}]",
                f"File name of {who}" + (f", which ran from {image_path}." if image_path else "."),
                "malicious-activity", techniques))

        for fa in snap.files_for(p.pid):
            if fa.kind != "executable" and not fa.is_pe:
                continue
            what = "program" if fa.kind == "executable" else "injected PE"
            imp = f" Import hash (imphash): {fa.imphash}." if fa.imphash else ""
            made.append(indicator(
                f"sha256:{fa.sha256}", f"SHA-256 of {what} extracted from {p.name}",
                f"[file:hashes.'SHA-256' = {quote(fa.sha256)}]",
                f"SHA-256 of the {what} of {who}, extracted from memory. A program "
                f"dumped from memory usually hashes differently from its file on disk."
                f"{imp}", "malicious-activity", techniques))

        for c in snap.connections_for(p.pid):
            addr = (c.foreign_addr or "").strip("[]")
            if not c.is_external or not addr:
                continue
            kind = "ipv6-addr" if ":" in addr else "ipv4-addr"
            made.append(indicator(
                f"{kind}:{addr}", f"Address contacted by {p.name}: {addr}",
                f"[{kind}:value = {quote(addr)}]",
                f"{who} had a {c.proto} connection to {addr}:{c.foreign_port}"
                f" ({c.state or 'no state'}).", "malicious-activity",
                [t for t in techniques if attack.tactics(t) and
                 "command-and-control" in attack.tactics(t)] or ["T1071"]))

        for s in f.signals:
            ev = s.evidence
            if s.id == "known_mutex":
                for m in ev.get("mutexes") or []:
                    m = _strip_mutex(m)
                    made.append(indicator(
                        f"mutex:{m}", f"{ev.get('family', 'Malware')} mutex: {m}",
                        f"[mutex:name = {quote(m)}]",
                        f"{who} holds this mutex, known to be used by "
                        f"{ev.get('family', 'malware')}.", "malicious-activity"))
            elif s.id == "file_iocs" and "onion" in (ev.get("indicator") or ""):
                for text in ev.get("matches") or []:
                    for domain in _ONION.findall(text):
                        domain = domain.lower()
                        made.append(indicator(
                            f"domain:{domain}", f"Tor hidden service: {domain}",
                            f"[domain-name:value = {quote(domain)}]",
                            f"Found in the extracted code of {who}.", "malicious-activity",
                            ["T1090.003"]))

        for fam in families:
            mid = malware(fam)
            for ind in made:
                b.relate(ind, "indicates", mid)
            for t in techniques:
                b.relate(mid, "uses", attack_pattern(t))
        for t in techniques:
            attack_pattern(t)

    for sf in scores.system:
        ev = sf.evidence
        if sf.id == "autostart_run_key" and ev.get("name"):
            key = registry_key(ev.get("key", ""))
            if not key:
                continue
            program = (ev.get("data") or "").strip('"')
            ind = indicator(
                f"run:{key.lower()}|{ev['name'].lower()}",
                f"Run key value: {ev['name']}",
                f"[windows-registry-key:key = {quote(key)} AND "
                f"windows-registry-key:values[*].name = {quote(ev['name'])}]",
                f"{sf.reason}" + (f" Value data: {program}" if program else ""),
                "malicious-activity", sf.attack)
            for pid in sf.pids:
                proc_finding = next((f for f in exported if f.process.pid == pid), None)
                for fam in _families(proc_finding) if proc_finding else ():
                    b.relate(ind, "indicates", malware(fam))
            for t in sf.attack:
                attack_pattern(t)
        elif sf.id == "suspicious_task" and ev.get("task"):
            key = TASK_TREE + "\\" + ev["task"]
            nested = TASK_TREE + "\\%\\" + ev["task"]  # a task in a folder
            program = " ".join(x for x in (ev.get("action"), ev.get("arguments")) if x)
            indicator(f"task:{ev['task'].lower()}", f"Scheduled task: {ev['task']}",
                      f"[windows-registry-key:key = {quote(key)} OR "
                      f"windows-registry-key:key LIKE {quote(nested)}]",
                      sf.reason + (f" Runs: {program}" if program else ""),
                      "malicious-activity", sf.attack)
            for t in sf.attack:
                attack_pattern(t)
        elif sf.id == "console_command" and ev.get("command"):
            cmd = ev["command"].strip()
            indicator(f"typed:{cmd.lower()}", f"Typed command: {cmd[:80]}",
                      f"[process:command_line = {quote(cmd)}]",
                      f"{sf.reason}. Typed into a console on this machine; the same command "
                      "line in another process or machine's logs is worth a look.",
                      "malicious-activity", sf.attack)
            for t in sf.attack:
                attack_pattern(t)

    content = [o["id"] for o in b.objects.values()
               if o["type"] not in ("marking-definition", "identity")]
    if not content:
        content = [identity_id]  # a report must reference something
    report = b.common("report", f"{Path(loaded.root).resolve()}|{created}")
    report.update(name=f"memtriage: {image}", report_types=["threat-report"],
                  published=created, object_refs=content,
                  description=(f"Indicators memtriage found in the memory image {image}: "
                               f"{len(exported)} process(es) scoring {min_score} or more"
                               f"{' and system findings' if scores.system else ''}."))
    b.add(report)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
            "objects": list(b.objects.values())}


def write_bundle(loaded, out: Path, **kwargs) -> tuple[Path, dict]:
    bundle = build_bundle(loaded, **kwargs)
    out = Path(out)
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return out, bundle


def summary(bundle: dict) -> dict[str, int]:
    counts: dict[str, int] = {}
    for o in bundle["objects"]:
        counts[o["type"]] = counts.get(o["type"], 0) + 1
    return counts
