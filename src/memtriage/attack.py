"""MITRE ATT&CK mapping for memtriage's evidence.

Each scoring rule (and, for rules that cover several behaviors, each capability, indicator
or command-line pattern) maps to the ATT&CK Enterprise techniques the evidence points to.
The mapping says what the evidence *suggests*, not that a technique was proven: an
injected PE is consistent with process injection, a Run key with persistence.

A rule's mapping can be replaced in scoring.yaml with ``attack: [T1234, ...]`` (an empty
list turns it off). The techniques observed in a case can be exported as an ATT&CK
Navigator layer (https://mitre-attack.github.io/attack-navigator/).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

ATTACK_VERSION = "17"
NAVIGATOR_VERSION = "5.1.0"
LAYER_VERSION = "4.5"

# id -> (name, tactics). Only the techniques memtriage maps to.
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1003": ("OS Credential Dumping", ("credential-access",)),
    "T1003.001": ("OS Credential Dumping: LSASS Memory", ("credential-access",)),
    "T1014": ("Rootkit", ("defense-evasion",)),
    "T1027.010": ("Obfuscated Files or Information: Command Obfuscation",
                  ("defense-evasion",)),
    "T1036": ("Masquerading", ("defense-evasion",)),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location",
                  ("defense-evasion",)),
    "T1036.007": ("Masquerading: Double File Extension", ("defense-evasion",)),
    "T1055": ("Process Injection", ("defense-evasion", "privilege-escalation")),
    "T1055.001": ("Process Injection: Dynamic-link Library Injection",
                  ("defense-evasion", "privilege-escalation")),
    "T1055.012": ("Process Injection: Process Hollowing",
                  ("defense-evasion", "privilege-escalation")),
    "T1056.001": ("Input Capture: Keylogging", ("collection", "credential-access")),
    "T1059": ("Command and Scripting Interpreter", ("execution",)),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", ("execution",)),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", ("execution",)),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task",
                  ("execution", "persistence", "privilege-escalation")),
    "T1047": ("Windows Management Instrumentation", ("execution",)),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", ("defense-evasion",)),
    "T1098": ("Account Manipulation", ("persistence", "privilege-escalation")),
    "T1136.001": ("Create Account: Local Account", ("persistence",)),
    "T1562.004": ("Impair Defenses: Disable or Modify System Firewall", ("defense-evasion",)),
    "T1569.002": ("System Services: Service Execution", ("execution",)),
    "T1071": ("Application Layer Protocol", ("command-and-control",)),
    "T1090.003": ("Proxy: Multi-hop Proxy", ("command-and-control",)),
    "T1105": ("Ingress Tool Transfer", ("command-and-control",)),
    "T1140": ("Deobfuscate/Decode Files or Information", ("defense-evasion",)),
    "T1204.002": ("User Execution: Malicious File", ("execution",)),
    "T1218.005": ("System Binary Proxy Execution: Mshta", ("defense-evasion",)),
    "T1218.010": ("System Binary Proxy Execution: Regsvr32", ("defense-evasion",)),
    "T1218.011": ("System Binary Proxy Execution: Rundll32", ("defense-evasion",)),
    "T1222.001": (("File and Directory Permissions Modification: Windows File and "
                  "Directory Permissions Modification"), ("defense-evasion",)),
    "T1486": ("Data Encrypted for Impact", ("impact",)),
    "T1490": ("Inhibit System Recovery", ("impact",)),
    "T1543.003": ("Create or Modify System Process: Windows Service",
                  ("persistence", "privilege-escalation")),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                  ("persistence", "privilege-escalation")),
    "T1564.003": ("Hide Artifacts: Hidden Window", ("defense-evasion",)),
    "T1566.001": ("Phishing: Spearphishing Attachment", ("initial-access",)),
    "T1571": ("Non-Standard Port", ("command-and-control",)),
    "T1620": ("Reflective Code Loading", ("defense-evasion",)),
}

TACTIC_ORDER = ("initial-access", "execution", "persistence", "privilege-escalation",
                "defense-evasion", "credential-access", "discovery", "lateral-movement",
                "collection", "command-and-control", "exfiltration", "impact")

# rule id -> techniques. Rules not listed (yara_match, reputation, known_mutex) name a
# malware family rather than a behavior.
RULES: dict[str, list[str]] = {
    "injected_pe": ["T1055", "T1620"],
    "injected_code": ["T1055"],
    "hollowed_process": ["T1055.012"],
    "peb_masquerade": ["T1036"],
    "process_ghosting": ["T1055"],
    "unlinked_module": ["T1055.001"],
    "hidden_process": ["T1014"],
    "wrong_parent": ["T1036.005"],
    "duplicate_singleton": ["T1036.005"],
    "wrong_path": ["T1036.005"],
    "name_lookalike": ["T1036.005"],
    "user_writable_path": ["T1204.002"],
    "double_extension": ["T1036.007"],
    "suspicious_cmdline": ["T1059"],
    "office_spawned_shell": ["T1566.001", "T1204.002"],
    "unexpected_network": ["T1071"],
    "suspicious_port": ["T1571"],
    "lsass_access": ["T1003.001"],
    "autostart_entry": ["T1547.001"],
    "suspicious_service": ["T1543.003"],
    # system findings
    "autostart_run_key": ["T1547.001"],
    "baseline_new_autostart": ["T1547.001"],
    "baseline_new_service": ["T1543.003"],
    "console_command": ["T1059.003"],
    "suspicious_task": ["T1053.005"],
    "baseline_new_task": ["T1053.005"],
}

# rule id -> {label: techniques}, for rules whose signals cover one of several behaviors.
# Keys are the labels in the bundled scoring.yaml; your own labels get the rule's mapping.
DETAIL: dict[str, dict[str, list[str]]] = {
    "file_capabilities": {
        "inject code into other processes": ["T1055"],
        "encrypt files (Windows crypto API)": ["T1486"],
        "steal credentials": ["T1003"],
        "log keystrokes": ["T1056.001"],
        "install a service": ["T1543.003"],
        "download files": ["T1105"],
    },
    "file_iocs": {
        "a Bitcoin address": ["T1486"],
        "a Tor .onion address": ["T1090.003"],
        "shadow copy / backup deletion": ["T1490"],
        "boot recovery disabled": ["T1490"],
        "ransom note text": ["T1486"],
        "permissions opened to Everyone": ["T1222.001"],
    },
    "suspicious_cmdline": {
        "encoded PowerShell": ["T1059.001", "T1027.010"],
        "hidden window": ["T1564.003"],
        "execution policy bypass": ["T1059.001"],
        "in-memory download": ["T1105", "T1059.001"],
        "Invoke-Expression": ["T1059.001"],
        "base64 decoding": ["T1140"],
        "certutil download": ["T1105", "T1140"],
        "shadow copy deletion": ["T1490"],
        "boot recovery disabled": ["T1490"],
        "everyone granted full access": ["T1222.001"],
        "regsvr32 remote scriptlet": ["T1218.010"],
        "mshta remote script": ["T1218.005"],
        "rundll32 script": ["T1218.011"],
    },
    "suspicious_port": {
        "tor": ["T1090.003"],
    },
    # typed commands: suspicious_cmdline's labels plus these
    "console_command": {
        "local account created": ["T1136.001"],
        "account added to administrators": ["T1098"],
        "event log cleared": ["T1070.001"],
        "firewall disabled": ["T1562.004"],
        "scheduled task created": ["T1053.005"],
        "service created": ["T1543.003"],
        "Run key added": ["T1547.001"],
        "remote execution tool": ["T1569.002", "T1047"],
        "credential dumping": ["T1003.001"],
    },
}


def techniques_for(rule_id: str, evidence: dict, cfg: dict | None = None) -> list[str]:
    """Techniques for one signal: the rule's ``attack`` override in scoring.yaml if set,
    else the behaviors named in its evidence, else the rule's default mapping."""
    if cfg and "attack" in cfg:
        return [str(t) for t in (cfg.get("attack") or [])]
    detail = DETAIL.get(rule_id, {})
    labels: list[str] = []
    if rule_id == "suspicious_cmdline":
        labels = list(evidence.get("matched") or [])
    elif rule_id == "console_command":
        # typing into cmd.exe is the shell technique, whatever the command does
        detail = {**DETAIL["suspicious_cmdline"], **detail}
        labels = list(evidence.get("matched") or [])
    elif rule_id == "file_capabilities":
        labels = [evidence.get("capability", "")]
    elif rule_id == "file_iocs":
        labels = [evidence.get("indicator", "")]
    elif rule_id == "suspicious_port":
        labels = ["tor" if "tor" in (c.get("label") or "").lower() else ""
                  for c in evidence.get("connections") or []]
    out: list[str] = []
    for label in labels:
        for t in detail.get(label, ()):
            if t not in out:
                out.append(t)
    if rule_id == "suspicious_port" and any(lab != "tor" for lab in labels):
        out += [t for t in RULES["suspicious_port"] if t not in out]
    if rule_id == "console_command":
        out = ["T1059.003", *[t for t in out if t != "T1059.003"]]
    return out or list(RULES.get(rule_id, []))


def name(technique: str) -> str:
    return TECHNIQUES.get(technique, (technique, ()))[0]


def tactics(technique: str) -> tuple[str, ...]:
    return TECHNIQUES.get(technique, ("", ()))[1]


def url(technique: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique.replace(".", "/") + "/"


@dataclass
class Observed:
    technique: str
    score: int = 0                   # highest score of a process it was seen in
    pids: list[int] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    @property
    def name(self) -> str:
        return name(self.technique)

    @property
    def tactics(self) -> tuple[str, ...]:
        return tactics(self.technique)


def observed(scores, min_score: int = 1) -> list[Observed]:
    """Techniques seen in a ScoreResult, from flagged processes (score >= ``min_score``)
    and system findings, ordered by tactic then technique."""
    seen: dict[str, Observed] = {}

    def add(t, score, pid, reason):
        o = seen.setdefault(t, Observed(t))
        o.score = max(o.score, score)
        if pid is not None and pid not in o.pids:
            o.pids.append(pid)
        if reason not in o.reasons:
            o.reasons.append(reason)

    for f in scores.findings:
        if f.score < min_score:
            continue
        for s in f.signals:
            for t in s.attack:
                add(t, f.score, f.process.pid, f"{f.process.name} ({f.process.pid}): "
                                               f"{s.reason}")
    for sf in scores.system:
        for t in sf.attack:
            add(t, sf.weight, None, sf.reason)
            for pid in sf.pids:
                if pid not in seen[t].pids:
                    seen[t].pids.append(pid)

    def order(o):
        tac = o.tactics[0] if o.tactics else ""
        return (TACTIC_ORDER.index(tac) if tac in TACTIC_ORDER else 99, o.technique)
    return sorted(seen.values(), key=order)


def navigator_layer(scores, title: str, description: str = "") -> dict:
    """An ATT&CK Navigator layer: one entry per observed technique, scored by the highest
    process score it was seen in, with the evidence as a comment."""
    techniques = []
    parents = set()
    for o in observed(scores):
        comment = "\n".join(o.reasons[:10])
        if len(o.reasons) > 10:
            comment += f"\n... and {len(o.reasons) - 10} more"
        techniques.append({"techniqueID": o.technique, "score": o.score,
                           "comment": comment[:4000], "enabled": True,
                           "showSubtechniques": False})
        if "." in o.technique:
            parents.add(o.technique.split(".")[0])
    for entry in techniques:  # expand parents so observed sub-techniques are visible
        if entry["techniqueID"] in parents:
            entry["showSubtechniques"] = True
    have = {e["techniqueID"] for e in techniques}
    techniques += [{"techniqueID": p, "showSubtechniques": True, "enabled": True}
                   for p in sorted(parents - have)]
    return {
        "name": title[:120],
        "versions": {"attack": ATTACK_VERSION, "navigator": NAVIGATOR_VERSION,
                     "layer": LAYER_VERSION},
        "domain": "enterprise-attack",
        "description": description or "Techniques suggested by memtriage's evidence.",
        "techniques": techniques,
        "gradient": {"colors": ["#fff3b0", "#f4a259", "#bc4b51"], "minValue": 0,
                     "maxValue": 100},
        "legendItems": [],
        "hideDisabled": False,
        "layout": {"layout": "side", "showName": True, "showID": True},
        "metadata": [{"name": "generator", "value": "memtriage"}],
    }


def write_layer(scores, out: Path, title: str, description: str = "") -> Path:
    out = Path(out)
    out.write_text(json.dumps(navigator_layer(scores, title, description), indent=2),
                   encoding="utf-8")
    return out
