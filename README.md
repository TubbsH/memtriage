# memtriage

**Windows memory triage that explains itself.** memtriage runs a set of
[Volatility 3](https://github.com/volatilityfoundation/volatility3) plugins over a memory
image, optionally hands suspicious memory regions to
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) for automatic analysis, and ranks
every process by a suspicion score where each point comes with a plain-English reason.

> Status: **v0.6.0** ([download](https://github.com/TubbsH/memtriage/releases/latest)). Tested on two real images, see [Tested on real images](#tested-on-real-images). Includes persistence and credential-theft detections, [YARA scanning](#yara), the optional [Ghidra stage](#ghidra-stage-optional), case reports (HTML/PDF), [timeline export](#timeline-export-plaso--timesketch) for Plaso and Timesketch, and permanent delete.

![memtriage desktop app: ranked processes with the reasons and evidence for each score](docs/screenshot.png)

**New to memory forensics?** Start with the [walkthrough](#new-to-memory-forensics-start-here).

## New to memory forensics? Start here

### The basic idea

When a computer is running, everything it is doing lives in its memory (RAM): every open
program, what it was started with, what it is connected to on the internet, even malware
that never wrote itself to disk. You can save a copy of that memory to a file, called a
**memory image** (`.raw`, `.mem`, `.vmem`, `.dmp`, usually as big as the computer's RAM).

That image holds thousands of details. [Volatility](https://github.com/volatilityfoundation/volatility3)
can pull them out, but it gives you raw tables, and you have to know what "suspicious"
looks like. **memtriage does that part:** it runs Volatility, checks the results against
a list of warning signs, and ranks every running program from 0 to 100 with the reasons
in plain English.

### What it's for

- **"Is this computer infected?"** A machine acts strangely: capture its memory and see
  what stands out and where to look first.
- **Responding to an attack.** Find which programs are the malware, how they started (the
  parent chain), what they connected to and when, and keep copies of the malware for
  further analysis.
- **Handing off evidence.** The case report (PDF/HTML) and timeline give a manager,
  client or another analyst a clear record, including file fingerprints and a log of
  everything done with the evidence.
- **One full timeline.** Combine memtriage's memory timeline with a disk timeline from
  Plaso to see the whole incident in order.
- **Learning.** Run it on public practice images to see what real attacks look like in
  memory.

What it is **not**: it does not protect a live computer or remove malware from it. It
only reads a memory image and reports. Cleaning the actual machine is a separate job
(antivirus/EDR, reinstalling Windows, ...).

### 1. Install

Download `memtriage-<version>-windows-x64.zip` from
[Releases](https://github.com/TubbsH/memtriage/releases/latest), unzip it anywhere, and
run **`memtriage.exe`**. Nothing else to install. (For the optional Ghidra feature in
step 7 you also need [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12+ and a
Java 25+ JDK.)

### 2. Get a memory image

- **For practice**, two free public images work well:
  - [MemLabs Lab 1](https://github.com/teambi0s/MemLabs): a normal Windows 7 computer,
    good for seeing what "clean" looks like.
  - The WannaCry image from the [University of Zaragoza memory forensics
    course](https://webdiis.unizar.es/~ricardo/sbc-2022/malware-memory-forensics/): a
    Windows 7 computer infected with ransomware. It contains real malware: see
    [safety](#safety-habits) first.
- **On a real case**, capture the suspect computer's RAM with a free tool such as
  DumpIt, WinPmem or Magnet RAM Capture, or use a virtual machine's memory file
  (`.vmem`).

### 3. Analyze it

1. Click **Analyze a memory image…** (or drag the file onto the window).
2. Pick the image; memtriage suggests a folder to save results in (the *case folder*).
3. Leave the defaults (the **Ghidra** box is optional and slower) and click **Analyze**.
4. Watch each step tick off. The first time for each Windows version, Volatility
   downloads symbol files from Microsoft, so it needs internet once. A 1 GB image takes
   about a minute or two.

### 4. Read the results

- **The colored buttons** at the top (critical / high / medium / low) show counts;
  clicking one filters the list.
- **Each row** is a running program with its score, severity and top reason. Click it to
  see the details on the right:
  - **Why:** every reason it scored points, e.g. "Runs from a user-writable folder",
    "Extracted code contains a Bitcoin address", "YARA rule MT_WannaCry_Ransomware matched".
  - **Details:** what started it, its command line, where it ran from.
  - **Memory, Network, Hidden DLLs, Children:** the supporting evidence.
  - **Code:** what's inside the program file: imports, text strings, YARA matches and
    Ghidra's decompiled code.
- **A yellow bar** lists checks that couldn't run; a clean result for those means nothing.
- **The ATT&CK tab** groups the evidence by attacker goal (persistence, defense evasion,
  impact, ...) using MITRE ATT&CK, the standard catalog of attacker techniques. Each
  reason in the Why tab also shows its technique ID, e.g. `T1486` (Data Encrypted for
  Impact).

A high score means **"look here first"**, not "definitely malware". On MemLabs Lab 1 only
one program gets a LOW score; on the WannaCry image the ransomware programs score 100.

### 5. Deal with the extracted malware

memtriage saves copies of suspicious programs' code into the case folder as evidence.
Those copies are real malware, so it then asks whether to **quarantine** them:

- **Quarantine** scrambles them so they can't run and antivirus won't delete your
  evidence. You can still view them, and restore them.
- **Delete…** removes them for good when you're done, keeping their fingerprints
  (SHA-256) and analysis.

Both only touch files in your case folder, never the original computer.

### 6. Share what you found

- **File → Export report…** (`Ctrl+P`): a PDF or HTML report with a summary, ranked
  findings, details for each suspicious program, indicators to search for elsewhere and
  the evidence log.
- **File → Export timeline…** (`Ctrl+T`): every event in time order, for Timesketch or
  next to a Plaso disk timeline.
- **File → Export ATT&CK Navigator layer…**: a map of the techniques found, to open in
  MITRE's ATT&CK Navigator and share with other analysts.
- **File → Export STIX indicators…**: the fingerprints, names, addresses and registry
  values of the malware in the standard STIX format, so other security tools can search
  for them across a whole network.

### 7. Go deeper (optional)

- **Ghidra (reverse engineering):** in a program's **Code** tab, click **Analyze with
  Ghidra** to see which functions do dangerous things (install a service, delete files)
  and their decompiled code.
- **YARA (malware signatures):** memtriage ships a few rules. For broad coverage,
  download a community rule set such as [YARA Forge](https://yarahq.github.io/) and set
  it under **Tools → YARA rules folder…** to have known malware families named
  automatically.
- **Baseline (compare with a clean machine):** analyze a memory image of a machine you
  know is clean, then **Tools → Create baseline from this case…**. Open a suspect case
  and choose **Tools → Compare with baseline…**: the **Baseline** tab lists everything the
  suspect machine has that the clean one doesn't, and normal noise is scored down.
- **Typed commands and scheduled tasks:** the **Commands & tasks** tab lists the commands
  someone typed into command prompts (recovered from memory, even on Windows 7) and the
  machine's scheduled tasks. Suspicious ones are also system findings.
- **Known indicators:** **Tools → Check against indicator lists…** checks the case
  against a STIX file (for example another infected machine's export) or a plain text
  list of hashes, IP addresses, domains and file names. Anything that matches is flagged.
- **Compare two cases:** with a case open, **Tools → Compare with another case…** puts it
  next to a second case folder: two machines from one incident (what do they share?) or
  one machine before and after (what is new, what is gone?).
- **Fingerprint lookups (threat intelligence):** click **Look up fingerprints** in the
  Code tab to ask VirusTotal and MalwareBazaar whether they already know a file. Only its
  hashes are sent, never the file, and you need free API keys first (**Tools →
  Fingerprint lookup keys…**).

### Safety habits

- Images from real cases (and the WannaCry practice image) contain live malware. Work in
  a folder your antivirus skips, ideally inside a virtual machine.
- Quarantine what you keep; delete what you no longer need.
- Never run a file from a case folder.

Why a case folder full of malware doesn't infect the computer you analyze on, and where
the real risks are: [Is a case folder safe?](#is-a-case-folder-safe)

### A good first exercise

1. Analyze MemLabs Lab 1 and notice how quiet it is.
2. Analyze the WannaCry image. Click `@WanaDecryptor@` and read its **Why** tab.
3. Open the **Process tree** tab and follow `explorer.exe → ed01eb… → @WanaDecryptor@ →
   taskhsvc.exe`: that's how the infection unfolded.
4. Export a PDF report and a timeline and open both. The timeline replays the attack:
   the dropper starts at 19:21:30, launches the decryptor at 19:22:02, which starts the
   Tor client at 19:22:05; the memory was captured at 19:22:38.

## How it works

```
memory image
 └─► Volatility 3 plugins ──────────► processes, injected regions, DLLs, network ──┐
      └─► extract executables of critical/high processes                          │
           └─► imports + strings of every extracted file ────────────────────────┤
           └─► Ghidra (optional) ─► API callers, decompiled C (app: Code tab)     ▼
                                       scoring engine (scoring.yaml) ─► ranked findings
                                                                        ─► app / CLI
```

## Download (Windows)

Get `memtriage-<version>-windows-x64.zip` from
[Releases](https://github.com/TubbsH/memtriage/releases), unzip it anywhere, and run
`memtriage.exe`. Nothing else to install: Python, Qt and Volatility 3 are bundled.
`memtriage-cli.exe` in the same folder is the command line.

Two things to know:

- On the first analysis of each Windows version, Volatility downloads that version's
  symbol files from Microsoft's symbol server, so it needs internet access once.
- The images you analyze and the files memtriage extracts can contain live malware, and
  antivirus may delete them. Keep cases in a folder excluded from scanning (ideally in a
  VM), and use quarantine for what you keep.

## Desktop app

```
memtriage-gui                 # from source; or: memtriage gui [CASE_FOLDER]
```

- **Analyze a memory image**: pick the image and where to save the case, choose plugins,
  and watch each Volatility plugin run with a progress bar. Cancel stops the current
  plugin right away, and you can still open whatever finished.
- **Findings**: every process ranked by score. Click a severity to filter, search by name,
  PID or reason (`Ctrl+F`), and see which rules could not run because a plugin failed.
- **Process detail**: every signal with its weight (and the multiplier, for sensitive
  processes) and its evidence, the clickable parent chain, a hex view of each injected
  region, hidden DLLs, network connections and child processes.
- **Process tree**, **plugin status**, **re-score with your own `scoring.yaml`**, CSV export,
  recent cases, and drag-and-drop of an image or case folder onto the window.
- **Case report** (File → Export report…, `Ctrl+P`): one self-contained HTML or PDF file to
  hand over. It has a plain-language summary, the image and OS, plugin status and rules
  that couldn't run, ranked findings, and a page per flagged process: every reason,
  extracted files with SHA-256 and quarantine status, network, and Ghidra's API callers and
  decompiled code. It ends with the indicators (hashes, Bitcoin and `.onion` addresses,
  outside IPs, program paths) and the evidence-handling log. Text from the memory image is
  always escaped, and the HTML loads and runs nothing.

Text from the memory image is always shown as plain text: malware controls its own name
and command line, so nothing from the image is ever interpreted as markup.

## Is a case folder safe?

A file can only harm a computer when something **runs** it. Everything in a case folder
is stored bytes, and memtriage only ever reads them.

| In the case folder | What it is | Can it run? |
|---|---|---|
| `manifest.json`, `raw/*.json`, `snapshot.json`, `findings.json`, `analysis/*.json` | Text: Volatility's output, parsed results, scores, lookup results | No |
| `dumps/*.dmp` | Programs and injected code copied out of the memory image | Not by itself (see below) |
| `quarantine/*.mtq` | The same dumps, scrambled | No |
| The memory image | A snapshot of another computer's RAM | No, it's data |

**Why the dumps stay inert**

- **The `.dmp` extension.** Windows only runs files with program extensions such as
  `.exe`. Double-clicking a `.dmp` opens a viewer or asks which app to use; it never
  executes it.
- **memtriage never executes what it extracts.** Volatility parses the image as data.
  Imports, strings and YARA read the bytes like a document. Ghidra translates the machine
  code into readable C without running it (static analysis). Fingerprint lookups send only
  hashes.
- **Quarantine goes further.** It scrambles every byte with a random key, so the file is
  no longer a valid program at all, and antivirus can't recognize (and delete) your
  evidence.

**Where the real risks are**

1. **Renaming a dump to `.exe` and running it.** Some dumps are broken by the trip through
   memory, but many still work: the WannaCry dumps could really encrypt your files. This
   is the main danger, and why memtriage offers quarantine and delete.
2. **An antivirus exclusion.** If you exclude your case folders so antivirus doesn't
   delete the evidence, it also won't stop you if you run something from there.
3. **A file built to attack the analysis tools.** A malicious file could in theory exploit
   a bug in code that reads it (pefile, YARA, Ghidra, Volatility). This is rare, but it is
   why professionals analyze unknown malware inside a virtual machine.
4. **Text aimed at whatever displays it.** Malware controls its own name, command line and
   strings. memtriage defuses that: the app shows image text only as plain text, the HTML
   report escapes everything and blocks scripts (`Content-Security-Policy: default-src
   'none'`), and the CSV and timeline exports neutralize spreadsheet formulas.

memtriage also never touches the computer the image came from: it only works on the image
file and the case folder.

**Habits:** don't rename or run anything from `dumps/`; quarantine or delete dumps when
you're done; analyze unknown malware in a virtual machine.

## Quarantine: read, report, then you decide

memtriage never deletes, kills or quarantines anything on its own. It reads the image and
reports. It saves two kinds of evidence into `case/dumps/`:

- **Injected memory regions** (from malfind), and
- **the executables of critical and high processes**, extracted from the image after
  scoring, so the malware itself is kept even when it never injected anything (WannaCry
  doesn't). Any other process can be extracted on demand (**Extract executable** in the
  app, `memtriage extract` on the command line); `--extract none` turns it off.

These are raw bytes that may be working malware, so afterwards memtriage **offers** to
quarantine them, and the default is to keep them as they are.

Quarantining a file **defangs** it into `case/quarantine/*.mtq`: the bytes are XORed with
a random key stored in the file, so they can't be run by accident and antivirus can't
match (and delete) your evidence. It is not encryption, and it is fully reversible:

- The SHA-256 of the original is recorded, checked before the raw file is removed, and
  checked again on restore. A damaged file is never half-restored.
- The hex view keeps working: quarantined files are decoded in memory only.
- Every quarantine and restore is logged to `case/quarantine/log.jsonl` with the reason
  (the process's score and signals).
- It only acts on files in the case folder. It cannot touch the computer the memory
  image came from.

When you're done with a case, **Delete** removes extracted files for good, raw or
quarantined: they are overwritten and deleted (on SSDs that is no guarantee the old bytes
are unrecoverable). Their SHA-256 fingerprints, sizes and origins stay in the log and their
analysis stays in the case, so findings, scores and the Code tab still work; only the
malware bytes are gone. Deleted executables can be extracted again from the image.

In the app: **Extract executable**, **Quarantine extracted memory…**, **Restore…** and
**Delete…** on any process, the **Quarantine** menu (all critical and high, all flagged,
restore everything, delete all quarantined files, log), and the offer after each analysis.

## Command line

```
memtriage analyze image.raw -o case/      # run plugins, parse and score into a case folder
memtriage score case/ --config my.yaml    # re-score with your own weights (no Volatility run)
memtriage parse case/                     # re-parse saved plugin output
memtriage extract case/ --pid 4242       # extract more process executables from the image
memtriage files case/ --ghidra            # analyze extracted files; --ghidra adds Ghidra
memtriage files case/ --yara D:\rules      # re-scan with your own YARA rules too
memtriage lookup case/ --pid 4242         # hash lookups on VirusTotal / MalwareBazaar (opt-in)
memtriage attack case/ -o layer.json      # MITRE ATT&CK techniques + Navigator layer
memtriage stix case/ --tlp green          # STIX 2.1 indicator bundle (MISP, OpenCTI, SIEMs)
memtriage baseline create clean/ -o gold.json   # fingerprint of known-clean images
memtriage baseline set case/ gold.json    # compare with it and re-score (show / clear)
memtriage compare host1/ host2/ -o cmp.html   # two cases side by side (also .json)
memtriage commands case/                  # typed console commands and scheduled tasks
memtriage iocs add case/ feed.json bad.txt     # check against indicator lists (show / clear)
memtriage sweep host1.stix.json --cases cases/*   # which machines match? (read-only)
memtriage quarantine case/                # defang extracted files of high+ processes
memtriage quarantine case/ --pid 4242     #   ...or of chosen processes; --list to list
memtriage restore case/ --all             # turn quarantined files back into raw files
memtriage delete case/ --quarantined      # permanently delete (asks; --yes to skip)
memtriage report case/ -o report.pdf      # case report, .html or .pdf (--all, --analyst)
memtriage timeline case/ --merge disk.jsonl   # Timesketch JSONL (or .csv: Plaso l2tcsv)
memtriage default-config > my.yaml        # start a custom scoring config
memtriage plugins                         # list the Volatility plugins it runs
```

Example output:

```
  100  CRITICAL scvhost.exe (PID 5555)
        +35  The ImageBaseAddress reported from the PEB (0x400000) does not match the process SectionBaseAddress (0x7ff6a0000000)
        +30  PEB image path spoofed: kernel says 'scvhost.exe', PEB claims 'C:\Windows\System32\svchost.exe'
        +25  Found by memory scan (psscan) but missing from the active process list, and it has not exited
        +25  Name 'scvhost.exe' is 1 edit away from the Windows process 'svchost.exe'

   90  CRITICAL powershell.exe (PID 4242)
        +35  PE (MZ) header in private executable memory at 0x1f0000 (1 region, not backed by a file)
        +20  1 module hidden from the loader lists: evil.dll
        +20  Command line shows encoded PowerShell, hidden window: powershell.exe -nop -w hidden -enc SQBFAFgA
        +15  Connection to outside address 185.220.101.4:443
```

## Scoring rules

Every rule and weight lives in [`scoring.yaml`](src/memtriage/data/scoring.yaml). A process's
score is the sum of the rules that fire, capped at 100: 70+ critical, 40+ high, 20+ medium.
Every signal is also tagged with the MITRE ATT&CK techniques it suggests (see
[MITRE ATT&CK mapping](#mitre-attck-mapping)).
If a plugin a rule depends on fails, the rule is reported as *not checked* rather than
silently treated as clean.

| Rule | Weight | Fires when |
|---|---|---|
| `injected_pe` | 35 | Private executable memory starts with a PE (MZ) header |
| `hollowed_process` | 35 | The in-memory image doesn't match the file it started from |
| `peb_masquerade` | 30 | The PEB's path or command line disagrees with the kernel's record |
| `process_ghosting` | 30 | The process's file was deleted or is pending deletion |
| `hidden_process` | 25 | Found by psscan, missing from the active list, still running |
| `wrong_parent` | 25 | A system process has the wrong parent (PID reuse is accounted for) |
| `duplicate_singleton` | 25 | Two live copies of lsass, services, wininit or lsaiso |
| `wrong_path` | 25 | A system process runs outside its normal folder (kernel path preferred over PEB) |
| `name_lookalike` | 25 | Name is 1-2 letters from a system process (`scvhost.exe`) |
| `office_spawned_shell` | 25 | Office, a PDF reader or a browser started a shell or script host |
| `unlinked_module` | 20 | A DLL is hidden from the loader lists (.NET assemblies excepted) |
| `suspicious_cmdline` | 20 | Encoded PowerShell, download cradles, LOLBin abuse, ... |
| `injected_code` | 15 | Private RWX memory without a PE header (JIT processes and .NET programs excluded) |
| `unexpected_network` | 15 | Outside connection from a process that doesn't normally have one |
| `user_writable_path` | 20 | Runs from Desktop, Downloads, AppData, Temp, Public or ProgramData |
| `double_extension` | 20 | File name like `invoice.pdf.exe` or `x.bin (1).exe` |
| `suspicious_port` | 25 | Listens on or connects to Tor or Metasploit default ports |
| `file_capabilities` | 10-25 each | Extracted code imports (or names, for run-time loading) APIs that inject code, encrypt files, steal credentials, log keys, install services or download files |
| `file_iocs` | 10-20 each | Extracted code contains a Bitcoin address (checksum-verified), a `.onion` address, shadow-copy deletion, ransom-note text, ... |
| `yara_match` | 10-40 each | A YARA rule matched an extracted file (weight from the rule's `score`) |
| `known_mutex` | 35 | Holds a mutex a malware family uses (WannaCry's `MsWinZonesCacheCounterMutexA`, ...) |
| `lsass_access` | 35 | Holds a handle to lsass.exe that can read its memory (credential theft), unless it's a Windows component that legitimately does |
| `autostart_entry` | 20-25 | Its program, or its user-writable folder, is in a Run/RunOnce key |
| `suspicious_service` | 30 | Runs as a service from a user-writable folder, or the service launches a shell |
| `new_program` | 10 | Baseline only: a program the clean machines never ran, or ran from another folder |
| `new_parent` | 10 | Baseline only: a familiar program started by a parent it never had there |
| `new_module` | 10 | Baseline only: a familiar program loaded DLLs from outside the Windows folder it never loaded there |
| `new_listener` | 10 | Baseline only: listens on a port it never listened on there |
| `ioc_match` | 40 each | Opt-in: matches an indicator from a list the case is checked against (STIX bundle or text list) |
| `reputation` | 15-40 each | Opt-in lookups: VirusTotal engines flag an extracted file (40 at 5+ engines), MalwareBazaar knows its SHA-256 (40), or its import hash matches known samples of one family (25) |

**System findings.** Some evidence doesn't belong to one running process: a Run/RunOnce
value, a service or a scheduled task that starts a program from a user-writable folder or
launches a shell, often for a program that isn't even running at capture time, and a
suspicious command typed into a console window. Those are listed separately (the app's
**System** tab, the report, the CLI output, and the timeline), weighted 30 for autostart
entries, 35 for services and scheduled tasks, and 25 for typed commands.

**Sensitive processes.** Injection, hollowing, hidden DLLs, masquerading or an outside
connection in `lsass`, `lsaiso`, `csrss`, `winlogon`, `wininit`, `services` or `smss` counts
**3x**: shellcode in an ordinary process scores 15, the same in lsass (which holds
credentials) scores 45. The list, the rules and the multiplier are all in `scoring.yaml`.

## Ghidra stage (optional)

Every extracted file (process executables and injected regions) gets a quick static
pass without Ghidra: its imports and strings, which feed `file_capabilities` and
`file_iocs`. With [Ghidra](https://github.com/NationalSecurityAgency/ghidra) 12+
installed, memtriage also runs it headless (through PyGhidra) on those files and shows,
in the app's **Code** tab:

- which functions call each notable API (`CreateServiceA ← FUN_00401ce8`), and
- the **decompiled C** of those functions, plus the file's imports and filterable strings.

```
memtriage analyze image.raw -o case/ --ghidra      # or in the app: the Analyze dialog option
memtriage files case/ --ghidra --pid 3812           # or: Code tab → Analyze with Ghidra
```

Ghidra is found from `--ghidra-dir`, `GHIDRA_INSTALL_DIR`, the app's Tools → Ghidra folder,
or a `ghidra_*` folder in the usual places. It runs in its own process (its JVM starts
once per process and can crash on malformed input), loads each file straight from bytes
(quarantined files are decoded in memory only), and deletes its temporary project
afterwards, so no raw copy of the malware is left behind. Executables use Ghidra's PE
loader; injected regions are loaded as raw x86/x64 code at their real address. Without
Ghidra, everything else still works and the Code tab shows imports and strings.

On the WannaCry image, the stage analyzes all 10 extracted files in under two minutes. In
the dropper it maps `CreateServiceA` to `FUN_00401ce8`, which decompiles to WannaCry's
persistence: open the Service Control Manager, create a service named
`tkwnjpfsktmsg478` that runs `cmd.exe /c ...`, and start it. Its strings carry the three
Bitcoin addresses (checksum-verified) and the shadow-copy deletion command, which take
both `@WanaDecryptor@` processes to 100 and the dropper to 95.

![The Code tab: WannaCry's service-installation function, found through its CreateServiceA call and decompiled by Ghidra](docs/ghidra.png)

## MITRE ATT&CK mapping

[MITRE ATT&CK](https://attack.mitre.org/) is the shared catalog of attacker techniques
that detection tools, threat reports and incident responders use. memtriage tags every
signal with the techniques its evidence points to, so findings read the way a security
team expects:

| Evidence | Technique |
|---|---|
| Injected PE / RWX code, hidden DLLs | T1055 Process Injection (.001 DLL injection, .012 hollowing), T1620 Reflective Code Loading |
| Hidden process (unlinked from the active list) | T1014 Rootkit |
| Lookalike names, system processes in the wrong place or with the wrong parent | T1036.005 Match Legitimate Resource Name or Location; PEB spoofing T1036 |
| `invoice.pdf.exe` | T1036.007 Double File Extension |
| Encoded / hidden-window / download PowerShell | T1059.001, T1027.010, T1564.003, T1105 |
| regsvr32 / mshta / rundll32 script tricks | T1218.010 / .005 / .011 |
| lsass memory handle | T1003.001 LSASS Memory |
| Run keys, services | T1547.001, T1543.003 |
| Shadow-copy deletion, ransom notes, Bitcoin addresses, file-encryption APIs | T1490 Inhibit System Recovery, T1486 Data Encrypted for Impact |
| Tor ports and `.onion` addresses, Metasploit ports | T1090.003 Multi-hop Proxy, T1571 Non-Standard Port |
| Office app starting a shell | T1566.001 Spearphishing Attachment, T1204.002 Malicious File |

YARA, reputation and known-mutex signals name a malware family rather than a behavior, so
they carry no technique. A mapping says what the evidence is *consistent with*, not that a
technique was proven. The full mapping is in [`attack.py`](src/memtriage/attack.py); to
change a rule's techniques, set `attack: [T1234, ...]` under that rule in your scoring
config (an empty list turns it off).

Where it shows up: the **ATT&CK** tab in the app (tactic → technique → evidence;
double-click to jump to the process), a technique column in the Why tab and the CSV
export, an ATT&CK section in the case report, and `findings.json`.

```
memtriage attack case/                    # list techniques by tactic
memtriage attack case/ -o layer.json      # also write an ATT&CK Navigator layer
```

The layer opens in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
(Open Existing Layer → Upload from local): observed techniques are colored by the highest
process score they were seen in, with the evidence as each technique's comment. On the
WannaCry image the map covers execution (T1204.002), persistence (T1547.001 Run key,
T1543.003), defense evasion (T1036.007, T1222.001 `icacls /grant Everyone:F`),
command and control (T1090.003 Tor, T1105) and impact (T1486, T1490).

## Baseline diff

Memory analysis is easiest when you know what *normal* looks like. A **baseline** is a
small fingerprint (JSON, about 80 KB) of one or more known-clean memory images of the same
kind of machine, such as an organization's standard build: which programs run and from
where, who starts them, which DLLs each loads, services, autostart entries, listening
ports, and the signals memtriage raises on those clean machines anyway.

```
memtriage baseline create clean1/ clean2/ -o gold.baseline.json
memtriage baseline set case/ gold.baseline.json    # compare and re-score
memtriage baseline show case/                      # everything new, by category
memtriage baseline clear case/                     # stop comparing
memtriage analyze image.raw -o case/ --baseline gold.baseline.json
```

In the app: **Tools → Create baseline from this case…** (it warns if the case has high or
critical findings, since a baseline's malware would become "normal"), **Tools → Compare
with baseline…** and **Tools → Stop comparing with baseline**. A case folder can be used
as a baseline directly too.

Compared with a baseline:

- **Known noise is discounted, not hidden.** A signal the clean machines raise too (same
  rule, same program, same detail) keeps its reason but is weighted ×0.25
  (`baseline.known_signal_discount`), marked *also on the baseline machines*.
- **New things become low-weight signals** (10 each): a program the clean machines never
  ran or ran from another folder, a familiar program with a new parent (unless the
  parent's ID was reused by a newer process) or with new DLLs from outside the Windows
  folder, and a new listening port. New Windows DLLs and ports Windows hands out at random
  (49152 and up) are only listed, not scored.
- **New services and autostart entries become system findings** (20 each). Ones already
  flagged as persistence are marked *not in the baseline* instead of listed twice.
- The **Baseline** tab, `baseline show` and the report list everything new; double-click
  an item to open its process.

Paths are compared without drive letters, with environment variables expanded and user
names generalized (`\users\*\`), so the same software matches across machines and
accounts. A baseline from a different Windows version or architecture produces a clear
warning, because almost everything differs and the differences mean nothing.

**Tested:** a baseline built from MemLabs Lab 1 and compared with Lab 1 itself reports 0
new items, and the image's one LOW signal (svchost JIT memory) drops from 15 to 4. Compared
with the WannaCry image (32-bit, while Lab 1 is 64-bit) it warns about the mismatch;
WannaCry's four processes still rank first and its programs, Tor listening port 9050 and
`tkwnjpfsktmsg478` Run value all show up as new.

**Same build: MemLabs Lab 2 against a Lab 1 baseline** (both Windows 7 SP1 x64). Lab 2 is
a machine with a password manager and a browser in use. Compared with Lab 1, exactly that
stands out, all at LOW: KeePass, Chrome (7 processes) and Notepad as new programs, DLLs
from outside the Windows folder (Defender's engine, Photo Viewer, WinRAR's shell
extension), plus system findings for the new `KeePass 2 PreLoad` autostart entry and
Google's three update services. The first run also surfaced four false alarms, each fixed
and covered by tests:

| False alarm | Cause | Fix |
|---|---|---|
| KeePass 45 (HIGH): "hidden DLL" and "shellcode" | .NET maps its own assemblies (`KeePass.XmlSerializers.dll`) outside Windows' loader lists and compiles code at run time into RWX memory | In processes running .NET (`clr.dll` / `coreclr.dll` loaded), skip JIT memory and list-less assemblies; partial unlinking still counts |
| A hidden process named `ycy?y?y` (35) | The memory scan carved a damaged leftover structure | Names that aren't readable text are not hidden processes |
| "explorer.exe started by WmiApSrv.exe" | explorer's real parent exited and its ID was reused | `new_parent` checks start times, like `wrong_parent` |
| "wmpnetwk.exe loaded 108 new DLLs" (advapi32, ...) | A familiar program using more of Windows' own DLLs | Only DLLs from outside the Windows folder score |

Without a baseline, Lab 2 now flags **1 of 55** processes (svchost's JIT memory, LOW, as on
Lab 1); WannaCry and Lab 1 results are unchanged. The command line also stopped crashing
on that damaged name: text the Windows console can't show is now printed escaped.

## Typed commands and scheduled tasks

**Typed commands.** When someone types into a command prompt, Windows keeps the last 50
commands of each console window in memory (in the console host, `conhost.exe`). Attackers
working by hand leave their commands there: accounts they created, logs they cleared,
tools they ran. memtriage recovers them:

- **Windows 10 and 11:** through Volatility 3's own `windows.cmdscan`.
- **Windows 7:** Volatility 3's plugin doesn't support it, so memtriage ships its own small
  Volatility plugin (`memtriage/volplugins/memtriage_cmdhistory.py`, run with `vol -p`).
  It finds each console's history the way Volatility 2 did: it searches the console
  host's memory for the history size (50) at the right place in the structure, keeps only
  candidates whose fields agree and whose list pointers point back at themselves, then
  reads the commands. Both 32-bit and 64-bit Windows 7 are handled.

Every recovered command is listed (**Commands & tasks** tab, `memtriage commands case/`,
the report). A command that matches an attacker pattern becomes a system finding (25):
the `suspicious_cmdline` patterns (shadow-copy deletion, encoded PowerShell, ...) plus
hands-on-keyboard actions in `console_history`: creating a local account or adding one
to Administrators, clearing event logs, turning off the firewall, creating a scheduled
task or service, adding a Run key, PsExec / `wmic /node:`, and credential dumping
(mimikatz, `procdump` of lsass). Each maps to ATT&CK (T1059.003 plus, for example,
T1136.001 for a new account) and becomes a STIX `process:command_line` indicator. Plain
discovery commands (`whoami`, `ipconfig`) are listed but not scored: administrators type
them every day.

**Scheduled tasks.** Read from the registry's task cache
(Volatility's `windows.registry.scheduled_tasks`, through a small wrapper plugin that also accepts 32-bit images, which the original refuses because of a typo): name, trigger, enabled, created and last-run times.
On Windows 8 and later the registry also records the program a task runs, and a task
that starts a program from a user-writable folder or launches a shell is a system finding
(35, ATT&CK T1053.005, STIX indicator for its registry key). **Windows 7 keeps a task's
program in a file** under `System32\Tasks`, not the registry, and those files are rarely
cached in memory, so on Windows 7 the program is unknown. There, tasks still count for a
**baseline** (a task the clean machines don't have is a system finding, 20) and **case
comparison**, and their creation and last-run times go into the **timeline**.

**Tested on real images:**

- **MemLabs Lab 1** (Windows 7 x64): the one command typed into its command prompt,
  `St4G3$1`, is recovered, the same result Volatility 2's `cmdscan` gives in published
  write-ups of the lab. 77 scheduled tasks are listed.
- **MemLabs Lab 2** (Windows 7 x64): its typed command `Nothing here kids :)` is
  recovered. Against a Lab 1 baseline, Google's two update tasks
  (`GoogleUpdateTaskMachineCore`, `GoogleUpdateTaskMachineUA`, created on 2019-12-14)
  show up as new scheduled tasks, next to the Google services and the KeePass autostart
  entry. Neither lab's typed command matches an attacker pattern, so neither is scored.
- **WannaCry** (Windows 7 32-bit): the console host's history is found and correctly
  empty (nobody typed in it; WannaCry starts its commands itself, and those show up in
  each process's command line). Volatility's task plugin refuses 32-bit images because of
  a typo in its architecture list (`"Intel33"`); memtriage's wrapper fixes that. This
  image's registry has no task list in memory, so no tasks are reported.
- The Windows 7 history reader is also unit-tested against synthetic 32-bit and 64-bit
  memory, including structures it must reject.

## Indicator sweep

Found something on one machine? Check the others for the same thing. memtriage reads
lists of known-bad indicators and checks cases against them:

- **STIX 2.1 bundles:** another machine's `memtriage stix` export, or a threat feed. Each
  indicator's STIX pattern is evaluated for what a memory image can answer: file hashes
  (SHA-256, SHA-1, MD5) and import hashes of extracted programs, program and process
  names, command lines (including commands typed into consoles), IP addresses and CIDR
  ranges (connections), domains and URLs (in extracted code's strings and command lines),
  mutexes, and registry keys (Run values, scheduled tasks). `AND`, `OR`, `LIKE` and
  `MATCHES` are supported; indicators about things memory can't show (email addresses,
  certificates, `!=` comparisons) are counted as "not checkable" rather than silently
  dropped.
- **Plain text lists,** one indicator per line (`#` comments). The type is recognized from
  the value: hashes by length, IPv4/IPv6 addresses and ranges, URLs, domains (defanged
  `evil[.]com` and `hxxp://` too), program file names. Anything else takes a prefix:
  `mutex:`, `cmdline:`, `regkey:`, `process:`, `imphash:` ... A 32-digit hex value is
  checked both as an MD5 and as an import hash.

```
memtriage iocs add case/ host1.stix.json feed.txt   # check and re-score (show / clear)
memtriage sweep host1.stix.json --cases cases/*     # many cases, read-only; -o results.json
memtriage analyze image.raw -o case/ --iocs feed.txt
```

In the app: **Tools → Check against indicator lists…** and **Stop checking indicator
lists**. Each match is an `ioc_match` signal (40) on the process it was found in, naming
the indicator, the list it came from and exactly what matched; matches on registry keys
and typed commands are system findings. The report gets a "Known indicators" section.
The lists are read from disk and compared locally: nothing is sent anywhere.

**Tested:** WannaCry's own STIX export (10 indicators), checked against the WannaCry
case made by an earlier memtriage version, matched all 10: the three programs' names, the
SHA-256 of every extracted program, both WannaCry mutexes and the `tkwnjpfsktmsg478` Run
value. `memtriage sweep` over the WannaCry, Lab 1 and Lab 2 cases flags only WannaCry.

## Case comparison

A baseline assumes one side is clean. **Case comparison** doesn't: it puts any two
analyzed cases side by side, for two questions:

- **Two machines in one incident:** which indicators do their flagged processes share?
  The same extracted program (SHA-256), import hash, outside IP address, mutex, YARA
  rule, malware family, or autostart program (a suspicious Run value or service) ties
  the machines to one intrusion.
- **One machine at two times** (before and after cleanup, or before and after an
  incident): which findings are **new**, **gone**, **stronger** or **weaker**, and which
  programs, services, autostart entries and listening ports appeared or disappeared?

```
memtriage compare host1/ host2/
memtriage compare before/ after/ --labels before,after -o cmp.html   # or cmp.json
```

In the app: **Tools → Compare with another case…** (the open case is A). The window lists
shared indicators, findings matched by process name with both scores, and everything in
only one case; double-click a finding to open that process. **Save as HTML…** writes a
self-contained page (no scripts, every value escaped), **Save as JSON…** the raw result.

How it stays fair:

- **Nothing is re-scored.** Each case keeps its own scores, without any baseline set on
  either, so both sides are judged the same way. PIDs differ between images, so findings
  are matched by process name (the highest-scoring process of each name).
- **Indicators come only from flagged processes** (`--min-score`, default 1) and Run
  values or services already flagged as persistence. Mutexes that unflagged processes
  also hold are ordinary Windows ones and are left out, so every pair of Windows machines
  doesn't look related through update servers and system mutexes.
- **Missing data isn't a difference.** If one case has no service scan (or Run keys, or
  network scan), that category isn't compared and a note says why; a service whose
  program memory didn't record isn't "changed"; rules that ran in only one case are
  listed, since scores can differ for that reason alone. A different Windows version or
  architecture is flagged too.

**Tested:**

- WannaCry analyzed by memtriage 0.5 and 0.9: all 10 indicators are shared (the WannaCry
  family, 7 extracted-file hashes, the WannaCry and Tor YARA rules). The notes explain the
  score changes: the 0.5 case has no service or Run key scan, and lookups were run on only
  one of them.
- MemLabs Lab 1 vs Lab 2 (same Windows 7 x64 build): no shared indicators and one equal
  LOW finding (svchost JIT memory). Lab 2's KeePass, Chrome and Notepad are listed as
  programs in Lab 2 only, plus Google's 3 update services and the `KeePass 2 PreLoad` Run
  value.
- Lab 1 vs WannaCry: the 32-bit/64-bit mismatch is noted, WannaCry's 3 processes are
  **new** findings, and its `tkwnjpfsktmsg478` Run value and Tor port 9050 are listed as
  only in the WannaCry case.

## STIX indicator export

An indicator is a fact you can search other computers for: a file hash, a program name,
an address, a registry value. [STIX 2.1](https://oasis-open.github.io/cti-documentation/)
is the standard JSON format threat-intelligence platforms (MISP, OpenCTI), SIEMs such as
Microsoft Sentinel, and many EDR tools import them from. `memtriage stix` (or File →
Export STIX indicators… in the app) writes a bundle with:

| Object | From |
|---|---|
| `indicator` `[file:hashes.'SHA-256' = …]` | Programs (and injected PEs) extracted from flagged processes, with their imphash in the description |
| `indicator` `[file:name = …]` | Program names, only when the name can't be a real program's: it ran from a user-writable folder, used a double extension, or imitated a system name |
| `indicator` `[ipv4-addr:value = …]` | Outside addresses flagged processes connected to |
| `indicator` `[domain-name:value = '….onion']` | Tor addresses found in extracted code |
| `indicator` `[mutex:name = …]` | Mutexes of known malware families |
| `indicator` `[windows-registry-key:key = … AND …values[*].name = …]` | Run-key values that start programs from user-writable folders, as `HKEY_CURRENT_USER\…` keys |
| `malware` | Families memtriage named (YARA rule families, known mutexes, MalwareBazaar), linked to their indicators (`indicates`) and techniques (`uses`) |
| `attack-pattern` | The MITRE ATT&CK techniques, with links to attack.mitre.org; indicators carry their tactics as kill-chain phases |
| `report`, `identity`, `marking-definition` | Ties it together, names memtriage as the source, and marks it with a TLP level |

Indicators get shared and blocked on, so they should be confident:

- Only processes scoring **40 or more** (high and critical) are exported; change it with
  `--min-score`.
- A Windows system program's name (`svchost.exe`, `lsass.exe`, ...) is never exported as
  an indicator, even when the process is malicious: blocking it would break Windows. The
  kernel's path is used rather than the PEB's, which malware can spoof.
- Every export is marked with a **Traffic Light Protocol** level saying who may see it:
  `amber` by default (your organization and its clients), or `green`, `clear` or `red`
  (`clear` is written as TLP 1.0's `white`, the version STIX 2.1 defines).
- IDs are derived from the content, so re-exporting the same evidence gives the same
  indicator IDs and platforms merge them instead of duplicating.

On the WannaCry image the export has 10 indicators: the SHA-256 of the four malware
programs as dumped from memory, their names (`@WanaDecryptor@.exe`, `taskhsvc.exe`, the
dropper's `….bin (1).exe`), WannaCry's two mutexes and the `tkwnjpfsktmsg478` Run-key
value, plus a WannaCry `malware` object and 9 ATT&CK techniques. MemLabs Lab 1 exports
nothing (no process scores 40). The tests check every bundle with the OASIS `stix2`
library and every pattern with the STIX pattern validator.

## Timeline export (Plaso / Timesketch)

`memtriage timeline` (or File → Export timeline… in the app) writes the case's
timestamped events: process starts and exits, network connections and the moment the
image was captured. Each flagged process's events carry its score, severity, reasons and
tags (`memtriage_critical`, `yara:<rule>`), so you can filter for them.

- **Timesketch JSONL** (`.jsonl`, the default): `message`, `datetime`, `timestamp_desc`
  plus fields, ready to upload to [Timesketch](https://timesketch.org/).
- **Plaso l2tcsv** (`.csv`): the same columns as `psort -o l2tcsv`, to sort and merge
  with Plaso output in spreadsheets and existing scripts.
- **Merge with a disk timeline:** `--merge` folds in a
  [Plaso](https://github.com/log2timeline/plaso) timeline exported with
  `psort -o json_line` (or any Timesketch JSONL), so disk and memory events land in one
  chronologically sorted file:

```
psort -o json_line -w disk.jsonl disk.plaso                # on the Plaso side
memtriage timeline case/ --merge disk.jsonl -o combined.jsonl
```

Text from the memory image (and merged events) can contain spreadsheet formulas, so CSV
cells starting with `= + - @` are neutralized; the findings CSV export does the same.

On the WannaCry image, the timeline replays the attack: the dropper starts at 19:21:30,
launches `@WanaDecryptor@` at 19:22:02, which starts the renamed Tor client at 19:22:05,
and the image is captured at 19:22:38. The formats follow Plaso's documented `json_line`
and `l2tcsv` layouts and Timesketch's JSONL import fields; they have not yet been
round-tripped through a live Plaso or Timesketch install.

## YARA

Every extracted file (executables and injected regions, quarantined ones decoded in
memory) is scanned with YARA during file analysis. Each matching rule becomes a scored
signal (`yara_match`), weighted by the rule's meta `score` (0-100) when it has one, and
the app's **Code → YARA** tab shows exactly which strings matched and where.

memtriage ships a small starter set
([`memtriage_starter.yar`](src/memtriage/data/yara/memtriage_starter.yar): WannaCry,
Mimikatz, reflective DLL loaders, embedded Tor). For real coverage, add a community rule
set as a folder, for example [YARA Forge](https://yarahq.github.io/), which packages
hundreds of maintained public rule sources:

```
memtriage analyze image.raw -o case/ --yara D:\rules\yara-forge
memtriage files case/ --yara D:\rules\yara-forge        # re-scan an existing case
```

In the app, set the folder once under **Tools → YARA rules folder…**; it offers to re-scan
the open case. Folders are searched recursively for `.yar`/`.yara`; a rule file that fails
to compile is reported and skipped rather than disabling the rest, and the common
`filename`/`filepath`/`extension` external variables are defined for rule sets that use
them. `MEMTRIAGE_YARA_RULES` (folders separated by `;`) works too.

On the WannaCry image, the starter rules identify all three WannaCry binaries (the dropper
matches 19 strings, including the zip password `WNcry@2ol7`) and flag the renamed Tor
client; on MemLabs Lab 1 they match nothing.

## Fingerprint lookups (VirusTotal, MalwareBazaar)

YARA recognizes malware you have rules for; a lookup asks whether anyone has already seen
the file. `memtriage lookup` (or **Look up fingerprints** in the app's Code tab, or Tools →
Look up fingerprints of critical and high processes…) sends each extracted file's
fingerprints to:

- **VirusTotal**: the exact SHA-256. Answers how many antivirus engines call it malicious
  and the family label.
- **MalwareBazaar** (abuse.ch): the exact SHA-256 (it only holds malware, so a hit is
  strong), plus the **import hash** (imphash) of programs.

Why the imphash matters: a program dumped from memory almost never has the same SHA-256 as
the file on disk, because Windows rearranges it when it loads it. On the WannaCry image the
dropper's file hash is `ed01ebfb…` but its memory dump hashes to `33e3fd8b…`. A dump only
has a reputation if someone uploaded that same dump (true for a well-known public image,
rare in a real case). Its import table survives loading, so the imphash can still match
known samples of the family. memtriage only counts an imphash match when most matching samples
share one family and the imphash isn't a generic one (every .NET program has the same
imphash), because a common import table proves nothing.

Lookups are **opt-in and send only hashes**, never file contents; the services see the
hashes and your IP address. The app asks before sending and lists what will go. Both
services need a free API key:

| Service | Get a key | Set it |
|---|---|---|
| VirusTotal | sign up at virustotal.com, then your profile → API key | `VT_API_KEY` or Tools → Fingerprint lookup keys… |
| MalwareBazaar | sign in at auth.abuse.ch, then generate an Auth-Key | `MALWAREBAZAAR_API_KEY` or the same dialog |

```
$env:VT_API_KEY = "..."; $env:MALWAREBAZAAR_API_KEY = "..."
memtriage lookup case/                 # all extracted files; asks first (--yes to skip)
memtriage lookup case/ --pid 3812 --no-vt
```

VirusTotal's free tier allows 4 lookups a minute, so memtriage paces itself; each distinct
fingerprint is sent once. A rejected key or rate limit stops that service only. Results
are saved with each file's analysis, shown in **Code → Reputation** and the case report,
and scored by the `reputation` rule. Never running lookups doesn't count as missing
evidence; a lookup run that failed does (*not checked*).

On the WannaCry image (live run, both services): VirusTotal knew all four malware dumps,
since this public image has been analyzed before. The decryptors are flagged by 59-63 of
75-76 engines, the dropper by 66/76, and the renamed Tor client by only 3/76, so it gets
the low weight (15). The imphash lookup tied both decryptors (6 samples, all WannaCry) and the
dropper (28 of 30 samples WannaCry) to the family even without an exact-hash hit. The
injected regions of svchost and other processes came back with 0 detections and added
nothing, and MalwareBazaar had none of the dumps by exact hash, as expected.

## Tested on real images

**[MemLabs Lab 1](https://github.com/teambi0s/MemLabs)** (Windows 7 SP1 x64, 1 GB, an
ordinary desktop: cmd, Paint, WinRAR). All 11 plugins ran in about a minute. The first
version of the rules flagged **28 of 48** processes; every one was a false positive with a
clear cause, now fixed and covered by tests:

| False alarm | Cause | Fix |
|---|---|---|
| `smss.exe` "masquerading" (90, critical) | Volatility's flag checks PEB string-length fields; the paths were the same file written two ways | Compare the normalized paths themselves |
| "Hidden DLLs" in ~25 processes | Fonts, `.mui` language files and resource-only DLLs are mapped as data and never enter the loader lists | Only count code files; partial unlinking always counts |
| "Shellcode" in svchost, explorer, wmpnetwk | Byte-identical COM jump stubs from `ole32.dll` | Known-Windows byte patterns in `scoring.yaml` |
| "Shellcode" in two more processes | Empty pages and an executable Windows heap (`0xffeeffee`) | Skip regions with no code at the entry point / heap headers |

Result: **1 of 48** flagged, LOW: the Windows Defender service host, which really does
generate code at runtime.

**WannaCry-infected Windows 7 (32-bit)** ([University of Zaragoza memory forensics
course](https://webdiis.unizar.es/~ricardo/sbc-2022/malware-memory-forensics/), 1.1 GB).
The first run **missed the ransomware entirely**: WannaCry doesn't inject code or hide,
so none of the injection and tampering rules applied. What gave it away were simpler
signals, now three new rules:

| New rule | What it caught |
|---|---|
| `user_writable_path` | All four WannaCry processes run from the user's Desktop |
| `double_extension` | The dropper is `ed01eb….bin (1).exe` |
| `suspicious_port` | Its renamed Tor client `taskhsvc.exe` listens on 127.0.0.1:9050 (Tor SOCKS) |

The handles, services and Run-key plugins added later make the persistence visible too:
the dropper holds WannaCry's mutex `MsWinZonesCacheCounterMutexA`, and a **System finding**
shows the user's Run key value `tkwnjpfsktmsg478` starting `tasksche.exe` from the Desktop
at every logon, written at 19:22:19, 49 seconds after the dropper started. The legitimate
autostart entries on both images (VirtualBox's tray tool, Windows Sidebar) are not flagged,
and Lab 1 stays at 1 of 48.

Result: the four malware processes are now the **top four** (taskhsvc 45, the dropper 40,
both `@WanaDecryptor@` 20), above the only other hit (Defender's host, LOW). Re-checking
Lab 1 with the new rules kept it at 1 of 48: the memory capture tool (`DumpIt.exe`, run
from Downloads) is allowlisted, since it is in nearly every image.

WannaCry injects nothing, so at first there was nothing of the malware itself to keep or
quarantine. Executable extraction fixed that: all four binaries (the 3.5 MB dropper, the
Tor client and both decryptors) came out of the image in under 3 seconds, were
quarantined, and still open in the hex view with matching SHA-256.

![memtriage on the WannaCry image: the renamed Tor client ranked first, with its Tor port as the top reason](docs/wannacry.png)

## Install (development)

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -e .[dev,gui]
pytest
```

### Building the Windows release

```
.\packaging\build.ps1
```

PyInstaller builds `dist\memtriage\` (about 130 MB) and a zip (about 55 MB) from
[`packaging/memtriage.spec`](packaging/memtriage.spec). It is a folder build: two
executables share one runtime, the windowed app and `memtriage-cli.exe`, which also runs
the bundled Volatility (`memtriage-cli.exe --volatility ...`). It starts faster and is far
less likely to be flagged by antivirus than a single self-extracting exe. Pushing a tag
like `v0.1.0` builds it on GitHub Actions and attaches the zip to a release
([`release.yml`](.github/workflows/release.yml)).

The build was verified by unzipping it into a fresh folder and analyzing MemLabs Lab 1 and
the WannaCry image with the frozen executables only: same results as from source, and the
windowed app ran Volatility through the bundled runner with no console window.

## Roadmap

- [x] Project skeleton, Volatility runner, case folder
- [x] Parse plugin output into a common model (processes, injected regions, modules, connections, hollowing, masquerading)
- [x] Suspicion scoring engine with `scoring.yaml`
- [x] Windows desktop app (PySide6)
- [x] Opt-in quarantine and executable extraction
- [x] Standalone Windows build (PyInstaller) and release workflow
- [x] Optional Ghidra (PyGhidra) stage for extracted files
- [x] Fingerprint lookups (VirusTotal, MalwareBazaar, imphash)
- [x] MITRE ATT&CK mapping and Navigator layer export
- [x] STIX 2.1 indicator export
- [x] Baseline diff against known-clean images
- [x] Case comparison (two machines, or one machine at two times)
- [x] Typed console commands (with Windows 7 support) and scheduled tasks
- [x] Indicator sweep (STIX bundles and text lists, across many cases)

## License

MIT
