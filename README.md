# memtriage

**Windows memory triage that explains itself.** memtriage runs a set of
[Volatility 3](https://github.com/volatilityfoundation/volatility3) plugins over a memory
image, optionally hands suspicious memory regions to
[Ghidra](https://github.com/NationalSecurityAgency/ghidra) for automatic analysis, and ranks
every process by a suspicion score where each point comes with a plain-English reason.

> Status: early development (v0.1 in progress). See the [roadmap](#roadmap).

## How it works

```
memory image ──► Volatility 3 plugins ──► case/raw/*.json
                         │
                         └─► dumped regions ──► Ghidra (optional) ──► case/ghidra/*.json
                                                        │
                    scoring engine (scoring.yaml) ◄─────┘
                         │
                         ▼
              case/findings.json ──► local web UI
```

## Usage

```
memtriage analyze image.raw -o case/      # run plugins, parse and score into a case folder
memtriage score case/ --config my.yaml    # re-score with your own weights (no Volatility run)
memtriage parse case/                     # re-parse saved plugin output
memtriage default-config > my.yaml        # start a custom scoring config
memtriage serve case/ --open              # browse findings at http://localhost:8000
```

### Web UI

`memtriage serve` opens a read-only local site over the case folder:

- **Findings**: every process ranked by score, with its top reasons. Filter by severity,
  search by name, PID or reason (press `/`), and see which plugins failed.
- **Process page**: every signal with its weight and evidence, the parent chain, children,
  a hex view of each injected region, hidden DLLs and network connections.
- **Process tree**: the full tree with flagged processes marked.
- **JSON API**: `/api/findings`, `/api/snapshot`, `/api/manifest`, `/api/process/{pid}`.

It listens on `127.0.0.1` only by default. Text from the memory image is always escaped,
since malware controls its own command lines and names. Re-running `memtriage score` shows
up on the next refresh.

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
| `unlinked_module` | 20 | A DLL is hidden from the loader lists |
| `suspicious_cmdline` | 20 | Encoded PowerShell, download cradles, LOLBin abuse, ... |
| `injected_code` | 15 | Private RWX memory without a PE header (JIT processes excluded) |
| `unexpected_network` | 15 | Outside connection from a process that doesn't normally have one |

**Sensitive processes.** Injection, hollowing, hidden DLLs, masquerading or an outside
connection in `lsass`, `lsaiso`, `csrss`, `winlogon`, `wininit`, `services` or `smss` counts
**3x**: shellcode in an ordinary process scores 15, the same in lsass (which holds
credentials) scores 45. The list, the rules and the multiplier are all in `scoring.yaml`.

## Install (development)

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -e .[dev]
pytest
```

## Roadmap

- [x] Project skeleton, Volatility runner, case folder
- [x] Parse plugin output into a common model (processes, injected regions, modules, connections, hollowing, masquerading)
- [x] Suspicion scoring engine with `scoring.yaml`
- [x] Local web UI
- [ ] Optional Ghidra (PyGhidra) stage for dumped regions
- [ ] Docker image and first release

## License

MIT
