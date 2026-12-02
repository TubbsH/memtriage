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
memtriage analyze image.raw -o case/      # run plugins, save + parse results into a case folder
memtriage parse case/                     # re-parse saved output without re-running Volatility
memtriage serve case/                     # browse ranked findings (coming soon)
```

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
- [ ] Suspicion scoring engine with `scoring.yaml`
- [ ] Local web UI
- [ ] Optional Ghidra (PyGhidra) stage for dumped regions
- [ ] Docker image and first release

## License

MIT
