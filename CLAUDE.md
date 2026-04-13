# whitelist-probe

Black-box reconstruction of an upstream internet whitelist by probing from a
Linux host over a filtered mobile uplink (phone WiFi tether). Phase 0
identifies the filter model (L3 / SNI / DNS / mixed); Phase 1 picks the
matching reconstruction strategy.

## Commands

```bash
uv sync                      # install deps (also installs `wlp` entry point)

# Common — use `wlp` after uv sync, or `uv run wlp` without activating venv
wlp auto                     # full run: characterize → scan → report
wlp --quick auto             # fast test run (50 MB cap, 1k domains, 500 SNIs)
wlp --stealth auto           # low-visibility mode (5 qps, TLS+HTTP probes)
wlp -b 200 char              # Phase 0 only with 200 MB cap  (alias: characterize, c0)
wlp scan -m sni              # force SNI scan  (alias: s;  -m = --mode)
wlp scan -m l3               # force L3 scan
wlp r                        # regenerate report from last scan  (alias: report)
wlp st                       # last run summary  (alias: status)
wlp reset --yes              # wipe data/ and reports/

# Dev
uv run ruff check .          # lint
uv run pytest                # unit tests (trie)
```

Global flags: `-q/--qps`, `-c/--concurrent`, `-b/--budget-mb`, `-n/--domains`, `-C/--sni-limit`, `-s/--stealth`, `--quick`. Run `wlp --help` for descriptions and defaults.

Reports land in `reports/`. Raw probe data + corpus caches in `data/` (both
gitignored).

## Rules

See `.claude/rules/` for detailed guidelines.
