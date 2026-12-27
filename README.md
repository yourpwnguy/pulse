<div align="center">
  <img src="static/pulse-logo.svg" alt="pulse" width="160">
  <h1>pulse</h1>
  <h4>dependency vulnerability triage with priorities, fix effort, and ready-to-run commands</h4>
  <br>
  <a href="https://github.com/yourpwnguy/pulse">
    <img src="https://img.shields.io/badge/rust-1.88+-ff9e64?labelColor=1C2325&style=for-the-badge">
  </a>
  <a href="https://github.com/yourpwnguy/pulse/issues">
    <img src="https://img.shields.io/github/issues/yourpwnguy/pulse?color=ff9e64&labelColor=1C2325&style=for-the-badge">
  </a>
  <a href="https://github.com/yourpwnguy/pulse/stargazers">
    <img src="https://img.shields.io/github/stars/yourpwnguy/pulse?color=fab387&labelColor=1C2325&style=for-the-badge">
  </a>
  <a href="./LICENSE">
    <img src="https://img.shields.io/github/license/yourpwnguy/pulse?color=FCA2AA&labelColor=1C2325&style=for-the-badge">
  </a>
  <br>
  <br>
</div>

---

pulse is a security tool for Rust projects that checks your locked dependencies for known vulnerabilities and builds a plan for fixing them. It reads `Cargo.lock`, looks up each package in the OSV database, and ranks the findings by severity, whether a patch exists, and how much work the upgrade needs. Every finding also gets a short reason and the exact command to run.

`cargo audit` tells you what is vulnerable. pulse also tells you what to do next, so you can start with the fix that gives the most value for the least effort. Every finding is sorted into one of four groups: fix now, when you can, blocked upstream, and worth knowing. The report shows the fix version, the effort level, and the command for each one.

It can scan one project or many at once. Advisory data is cached between runs, and `--fix` can apply the safe upgrades for you.

## What you get

- Dependency graph for every lockfile, with direct and transitive packages and the path that pulled them in (for example `via chrono → time`)
- Four priority groups: fix now, when you can, blocked upstream, worth knowing
- Fix version, effort level, and copy-paste command for each finding
- `--fix` applies safe upgrades, checks the lockfile to confirm the version changed, and scans again
- JSON output for CI and scripts
- Local cache for OSV results, with `--fresh` to bypass it
- Scans nested projects and skips `target`, `vendor`, `node_modules`, `.git`, and `.cargo`
- Ignore list for projects you do not want to scan

## Install

Download a binary from [releases](https://github.com/yourpwnguy/pulse/releases) for Linux, macOS, or Windows.

Or build from source:

```bash
git clone https://github.com/yourpwnguy/pulse.git
cd pulse
cargo install --path .
```

## Usage

```bash
pulse                       # scan the current directory
pulse /path/to/project      # scan a specific project
pulse -o json               # JSON output
pulse --fix                 # apply safe upgrades, then scan again
pulse -P                    # list projects and stop (no network)
pulse --fresh               # ignore the cache and query OSV again
```

Exit codes are `0` for a clean run, `1` for findings that meet the gate, and `2` for a tool error. The default gate is `fix now`.

## All the flags

| Flag | Short | What it does |
|------|-------|--------------|
| `--fix` | | Apply every safe upgrade, then scan again |
| `--fresh` | | Re-query OSV instead of using the cache |
| `--projects` | `-P` | List the projects that were found and stop |
| `--exclude <NAME>` | `-x` | Skip projects matching NAME for this run (repeatable) |
| `--ignore <NAME>` | | Always skip projects matching NAME |
| `--unignore <NAME>` | | Stop always skipping NAME |
| `--output <text\|json>` | `-o` | Output format (default: text) |
| `--full` | `-f` | Include an excerpt of each advisory and a link |
| `--all` | `-a` | Also list unmaintained and yanked crates |
| `--no-color` | `-C` | Turn off colour (or set `NO_COLOR`) |
| `--no-save` | | Do not save this run for progress comparison |
| `--fail-on <LEVEL>` | `-F` | When to exit non-zero: urgent, fixable, anything, never |

## What the groups mean

- **fix now**: high or critical impact and a patch exists
- **when you can**: a patch exists, but the impact is lower or unrated
- **blocked upstream**: no patch exists yet
- **worth knowing**: a maintenance notice, such as an unmaintained or yanked crate

## How it works

1. Find `Cargo.lock` files under the paths and skip build output and vendored folders.
2. Parse each lockfile and build the dependency graph, so the report knows why a package is present.
3. Send the packages to OSV in batches and cache the results.
4. Score each advisory from its CVSS v3 vector, or use the database rating when there is no vector. Resolve the fix from the version range that contains the installed version.
5. Merge advisories that describe the same issue, sort the findings, and print the report.
6. With `--fix`, run the safe updates, verify the lockfile, and scan again.

## Example output

```

  ╭──────────────────────────────────────────────────────────────────────────────╮
  │  ♡  pulse  doki is watching                                                ✧ │
  │  3 issues  3 fixable now                                                     │
  │  ▰▰▰▰▰▰▰▰▰▰▰▰  3 of 3 fixable right now                                    ✧ │
  │  oldest 204d   3 unrated                                                     │
  │  215 packages · 1 project                                                    │
  ╰──────────────────────────────────────────────────────────────────────────────╯

      ╱╲___╱╲
     ( ˶>ω<˶ )   ♡ everything is fixable!
      ╲     ╱
       ╲___╱

  ▸ cargo update -p bytes                                                                                 fixes 1 of 3
    or pulse --fix  to apply all 3

  ◇ when you can   3
    bytes 1.10.1 → 1.11.1                           drop-in   medium      via reqwest → bytes
      cargo update -p bytes
      bytes has integer overflow in BytesMut::reserve                                      GHSA-434x-w66g-qw3r  204d
    h2 0.4.12 → 0.4.16                              quick     unknown     via reqwest → h2
      cargo update -p h2
      h2 unbounded empty DATA frames                                                           RUSTSEC-2026-0258  9d
    crossbeam-epoch 0.9.18 → 0.9.20                 quick     unknown
      via rayon → rayon-core → crossbeam-deque → crossbeam-epoch
      cargo update -p crossbeam-epoch
      Invalid pointer dereference in `fmt::Pointer` impl for `Atomic` and `Shared` when t…    RUSTSEC-2026-0204  51d

  ! 3 unrated
  pulse --fix   upgrade these for you, then re-check
```

## Limits

- Only Cargo is supported.
- There is no reachability analysis. The tool cannot tell whether your code calls the vulnerable function.
- OSV is the only advisory source.
- Dev and build dependencies are not separated, because `Cargo.lock` does not record that.
- CVSS v4 vectors are not scored and show as unrated.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and the module layout.

## Contributing

Issues and pull requests are welcome. If you find a bug, open an issue with the command you ran and the output you got, so the problem is easy to reproduce.

For a code change, run these before opening a pull request:

```bash
cargo test
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
```

Keep the change focused on one problem. If you want to add a feature, open an issue first so we can agree on the approach.

## License

MIT
