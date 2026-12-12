# pulse - Architecture

## What it is

pulse checks known vulnerabilities in a Rust project's dependencies. It reads
the `Cargo.lock` file, asks the OSV database which packages are affected, and
turns the results into a ranked list of work.

`cargo audit` answers the question "is this project vulnerable?", while pulse
answers "what should I fix first, and why?". Each finding comes with a priority,
a short reason, the effort level, and a command that you can run.

## Code layout

The code is split into a pure core and a thin shell around it, where the core
holds all the logic and the shell handles input and output at the edges.

```
cli.rs, main.rs, lib.rs   wiring, options, exit codes
render/                   report to text or JSON
triage/                   match, merge, rank, explain
lockfile/   osv/          the only modules that do I/O
domain/                   pure types and rules, no I/O
```

Dependencies point one way, so lower layers never call upper layers, and the
`domain` module does not import anything else from the crate. This keeps the
core easy to test, because the tests can pass in plain values and do not need a
network or a mock.

The `lockfile` module reads files from disk, and the `osv` module makes the HTTP
requests. Neither of them makes a decision about severity, priority, or fixes.

There are no traits in the code, because each trait in the earlier version had
only one implementation, which added extra code without adding any flexibility.
Keeping the core pure gives the same testability with less code.

## Flow

```
paths -> find lockfiles -> parse and build graph -> remove duplicates
      -> query OSV -> map to domain -> triage -> render -> exit code
```

1. The tool starts by finding every `Cargo.lock` file under the paths, and it
   skips folders like `target`, `node_modules`, `.git`, `vendor`, and `.cargo`.
2. It parses each lockfile and builds the dependency graph with a breadth first
   search, which records the depth and the dependency chain for every package.
3. It removes duplicate packages across projects, so the same crate at the same
   version is only queried once.
4. It sends the package list to OSV in batches of up to 1000 packages. The batch
   call returns advisory IDs, and then the client fetches each advisory once.
5. It converts the OSV data into domain types by filtering the affected list to
   the package being checked, building version intervals, and reading the CVSS
   score.
6. It builds the findings, resolves the fix version, classifies the effort, and
   assigns a priority and a short reason.
7. It merges duplicate advisories, sorts the findings, and renders the report.

The OSV client keeps two caches. Advisory bodies are stored for seven days, and
match results are stored for one hour, because a new advisory needs to appear
quickly.

## Design decisions

**Versions use `semver::Version` instead of strings,** because string comparison
gets version order wrong. For example, `"0.10.0"` sorts before `"0.9.0"`, and
there is a test for this case.

**Severity records where the rating came from.** A finding can have a score
computed from a CVSS v3 vector, a rating taken from the database, or no rating
at all, and the report shows which one it is. An `unknown` rating is never
treated as safe.

**Origin tells you who can fix the problem.** A direct dependency can be changed
by the user, while a transitive dependency may need the parent crate to move
first. The lockfile graph gives the depth and the chain, for example `reached
via chrono -> time`.

**Fix versions come from the matching interval.** An advisory's affected range
can have several intervals, so the tool finds the interval that contains the
installed version and uses the fix from that interval. Only a real `Fixed` bound
allows an upgrade suggestion, because `LastAffected` and `Unbounded` mean there
is no patch.

**Duplicate advisories are merged together.** The same issue can come from
RustSec and GitHub with different IDs and different fix versions, so findings
are merged when the project, package, and version match and the IDs overlap. The
merged finding keeps the worse severity and the higher fix version, which is the
safer choice.

**Fixability comes before severity.** The buckets are `Act`, `Plan`, `Monitor`,
and `Note`, and a fixable critical issue comes before an unfixable one because
it is work the user can finish. `Note` is used for maintenance notices such as
unmaintained or yanked crates, which are not vulnerabilities.

**Effort follows Cargo's version rules.** A patch bump is `Trivial`, a minor
bump on a 1.x crate is `Compatible`, and a major bump or a minor bump on a 0.x
crate is `Breaking`. Only compatible upgrades can be applied by `--fix`.

## Output

The human report groups findings by package, so one upgrade shows all the
advisories that it resolves. It prints one suggested command at the top and then
lists the findings by priority. The JSON output uses the same report types, so
the JSON schema and the text report stay in sync.

The scan animation runs on stderr, does nothing when stderr is not a terminal,
and restores the cursor on exit.

## Limits

- It only supports Cargo.
- It does not do reachability analysis, so it cannot tell whether your code
  calls the vulnerable function. It shows the affected function names as a hint.
- OSV is the only advisory source.
- It does not split dev and build dependencies, because `Cargo.lock` does not
  record that information.
- It does not score CVSS v4 vectors, so the tool shows the vector as unrated
  instead of guessing.
- The first run needs the network, and later runs use the cache.

## `--fix` and exit codes

`--fix` only runs `cargo update -p <name>` for compatible upgrades, and it never
edits `Cargo.toml` or applies a breaking change. After each command, it reads the
lockfile to check that the package actually reached the fix. If the manifest cap
blocks the update, it tries `cargo add`, and then it scans again and shows the
new report.

Exit codes are `0` for a clean run, `1` for findings that meet the gate, and `2`
for a tool error. The default gate is `Act`, so an unfixable finding does not
fail a build by default.

## Future work

1. A baseline mode that only fails on new findings.
2. `cargo metadata` support to separate dev and build dependencies.
3. npm support.
4. Cache cleanup.

The project does not plan to add plugins, a daemon, a config file format, an
async runtime, or a web dashboard.

## Repo layout

```
pulse/
├── Cargo.toml
├── docs/ARCHITECTURE.md
├── src/
│   ├── main.rs, lib.rs, cli.rs
│   ├── domain/       package, project, advisory, severity, effort, age
│   ├── lockfile/     discovery and Cargo.lock parsing
│   ├── osv/          API client, wire types, cache
│   ├── triage/       policy, merge, sort, build, summary
│   ├── fix.rs        safe upgrades and verification
│   ├── progress.rs   run to run comparison
│   ├── history.rs    saved progress
│   └── render/       text, JSON, live view
└── tests/            end to end tests and fixtures
```

The test suite has 233 tests, which includes 214 unit tests and 19 integration
tests. The integration tests use fixture projects and hand-built advisory data,
so they do not need the network.
