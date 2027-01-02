# Fleet audit (T3 Code)

`ccswap fleet audit` inspects T3 Code repository coverage, live host capacity, and `ccswap keeper` connectivity across your machines over SSH.

It is strictly read-only. It never writes to T3 Code's database, never edits `settings.json` or `client-settings.json`, and never clones or modifies Git checkouts.

## Usage

```sh
ccswap fleet audit --hosts local,t3-1,office-mini,mbp-m3 --days 7
ccswap fleet audit --hosts local,t3-1 --code-root Developer --exclude closeup --json
```

When `--hosts` is omitted, it checks `local` plus your configured `ccswap keeper` host (if any). Unreachable hosts are reported as `unknown` rather than `missing`.

## T3 Code files read (read-only)

On each host, the probe reads under `$T3CODE_HOME/userdata` (default `~/.t3/userdata`):

- `environment-id`: deduplicates SSH aliases and matches weights in `client-settings.json`.
- `server-runtime.json`: reads the running T3 server version to flag skew across machines.
- `settings.json`: reads `environmentName`, `defaultModelSelection`, `providerInstances`, and `addProjectBaseDirectory` (scanned automatically for unregistered checkouts).
- `client-settings.json` (on `local`): reads `loadBalancingEnabled` and `loadBalancingWeights`.
- `statev2.sqlite`: opened with `mode=ro`, `busy_timeout=2000`, and `PRAGMA query_only = ON` (never `immutable=1`) inside a short read transaction to read `projection_projects` and recent activity from `orchestration_v2_projection_threads`. If the database or WAL cannot be read, the host is reported as `unknown`.

It also checks `~/.claude-swap-backup/keeper-client.json` to flag hosts not yet connected to `ccswap keeper`, and inspects `origin` fetch/push URLs (redacting embedded credentials and dropping query strings on HTTP(S) remotes).

## Notes on estimated eligibility

The per-host `est=` score mirrors T3 Code's `weight * cpuCount * (1 - cpuUtilization) * (availableMemory / totalMemory)` calculation and cutoffs, using local `client-settings.json` weights and live CPU/RAM snapshots.

It is explicitly an estimate: T3's live client also factors in machine uptime reliability (preferring a machine that stays online over one that drops offline often, regardless of raw score), 15-second resource sample freshness, referenced-thread bindings, and project-specific provider overrides.

## Applying remediation

Any missing registrations or push-disabled checkouts are emitted as a structured remediation list in both text and `--json` output so you (or a T3 agent) can run `t3_project_clone` and `t3_project_create` through T3 Code's own API. When `addProjectBaseDirectory` is configured on a host, suggested clone paths follow T3's `<addProjectBaseDirectory>/<host>/<owner>/<repo>` layout to avoid name collisions across organizations.
