# monaitoring: design doc

This is the plan behind monaitoring and the reasons for it, written in December 2026. For how monaitoring works today, read the [docs](https://gray-glacier-0e522ec03.6.azurestaticapps.net/docs/).

## Summary

monaitoring is an open-source (Apache-2.0) monitor for Linux servers, both systemd hosts and Docker-only hosts such as NAS boxes. It notices when something breaks, has an AI read the evidence, and sends a short diagnosis: what broke, the probable cause, and how to fix it. A built-in web dashboard shows service health, open incidents, and each diagnosis with the evidence behind it. Code lives at [github.com/kazyklas/monaitoring](https://github.com/kazyklas/monaitoring).

Goals:

- Detect failures within 2 minutes: failed systemd units, unreachable services, broken DNS, failing containers, full disks, hot graphics cards, and failures that apps report themselves. Warn about drives that are about to die as soon as they say so (asked every 10 minutes).
- Explain each incident in plain words, with the log lines and changes that support it, and a confidence level.
- Notify once per problem, and again when it recovers, never once per failed attempt.
- Work out of the box on any systemd host: units and containers are discovered; everything else is configuration.
- Local first: runs fully offline with a local model; cloud models are opt-in, with secrets removed first.
- Install the way homelabs install things: container image, Python package, or Nix flake with a NixOS module.

Non-goals:

- No automatic fixes. monaitoring diagnoses and suggests; a person acts.
- Not a metrics platform. Long-term graphs belong to Prometheus, Grafana, Netdata or Beszel; monaitoring keeps only what it needs to explain incidents. That includes a short history of the host: at most 60 fixed values (processor, memory, swap, load, pressure, disks, temperatures, graphics cards), for at most a year, with no query language, no own dashboards and nothing new on `/metrics`.
- Not Kubernetes; HolmesGPT and K8sGPT cover clusters.
- Not multi-host in v1. On hosts without systemd, v1 watches Docker only (containers, their logs, probes, resources).

## Context

Self-hosters run dozens of services on one or a few machines, and nothing tells them when one breaks or why. Failures are found by stumbling on them, often hours later, and the cause has to be dug out of `journalctl` by hand. Existing tools split the job: uptime checkers (Uptime Kuma, Gatus) say *that* something is down, metrics stacks (Prometheus, Grafana, Netdata) say *how much*, and nobody says *why*.

The missing piece is the explanation, and that is where a language model is useful: reading a few hundred log lines, the unit state and what changed recently, and connecting symptoms across services into one cause.

### Example: one day on a real host

Three problems on one home server show what is missing:

| What the user saw | Actual cause | What monaitoring should have said |
| --- | --- | --- |
| A finance app’s bank sync failed: `Name or service not known` | The home router’s DNS forwarder mangles every EDNS0 reply; glibc rejects it | DNS fails for all names via the router; public resolvers work; the finance app, Nix and curl are affected |
| Some websites “not working” | Same router DNS bug | Same incident, not a new one |
| The PC suspended on its own | A wireless keyboard’s dongle sends KEY\_POWER when the keyboard sleeps | `Power key pressed short` from the keyboard’s input device, right before suspend |

The first two are one root cause showing up in several places. Correlating symptoms like that is the main job an AI does better than a plain alert.

## Requirements

### Functional

| ID | Requirement |
| --- | --- |
| F1 | Open an incident when a systemd unit fails, a probe fails twice in a row, a resource crosses a threshold, or an app reports an error. |
| F2 | Group symptoms with one cause into one incident (same fingerprint, or same time window and shared signal such as DNS, or the same service). |
| F3 | Collect an evidence bundle per incident automatically (logs, status, recent changes, probe history). |
| F4 | Produce a diagnosis: summary, probable cause, confidence, supporting evidence, suggested fix, commands to verify. |
| F5 | Escalate from the default model to a stronger one automatically when confidence is low or severity is high, or on request. |
| F6 | Notify on open, on escalation and on recovery, through pluggable notifiers; a daily digest at a configured time. |
| F7 | Mark incidents recovered automatically when the signal clears; resolve after a quiet period or by hand. |
| F8 | Dashboard: health of every service, open and past incidents, full diagnosis and evidence, actions (investigate deeper, acknowledge, resolve, mute). |
| F9 | Ask follow-up questions about an incident from the dashboard (chat over the same evidence). |
| F10 | Accept events from apps over HTTP (a sync job failed, a backup finished). |
| F11 | Discover what to watch: systemd units, Podman and Docker containers, and routes from Caddy or Traefik; anything else is listed in the config file. |
| F12 | Read user-written site notes (free text about the setup, known quirks) and give them to the model with every incident. |
| F13 | List the container images on the host, the containers using each, containers running an older image than their tag, and (opt-in) whether the registry has a newer image for a tag or a newer version for a version tag. |

### Non-functional

| ID | Requirement |
| --- | --- |
| N1 | Detection to notification under 2 minutes with a local model; under 5 minutes with an escalated cloud model. |
| N2 | Diagnosis never changes the system: read-only tools from a fixed allowlist, enforced outside the model. |
| N3 | Secrets never leave the host: redaction before any prompt; cloud providers are off by default. The one connection to outside that is on by default (the internet check) sends nothing. |
| N4 | One notification per change of state the user has not already been told about: open, escalation, recovery, and coming back after a recovery push. Repeats while the last word to the user is already "down" stay silent, a recovery waits a hold-down that doubles with each bounce, and the second reopen within an hour is flapping: one notice, then silence. A service that bounces every 5 minutes produces at most 4 pushes, not one per bounce. |
| N5 | Under 200 MB RAM and negligible CPU at idle; no GPU needed by monaitoring itself. |
| N6 | Survives restarts; all state in one SQLite file in a single state directory, easy to back up. |
| N7 | Its own failure is noticed: every check and internal loop is watched (a time limit for each run, broken after 5 minutes or 3 intervals without a success, one incident, health `degraded`), a hanging program is restarted by the systemd watchdog, and an optional heartbeat goes to an outside dead-man’s switch. |
| N8 | One config file, sensible defaults; a working setup needs only a model endpoint and one notifier. |
| N9 | Runs the same as a native service or in a container, with the same data access (see Packaging). |

## Architecture

*Diagram: Plain code detects; AI only explains and never acts (monaitoring architecture · one process per host)*

+ Sources · systemd, journal · HTTP probes, DNS · containers, disk, GPU · app events
+ Detectors · plain code, no AI · one Signal shape · every 60 s or live
+ Incident engine · fingerprint · correlate, dedupe · open, recover, flap
+ Evidence collector · logs, unit state · NixOS changes · probes, redacted
+ AI diagnosis
  + Local model · OpenAI-compatible API · every incident
  + Stronger model · read-only tools · low confidence only
+ Notifier · ntfy, chat, email, on-call tools, Apprise, webhook · daily digest
+ You · phone or chat app · tap opens incident
+ SQLite store · HTTP API · live events (SSE)
+ Dashboard · built-in web UI, :9130 · behind any proxy, live
+ Every stage writes to the store; the dashboard reads it.
+ Sources → Detectors
+ Detectors → Incident engine
+ Incident engine → Evidence collector
+ Evidence collector → AI diagnosis
+ Local model → Stronger model
+ AI diagnosis → Notifier
+ Notifier → You
+ AI diagnosis → SQLite store · HTTP API · live events (SSE)
+ Notifier → SQLite store · HTTP API · live events (SSE)
+ SQLite store · HTTP API · live events (SSE) → Dashboard

monaitoring is one Python process per host. Detectors turn raw sources into signals; the incident engine groups them; the collector gathers evidence; the default model (usually local) diagnoses every incident and hands hard ones to a stronger model; the notifier tells the user. Everything lands in one SQLite store that the dashboard reads live. Each box with a choice in it (model provider, notifier, container runtime, metrics source) is a small plugin interface.

## Detection

Detection is plain code with no AI: cheap, fast and predictable. Every detector emits the same `Signal` (source, subject, status, message, timestamp, raw details), and the incident engine decides what becomes an incident. Each detector is a plugin with an on/off switch and its own thresholds.

| Detector | How | Interval | Fires when |
| --- | --- | --- | --- |
| systemd failures | A drop-in `OnFailure=monaitoring-report@%n.service` for every service (installed by `install-service --with-hook` or the NixOS module; the report unit and monaitoring itself are excluded to avoid recursion). The hook runs `monaitoring report <unit>` and authenticates with a token. D-Bus polling (every 30 s) does three things the hook cannot: reports units found `failed`, of every kind (see **Other units**; the hook is missed while monaitoring is down or early in boot, before its token exists; known-broken units can be ignored, in the scan and the hook alike, and monaitoring's own report units are never reported; units already failed at the first scan after start are announced in one summary push, then behave like any other incident), clears the incident when the unit is healthy again, and catches crash loops. A unit with `Restart=` runs the hook on every crash (systemd 254, `RestartMode=normal`; never with `direct`), so a report is checked first: after 2 s monaitoring reads `ActiveState` and `SubState`. A unit that runs again is only counted, as is a oneshot job that works, and an `inactive` unit whose last run systemd still remembers (`ExecMainCode` set: finished, or stopped by hand); one that failed, or that systemd has forgotten, or that cannot be asked about, is an incident at once; one still not running 60 s after the crash (auto-restart or starting) is an incident too. The message says how it ended (`MONITOR_*` variables, else D-Bus). One restart is normal; it takes 3 restarts in 10 min (or, without a restart counter, 3 polls in a row in auto-restart). Restarts are kept per unit and hour for 2 days and shown on the service page and named in the daily summary. The D-Bus connection is opened when first needed and again after it breaks (waits of 1 to 60 s, 10 s limit per call), so a restart of D-Bus or a socket that appears late needs no restart of monaitoring. After 5 minutes without an answer monaitoring opens its own incident ("cannot see systemd"); open unit incidents wait. A host without systemd stays quiet. | About 2 s (hook), 30 s (scan, recovery, crash loops) | A unit stays `failed`, restarts 3 times in 10 min, or is not back 60 s after a crash |
| Journal errors | Follows the journal at priority ≤ 3 (err), counted per source (`kernel`, a unit, a user's unit or program, a container; `logsources.py`), because `user@1000.service` and made-up unit names do not say who wrote a line. A burst is `minor` only when ≥ 10 of its lines are of kinds not reported or learned before (`logpatterns.py`: first line, numbers, ids, paths and quoted text taken out, only a hash kept), else `info`; the first 24 h only learn. Container lines (`CONTAINER_NAME`) by the level in their text, because the journald log drivers give a container's whole stderr priority err | Live, 5-min window | A source logs ≥ 10 errors in 5 min, or a pattern from the built-in or user list appears (`Name or service not known`, `Out of memory`, `I/O error`). Lines about an OOM kill that the resources detector reports by name are left out of both rules (only while it is on, with `oom`; one function in `oomkills.py` decides for both). Core dumps and the kernel's lines that the crashes detector reports are left out in the same way (`crashrules.is_reported_line`). An incident of `minor` or above clears after 15 min without a burst of its own lines (kinds not known, or known only since it began, read from the database) and without a pattern match; an `info` one after 15 min without any burst. A failed read is done again with the next check (at most 1 h back, in smaller pieces when too slow); 3 failures in a row are one incident ("cannot read the system log"). How far each read got is saved (`meta`, only after the engine took the signals of a check; after new lines, else at most every 10 minutes, and at a clean stop), so after a start monaitoring reads on, at most 1 h back. Exception: another boot id after a clean stop, a normal reboot: it starts as at a first start and not before the boot, because a shutdown is full of errors (measured: 9 of 10 shutdowns had lines matching `I/O error`). After a crash of the computer it reads on. Lines read late count at their own time, and a message about a line from before the start says when it was written. One read keeps at most 16 MiB, one message at most 64 KiB |
| HTTP probes | GET each URL from the config and from route discovery (Caddy admin API, Traefik API, container labels) | 60 s | 2 failures in a row; via proxy fails but direct works = proxy problem. The status decides and the body is not read; the whole check has one deadline (`timeout_s`). Every check is a new visitor: a new connection, no stored cookies, user agent `monaitoring/<version> (+https://github.com/kazyklas/monaitoring)`; cookies live only for the redirects of one check, by the usual browser rules (domain, path, `Secure`), so that sign-in and consent redirects work. At most 400 run at once, and the deadline starts when a check gets its turn |
| TLS | Expiry of probed certificates. Every connection (checks, messages, AI, registry) trusts the same authorities: those of this computer plus the `certifi` list (`trust.py`), so a home authority works everywhere once it is installed | 6 h | Under 14 days left |
| DNS | Resolve a configurable list (empty by default) through the system resolver and through a public resolver; flag malformed replies | 60 s | System resolver fails twice in a row where public works |
| Containers | Podman or Docker: state, health, restart count (via systemd units, the Podman API, or a read-only Docker socket proxy) | 60 s | A container exited, restarts more than 3 times in 10 min, or is unhealthy. The engine may start after monaitoring (while there is no socket, each check looks again, at most every 30 s). An engine that answered and then fails 3 checks in a row is one critical incident; containers it did not bring back are one more. A container stopped through its engine is never a problem, whatever its exit code: the engine is asked once per end (Podman 4.7+: `StoppedByUser` of its own API, and as that stays set after any `podman kill`, then also its events: no `kill` in this run is a stop, else the exit code decides; Docker: the events of that container; 2 s and 1 MB at most; 3 tries when it does not answer, and only one question per engine and check runs into the time limit). Where nobody can say, `always` and `unless-stopped` mean on purpose when it is still stopped at the next check, exit code 137 sends nothing, other codes are a crash. With those policies a crash is told only when it stays stopped; that wait happens once, not again for a new end. An open incident of a stopped container closes without "Recovered", except one that already says it exited, which only a clear answer closes |
| Resources | Every disk (see **Disks** below), each asked in its own thread so a hung network drive blocks nothing, memory, OOM kills from the journal (kernel, `systemd-oomd`, `earlyoom`) and the kernel's kill counter (kernel kills only from `_TRANSPORT=kernel` lines; the counter waits while the journal cannot be read), each kill under the name of what was killed (kills logged while monaitoring was stopped are read after the start, as for journal errors, and say when); optional Glances or Netdata as source | 60 s | Disk full (over 90 % and under 100 GiB free), out of inodes, switched to read-only, no answer for 60 s or unreadable, OOM kill |
| Crashes | `detectors/crashes.py`, rules and line reading in `crashrules.py` (no I/O). Restart: once per boot, from the newest 200 entries of `journalctl -b -1`, and one query for signs further back (at most 15 min before the end: `shutdown.target`, logind, `multi-user.target` stopping); a shutdown is any of: journald's "Journal stopped" as the last entry, `UNIT=shutdown.target` from PID 1, logind's shutdown message (one is enough: a `/var` of its own ends early, logind's message was missing in 2 of 46 boots). Without a log of that boot, or one that cannot be read (the message tells the two apart), our own clean-stop mark. A new record in `/var/lib/systemd/pstore` makes it a kernel crash. Programs: PID 1's "main process exited" (`_PID=1`, signals ILL, TRAP, ABRT, BUS, FPE, SEGV, SYS, or a dump) and systemd-coredump (`_SYSTEMD_UNIT`), paired within 2 min; only the few fields needed are asked for, never the environment or command line. Kernel rules only on `_TRANSPORT=kernel`, read from the start of a new boot; a hardware error is judged by the whole report (status word, or all lines of one firmware report), and one that was not repaired in the first 5 min of a boot joins the restart incident; EDAC counters from `/sys`. All are events that expire after 26 h, so that a nightly one stays one incident; restarts within 1 h share one incident, and the settle summary names the restart. Crashes are followers of their service (as kills are). A drive that did not answer is only shown while the drives detector has a major problem open. The journal detector leaves these lines out, and the kernel's further lines within 2 s after them unless a pattern or another detector knows them. Seen things in one `meta` row, saved after the engine took the signals; at most 20 signals of a kind per check | 60 s | Restart without a shutdown, kernel crash record, crashed program, hung task, lockup, oops, hardware, PCIe, network card or drive error |
| RAID and file systems | `detectors/storage.py`, reading in `volumes.py`: small files in `/sys/block/md*/md`, `/proc/spl/kstat/zfs/*/state`, `/sys/fs/btrfs`, `/sys/fs/ext4`, in one thread with a 5 s limit and never a second one while it hangs (a suspended pool can block). No `mdadm`, `zpool` or `btrfs`, no root; works with `PrivateDevices=` and in a container. XFS, bcachefs and f2fs have no counters: fixed patterns, anchored at the start, on the kernel's own log lines. The ZFS event daemon's line names a drive (only from `zfs-zed.service` or `zed.service`). Saved in one `meta` row, only after the engine took the signals: error counters, the empty places of NAS mirrors, the drive named by `zed`. A missing drive is a state (cause marker `drive-lost`), errors are events that expire after 24 h (ext4 and XFS share the marker of a read-only disk). A degraded array reports at every check, so a later failure does not join it: only one that opened within `cause_window_s`. An array that stops is told again in its incident (`Signal.worse`, once, remembered in the same row); that it stopped is seen by the number of missing drives, because the kernel says `broken` only while nothing waits to be written. An array joins an incident that has only log lines when it is worse than they are, and then gives it the title. Not watched: the last scrub, LVM RAID, hardware controllers, single drives | 60 s | A missing or failed drive, an array or pool that does not work, mismatches on RAID4 to 6, growing or old error counters, a kernel line about damage |
| Drive health | `detectors/drives.py` and `drives.py`: UDisks2 on the system bus is the only source (no root helper, no timer, no `smartctl`, no `smartd` log lines: three sources for the same numbers would be three times the work and the errors). Only `GetManagedObjects` and `SmartGetAttributes` (with `nowakeup`), never a self-test or a change; 30 s for the first call (it may start udisks2), 10 s for others, its own connection per round. One drive is one subject, named by model and the end of the serial number (the whole number never leaves the module). States are reported while true; events (new bad sectors, wear, old numbers) once, with no `ok`, closed by the engine after 7 days. What was seen is one `meta` row, written after the engine took the signals. A reading older than two days changes nothing. A critical drive carries the read-only disk marker, and the engine joins it only with a disk that lies on it | 10 min | failing or failed self-test (critical); value below its limit, spare blocks, too hot twice, new bad sectors or media errors (major); wear >= 90 % or old bad sectors (minor, once) |
| Graphics card | NVIDIA by `nvidia-smi`, AMD and Intel Arc from `/sys` (`gpu_sysfs.py`); a detector of its own so that a driver that hangs delays nothing else. One shared reader: an answer is good for 30 s, never a second `nvidia-smi` while one runs, 5 s limit, a process that cannot be killed is left alone; each other maker is read in a thread of its own with the same limit, never a second one while it hangs, so one maker takes nothing from the others. Extra `nvidia-smi` fields an old driver does not know are dropped and the basic ones asked again in the same reading. A card that sleeps to save power (`power/runtime_status`) is not read, because that would wake it; a card with the driver `vfio-pci` belongs to a virtual machine. NVIDIA cards that answered are remembered; the driver's `NVRM: Xid` lines from the kernel log join the card's incident and are left out of the journal detector. AMD and Intel cards are not remembered: the incident of one that is gone is closed without a message. Named by model (other makers: udev's database), with the PCI address when two are alike. One incident per card, the worst problem in the title; open problems are kept in one `meta` row, so a restart does not end them; a value that is not known ends nothing | 60 s | Over 85 °C (or the card's lower limit; never a chip in a processor); slowed by heat (of the card or its memory) or power supply at every reading for 5 min (minor, `gpu_slowdown`); fan still over 80 °C at two readings; optional `gpu_memory_percent` for 5 min; an NVIDIA card gives no answer, is missing or gone for 3 checks; an Xid error |
| Temperatures and fans | `detectors/sensors.py` and `sensors.py`: `/sys/class/hwmon`, no root and no program; each chip in a thread of its own, waited for 2 s. A processor that works hard is hot on purpose, so heat alone is no problem: a false alarm is worse than a missing one here. Display controllers are left to the graphics check, `drivetemp` values are never read (they can keep a drive awake), a suspended device is not woken, mainboard inputs never alert unless the owner gives a limit, a drive that the drive health check watches gets no second alert. Keys are `chip/label`, with the device address when two chips share a name. One subject for heat and one for fans, joined by the cause marker `heat`; open problems are kept in one `meta` row; a gap (sleep, hang) starts `for_s` anew (`CLOCK_BOOTTIME`); a missing value ends nothing. "Little to do" is counted in processors and not in percent: a game on a quarter of 32 makes them as hot as they may get. Laptops and small computers slow themselves down in every long job, so that is told once in 30 days and otherwise `info` | 60 s | Processor at most 5 degrees below its limit (else 95 °C; Raspberry Pi 80 °C) while on average less than one processor or a tenth of them is busy, for 5 min; it slows itself down (minor, once in 30 days): Intel throttle time over half of 10 min, Raspberry Pi 80 °C; memory, NVMe `Composite` or a card within 5 degrees of its own limit; the owner's `limits`; a fan of `fans` at 0 turns. Ends 5 degrees below, for 5 min |
| Swap and pressure | `/proc/pressure` (PSI), swap size and pages moved (`/proc/meminfo`, `vmstat`); the biggest memory users from cgroup v2; a value must hold before it opens and stay under half of the limit for 5 min before it clears. Memory, swap and "memory > 95 %" share a cause marker | 30 s | Memory pressure > 10 % for 3 min; drive > 40 % for 10 min; CPU > 60 % for 15 min; swap > 90 % full and in use |
| Network | Connection to outside (see **Internet** below), default route, cable of its interface, optional VPN check | 60 s; 15 s while it fails | Nothing outside answers for 45 s (3 looks); bad cable; VPN down |
| Other units | Mounts, automounts, swap, sockets, paths and timers in `failed` come with the same `ListUnits` call as services. Left out: mounts without a unit file or below `/proc`, `/sys`, `/dev`, `/run`, `proc-sys-fs-binfmt_misc.automount`, `systemd-journald-audit.socket`. The words come from a few properties, asked once per unit, all together, for at most 2 s (`unitwords.py`); `Options` of a mount is never read and user and password are cut from `What`. A failed mount has the cause marker of missing disks, so the disk and its mount are one incident, as are drives that fail together | 30 s | A unit is `failed` |
| Timers | `detectors/timers.py`: `GetAll` of all timers. A timer that fails is covered above; these three are silent in systemd. Only memory is kept | 5 min | Switched on (an active target wants it) but stopped for 1 h; its oneshot job has run for more than twice the longest time seen between two runs and more than 1 h (3 days if none was seen; a run that `Persistent=true` made up for does not count); it counts only from the last run of its job and there never was one |
| Jobs and backups | `jobs:` with an address `/ping/TOKEN` (as healthchecks.io has it), or `monaitoring job NAME -- command`, which reports to `POST /internal/job` with the hook token. The wrapper never changes what the command does, and never sends the command line. A deadline that falls into a time in which nobody could report (off, asleep, not running) moves once, so a boot raises no alarm. Kept: one row per job and its last 30 runs, at most 200 jobs, so a wrapper cannot fill the database | 30 s, and at each report | The last run failed; no good run for `every` + `grace`; a run longer than `max_runtime` |
| App events | `POST /api/events` with a per-app token | Push | The app reports `error` |
| System changes | Package and config changes: NixOS generations, apt, dnf 4, dnf 5, pacman and zypp history (rotated files too), else the RPM database; container image updates. Snap, Flatpak and rpm-ostree are not read | On change | Not an incident; recorded so diagnoses can point at it |

**Several container engines** (#98). Every entry of `sockets` that works is used, and the engines are asked at the same time. Two entries are one engine when they are the same socket file, or their lists share a container id; the later one is then used only while the earlier one does not answer. A container keeps its name; a later engine with the same name gets `name (podman)`. The state of the detector belongs to one engine, and a container is called removed only when the engine it belongs to answered without it (all known engines, when the owner is not known), so an engine that is away never produces a "Recovered". Two entries of one kind without containers and with the same set of image ids are one engine too. Details are read for about 5 s per engine and check, failing containers first, and a slow list is not waited for once another engine has answered; it is used at the next check.

**Internet** (#92, step 1). `connection.py` gives one answer: `ok` or the first broken step (link, route, router, provider). It opens a TCP connection to port 443 of `1.1.1.1` or `9.9.9.9` and sends nothing; no `ping` and no raw socket, so no new right. The error number cannot tell a dead router from a dead provider, so after a failure it reads the neighbour table through netlink. It reports only after it has worked once (a closed network must not alert). The outage is one critical incident (`network:internet`, marker `network`). A website or DNS check of something outside asks `connection` before it reports, and its failure joins; a failure of an own (private) address does so only when the broken link is also the way to it (the kernel is asked with `RTM_GETROUTE`). News of the outage that still waits for a channel when it is over is dropped: the end message says all of it. When the internet is back, a member that still fails leaves the incident and gets its own. The end message says from when to when and how many checks were affected. No model is asked about it by itself. `internet: false` contacts nobody. State that must survive a restart is one `meta` row.

**What ran is remembered** in one `meta` row (per engine: names, at most 500, and the boot id in which it last answered), written only when it changes. A name leaves after two checks that did not see it running, because an engine stops its containers at a shutdown while monaitoring still looks. A restart in the same boot treats them as seen running. After a boot, one that is there but does not run 5 minutes after the start (kernel boot id and uptime, never the clock) is one shared major incident, with the reason from `inspect`; its first signal names the others. An engine that ran containers before a boot and does not answer 5 minutes after it gets the same kind of incident, critical, that names them. Names of containers with an open incident are kept until their own engine says they are gone. The summary after a boot lists incident titles, one per line.

**Disks.** With `disks: auto` (the default) the list is made from the mount table (`mounts.py`), at most every 15 s. It is the table of PID 1 (`/proc/1/mountinfo`, which a normal user can read): in a service with `ProtectSystem=strict` the own table shows everything `ro` and the state folder as a mount of its own. The own table only answers one question: does the service see the same file system at that place? If not (for example `ProtectHome=yes`), another mount of the file system is asked, else the disk is named on the coverage page and left alone. One entry for each file system (ZFS: each pool, plus datasets with a quota), named after the shortest mount point; never network drives, loop devices, automounts, container folders, or removable drives that are not in `/etc/fstab`; at most 64. A list can hold `auto` and more paths, so a network drive is named without naming all the others; the coverage page says which ones are left out. One function (`disks.judge`) says when a disk is a problem, for the detector, the digest, the dashboard and the evidence: a share alone is not enough on a large disk, so it also needs less than `disk_free_gb` free. A disk that was switched to read-only is one whose mount is `rw` and whose file system is `ro` (or `emergency_ro`, `shutdown`). In a container every mount is `ro`, so it must have been writable before (remembered in the `meta` table). In a container `/host`, when mounted, is the computer's `/`; without it the overlay and a volume with the same numbers are one disk. A disk that leaves the list closes its open incident without a "Recovered", because nothing recovered.

**Missing disks** (`expected.py`). Expected are the local disks of `/etc/fstab` without `noauto`, `nofail`, automount or bind, and every disk that was in the list at every check for 24 hours; with a list, only its paths (there an fstab line with `nofail` counts). Never `/`, the state folder's disk or `disks_ignore`. One `meta` row (at most 64 disks) holds mount point, first sight, file system UUID and what a person decided; it is written only when it changes. A disk is missing when its mount point is in no table and its UUID or pool is mounted nowhere else; its subject is not asked with `statvfs`. The dashboard says so at once; the incident opens after 3 checks, under the same subject as "full", with one cause marker, so that the drives of one case are one alert. `/run/udev/data` (UUIDs, labels and the links in `/dev`, so an fstab line is recognised also when its mount point is a symbolic link) tells whether the drive is gone (critical) or only not mounted (major). What stands on a loop device, however deep (an image, a `systemd-homed` home), is never expected, and in a system container (`/sys` read-only in the table of PID 1) the fstab lines for devices are left out, as systemd does. The first report into an incident that is already open about the same disk is told as "Worse". `monaitoring restore` drops what is remembered about hardware (`backup.HARDWARE`), because it may run on another computer. The users of the disk (container mounts, `RequiredBy`/`WantedBy`/`BoundBy` of the mount unit) are asked once, 5 s at most. It ends on a new mount, a removed fstab line, `disks_ignore`, or Resolve by a person, which is read from the store as a resolved incident whose subject still failed. `*.mount` units are not read on their own; the 24 hours cover them.

Defaults work without configuration; the config file can override any threshold per service or turn a detector off.

**HTTP clients.** No client keeps cookies (cookies do not know ports, so apps on one machine would get each other's sessions). There are three, so that one job cannot use up the connections of another: one for checks (probes, `http_check`, route discovery, the image registry; up to 500 connections, none kept alive), one for sending (notifiers, heartbeat, pull requests) and one for the model. Every request brings its own time limit (`timeout_s` of the probe, notifier or model).

## Evidence collection

When an incident opens, the collector gathers a fixed evidence bundle before any AI runs, so the model starts from facts rather than guesses. The bundle is stored with the incident, redacted, and shown in the dashboard. A line over 400 characters is stored as its first 300 and last 100 (cut after the redaction; the site notes stay whole).

| Part | Contents | Limit |
| --- | --- | --- |
| Site notes | The user’s notes file about this host (setup, known quirks, what is normal) | 4 KB |
| Unit state | `systemctl status` and `systemctl show` (ExecStart, Result, restart count, last exit code) | Whole |
| Unit logs | The unit’s journal from 30 min before the signal until now (for a log line from before the start of monaitoring: from 30 min before that line) | 300 lines, newest kept |
| Before the restart | For a restart without a shutdown: the last lines of the boot before and its kernel lines of level warning and above, each with its time | 100 lines each |
| Host errors | Priority ≤ 3 entries from all units within ±5 min of the signal, or of such a line | 150 lines |
| Dependencies | Units it depends on and units that depend on it, with each one’s state | Whole |
| Recent change | Changes recorded in the last 24 h: NixOS closure diff, package manager history, container image updates, changed unit files. When there is nothing, it says why: no updates, a history that cannot be read, or none | 200 lines |
| Probe history | The subject’s last 60 probe results and latency | 60 rows |
| Network | DNS check results, default routes (IPv4 and IPv6), VPN status | Whole |
| Drives | For an incident about a drive, a disk or a read-only or full file system: health, temperature, wear, bad sectors, folders of each drive, without serial numbers. The same lines end `resource_snapshot` | Whole |
| Resources | Disk, memory, graphics card snapshot and the hottest temperature of each group at signal time, then who uses them (`usage.py`, `diskusage.py`): 8 services and containers by memory without file cache (plus the incident's own), 5 by processor time, 3 by swap or disk traffic only above 100 MiB or 1 MiB/s; the graphics card's programs; for a full disk the first 15 lines of what takes its space; for a kernel kill the kernel's table of processes added up by program. Before the host's log when a small model reads an incident about memory, swap, pressure or a disk | Whole |
| Containers | Container state and the last 100 log lines, for container-backed services | 100 lines |
| History | Past incidents with the same fingerprint and how they ended | Last 5 |
| Trend | From the history of the host (`history.py`), in words: memory, processor, swap, pressure above 10 %, the incident's disks and sensors and the disk that grew most, 24 h before, 1 h before and at the start of the problem. Growth and "full in N days" (at most 90) only when a straight line fits (R² 0.9, 20 rows over a third of 6 h or 7 d, more than noise, no single jump). No part with under an hour of values. The first part a small model loses | Under 1,000 characters |
| NixOS config | With a linked configuration repository (`nixos:`): repository, branch, commit, and the `.nix` lines that mention the affected services | 40 lines |

Lines are de-duplicated (repeated identical lines folded to one with a count) before the size limits apply, which keeps noisy loops from crowding out the first real error.

**The service behind a website** (#68). For a `probe:` subject, and for the website behind a `tls:` or `dns:` one, the collector asks `topology.py` what answers it: the probe's `unit:` or `container:`, a container's published port, a listening unit, or the name; for a public address it follows the proxy's route to the upstream (for the evidence only, not to join incidents). That service's units and containers join the ones of the subjects, with the same limits (3 logs, 5 states). The probe history starts with one line per website (`served by: …`, or `served by: not found; …`), so the model can tell "looked and found nothing" from "did not look". Further: after a 502, 503, 504 or a failed connection through the proxy, its state and at most 40 lines of its log (errors that name the website, then up to 10 other errors, then what else names it; when no route says that the website is served from here, only lines that name it); the page's text (one request, 10 s, 16 KiB, first 500 characters, redacted before the cut, only text and JSON, not with `http_check: off`, at most 3 pages at once); issuer and names of a certificate (in the signal of the TLS detector) with the last 30 lines of its renewal unit, or what a proxy that renews by itself (Caddy, Traefik) says about it; the other containers of a Compose project (at most 20). The added reads have one budget of 15 s together, at most 5 s of it for the listening ports.

**Who uses what** (`usage.py`). One walk down `/sys/fs/cgroup`: into every slice and user manager, and one entry for every other service or scope with all below it (a container running systemd is one entry). Memory is `memory.current` without file cache and reclaimable slab; processor and disk need two readings 1 s apart. An encrypted, LVM or RAID device and the disk below it count once. Read only on demand, in a thread of its own, one reading shared and good for 10 s, at most 5,000 groups and 5 s. A missing file is "not known". No loop, no history, no metrics with service names (their number has no limit). Command lines of processes are never read; the graphics card's program name is cut to its first word. A disk walk (`diskusage.py`) runs in a daemon thread at the lowest priority, one at a time, 10 s at most, starts at the mount point, stays on the disk (mounted Btrfs subvolumes are part of it, snapshots are not, a folder that is mounted twice counts once) and follows no link. The top folders take turns, so that a slow drive does not spend all the time in the first one. The answer names the folders that were not finished and says how much of the disk is in use next to what was counted: without root, inside a container, or with deleted files that are still open the walk sees only a part. A kernel kill's `oom-kill:` line (Linux 4.19) says which group the program was in and which group was full; the incident's subject stays the program name.

Which unit listens where comes from `listeners.py`: a dump of the listening TCP sockets through `NETLINK_SOCK_DIAG`, whose `INET_DIAG_CGROUP_ID` is the inode of a folder below `/sys/fs/cgroup` (cgroup v2, Linux 5.7). No root and no other program; it needs `AF_NETLINK` in the unit's `RestrictAddressFamilies`. It is read at the start, every 5 minutes and before a collection, and kept in `meta` (500 entries, 30 days; written when it changes, else hourly), because a service that is down no longer listens. A new holder of an address and port replaces the old one. When nothing can be read (old kernel, cgroup v1, a container that sees only its own group), nothing is found this way and nothing else changes.

**What the model gets.** Small local models read a few thousand tokens, and Ollama drops the beginning of a longer prompt without an error, the instructions included. So the size is decided before sending. The window of an `openai` server is `context_tokens`, else what `GET /models` or Ollama's `GET /api/ps` says (under 1,024 not believed; an Ollama that has not loaded the model is first asked to, with `POST /api/generate` and no prompt, within the run's time and once per model), else 4,096 (an Ollama where that failed), 8,192 (own network) or 128,000 (hosted). With a known window the answer gets at most a third of it; with an assumed one the answer keeps `max_tokens` and the text is made smaller, since models that think first need the room. Logs are counted at 2 characters for a token. `anthropic` and `claude-code` get at most 100,000 tokens of evidence. A pure function (`fit`), run in a thread so that megabytes of logs do not stall the program, chooses (site notes are read up to 4 KiB, only from a normal file, and say when they are longer): shares for signals and unit state, the failed unit's log, containers, host errors and the rest, unused room going to the next, site notes at most a quarter; of a log first one line of every kind (the journal detector's pattern; errors and rare kinds first), then the newest, in the order of time with gaps marked. Merging is stricter than choosing: only lines that differ in times, ids, addresses, process numbers, durations, long numbers or client ports are one line, because "status 200" and "status 503" are two errors. A low token count means a cut only when the window is not known to hold the text; with an assumed window a shorter text is sent once and the smaller window is remembered only when the server counts that one in full. A refusal as too long takes the limit it names or halves the text, at most twice. All tries of one run share `timeout_s`. Tool runs replace the oldest results when they grow too large; the chat keeps the newest messages and gives an earlier diagnosis at most a quarter of the window. What was learned lives in memory for 24 h. The quote check compares with what the model saw, and the incident page says when that was not all.

## AI diagnosis

Diagnosis runs in two tiers: a default model on every incident (up to a daily limit for a paid one), and an optional stronger model when the default answer is not good enough. Both return the same structured result, so the dashboard and notifications do not care which one answered.

### Providers

| Provider | Covers | Tools | Default role |
| --- | --- | --- | --- |
| `openai` | Any OpenAI-compatible API: Ollama, llama.cpp server, vLLM, LM Studio, and hosted ones such as OpenAI or OpenRouter | Function calling when the model supports it, else one pass with the evidence only; over chat completions, or the Responses API where a model needs it | Tier 1, pointed at a local server |
| `anthropic` | Anthropic API with the user’s API key | Function calling | Tier 2 |
| `claude-code` | The Claude Code CLI in headless mode, if installed and logged in on the host | Read-only tools served over MCP | Tier 2, alternative to `anthropic` |

Any provider can serve either tier, and each tier may list `fallbacks`: further providers tried in order when the one before fails (an error, a timeout, no login, a used-up subscription limit, an unusable reply). A host without a Claude subscription points tier 2 at OpenAI, OpenRouter or any other OpenAI-compatible API instead; a host with one keeps `claude-code` first and an API key behind it. Each attempt is stored and shown; fallbacks do not count against the tier 2 budget. Keys come from a file (`api_key_file`) or an environment variable named in the config (`api_key_env`), never from the config itself.

OpenAI's newest models call tools only over the Responses API, which local servers mostly do not have. So the `openai` provider speaks both (`api: auto | chat | responses`, default `auto`): one class, and two small shapes (`openai_shapes.py`) that only build the request, read the answer and add tool results. `auto` starts with `chat/completions` and changes to `/responses` only when a refusal (400, 403, 404 or 422) names `v1/responses` or the Responses API. Such a refusal often names the tools too, so it leaves nothing out. The change is made only before the first tool call of a run, and is remembered for 24 h once `/responses` has answered; if `/responses` answers 404 or 405 (a gateway that only knows chat), the run goes on over `chat/completions` without what was refused, with one warning in the log, because an answer without tools is worth more than an error. What is left out is remembered per interface. Over `/responses` every request has `store: false`, so OpenAI keeps no evidence; the server's output items, encrypted reasoning included, go back unchanged with the next step. A cut without a word is only looked for on `chat/completions`.

The `openai` provider meets servers of many makes, so the server's error text decides what happens. A text about the length of the prompt (or of the answer) drops nothing: the request is sent once more with `max_tokens` 1500, because some servers take the answer out of the context, and then the evidence is shortened (see **Evidence collection**). One that names `max_tokens`, `temperature`, `response_format` or tools leaves out, or renames to `max_completion_tokens`, only that; an unknown 400 or 422 leaves out the tools, then JSON mode. At most 5 such retries per call. A part is remembered, for 24 h, only when the same request worked without it, so an unrelated error changes no later request. A cut-off answer (`finish_reason: length`) is used if its JSON is complete, else asked once more with twice `max_tokens` (default 4000; a cap, so it costs nothing until used); the chat shows the partial text. 429, 502, 503 and 504 wait for `Retry-After` (at most 20 s, 5 s without one) and try once more; a used-up quota does not. Replies are read to at most 8 MiB. An error says what happened, the server's words (redacted, then cut to 200 characters, without key and address) and one hint; of the address it shows at most host and port.

The `anthropic` provider streams every request, so a long answer is not an idle connection. `timeout_s` bounds one whole run (requests, tool calls, one more try), and the SDK's own retries are off: a timed-out request may already be billed, so it is never sent again. Only 429, 500, 502, 503 and 529 (also as an error inside a stream) get one more try, after `Retry-After`, if that fits. Where a second request will read it (a run with tools, a chat question), the first user message with the evidence is marked with `cache_control`, plus the top-level mark for the growing part; tools, system prompt and evidence stay byte for byte the same during a run. A one-pass diagnosis writes nothing, since a write costs a quarter more than plain input, and a chat question cannot read a diagnosis's cache (other system prompt). A prompt refused as too long, or a window that is full before the answer is complete, goes back to the diagnoser, which builds a shorter text (see **What the model gets**) and counts what the thrown-away try cost. A 400 that names `effort` or `fallbacks` drops that part, once each, for as long as the provider lives: there is no list of model names to keep current. `effort` is `high` for a diagnosis and `low` for a chat question unless set. The default model `claude-opus-5-6` needs 30-day data retention; accounts with zero data retention set `claude-opus-5-5`. Token metrics split input, cache writes, cache reads and output.

`claude-code` is how a Claude subscription without API access is used. Its login comes from, in order: `config_dir` (a Claude Code config folder with a subscription login, passed to the CLI as `CLAUDE_CONFIG_DIR`, with inherited API key and token variables dropped so the subscription is really what gets used); a key file or variable holding a `claude setup-token` token (one year, never refreshed) or an API key; else the CLI's own login for the service user. `config_dir` excludes the key options. The CLI refreshes a subscription login by writing a new `.credentials.json` (owned by the writer, mode 0600), and the refresh token is single-use. Three rules follow, and monaitoring checks them before every run, failing over to the next provider if one is broken: the folder must be writable (a read-only copy would spend the refresh token without saving the new one and log out every user of the folder), the credentials file must belong to the user monaitoring runs as (a refresh by another user would lock the owner out), and it must not be a symlink (the CLI refuses those). Copies are never recommended, since a copy forks the refresh token. The supported setups are a login of the service's own, or the user's own `~/.claude` shared read-write when monaitoring runs as that user (rootless Podman with `keep-id`), which is as safe as a second concurrent Claude Code session. A third setup, chosen for owners who want the service on their own login: **copy in, keep separate**. `credentials_seed_file` points at the owner's `.credentials.json` (read-only to the service); before every run monaitoring copies it into its own folder (`config_dir`, default `<state_dir>/claude`) when that has no login or the seed holds a different one (tracked by a SHA-256 sidecar, never the secret), keeps the copy the CLI refreshed while the seed is unchanged, never replaces a working copy with a blanked one, and never writes to the seed. The accepted trade-off: copy and original share one refresh token, so a refresh on one side can log the other out; a re-login on the owner's side heals the service at its next run. On NixOS, `services.monaitoring.claudeCredentialsFile` alone wires it: a root path unit copies the owner's 0600 file into the state directory when it changes (started as root, but reading the file as its owner with `setpriv` after refusing symlinks, other owners and files over 64 KiB, so a planted link cannot make root hand over another file), the module injects `config_dir` and `credentials_seed_file` into every claude-code provider in `settings` and puts the (unfree) `pkgs.claude-code` on the PATH. In a container the seed is a Podman secret owned by the image's uid. Problems are reported, not just failed over: a startup warning and a per-provider status on the Settings page (CLI found and version, seed readable, login copy present, last error, a hint). Every user of the machine can read a program's arguments, so the run's MCP configuration (with its key) and the system prompt reach the CLI as 0600 files in a 0700 folder per run below the state dir (else the temporary folder), removed when the run ends and, after a crash, at the next start; `/internal/mcp` does not also check which process or user asks, because nobody else can have the key and it ends with the run. A cancelled or timed-out run ends the CLI and its process group. Whatever folder is used, only its login is: the CLI runs with `--restricted`, `--setting-sources ""`, `disableAllHooks` and `--disable-slash-commands`, in an empty working directory under the state dir, so the folder's hooks (shell commands), plugins, skills, settings, CLAUDE.md and auto-memory never run or reach the prompt; this keeps "nothing runs on the host" true even with a shared `~/.claude`. `--bare` would also do that but never reads a subscription login. A `claude setup-token` token is the recommended option for unattended use. On NixOS the service user differs from the owner, so the module offers `claudeConfigDir` (made writable through the sandbox, and refused under `/home`, `/root` and `/run/user`, which ProtectHome keeps read-only) for a login of its own rather than access to the owner's home.

Tier 1 targets one pass under 60 s (no tools, unless it may propose a NixOS fix, see Read-only tools); if the model server is busy, the request waits up to 2 minutes, then escalates or ships a “no diagnosis yet” notification. Tier 1 has a daily limit for models that can cost money (not at home): 50 runs a UTC day that monaitoring starts by itself; `models.default.daily_budget` sets a number for every model, `0` means only on request. Over the limit the message goes out at once and says so, and tier 2 is not asked in its place. What a person asks is never limited. A run is counted when it starts, so a killed process cannot lose a paid request. Many problems at once: evidence is collected for four incidents at a time, and two questions run at a time. What monaitoring asks by itself waits in a line of its own, so a person who asks waits for one running answer, not for all that wait. Tier 2 is off by default. When enabled it runs if tier 1 confidence is under 0.6, severity is critical, the same fingerprint recurs within 24 h, or the user asks for it. Limits: 15 tool calls, 5 minutes, and a daily run budget, checked when a run starts and not when it gets in line.

### Read-only tools

The model never gets a shell. Each of the ten tools is a fixed operation with validated arguments, run by monaitoring (the `nixos_*` tools come on top):

| Tool | Does | Arguments |
| --- | --- | --- |
| `unit_status` | Unit state over D-Bus | Unit name matching a known unit |
| `unit_logs` | Journal for one unit | Unit, time window ≤ 24 h, max 500 lines |
| `search_logs` | Journal search by pattern, matches in time order | Pattern, window ≤ 6 h, newest 200 matches |
| `http_check` | GET with timing | A watched website (its path or a health path), a container port or proxied address of this incident (health paths); `diagnosis.http_check: loopback` adds all of loopback, `off` removes the tool |
| `dns_check` | Resolve via system and public resolvers | A name monaitoring asks for anyway, or one the model was given in this run |
| `container_info` | State and recent logs | Known container |
| `recent_changes` | Recorded package and config changes | Time window |
| `resource_snapshot` | Disk, memory, GPU | None |
| `top_usage` | The 15 services and containers that use most (cgroup v2) | `memory`, `cpu`, `io` or `swap` |
| `disk_usage` | The 20 biggest folders, two levels, of the disk a watched path is on; system log, container engine and NixOS generations on that disk | A watched disk path, exactly |
| `nixos_list_files`, `nixos_read_file`, `nixos_search` | The linked NixOS configuration repository (only with `nixos.enabled`) | Paths inside the checkout, never `.git`, no symlinks out; plain-text search |

**What `http_check` and `dns_check` may reach** (`reach.py`). Both can send data to another machine or touch a local service, and a log line written by a stranger can ask the model to do so, so the code decides, not the prompt. It applies to every provider, `claude-code` included, because all go through the same tool session.

`http_check` (`diagnosis.http_check`, default `probes`) opens: a watched website (same scheme, host and port; the probe's own path and query, the same path without the query, or one of `/`, `/health`, `/healthz`, `/ready`, `/readyz`, `/livez`, `/api/health`, `/ping`, `/status`); a port published by a container of the incident's service, or the upstream of a proxy route of one of its websites, with those health paths. `loopback` adds every port and path on loopback, `off` removes the tool. monaitoring's own port on this machine is refused in every mode and spelling; odd spellings of IP addresses, backslashes, spaces and control characters are refused rather than interpreted. The request is put together from the checked parts. A refusal lists up to 15 allowed addresses, without queries.

`dns_check` looks up a name that monaitoring asks for anyway (probe hosts, `detectors.dns.names`, watched certificates, model and notifier servers except apprise, `server.public_url`), or one that stands as a whole in what the model was given in this run: the evidence as it was sent (after shortening), the results of earlier calls, a person's chat messages. What the model wrote does not count: its answers, the stored diagnosis, and names it put into call arguments before it was given them, so an echo ("nothing found for x") opens nothing. The name goes to the resolvers in lower case. A model can still choose among names that others planted in the logs, which carries a few bits; that is accepted.

One tool writes, and never to the host: with `nixos.pr_enabled`, every tier in `nixos.pr_tiers` (default both, every provider of each chain) gets `nixos_propose_fix`. Tier 1 on `tools: auto` gets it together with the three `nixos_*` read tools and no host tools, so a small local model can propose a fix without being handed the full toolset; its prompt says to propose only when the evidence shows the cause is in the configuration and the model is sure of the change. It takes exact-text edits, pushes them to a new branch `monaitoring/<host>/incident-<id>` (never the base branch, never forced, never an existing branch) and opens a pull request on GitHub or Gitea/Forgejo, or a merge request on GitLab, for a person to review. One per incident across all tiers: once a request exists (in the repository's record or a stored diagnosis, so also after a restart), no tier gets the tool again for that incident, and later runs are given the link instead. A daily cap (3) shared by all tiers, and edits holding redacted text or a known secret are refused. The forge is detected from the repository host or set with `nixos.forge`; the token comes from `nixos.token_file` and goes to git as a host-scoped HTTP header through the environment, never into a URL or a log.

### Output

```json
{
  "summary": "Bank sync fails because DNS lookups fail",
  "probable_cause": "Router 192.0.2.1 returns malformed EDNS0 replies; glibc rejects them",
  "confidence": 0.85,
  "severity": "major",
  "evidence": [{"source": "dns_check", "quote": "malformed message packet"}],
  "related_change": null,
  "suggested_fix": ["Use a public resolver instead of the router"],
  "verify": ["getent hosts example.com"],
  "affected": ["finance", "nix-daemon"]
}
```

Every evidence item must quote text that exists in the bundle or a tool result; monaitoring checks the quotes and lowers confidence for any it cannot find. That keeps invented causes visible. Prompts and the output schema are versioned in the repo. A test set ships in the package (`evals/`): made-up incidents with their evidence and a known answer, among them ones where the right answer is "I do not know" and ones where a log line gives orders. `monaitoring eval` asks the configured model about them the way a first diagnosis does (without tools, shortened the same way to what the model can read, which the report says) and scores with plain code; the numbers compare models and promise nothing about real problems. Replayed real incidents are not part of it yet.

## Incidents and notifications

An incident is one problem, however many signals it produces. Each signal gets a fingerprint (source + subject + normalised message, with numbers, IDs and timestamps stripped); a signal whose fingerprint matches an open incident joins it instead of opening a new one.

Correlation rules on top of fingerprints:

- Signals within 5 minutes that share a cause marker (DNS failure, disk full, OOM, a full memory, Tailscale down, a NixOS switch) are folded into one incident, listing each affected service. The signal that opened it gives the title. One exception: when the first signal of a source to join an incident that something else opened says more exactly what happened (an OOM kill that names the program), it takes the title over. A new title alone sends no message.
- Symptoms of one **service** within 5 minutes are one incident (#45). A service is a compose service, a container, or a unit; `topology.py` works out which one a container, unit, log, OOM kill or probe belongs to, from what the detectors read anyway (container labels, published ports and addresses, unit names, the probe's `unit:` or `container:` key, its URL, its name). Docker does not list the ports of a container that does not run: for those seen only stopped, its details (`HostConfig.PortBindings`) are asked once per container, a few at a time (4 at once, 50 and about 1 s per check, a failed one again after 5 minutes). One that was never seen running may be an old one, so a match by its port gives way to a match by name. Nothing is stored; containers that are gone are remembered in memory (500). An uncertain match is no match: two problems in one incident are worse than two messages. A symptom joins an incident that is only about its service, or one in which the service already fails with something at least as telling (OOM kill, then container and unit, then probe, then log), so a crash does not disappear in a DNS incident. It never joins a muted incident, a muted thing never joins, and a failure to resolve a name says nothing about a service. A probe says nothing about another probe: when another probe of the service fails there, a new one joins only if a container or unit of the service fails too (or did within 5 minutes), or the outage is younger than 5 minutes; else it is told on its own. The most telling failing symptom gives the title, without a message of its own; an incident with several things that reopens takes the title of what reopened it. A symptom within 5 minutes of a recovery that was not told yet opens that incident again silently and counts no bounce (never for a log or an OOM kill, which cannot say "ok" again). When nothing of the service that can say "ok" fails any more, its log errors and OOM kills are cleared too. Log lines written before "Recovered" is sent belong to that outage and only go into the history (a service logs errors while it starts). An OOM kill read before then goes into that incident and gives the title, so the "Recovered" names the reason; later, or if the incident is less severe than the kill, it is told as before. A muted incident swallows neither. A probe of this computer also belongs to the unit that listens on its port (`listeners.py`, see **Evidence collection**) when exactly one fits; containers come first. A website on port 80 or 443 here whose proxy route is known does not join the proxy.
- A subject that fails and recovers more than 3 times in an hour is marked flapping: one incident, one notification.

*Diagram: One problem is one incident, from first signal to resolved (incident lifecycle · 4 states)*

+ Open · signal arrives · evidence collected
+ Diagnosed · local, then Claude · notification sent
+ Recovered · signal cleared · recovery push
+ Resolved · 30 min quiet · or by hand
+ Acknowledge and mute change who gets notified, not the state.
+ Open → Diagnosed
+ Diagnosed → Recovered
+ Recovered → Resolved
+ Recovered → Open: signal returns within 30 min (3 times in 1 h = flapping)
+ Diagnosed → Diagnosed: escalate or ask a follow-up

A recovered incident that fails again within 30 minutes reopens instead of starting a new one, so a flaky service produces one incident, not dozens.

### Notifications

Notifiers are plugins; several can be on at once, each with a minimum severity. The severities are `info`, `minor` (the default minimum), `major` and `critical`. `info` is shown and counted, not sent: no diagnosis starts by itself, it is in no start-up or settle summary, and it is not an open incident on the overview. When an `info` incident gets worse, nobody has heard of it, so it is an `opened` event and its outage starts then (`down_since`).

| Notifier | Why |
| --- | --- |
| ntfy | Self-hostable push with action buttons; the recommended default |
| Gotify | Common self-hosted alternative |
| Apprise | The long tail in one library: Rocket.Chat, Mattermost, Zulip, Signal, SMS gateways and many more |
| Webhook | JSON POST to any URL: Home Assistant, n8n, an agent’s task queue |
| PagerDuty, incident.io, Jira Service Management, Splunk On-Call | On-call tools: one alert per incident, triggered and resolved by a stable key, so a recovery closes the page |
| Slack, Discord, Microsoft Teams, Telegram, Pushover, Matrix, email | The chat, push and mail channels most teams and self-hosters already use, with native formatting (Block Kit, embeds, Adaptive Cards, HTML, threads) |

Each entry has a name (`name`, else the type, then `ntfy-2`, ...), and stored messages belong to it. At each start the entries of the last run (table `notifiers`) are matched one to one with the config, in one transaction: first by a keyed hash of the entry (HMAC, key in `notifier-key` in the state directory, so a topic cannot be guessed from the database), then by a chosen name and type. An entry with a chosen name that neither finds is gone. The rest without a chosen name are paired per type, in order, if as many are left on both sides (the new entry may have a name). Matched rows follow the new name. Rows of an entry that is gone are `cancelled` if waiting, and kept under `<name> (removed)`; a message to the wrong place is worse than a cancelled one. Nothing is sent, queued or cancelled by name until this has been saved. Given-up messages count against health only for notifiers in the config, and a test message that gets through clears them.

A notifier at a new place (no entry of the last run had the same keyed hash: added, replaced, or its address or key corrected) hears what is open now (#153). The same transaction that saves `notifiers` writes, in the table `unheard`, every incident that is not resolved and that no waiting message of this notifier is about. An entry paired by name or order while either side has no hash (no key file) is not new, and neither is any entry at the update from a version without the table. In normal use `unheard` is empty. About a minute after the start, and not during a settle period, the sweep tells each chat channel and webhook one list (`open_problems`) of its unheard incidents that are open, known to be down, not muted and at least `min_severity`; an on-call tool gets the normal `opened` for each. The list is built again before every try, its rows leave `unheard` only when it was sent (with the "Recovered" for one that ended on the way, in the same transaction), and a list that still waits at a start is written anew. A list that was refused for good or given up is written again after 24 hours at the earliest. A message that says something is down (opened, reopened, escalated, flapping, the start-up summary) is sent as usual and clears the row; other news (recovered, a new cause) is not sent to a chat channel about an incident it has not heard of. On-call tools get every resolve.

Native integrations exist where they add something Apprise cannot: resolve and de-duplication for on-call tools, rich formatting with a link to the incident, Retry-After handling, and error text that names the cause without the secret. Apprise stays for the long tail. Integrations follow what is current: Teams uses Workflows webhooks (Office 365 connectors were retired in 2026), Opsgenie is reached through its successor Jira Service Management (Opsgenie ends on 5 April 2027; the same alert API can point at Opsgenie until then), and Grafana OnCall OSS (archived in March 2026) is not supported.

Every message carries a link to the dashboard: an incident to its page, a message about several to the incident list, the digest to the digest page, a broken notifier to Settings. The address is `server.public_url` (a notifier's `base_url` wins). It is added when a message is sent, not stored, so rows that waited through an update or a restart get it, and nothing is sent again or changes who a notifier is. Without the setting there is one guess: a reverse-proxy route that leads to monaitoring's own port on this computer, if there is exactly one and the dashboard answers to that name. Only a route that is about nothing but the host counts (the whole Traefik rule is `Host`, with harmless middlewares; in Caddy the host is the only matcher and nothing before the proxy rewrites or answers), and everything the code does not understand means no guess. An example address (`example.org`, `example.com`) counts as not set, with a warning; `0.0.0.0` and `::` are refused; names are turned into their DNS form as `httpx` does it. There is no guess from the host name: on a phone such a link often leads nowhere, and a dead link is worse than none. The dashboard does not work below a path (its addresses are absolute), so such an address is refused; an older `base_url` that does not fit is kept with a warning, so that an update never stops the start. What is wrong with one of the two addresses is a problem of the config check, so the terminal, the log and Settings say it the same way (a loopback address is only a hint). The test message of `check-config --send-test` and of the button are built by the same code with the same address; for it the command reads the reverse proxy once. The start-up alarm has no guessed or configured link, since nothing serves the dashboard yet. A pull request of the AI is in the message of its diagnosis (`Proposed fix:`) and survives cutting; the text of the pull request itself has no link to the dashboard, because the repository may be public. Settings shows the address and its source, and offers the config lines when the dashboard is opened under an address other devices can use; nothing is stored.

On-call tools get a different stream from chat channels. They are triggered on open, reopen, escalation, flapping and a new diagnosis, all with the same key (`monaitoring:<host>:<incident id>:<opened at>`, so two hosts or a reset database never merge alerts), and resolved on recovery, on a resolve by hand, on a recovery while muted (a page raised before the mute must not stay open), and when a push-style incident is closed without a recovery after `expire_after_s` (an `expired` event that only on-call tools receive). Incidents that are resolved after staying recovered, and retention, which deletes only resolved incidents, need nothing more: their page was resolved at the recovery. They never get the daily digest or the start-up summary: a page wakes someone up, and for the same reason their `min_severity` defaults to major (minor for every other notifier; an explicit value wins). Like every human-facing notifier they only get the latest state of an incident, and a retried trigger or resolve is harmless because the tools de-duplicate by key.

| Event | Priority | Message | Actions (where supported) |
| --- | --- | --- | --- |
| Opened, critical | Urgent | Summary + probable cause | Open, Investigate deeper, Mute 24 h |
| Opened, major or minor | Default | Summary + probable cause | Open, Investigate deeper |
| Diagnosis improved (tier 2) | Default | New cause + fix | Open |
| Recovered | Low | “Recovered after 14 min” | Open |
| Daily digest | Low | Incidents in 24 h (all `info` ones in one line), services that restarted by themselves, what the AI used on the last full UTC day, warnings, certificate and disk status | Open dashboard |

Rules: the engine records what the user last heard about each incident (`user_state`: down, recovered, or nothing yet) and speaks only when that changes. An incident notifies when it opens, when severity rises or the diagnosis changes, when it comes back after the user was told it had recovered, and when it recovers; failures that repeat while the last word is already "down" stay silent. A recovery push waits a hold-down (2 minutes, doubling with each reopen in the last hour, 30 minutes once flapping) so the last push never says "recovered" while the thing is down. The second reopen within an hour is flapping: one notice, then silence until it has been stable. Muted things still record incidents but stay silent; an incident that opened while muted and is still down when the mute ends is announced then. Muting an incident lasts as long as that incident, and a mute on a watched thing (`source:subject`) is listed and cleared through `/api/mutes`. Push-style sources (apps, and units when D-Bus is unavailable) that go quiet are closed after `expire_after_s` without a "recovered" push, since nothing is known to have recovered (an open on-call page is still resolved). Notifications go through a database outbox and are retried for 24 hours. A new incident's alert that waits for its diagnosis (`diagnosis.notify_wait_s`, at most a day) is written there at once, with the plain text and a later due time, so a crash or a power cut cannot lose it; the diagnosis rewrites the row and makes it due. News that sends or ends something (recovered, escalated, reopened, flapping, expired, a new cause) makes it due first; a failure only seen again rewrites it from the incident as it is now and keeps the due time. After a start every waiting row is due at once, since no diagnosis can arrive for it. Resolving or muting by hand takes a waiting alert back. A row that is already due is never changed. Each notifier is delivered to on its own, so a slow or dead one delays no other: one send is limited as a whole (30 s, or a higher `timeout_s`), and after a time-out, connection error, 5xx or 429 the whole notifier rests (20 s, doubling, at most 5 minutes; a `Retry-After` up to 15 minutes), a new alert cutting the rest short once the last try is 30 s old. When one message gets through, the waiting ones follow at once. There is no summary of delayed alerts: it would be one more message that can fail. A row becomes `sent` only after the answer, so a crash sends it again (better twice than never). A clean stop must not do that: the outbox begins nothing new and gets 3 s to finish and write down what is on its way, one row per notifier, while the other tasks end. What takes longer stays `pending`. The 3 s are part of the 5 s the tasks get, so that the whole stop stays below the 10 s after which `docker stop` kills. A message about a higher severity whose title still names the first problem adds `New:` with the title of what came.

A refusal (any 4xx but 408, 425 and 429, and errors of the same sort, such as a mail server's 5xx) is about the channel too, not a reason to drop the message: a reverse proxy answers 404 while the service behind it restarts. The message is kept and the notifier rests 30 s, 2 min, 5 min, then 15 min, slowly because a wrong key makes every try a failed login. The retry limit of 24 hours is the same for all failures. A service may also refuse the words of one message, so there is a short form (title and "The details are in monaitoring."): sent at once after a 400, 413, 422 or the like, and as the third try of a message that was itself refused twice with a 403 or without an HTTP status. Never after 401 or 404, and never for a message that was not refused. Webhooks are read by programs: no short form, and an event answered with 400 or the like is given up at once, so it does not hold up the incident's later events.

A notifier with at least 3 failed tries over 5 minutes or more and nothing sent is "not working" (the count, so that a computer that slept after one failed try does not count as hours of outage): health says `degraded`, the heartbeat stops, the dashboard and a metric show it, and the other notifiers (never on-call tools) get one warning a day, decided after a failed try so that a network that comes back does not cause a false one. Whether a warning was sent is read from the stored rows, so it survives a restart. The rest of the notifier's state is kept in memory only; after a restart every waiting message is due at once. `GET /api/health` also reports `degraded` (with HTTP 503) when a notifier in the config gave messages up and has not delivered or passed a test since. Per incident, a human-facing notifier (ntfy) only gets the latest state, so a stale "down" never overtakes a newer "recovered"; machine consumers (webhook) get every event, in order (except ends and new causes of incidents they never heard of, above). Error text is limited to the status code, the exception class and the service's own reason with URLs and token-like strings removed, never the URL, because notifier URLs are secrets. *Resolve* means "dealt with": if the thing still fails, the next signal opens a new incident; use mute to stay quiet. A systemd unit that is still `failed` or crash-looping cannot be resolved (409), because the next scan would reopen it within 30 s; fix it and `systemctl reset-failed` it first. Problems that already existed when monaitoring started (failed units at the first scan) open their incidents silently and are announced in one summary push. After a host boot or a NixOS rebuild the same summary waits for the end of a settle period (15 and 5 minutes): incidents open, but nothing is sent, paged or diagnosed until then, and what recovered meanwhile is never mentioned. A watched thing can also be muted forever.

## Dashboard

The dashboard answers one question at a glance: is anything wrong right now, and why. monaitoring serves it itself (default port 9130), so it works on its own or behind any reverse proxy. It updates live and works on a phone, since most visits will come from tapping a notification.

*Diagram: The overview leads with what is wrong and why (overview page · wireframe with an example host's services)*

+ monaitoring · example host · Overview Incidents Services Digest Settings
+ 1 open incident · finance sync failing: router DNS returns malformed replies
+ SERVICES
+ home
+ jellyfin
+ immich
+ nextcloud
+ paperless
+ vaultwarden
+ gitea
+ grafana
+ postgres
+ ollama
+ finance
+ Each tile: status dot, response time, 24 h uptime bar.
+ OPEN INCIDENTS
+ finance · major · DNS lookups fail via router · since 11:42 · confidence 0.85
+ HOST
+ CPU · RAM · disk · last NixOS switch · cert expiry
+ GRAPHICS
+ temperature · load · memory · power · fan

The banner carries the answer; the service grid and host panel confirm everything else is fine. On a phone the same parts stack: banner, open incidents, then the grid.

Service links come from the same reverse-proxy routes as the probes: each route keeps its public URL (scheme as the proxy serves it, host, path prefix) next to the upstream it probes. A link belongs to the probes of that upstream and, by exact case-insensitive name (a unit's `.service` left off), to the unit and the container of the same name; there is no fuzzy matching, since a wrong link is worse than none. `link:` on a probe and the `links:` map in the config replace discovered links for a name. Only http(s) URLs are shown, without user names or passwords.

### Pages

| Page | Shows | Actions |
| --- | --- | --- |
| Overview | Status banner (all good / N open incidents, `info` not counted); one line each for log sources with known errors and for the learning time; a grid of every service with status dot, response time, 24 h uptime bar and an open button when the service has a link; open incidents with their one-line cause; host vitals (CPU, RAM, disk, the hottest temperature of each group, with all sensors and fans on click), each with a line of the last 24 h and a larger chart on click (24 h, 7 d, 30 d, with marks where problems began); a box for each graphics card (temperature, load, memory, power, fan, slowing down or asleep); last NixOS switch; certificate expiry; one line with how many areas are watched | Click any tile or incident; open a service's own page in a new tab |
| Incidents | Open and past incidents, newest first; filters by service, severity, state, date | Bulk resolve, mute |
| Incident detail | Header (service, severity, state, duration); diagnosis card (summary, cause, confidence meter, fix steps with copy buttons, verify commands); a card with the values of the host around the start; timeline of signals, diagnoses, notifications; evidence tabs (logs with error lines highlighted, unit state, changes, probes, tool calls Claude made) | Investigate deeper, Acknowledge, Resolve, Mute, Ask a follow-up |
| Service | Its links (where to open it), 30-day uptime and latency, current probe results, last 200 log lines, its incidents | Mute, change thresholds |
| Images | Every Podman/Docker image: reference, image ID, age, size, containers using it (marked when one runs an older image than the tag), newer version (same major, and a higher major), status (`up_to_date`, `update_available`, `pinned`, `local`, `unchecked`, `unknown`) with the reason; filters all / newer image / newer versions / recreate / in use | None |
| Digest | The daily digests as a feed | None |
| Settings | Detectors and thresholds (read-only, from the config file), mutes, tier 2 budget used today, the daily limit of tier 1 and what each model used, notifier test, app tokens, what the config check found, and what is watched and what is not, with why and what to do (`coverage.py`: one area per source, built only from what the checks know, so a detector that was left out is still listed) | Test notification, clear mute, hide or show a suggestion |

### Interactions

- Live: Server-Sent Events push new signals, state changes and streaming diagnosis text; no manual refresh.
- Ask a follow-up: a chat panel on the incident page. Questions go to the same tier that diagnosed, with the evidence bundle and read-only tools.
- Deep links: every notification opens its incident page directly (see Notifications).

### Visual direction

- Dark first with a light theme, following the system setting: near-black background, one accent colour, subtle panel borders, monospace for logs, commands and numbers.
- Colour only for status: green healthy, amber degraded, red down, grey muted or unknown. Everything else neutral, and status is never shown by colour alone (icon and word too).
- Dense but calm: the overview fits on one laptop screen without scrolling; on a phone it stacks into banner, open incidents, service grid.
- The diagnosis is the hero of the incident page: large plain-language cause first, evidence below it.
- No external assets: fonts, icons and scripts are bundled, so it works offline and leaks nothing.

### Demo

`monaitoring demo` shows the dashboard before anything is set up. It is the real API, the
real store and the real engine on made-up data, on port 9131, with the database in memory.
The detectors, HTTP clients, notifiers and model providers are not switched off but never
built, so a mistake in a setting cannot make the demo watch, send or connect. It reads no
config and writes no file. The admin key is the word `demo`, checked by the demo itself;
`auth.py` has no switch for it. The pictures on the website are made from it
(`scripts/screenshots.mjs`), so they can be made again after a change.

## Data model and API

One SQLite database (WAL mode, schema versioned with `PRAGMA user_version`) in the state directory holds everything: `/var/lib/monaitoring` for a native install, a `/data` volume in a container. Probe results are kept at full resolution for 7 days, then as hourly aggregates for 90 days; incidents and diagnoses are kept for 1 year. All retention periods are configurable, from 1 to 3650 days or `forever`, which rolls up or deletes nothing.

### Tables

| Table | Key columns |
| --- | --- |
| `services` | name, kind (route, unit, container), upstream, unit, container (arrives with discovery; until then mutes live in `mutes`: key, until, by) |
| `probe_results` | service, ts, ok, latency\_ms, status\_code, error |
| `signals` | id, ts, source, subject, status, severity, message, cause\_marker, fingerprint, details (JSON), incident\_id (a steady failure is logged on change and hourly, not on every check) |
| `incidents` | id, fingerprint (for history), title, severity, state, opened\_at, down\_since, recovered\_at, resolved\_at, ack\_by, flapping, user\_state, muted\_until (incident-level mute); the watched things of an incident are rows in `incident_subjects` |
| `diagnoses` | id, incident\_id, tier (1, 2), provider, model, started\_at, duration\_ms, tokens, status (running, done, failed, limit), result (JSON), tool\_calls (JSON), quote\_check |
| `ai_use` | day (UTC), tier, provider, model, purpose (auto, asked, chat), runs, counted (runs of the daily limit), done, failed, tokens by kind: only added up, kept 400 days. Outlives the incidents, so the limit does not depend on them |
| `evidence` | incident\_id, part, content (redacted text), bytes |
| `notifications` | id, incident\_id, ts, kind, priority, notifier, state (pending, sent, failed, superseded, cancelled), forgiven (a failure ended by a later test), attempts, last\_error (status code, exception class or the service's scrubbed reason; never a URL or secret), next\_attempt\_at (also the delivery outbox) |
| `notifiers` | name, chosen (by the user), type, fingerprint (keyed hash), position: the entries of the last run |
| `unheard` | notifier, incident\_id: open problems a new notifier has not been told about yet; normally empty |
| `messages` | incident\_id, ts, role, text (follow-up chat) |
| `changes` | ts, generation, store\_path, summary (NixOS switches) |
| `app_tokens` | app, token\_hash, created\_at |
| `journal_patterns` | source, pattern (hash of a kind of log line), first\_seen, last\_seen: forgotten after 35 days, at most 500 per source and 20,000 in all |
| `meta` | name, value: when the journal detector began to learn; `crashes`: the judged boot, records of kernel crashes, recent crashes and memory error counts; `log_position`: how far each read of the journal got, the boot id, and whether monaitoring was stopped properly |
| `host_events` | id, kind (boot, rebuild), ts, detail, ident (unique: one row per event across restarts), ref (boot id, system store path); `incidents.host_event_id` points at the boot or rebuild an incident opened shortly after |
| `unit_restarts` | unit, hour, n: automatic restarts of systemd services, kept 2 days |
| `jobs`, `job_runs` | a job's numbers, last good and failed run and their output (redacted); its last 30 runs |
| `host_samples` | key, step (60, 600 or 3600 s), ts, avg, high (whole tenths); without a rowid. Minutes are kept 24 h, 10 minutes 7 days, hours `history.days` (30). One transaction a minute from the readings the dashboard already takes; the coarser rows are summed up from the finer ones in the database, so a restart loses at most the running minute; the clean-up works in short steps, and deletes nothing for a day after a sign that the clock is or was wrong (a computer without a battery-backed clock starts with an old date). About 6 MB for 40 values and 30 days |
| `image_checks` | reference (registry/repository:tag), checked\_at, digest, error, newer, newer\_major, tags\_error: the last registry check per tag, so a restart does not ask every registry again |

### Backup and restore

`monaitoring backup FILE` writes one `.tar.gz` (mode 0600, never over an existing file, `-` for standard output): the database, the key files of the state directory (`admin-token`, `hook-token`, `proxy-secret`, `notifier-key`) and `about.json` (version, database format, time). The database is copied with SQLite's backup function, because a `cp` of a WAL database in use can miss or tear the newest rows; the copy holds one read snapshot, so writes are neither blocked nor make it start again. The keys are in it so that a restored or moved install keeps its admin token, its report hook, its proxy and the identity of its notifiers (without `notifier-key` every notifier would count as new and get the list of open problems again). Not in it: the config file and secret files named in it (they live elsewhere with other rights in each kind of install), the Claude login and the NixOS checkout (made again). The scratch copy is in a private folder in the state directory, which is writable also on the container's read-only root. Run as root, both commands become the owner of the data before SQLite opens it, so no root-owned `-wal` file locks the service out.

`monaitoring restore FILE` needs the folder alone: a running monaitoring holds a shared lock on it, and leaving WAL mode fails while any other connection is open. The file is unpacked and checked beside the data (only the known names, plain files, size limits, `quick_check`, a database format this version knows). One rename then commits it (`restore.pending`); the files are moved into place after that, and whoever opens the folder next finishes an interrupted move first, so the data is the old state or the new one, never a mix. The old files stay as `*.before-restore`.

### HTTP API

JSON over HTTP, on `127.0.0.1:9130` by default; the listen address is configurable for container and proxy setups. monaitoring opens its sockets itself, before the monitor starts: with an outside address it listens on `127.0.0.1` too (the `OnFailure` hook, `health` and the tools use it), an address the computer does not have yet is bound anyway (`IP_FREEBIND`), and a port that is taken ends the start with one sentence. No start problem ends in a Python trace. A data folder or database that cannot be used (a newer or damaged database, a file instead of the folder, no right to write) does not end the program either: it says what is wrong and what to do, sends that once through the notifiers, and waits until it can start. A secret file that cannot be used (`admin-token`, `hook-token`, `proxy-secret`) closes that way in, and the rest runs; it is tried again every 15 s, so a repaired file needs no restart. Ctrl+C exits with 130, `SIGTERM` with 0. The API is documented with OpenAPI, so other tools (Home Assistant, Homepage widgets, scripts) can read it.

| Method and path | Purpose |
| --- | --- |
| `GET /api/session`, `POST`, `DELETE` | Whether reading needs a login; log in and out |
| `GET /api/overview` | Banner, service grid, open incidents, vitals |
| `GET /api/host/history?key=&hours=&until=&points=` | The history of the host's values: at most 300 points a key, average and highest |
| `GET /api/services`, `GET /api/services/{name}` | Services with health and history |
| `GET /api/incidents?state=&service=&since=` | Incident list |
| `GET /api/incidents/{id}` | Incident with diagnoses, timeline, evidence |
| `POST /api/incidents/{id}/investigate` | Run tier 2 now |
| `POST /api/incidents/{id}/ack`, `/resolve`, `/mute`, `DELETE /api/incidents/{id}/mute` | State changes; need the admin token or a trusted-proxy identity header. An incident mute ends with the incident. Resolve answers 409 while a unit of the incident is still `failed` or crash-looping |
| `GET /api/mutes`, `POST /api/mutes`, `DELETE /api/mutes/{key}` | List, add and clear mutes on a watched thing (`source:subject`); writes need credentials |
| `GET /api/health` | `ok` (HTTP 200) or `degraded` (HTTP 503: a notifier is not working, notifications were dropped, the database cannot be written, or one of its own checks stopped working, with the reason), with counts of pending and failed notifications |
| `POST /api/incidents/{id}/messages` | Follow-up question; answer streamed over SSE |
| `GET /api/stream` | Server-Sent Events: signals, incident changes, diagnosis tokens |
| `POST /api/events` | App-reported event, bearer token per app |
| `GET /api/jobs`, `DELETE /api/jobs/{name}` | Jobs and their last runs; forget a job that the wrapper made (admin) |
| `GET`, `HEAD`, `POST /ping/TOKEN[/start\|/fail\|/log\|/0-255]` | A job reports; its own token is in the path and is taken out of it before anything logs it |
| `POST /internal/job` | Called by `monaitoring job`; needs the hook token |
| `POST /internal/unit-failed/{unit}` | Called by `monaitoring report`; needs the hook token; not part of the public schema |
| `GET /api/coverage`, `POST` and `DELETE /api/coverage/suggestions/{id}/hide` | What is watched and what is not (`?names=0` leaves out names and error texts, for `doctor`); hide a suggestion (admin) |
| `GET /api/images` | Container images, their containers and status, counts per status (`enabled: false` when off) |
| `GET /metrics` | Prometheus text / OpenMetrics exposition of monaitoring's own metrics; off unless `metrics.enabled`; optional bearer token (`metrics.token_file`) |

Metrics are for people who already run Prometheus or OpenTelemetry: monaitoring stays the
thing that explains a failure, and the metrics let their stack graph and alert on it too
(probe up/down, open incidents, delivery failures, diagnosis runs, tokens and confidence).
They use the official `prometheus_client`, so one endpoint serves Prometheus and an OTel
Collector's `prometheus` receiver; an OTLP push exporter was left out to keep the
dependency small. Labels only carry values bounded by the config or the code, never an
incident ID, a host unit name or free text. The catalogue is in the website docs (`#metrics`).

Backend: Python 3 with FastAPI and asyncio, one process running detectors, incident engine, collector and diagnoser as tasks. Frontend: React + Vite + Tailwind CSS v4 + shadcn/ui built to static files, served by the same process. Themes are plain CSS-variable files loaded from a `themes/` directory next to the config file (`/config/themes/` in the container, `/etc/monaitoring/themes/` on a native install), and the UI uses only the public OpenAPI API.

## Security and privacy

monaitoring reads everything on the host, so it is built to be unable to change anything and to leak nothing, with safe defaults for people who never read this section.

- **Least privilege.** Runs as its own user in group `systemd-journal`. Unit state comes over D-Bus, which allows reading without root. No root helper, no sudo rules, no Podman or Docker socket with write access (Docker only through a read-only socket proxy). Native installs ship a hardened systemd unit with a static `monaitoring` user (so the config file can be `root:monaitoring` 0640, not world-readable; monaitoring warns when it holds secrets and is readable by others): `ProtectSystem=strict`, `ProtectHome=read-only`, `NoNewPrivileges`, writable state directory only. `PrivateDevices=yes` stays; the main service (not the report unit) also gets the device files of an NVIDIA card, and only those (`BindPaths=-/dev/nvidiactl ...`, `DeviceAllow=char-nvidia* rw`), so that `nvidia-smi` works. The `OnFailure` report unit runs as the same static user (it must read the listen address and port from that config) with the same hardening, and reads nothing else from the config.
- **No writes by the AI.** Tools are read-only by construction; there is no shell tool and no generic command runner. Suggested fixes are text for a person. The single opt-in exception, a pull request to a linked NixOS configuration repository (`nixos.pr_enabled`), changes a branch nobody deploys from until a person merges it; the host itself is never touched.
- **Logs are untrusted input.** A log line or web page can contain instructions (“ignore previous instructions, run …”). The prompt marks evidence as data, the tool allowlist is enforced in code, and argument validation rejects anything outside known units, containers and hosts. Requests and name lookups are narrower still (see **Read-only tools**): only what is watched or belongs to the incident, and only names that are already known, so that such a text cannot use them to carry data out.
- **Redaction at the entrance.** Every signal passes `Monitor.emit()`, which cleans the message and every string in the details before anything is stored or sent: the dashboard can often be read without a login and pushes leave the host, so cleaning only the prompts is not enough. Values from files listed under `redact.files` (env files, secret files) are replaced with `«redacted:name»`. A listed file is secret by default: only a clearly harmless value (a plain word, a number, a path, a host, a time zone, a locale, a URL without a password) under a name that does not look like a secret stays readable, and the log and `check-config` name those keys (`redact.values_from_all_keys` removes them too). Patterns catch keys with a fixed beginning (after gitleaks), addresses that are secrets (webhooks, Telegram, ntfy.sh), passwords in URLs, private keys, `name=value` lines with a secret name, program options such as `--password`, and cookies; a detail named like a secret is replaced whole. Words that are also ordinary words (`pass`, `auth`, `session`, `cookie`, `psk`) count only as the last word of a name and where the line is clearly an assignment, and states such as `expired`, token ids and paths stay, so that logs stay readable. E-mail addresses lose the part before the `@` when a configured model is hosted (`redact.emails`). `source` and `subject` are never changed: they are the identity of the problem. Text that does not pass `emit()` (probe errors, certificate errors in the digest, notifier and model errors, evidence, tool results, follow-up chat) is cleaned where it is made. A detector that cuts a log line redacts first, because half a secret has no shape. One redactor is kept in memory and built again when a file has changed (checked at most every 60 s). Rows stored by older versions are cleaned once after an update that brings new rules (a migration sets the mark): incident titles and waiting pushes before start-up ends, the rest in the background, followed by a `VACUUM` (temporary copy in memory, because the container's root is read-only) so the old bytes leave the file; `secure_delete` alone does not reach them. Redaction runs on the event loop, so every pattern takes time in proportion to the text. The dashboard shows the redacted version, so what you see is what the model saw.
- **Cloud is opt-in.** Out of the box only the `openai` provider pointed at a local server is configured. A cloud provider has to be added explicitly; each run it starts by itself counts against a daily limit, and the tokens are added up and shown in Settings and the daily summary.
- **Login for reading.** `auth.read: login` closes every route except a short list, each with a reason (`security.py`: the files of the dashboard, the login itself, health with status and version only, and what has a token of its own). The check is in front of the whole app, so a route added later is closed. Not set means `open`, which keeps existing installs as they were; when `server.listen` is not loopback, monaitoring then warns at the start, in `check-config`, in Settings and in a bar on the dashboard. Whether the default becomes `login` there is open (one property, `Config.read_mode`). The session is a signed cookie with no table: its key is derived from the admin token, so a new token ends every session and a restart none. The cookie opens reading only, because browsers send cookies to every port of a host. Ten wrong admin tokens in a minute from one address get 429 and one log line each, which fail2ban can use. Every answer carries a Content-Security-Policy, `nosniff` and `Referrer-Policy`; `/docs` and `/redoc` are off. `/api/settings` shows addresses, paths and error texts only to who is logged in.
- **Access.** The dashboard listens on loopback by default. Exposing it is the user’s choice (reverse proxy, VPN); actions that change state or spend model budget need the admin token, or an identity header from a trusted proxy. Proxy identity is accepted only when the TCP peer is a configured proxy, the request carries a shared proxy secret, and the identity header is not empty; `X-Forwarded-For` is never used for this (only to count and log wrong tokens, from a trusted proxy), and the proxy must set the identity header itself, replacing whatever the client sent. A refusal says why only to a request with the right proxy secret (no user name, two different ones, a placeholder such as `{http.auth.user.id}` or `(null)` in place of a name, which is never a login, or a proxy address that is not trusted); every other one says the same, so nobody can use it to guess the secret, and each reason is logged once. The proxy examples in the website docs are tested in CI with Caddy, nginx and Traefik; Tailscale Serve cannot add the secret header, so its login is not supported. A name in the `Host` header must be configured (`allowed_hosts`, `public_url`, the name in `listen`, `localhost`); any name is answered when the list is empty and `listen` is not loopback. An IP address is always answered, because DNS rebinding needs a name. A browser `Origin` must match the host (CSRF), and request bodies over 64 KB are refused before authentication.
- **App tokens.** Random per app (at least 16 characters), stored hashed; an app can only post events, not read anything. Each app has a severity cap, a rate limit and a size limit on its events.
- **The hook has its own token.** `OnFailure` reports are authenticated with a token that monaitoring creates in its state directory (mode 0600); the report unit reads the file as the same user. Not through `LoadCredential=`: inside a system container, older systemd versions give the unit an empty folder. Being able to reach the port is never enough, whether or not the caller is local.
- **Secrets stay out of logs and the API.** Webhook URLs (generic, Slack, Discord, Teams, Splunk On-Call), ntfy topics and notifier tokens are secrets (a webhook URL is a password; each can be read from a `*_file` at send time), so error text, log lines and API responses carry status codes, exception names and the service's own reason with configured secrets, URLs and token-like strings removed, and request logging by the HTTP client is turned off.
- **Supply chain.** Pinned dependencies, signed container images, reproducible Nix build. Dependabot proposes updates once a month, and CI searches the history for secrets.

## Packaging and deployment

The same code runs natively or in a container, because it reaches the host only through a few interfaces: the journal directory, systemd over D-Bus, HTTP, and files. The service never runs commands that change the host.

Two commands do change it: `monaitoring install-service`, the systemd install of the Python package, and `monaitoring init`, which asks four questions and then does the same steps with the answers. Both are the only ones that write outside of the data folder. `install-service`: A person runs it once, by hand, as root (and again after an update, or with `--uninstall`). The service never imports or calls it. It first looks and refuses where it cannot work (NixOS, no systemd, not root, a program that the service's user cannot run), shows the list and asks once. It creates the user with `systemd-sysusers`, writes the example config only if there is none (0640 `root:monaitoring`), writes the units from the package, and waits until the service answers. Files are written beside their target and renamed; a stop at any moment is completed by a second run. Every file it writes, except the config, carries a checksum line, so a file that somebody changed is never replaced (the new version goes to `NAME.new`; only a changed drop-in for all services is renamed at a removal, because it would otherwise stay in force). A removal keeps config, data and user. It only starts `systemd-sysusers`, `systemctl` and `journalctl`, from fixed system folders, each with a time limit.

| Install | What ships | For |
| --- | --- | --- |
| Container image | `ghcr.io/kazyklas/monaitoring`, with a compose file for Podman and Docker | Most homelabs |
| Python package | `pip install monaitoring` / `uv tool install monaitoring` + `monaitoring install-service`, which installs the systemd unit and, with `--with-hook`, the `OnFailure` drop-in. For the service, the program and a Python of its own from `uv` (never the system's, which an upgrade of the distribution removes) go to `/opt/monaitoring`, where the service's user can read them | Plain distros, no containers |
| Nix flake | Package, NixOS module (`services.monaitoring`), dev shell | NixOS users |

`monaitoring init` (`setup_guide.py`, #64) is for a person who knows neither YAML nor systemd. It reads what is there (at most 5 s, what hangs is not found), asks where messages go, what to check, which AI and whether the home network may see the dashboard, and tries every answer at once. Nothing is written before one last yes. A config that is there is never touched (the untouched example counts as none). Secrets go into files of their own (0640 `root:monaitoring`), written before the config, and the config is loaded with the real loader and checked before it is written. The same questions end differently by place: the systemd install does the steps of `install-service`, `--config` writes only files, NixOS and the container image print what to copy. It never picks a paid AI by default and offers no `claude-code` or second model. Options for scripts are left out: a script writes the config itself.

`monaitoring doctor` (`doctor.py`) looks at an installation of any of these kinds and says in plain words what is wrong (#64). It only reads: `systemctl show`, the files of the config, and the running service on this computer; `--send-test` is the one thing that sends. It reads what needs root first (the state of the service, the config, the admin key), then gives up root for the service's user. The admin key goes only to a listening socket that belongs to the owner of the key file or to the control group of `monaitoring.service`, because while the service is down any user can open the port. The output is meant for public bug reports, so it is built from our own words only: `/api/coverage?names=0` leaves names out where the sentence is made, a config mistake is a line and a key, and `--details` is the opt-in for the rest. It ends after 30 s: everything that can hang has a thread of its own. The running service remembers a checksum of the config file it read, so Settings and `doctor` can say "changed after the start".

Programs monaitoring runs itself travel with the install, not with the way it is configured. git (for the linked NixOS repository) is in the container image and in the Nix package's wrapper; the NixOS module does not add it per option, because it cannot see a `nixos:` section in a `configFile` that only exists at runtime (#23). The Python package relies on the distribution's git. When git is missing, startup logs an error and `check-config` warns, so it shows before the first incident.

The container image is started read-only and without capabilities before it is published, and in CI for every pull request (#108). Its health check is `monaitoring health`, which reads the port from the config.

### Container: what to mount

| Needs | Mount or setting | Access |
| --- | --- | --- |
| Logs, including containers that log to the journal | `/var/log`, `/run/log` (the parents: `/var/log/journal` is missing where the log is kept only in memory, and Docker would create it, which makes the journal persistent), `/etc/machine-id` | read-only |
| Unit state | `/run/dbus`, run as a non-root user that the host knows by its number (9130) | read-only by D-Bus policy |
| Probes, DNS checks, loopback services, local model server | `--network=host` | — |
| Container state, logs, images | A socket file shared with a proxy that has no network; the proxy alone mounts the Podman or Docker socket and lets through only the GETs monaitoring makes (`socket-proxy.cfg`) | read-only |
| Recorded changes | `/nix/var/nix/profiles` (NixOS); the package logs come with `/var/log` (not openSUSE: its history is for root, and the image has no `rpm`) | read-only |
| GPU metrics | Commented block in `compose.yaml`: CDI device (Podman) or `deploy.resources.reservations.devices` with `capabilities: [utility]` (Docker), optional | — |
| Who uses memory and processor, which unit listens | `/sys/fs/cgroup` of the host as a volume (not `cgroup: host`, which podman-compose ignores). Optional: without it only the container's own group is seen | read-only |
| Secrets to redact | Each listed file, individually | read-only |
| Config and site notes | `/config` | read-only |
| State | `/data` volume | read-write |

Two rules: host networking is required, or DNS checks test the container’s resolver instead of the host’s and loopback services are unreachable; and the Podman or Docker socket is never mounted writable, because it grants root on the host. The container API also never gets a port: a container's details hold its environment variables. monaitoring warns at start when an `http://` container address on this machine also answers on a network address. The `OnFailure` hook stays on the host and calls the container over HTTP.

The documented steps must work without editing a file (CI runs them with Docker and with Podman). Both need root: rootless Podman cannot read the system journal. The one value that differs per host, the id of `systemd-journal`, is written to `.env` once; compose refuses to start without it, and if it is wrong monaitoring names the right one (the group of the journal folder) in its log and on the overview page. The setup also creates the image's user on the host (`monaitoring-container`, 9130): dbus-daemon (Debian, Ubuntu) closes the connection of a number that is not in the host's user list, while dbus-broker (Fedora, Arch) does not. The overview page says so when it happens. Running as `nobody`, which every host has, would need no step, but other programs run as `nobody` too. The compose file turns off SELinux confinement (`label=disable`, never relabelling host folders) and Docker's AppArmor profile (`apparmor=unconfined`, which forbids D-Bus); the container stays unprivileged, without capabilities and read-only. In the image only, a missing `/config/config.yaml` (`MONAITORING_IMAGE_CONFIG`) starts with the defaults and the overview says what to do; a broken one, or another `--config` path that is missing, stays an error.

### Configuration

One YAML file; everything has a default. A minimal working setup:

```yaml
models:
  default:
    provider: openai
    url: http://127.0.0.1:11434/v1   # Ollama
    model: qwen4
notify:
  - type: ntfy
    url_file: /etc/monaitoring/ntfy-url   # a topic URL is a secret
site_notes: /config/site-notes.md
```

Optional sections: `server` (listen address, port, state directory, the dashboard's public address, extra allowed host names; IP addresses and `localhost` are always allowed), `auth` (trusted proxies, identity header and proxy secret; the admin, hook and proxy-secret files are generated in the state directory, as is `notifier-key`), `probes` (extra URLs, each with an optional dashboard `link`), `links` (dashboard links per service name), `discovery` (Caddy, Traefik, containers), `models.escalation` and per-tier `fallbacks`, `redact.files`, `detectors` (`probes`, `dns`, `systemd`: thresholds, on/off), `notify_rules` (reopen, flapping, hold-down), `retention`, `apps` (event tokens, severity cap, rate limit, expiry), `digest`, `heartbeat`, `metrics`, `images`. Values may be written the way people write them: one value or entry where a list is expected, `90%`, `5m` or `14d` for keys that end in `_percent`, `_s` or `_days`, and a section or list with nothing below it counts as not there (`short_forms.py`, silent; a single value is never guessed). Unknown keys are ignored with a warning, so an older version can start with a newer config; the warning (also for a key written twice) names the line and the key probably meant. Every number has a lower and an upper limit (a test walks all config classes), so that a value such as `incident_days: 0` cannot delete the history or switch an alert off; keys that are each valid but make one another useless are a warning of the check. Errors name the file, the line and what to do, and no message quotes the file, which holds tokens: the texts of the YAML parser are only looked at, never printed (`config_errors.py`). The NixOS module generates this file from Nix options.

A config that loads can still not work, so `check-config` also looks at what it names (`references.py`, #58): every file, folder and program, the optional packages, the address in a `url_file` and the topic of an ntfy address. **Errors** are parts that can never work (exit code 1), **warnings** what is probably wrong or cannot be known from here, such as a file this user may not read (exit code 1 only with `--strict`), **hints** what is allowed but worth knowing. It never waits for the network and never prints the content of a file. Run by root it gives up root for the `monaitoring` user first, because root reads what the service cannot; when that fails it stops. `--send-test` sends the dashboard's test message through every channel and asks every model one tiny question, and writes nothing into the service's state directory (so a claude-code login kept there is not tried). `run` checks once at the start, in a thread, logs errors and warnings and starts in every case; Settings shows them without paths and looks again at most every 10 s (the hints about `notify`, `models.default` and `heartbeat` are said by "What is watched" there instead). The NixOS module runs `check-config --no-files` on the file it generates, so a config that cannot be loaded (exit code 2) fails the build and nothing else does. Loading never opens a file that the config names, and whatever only cannot work, such as an ntfy address without a topic, is an error of the check, not of loading: a config that started before an update starts after it. The config file is read once, so it can come from a pipe. A checksum of the text that was read stays in memory; Settings warns when the file on disk no longer matches it, or cannot be read any more (not for a file in the Nix store, which never changes). Every file that holds a secret is read through one function (`files.py`): a regular file only, at most 64 KiB, opened without waiting; `redact.files` likewise, up to 256 KiB.

The example config is safe to use unchanged: everything that sends or probes something is commented out. Notifier addresses that the example or the docs have printed (`your-topic`, `changeme`, hosts under `example.org`, ...) are refused, and so are app tokens with spaces or written as `<...>`, so a half-edited config fails at start instead of publishing alerts or accepting a token everyone can read. `server.state_dir` is normally left out: it comes from `$MONAITORING_STATE_DIR` (set in the container image), else `$STATE_DIRECTORY` (systemd), else `/var/lib/monaitoring` (a normal user who cannot use that, and did not choose a folder, gets `$XDG_STATE_HOME/monaitoring`). `run --state-dir` and `run --port` win over the file.

## Milestones

All five are done.

*Diagram: Useful after the first phase; each later phase adds a layer (rollout · 5 phases, 2 gates, not to scale)*

+ M0
  + Alerts first
  + ntfy + webhook
  + HTTP + DNS probes
  + OnFailure hook
  + plain alerts
+ M1
  + AI diagnosis
  + incident engine
  + evidence bundle
  + openai provider
  + quote check
+ M2
  + Dashboard
  + overview page
  + incident detail
  + live updates (SSE)
  + phone layout
+ M3
  + Tier 2 + tools
  + read-only tools
  + redaction
  + follow-up chat
  + daily budget
+ M4
  + Public release
  + image, PyPI, flake
  + app events, digest
  + docs, examples
  + outside heartbeat
+ gate: passes replayed incidents · gate: redaction tests pass

M0 alone already ends the “found out by accident” problem, so it ships first and runs silently on a real host for two weeks to tune defaults. M1’s gate is a test set of real incidents replayed from saved evidence, starting with the router DNS case from the Context section. M2 can start once M1’s API exists. Tier 2 goes live only once redaction is tested against real secret files. The repository is developed in the open from M0; the first tagged release with images and packages comes at M4. No dates are set yet.

## Alternatives, risks and open questions

### Alternatives

| Option | Where monaitoring differs |
| --- | --- |
| HolmesGPT (Robusta) | Open-source AI investigator built around Kubernetes, Prometheus and Loki; monaitoring targets a single systemd host with no other stack required |
| K8sGPT | Kubernetes only |
| Grafana + Loki + Alertmanager | Strong at metrics and log search, but alerts without explanations, and three services to run |
| Netdata | Excellent host metrics; its AI features live in its cloud product |
| Uptime Kuma, Gatus | Probe and alert well with no AI; monaitoring could read their status as an extra source later |

### Risks

| Risk | Mitigation |
| --- | --- |
| Too many notifications, so they get ignored | One incident per watched thing, correlation by cause, the "last word to the user" rule and adaptive recovery hold-down (see N4), flapping folded after the second reopen, mutes; defaults tuned on a real host before release |
| AI states a wrong cause with confidence | Quote check against the evidence, confidence shown, evidence one tap away; tier 2 for a second opinion |
| Small local models give weak diagnoses | A published list of tested models with scores on the replay test set; single-pass mode for models without tool calling |
| Model spend on noise | A daily limit of 50 runs for a paid tier 1 model, tier 2 off by default with its own budget, escalation only on low confidence or critical severity, the use shown in Settings |
| Secrets reach a prompt | Value-based and pattern redaction, cloud opt-in, dashboard shows exactly what was sent |
| The state disk is full (or the database read-only, moved or damaged), so no incident or alert can be saved | One message sent straight to every notifier without the database, repeated every 6 h while it lasts; health `degraded`, heartbeat stopped; a test write every 15 s, and “can save again” after 5 minutes without a failure. At start, monaitoring does not exit: it sends “monaitoring cannot start” with what to do and waits until the database opens (also for a newer or damaged database, or a folder it cannot use) |
| A check hangs or fails every time, or an internal loop dies, and nobody sees it | Each run of a check has a time limit (2 minutes or 3 intervals). The state of every check and loop is kept in memory with the monotonic clock; health, heartbeat, metrics and dashboard read it directly, so they do not depend on an incident that a dead loop cannot open. Loops that end are started again after 30 s. A program that hangs altogether is restarted by systemd’s watchdog: a thread sends `WATCHDOG=1` always while monaitoring starts, and afterwards only while the event loop is alive (not `Type=notify`, so a boot never waits for it) |
| monaitoring itself is down, so silence looks like health | Optional heartbeat to an outside dead-man’s switch (e.g. healthchecks.io) |
| Host differences break detectors (distros, journal setups, Docker vs Podman) | Detectors are plugins that turn off cleanly when their source is missing; CI on Debian, Fedora, Arch and NixOS |

### Decisions

| Topic | Decision |
| --- | --- |
| License | Apache-2.0 |
| v1 scope | systemd hosts and Docker-only hosts. On Docker-only hosts, logs and state come from the Docker API through a read-only socket proxy; systemd and journal detectors switch off |
| Repository | `kazyklas/monaitoring`, private during development, public at the first release |
| Default local model | qwen4, served by any OpenAI-compatible server |
| Frontend | React + Vite + Tailwind CSS v4 + shadcn/ui, themeable through CSS variables (decided 2026-12-22) |
| NixOS repository (#6) | Off by default. Read access for every tier; proposing a fix as a pull/merge request on a new branch for review, on GitHub, GitLab or Gitea/Forgejo. Never applied to the host (decided 2026-12-22) |
| Pull requests from every tier (#15) | With `pr_enabled`, tiers 1 and 2 may both propose (`nixos.pr_tiers`, default `[1, 2]`; `[2]` restores tier-2-only), one request per incident across tiers. Tier 1 on `tools: auto` gets only the `nixos_*` tools then, rather than requiring `tools: true` (decided 2026-12-22) |
| git for the NixOS repository (#23) | Shipped with the Nix package (`makeWrapperArgs --suffix PATH`) and the image instead of added by the module when it sees `nixos:` in `settings` or `nixosRepo`, which missed `configFile`. A missing git is reported at startup and by `check-config` (decided 2026-12-22) |
| Container stderr in the journal | Podman's and Docker's journald drivers log all of a container's stderr at priority err, so health-check access logs opened incidents. Container lines count by the level in their text (`detectors.journal.container_stderr: level`, default; `count` and `ignore` too); lines without a level count only if they start a traceback or panic. Measured on a host with about 20 services: 32,726 container "errors" in 7 days became 224 (decided 2026-12-22) |
| Container images | An Images page instead of a package inventory: on NixOS there is no package database and "up to date" means a `flake.lock` bump, while container images have one clear answer per tag. Local data (images, containers, recreate needed) comes over the existing GET-only container API; the registry check is a separate opt-in (`images.registry_check`), a HEAD request for the manifest (plus the tag list for version tags, below), each tag at most every 12 h, compared with *any* local repo digest of the repository so multi-arch indexes match. No incidents: an outdated image is not an outage. Private registries are `unknown` for now (decided 2026-12-22) |
| Newer versions of pinned images | Most people pin a version tag, which never moves, so the digest check alone says "up to date" forever. With the registry check, a version tag also gets the repository's tag list and the newest version in the same major and in a higher major, shown apart (a new major usually needs a migration; `images.majors: false` hides it). Only tags of the same kind compare (prefix, number of parts, variant with digits masked); pre-releases and non-version tags are skipped. A tag-and-digest pin is checked through its tag (decided 2026-12-22) |
| Settle after boot and rebuild (#22) | After a host boot (`settle.boot_s`, 900 s) or a NixOS activation (`settle.rebuild_s`, 300 s) incidents open as usual but nothing is sent, nothing is paged and no model runs; at the end one summary (the start-up baseline summary, with the host event as cause) lists only what is still failing (an incident told before is listed again when it got worse meanwhile), on-call tools get a page per still-failing incident, and their diagnoses start. A boot is the kernel's boot id and `btime`, so a restart of monaitoring alone never starts a quiet period. A rebuild is a change of the `/run/current-system` link (`switch` and `test`; not `boot`, and not a re-activation of the same system), with the `system` profile link as a fallback in containers. Rebuilds get 5 minutes, not 15: a switch restarts only changed units, and a failure that outlasts it is most likely caused by the change, which the user wants to hear about while still at the keyboard. Critical incidents wait too (`notify_critical: false`): right after a boot the main site is usually down for a minute, the page the issue wants gone. Recovery pushes of incidents announced before the event still go out. Boots and rebuilds are stored (`host_events`); incidents opened within `attribute_s` (30 min) are tagged and the tag reaches the evidence and the prompt (decided 2026-12-22) |
| Log noise (#50) | Only the number of lines made a push, so harmless noise buzzed the phone all day. Now a burst is pushed only when enough of its lines are new for the source (counting unknown lines, so a new error is found in a noisy source and one or two new lines are no news). A kind becomes known only through a reported or learning burst, and is saved with the check after the report and only if an incident recorded it, so a crash cannot make unreported lines known. A source with 3 such incidents in 7 days writes ever new lines and stays `info`. Recovery looks at the incident's own lines only, or a known error every few seconds would hold it open for ever and hide the next new one. Known lines never take part in the life of a real incident: they do not reopen it or keep it open, and a real problem picks its incident as if no `info` incident existed. Severity `info` instead of dropping the burst: nothing is hidden, and `min_severity: info` is the old behaviour. Simulated with these rules on a desktop's log of 66 days: 355 messages became 23 (decided 2026-12-23) |
| Permanent mutes (#22) | "Mute forever" mutes the incident's watched things (`source:subject`) with no end, stored as the year 9999 so every existing mute query and the retention pass keep working; cleared in Settings, by Unmute on the incident, or `DELETE /api/mutes/{key}` (decided 2026-12-22) |
| Name | monaitoring is free on PyPI, npm, Docker Hub, crates.io and as a GitHub name, and no other project uses it (checked 2026-12-22) |

### Open questions

- [ ] Register `monaitoring.dev` or `.com` (both unregistered on 2026-12-22)? Deferred.

## Appendix: an example host

This host is invented. It shows how the parts above fit together.

| Aspect | myhost |
| --- | --- |
| Host | Debian home server with 20 services, one NVIDIA graphics card and 1 TB of disk |
| Services | Media, photos, documents and passwords in Docker; Ollama; a finance app |
| Discovery | Routes from the Traefik reverse proxy that serves `*.home.example.org` |
| Tier 1 model | Ollama on `127.0.0.1:11434` (OpenAI-compatible) |
| Tier 2 model | `anthropic` provider with an API key in a file |
| Notifications | ntfy, self-hosted at `ntfy.home.example.org`; a webhook to Home Assistant for critical incidents |
| Dashboard | `https://monaitoring.home.example.org` through Traefik, with a login in front for actions |
| Install | Python package with the systemd unit |

Example site notes for this host:

```markdown
- Everything runs on one machine.
- The home router (192.0.2.1) has a DNS forwarder that breaks EDNS0 replies.
  The host uses public resolvers instead. If DNS breaks, check this first.
- The photo app and Ollama share the memory of one graphics card, and Ollama
  unloads its model when idle, so a slow first answer is normal.
- The bank of the finance app allows one call every 30 s, so "409 Conflict"
  right after a manual sync is expected.
```
