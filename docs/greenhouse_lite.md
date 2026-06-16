# Greenhouse-lite Notes

This project follows the same broad direction as Greenhouse: automated
single-service firmware rehosting in user space, followed by fuzzing or exploit
replay against the rehosted service.

## What Greenhouse Contributes

Greenhouse is built around a patch loop:

1. Extract a firmware image.
2. Identify the target service, usually a web-facing daemon.
3. Prepare a user-mode QEMU runtime.
4. Apply interventions for missing runtime state, devices, NVRAM, config files,
   daemonization, and service-specific startup issues.
5. Check whether the service is reachable.
6. Iterate until the service is usable or no useful patch remains.
7. Export the rehosted image for fuzzing or exploit replay.

The important lesson is not the Docker or Kubernetes wrapper. The reusable idea
is the intervention loop: every failed run should leave behind a structured
reason and a reusable fix.

## Current Mapping In This Project

| Greenhouse idea | Current iotfuzz equivalent |
| --- | --- |
| Firmware extraction | `iotfuzz.cli extract`, `pipeline`, sasquatch fallback |
| Service discovery | `analyze` web service and web root discovery |
| User-mode QEMU setup | `make-rehost` generated chroot runner |
| Runtime state intervention | D-Link `xmldb`, session, HNAP auth setup |
| Service config intervention | D-Link `httpd` profile configs |
| Reachability check | `fuzz-http --health-path`, `filter-http-seeds --health-path` |
| Crash input replay | `replay-http --health-path` |
| Result triage | `triage-http` |

## Implemented Interventions

### `dlink_hnap_phpcgi`

Targets newer D-Link firmware with `/htdocs/web` and Mathopd-style `httpd`.
It writes a minimal `/var/run/iotfuzz_httpd.conf`, exposes `/htdocs/web`, and
adds an `/HNAP1` control block.

Observed on:

- DIR-645 RevA `1.04.B12`
- DIR-815 RevA `1.04B04`

### `dlink_legacy_atp`

Targets older D-Link firmware with `/www`, `/sbin/atp`, `/sbin/xgi`, and
`/sbin/sgi`. It writes a legacy-compatible Mathopd config and exposes internal
handlers such as `._int`.

Observed on:

- DIR-300 NRU B1/B2/B3 `2.06`

This profile produced a reproducible service-loss candidate:

```text
results/DIR-300NRU_B1B2B3_2.06/live_probe_crash/crashes/id_000026_19c34f8afb992d59.http
```

Replay command:

```bash
python3 -m iotfuzz.cli replay-http \
  results/DIR-300NRU_B1B2B3_2.06/live_probe_crash/crashes/id_000026_19c34f8afb992d59.http \
  -o results/DIR-300NRU_B1B2B3_2.06/replay_health.response \
  --timeout 2.0 \
  --health-path /favicon.ico \
  --health-timeout 2.0
```

Expected result:

```text
Transport status: ok
Response bytes: 0
Healthy after replay: False
Crash suspected: True
```

## Next Interventions To Add

1. `nvram_faker` integration for Broadcom-style firmware.
2. Automatic restart wrappers after crash candidates.
3. Process-aware crash detection using PID changes in addition to HTTP health.
4. Profile-specific health paths.
5. Batch runner that records extraction, rehost profile, seed counts, fuzz stats,
   crash candidates, and replay result per firmware.
6. Static discovery of dangerous endpoints such as config import, firmware
   upload, diagnostic commands, ping/traceroute, and SOAP actions.

## Batch Rehosting

`auto-rehost` is the first lightweight patch-loop runner. It creates a plan,
generates the service runner, starts it, and probes candidate health paths until
one works or the startup timeout expires.

```bash
python3 -m iotfuzz.cli auto-rehost \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  -o results/DIR-300NRU_B1B2B3_2.06/auto_rehost_test \
  --kill-existing \
  --startup-timeout 8
```

`batch-rehost` runs the same flow across multiple rootfs directories and writes
a Greenhouse-style summary table:

```bash
python3 -m iotfuzz.cli batch-rehost \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  firmware/extracted/DIR815A1_FW104b04_20191217_beta01/sasquatch-rootfs \
  'firmware/extracted/DIR-645_REVA_FIRMWARE_1.04.B12(0520184121)(0521100604)/sasquatch-rootfs' \
  -o results/batch_rehost_smoke \
  --startup-timeout 8
```

Observed smoke-test result:

```text
DIR-300  -> OK, dlink_legacy_atp, /pic/tail.gif
DIR-815  -> OK, dlink_hnap_phpcgi, /pic/tail.gif
DIR-645  -> OK, dlink_hnap_phpcgi, /pic/tail.gif
```

## Crash Yield Improvements

The first high-yield path is danger-first HTTP fuzzing:

1. Generate seeds with dangerous endpoint discovery enabled.
2. Start the target with `auto-rehost`.
3. Fuzz only `danger_*.http` seeds.
4. Stop immediately after the first health-check-confirmed crash.

```bash
python3 -m iotfuzz.cli seedgen \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  -o results/DIR-300NRU_B1B2B3_2.06/seeds_plus

python3 -m iotfuzz.cli auto-rehost \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  -o results/DIR-300NRU_B1B2B3_2.06/auto_danger_mode \
  --kill-existing \
  --startup-timeout 8

python3 -m iotfuzz.cli fuzz-http \
  results/DIR-300NRU_B1B2B3_2.06/seeds_plus \
  -o results/DIR-300NRU_B1B2B3_2.06/fuzz_danger_mode_stop \
  --mode danger \
  -n 200 \
  --timeout 1.0 \
  --health-path /pic/tail.gif \
  --stop-on-crash
```

Observed result on DIR-300:

```text
Sent 7 cases
connection_errors=1
crashes=1
seed=danger_0000_upload_config._int.http
```

The mutator now prioritizes POST body mutation and fixes `Content-Length`, which
is more effective for config upload, firmware upload, diagnostic, command, and
apply/save endpoints than URL-only mutation.

For longer runs, use restart-aware fuzzing. It saves the crash candidate,
rehosts the service, and continues until the iteration budget or restart budget
is exhausted:

```bash
python3 -m iotfuzz.cli fuzz-http-restart \
  firmware/extracted/DIR-300NRU_B1B2B3_2.06/sasquatch-rootfs \
  results/DIR-300NRU_B1B2B3_2.06/seeds_plus \
  -o results/DIR-300NRU_B1B2B3_2.06/fuzz_restart_danger_30 \
  --mode danger \
  -n 30 \
  --timeout 1.0 \
  --health-path /pic/tail.gif \
  --startup-timeout 8 \
  --max-restarts 3
```

Observed result on DIR-300:

```text
Sent 30 cases
crashes=2
restarts=2
targets=/upload_config._int, /fwupload.cgi
```
