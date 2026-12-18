# Device defrag autotuning

Enable separately in each `storage-engine device` stanza, including file-backed
devices. Stop external controllers for that namespace first. By default no
worker runs. One worker serves all enabled namespaces on the node.

```conf
storage-engine device {
    file /var/lib/aerospike/test.dat
    filesize 4G
    defrag-autotune true
}
```

All options below support both startup formats and live changes. Use the short
key in set-config and look for the storage-engine prefix in get-config.

| Key | Default | Meaning |
| --- | ---: | --- |
| defrag-autotune | false | Give the worker control of defrag-lwm-pct and defrag-sleep |
| defrag-autotune-interval | 60 | Seconds between cycles, 10 through 86400 |
| defrag-autotune-sweep | false | Request a full sweep after an automatic LWM increase |
| defrag-avail-min-pct | 28 | Raise LWM below this availability if the queue allows |
| defrag-avail-max-pct | 31 | Lower LWM above this availability |
| defrag-lwm-min-pct | 10 | Floor for LWM adjustments |
| defrag-lwm-max-pct | 55 | Ceiling for LWM adjustments |
| defrag-queue-target | 1000 | Target depth in write blocks for the longest device queue |
| defrag-sleep-min | 2000 | Floor in microseconds |
| defrag-sleep-max | 0 | Microseconds, or zero for 10000 per whole 128 KiB of flush size, at least 10000 |

Availability bounds must be strictly ordered within 0–100. LWM bounds must be
ordered within 1–99. The queue target must be positive. An explicit sleep
ceiling must be at least the floor. The floor wins over a lower automatic
ceiling. Bounds apply on adjustments. A hold preserves the existing value.

## Control cycle

The first sample runs on enable. The lowest available percentage, largest
queue, and lowest free-block count can come from different devices.
The LWM moves one point per three points outside the availability band,
rounded up and capped at three before applying bounds. A queue at or above
130% of target prevents a raise. Without sweeps, existing blocks may wait
for an occupancy change before entering the queue. Manual raises still sweep.

Five seconds later, the worker samples again. Below 80% of the queue target,
it increases sleep by 10%. From 80% through 120% it holds. Above 120% it
uses the change in minimum free blocks over those five seconds.

| Availability | Falling | Flat | Improving |
| --- | --- | --- | --- |
| Below band | −30% | −10% | Hold |
| In band | Hold | +10% | +10% |
| Above band | +10% | +10% | +10% |

Sleep paces reads. It does not cap write throughput. Shorter intervals can
react sooner but also compound changes faster. Choose an availability band
above stop-writes with enough runway for the workload. Monitor availability,
write latency, defrag queues and write amplification during rollout.

## Live operation

```sh
asinfo -v 'get-config:context=namespace;id=test'
asinfo -v 'set-config:context=namespace;id=test;defrag-autotune-interval=30'
asinfo -v 'set-config:context=namespace;id=test;defrag-autotune=true'
asinfo -v 'set-config:context=namespace;id=test;defrag-autotune=false'
```

Change one key at a time. Move the upper bound first if raising a lower
bound beyond it. An already scheduled deadline remains in place when the
interval changes. Disable and re-enable to begin a fresh cycle immediately.
Manual changes to either controlled value are rejected while enabled.
Disabling discards pending samples and retains both current values.
Live changes do not persist across restarts.

## Decision logging

Add `context drv_ssd debug` to the desired logging sink to see each LWM
and sleep decision, including holds. Filter for `defrag-autotune`. The LWM
step is the requested step before bounds. The sleep factor applies to the
old delay before the floor or ceiling is applied. The logged transition
shows the final value. INFO continues to report changes only.

## Tests

From the repository root on Linux after building the server, run

```sh
cc -Ias/include -Wall -Werror tests/defrag/policy.c -o /tmp/defrag-policy
/tmp/defrag-policy
python3 tests/defrag/run.py target/Linux-$(uname -m)/bin/asd as/opt/schema/aerospike_config_schema.json
```

The Python test starts temporary file-backed servers on loopback with
legacy and YAML configs. It requires a non-loopback interface for node ID
selection and Python 3.8 or later.
