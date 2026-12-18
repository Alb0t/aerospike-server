import json
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import ExitStack
from pathlib import Path

ASD, SCHEMA = (Path(arg).resolve() for arg in sys.argv[1:])
CLUSTER_NAME = uuid.uuid4().hex[:12]


def local_ports():
    with ExitStack() as stack:
        ports = []
        for _ in range(3):
            sock = stack.enter_context(socket.socket())
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
        return ports


SERVICE, HEARTBEAT, FABRIC = local_ports()
CFG = """service {
 cluster-name CLUSTER_NAME
 work-directory WORK_DIR
 service-threads 64
 ticker-interval 1
 proto-fd-max 1024
}
mod-lua {
 user-path WORK_DIR/lua
}
logging {
 console {
  context any info
  context drv_ssd debug
 }
}
network {
 service {
  address 127.0.0.1
  port SERVICE_PORT
 }
 heartbeat {
  mode mesh
  address 127.0.0.1
  port HEARTBEAT_PORT
  interval 150
  timeout 10
 }
 fabric {
  address 127.0.0.1
  port FABRIC_PORT
 }
}
namespace test {
 replication-factor 1
 storage-engine device {
  file WORK_DIR/data
  filesize 256M
 }
}
"""
YAML = {
    "logging": [{"type": "console", "contexts": {"any": "info"}}],
    "service": {
        "cluster-name": CLUSTER_NAME,
        "service-threads": 64,
        "proto-fd-max": 1024,
    },
    "network": {
        "service": {"port": SERVICE, "addresses": ["127.0.0.1"]},
        "heartbeat": {
            "mode": "mesh",
            "port": HEARTBEAT,
            "addresses": ["127.0.0.1"],
            "interval": 150,
            "timeout": 10,
        },
        "fabric": {"port": FABRIC, "addresses": ["127.0.0.1"]},
    },
    "namespaces": {
        "test": {
            "replication-factor": 1,
            "storage-engine": {"type": "device", "filesize": 268435456,
                               "defrag-autotune": True},
        }
    },
}


def receive(s, n):
    result = bytearray()
    while len(result) < n:
        piece = s.recv(n - len(result))
        if not piece:
            raise EOFError("truncated response")
        result.extend(piece)
    return bytes(result)


def frame(s):
    length = int.from_bytes(receive(s, 8)[2:], "big")
    return receive(s, length)


def connect(kind, data):
    s = socket.create_connection(("127.0.0.1", SERVICE), timeout=4)
    s.sendall(bytes((2, kind)) + len(data).to_bytes(6, "big") + data)
    return s


def info(command):
    with connect(1, (command + "\n").encode()) as s:
        return frame(s).decode().strip().partition("\t")[2]


def fields(response):
    return {
        k: v
        for item in response.split(";")
        if "=" in item
        for k, v in [item.split("=", 1)]
    }


def config():
    return fields(info("get-config:context=namespace;id=test"))


def change(pair):
    return info("set-config:context=namespace;id=test;" + pair)


DEFAULTS = {
    "autotune-interval": "60", "autotune-sweep": "false",
    "avail-min-pct": "28", "avail-max-pct": "31",
    "lwm-min-pct": "10", "lwm-max-pct": "55",
    "sleep-min": "2000", "sleep-max": "0", "queue-target": "1000",
}


def check_options(key):
    initial = config()
    for name, default in DEFAULTS.items():
        assert initial[key + name] == default, name
    for pair in ("autotune-interval=9", "autotune-sweep=yes", "avail-min-pct=31",
                 "avail-max-pct=101", "lwm-min-pct=56", "lwm-max-pct=100",
                 "sleep-max=1999", "queue-target=0", "queue-target=-1",
                 "queue-target=4294967296", "sleep-min=abc"):
        assert "invalid set-config parameter" in change("defrag-" + pair), pair
    current = config()
    for name, default in DEFAULTS.items():
        assert current[key + name] == default, name
    for name, value in zip(DEFAULTS, ("10", "true", "27", "32", "11", "54",
                                      "2200", "9000", "500")):
        assert change(f"defrag-{name}={value}") == "ok", name
        assert config()[key + name] == value, name


def wait_lwm_above(key, old):
    for _ in range(40):
        if int(config()[key + "lwm-pct"]) > old:
            return
        time.sleep(0.1)
    raise AssertionError("expected automatic LWM increase")


def check(yaml):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        (root / "smd").mkdir()
        (root / "lua").mkdir()
        path = root / ("test.yaml" if yaml else "test.conf")
        args = [ASD, "--foreground", "--config-file", path]
        if yaml:
            YAML["service"]["work-directory"] = work
            YAML["mod-lua"] = {"user-path": work + "/lua"}
            YAML["namespaces"]["test"]["storage-engine"]["files"] = [work + "/data"]
            path.write_text(json.dumps(YAML))
            args.extend(["--experimental", "--schema-file", SCHEMA])
        else:
            path.write_text(CFG.replace("WORK_DIR", work)
                            .replace("CLUSTER_NAME", CLUSTER_NAME)
                            .replace("SERVICE_PORT", str(SERVICE))
                            .replace("HEARTBEAT_PORT", str(HEARTBEAT))
                            .replace("FABRIC_PORT", str(FABRIC)))
        with (root / "log").open("w+") as log:
            p = subprocess.Popen(args, stdout=log, stderr=log)
            try:
                for _ in range(200):
                    assert p.poll() is None
                    try:
                        if info("cluster-name") == CLUSTER_NAME:
                            break
                    except OSError:
                        pass
                    time.sleep(0.1)
                else:
                    raise TimeoutError("server startup")
                key = "storage-engine.defrag-"
                assert config()[key + "autotune"] == str(yaml).lower()
                if not yaml:
                    assert config()[key + "lwm-pct"] == "50"
                    assert change("defrag-autotune=true") == "ok"
                for pair in ("autotune=bad", "sleep=4000", "lwm-pct=35"):
                    assert "invalid set-config parameter" in change("defrag-" + pair)
                for _ in range(80):
                    if config()[key + "sleep"] == "2000":
                        break
                    time.sleep(0.1)
                assert config()[key + "lwm-pct"] == "47"
                assert change("defrag-autotune=false") == "ok"
                assert config()[key + "sleep"] == "2000"
                assert config()[key + "lwm-pct"] == "47"
                output = (root / "log").read_text()
                if yaml:
                    assert "defrag-autotune lower LWM" not in output
                else:
                    assert "defrag-autotune lower LWM 50->47 step=-3" in output
                    assert "sweep=no reason=availability above band" in output
                    assert "sleep_us=1000->2000 factor=110%" in output
                    assert "requested_us=1100 limited_by=floor" in output
                    assert "trend=flat reason=queue below target band" in output
                assert change("defrag-lwm-pct=50") == "ok"
                assert change("defrag-sleep=3000") == "ok"
                assert config()[key + "sleep"] == "3000"
                assert config()[key + "lwm-pct"] == "50"
                check_options(key)
                assert change("defrag-avail-max-pct=100") == "ok"
                assert change("defrag-avail-min-pct=99") == "ok"
                assert change("defrag-autotune-sweep=false") == "ok"
                sweep = "sweeping all devices"
                before = (root / "log").read_text().count(sweep)
                assert before == 1  # The manual increase from 47 to 50.
                assert change("defrag-autotune=true") == "ok"
                wait_lwm_above(key, 50)
                assert change("defrag-autotune=false") == "ok"
                assert (root / "log").read_text().count(sweep) == before
                assert change("defrag-autotune-sweep=true") == "ok"
                assert change("defrag-lwm-pct=40") == "ok"
                assert change("defrag-autotune=true") == "ok"
                wait_lwm_above(key, 40)
                assert change("defrag-autotune=false") == "ok"
                assert (root / "log").read_text().count(sweep) == before + 1
                assert change("defrag-sleep=3500") == "ok"
                time.sleep(6)
                assert config()[key + "sleep"] == "3500"
                if not yaml:
                    # A wide band holds LWM. The sleep ceiling cancels a slowdown.
                    assert change("defrag-avail-min-pct=0") == "ok"
                    assert change("defrag-sleep-max=3500") == "ok"
                    assert change("defrag-autotune=true") == "ok"
                    for _ in range(90):
                        output = (root / "log").read_text()
                        if "hold sleep_us=3500->3500" in output:
                            break
                        time.sleep(0.1)
                    assert "defrag-autotune hold LWM" in output
                    assert "reason=availability in band" in output
                    assert "hold sleep_us=3500->3500" in output
                    assert "requested_us=3850 limited_by=ceiling" in output
                print(path.name, "passed")
            except Exception:
                log.seek(0)
                print(log.read()[-2500:])
                raise
            finally:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
                        raise


check(False)
check(True)
