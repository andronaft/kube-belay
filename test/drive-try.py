#!/usr/bin/env python3
"""Drive `make try` once through a pseudo-terminal and write the transcript.

The serve terminal is a real pseudo-terminal: kube-belay draws its prompts
there and this script types the keys a person would, with pauses longer than
the prompt's 0.4 s guard. kubectl runs as the agent in separate processes,
with the agent kubeconfig `make try` prints. Nothing here is mocked: the
transcript is what the tools printed. Paths are shortened afterwards.

    python3 -I test/drive-try.py docs/try.md [recording.cast]

The optional second argument records the serve terminal with asciinema.
"""
import os
import pty
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import fcntl
import struct
import termios

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1]
REC = sys.argv[2] if len(sys.argv) > 2 else ""
STATE = tempfile.mkdtemp(prefix="kube-belay-try-")

env = dict(os.environ, XDG_STATE_HOME=STATE, TERM="xterm-256color")
cmd = ["make", "try"]
if REC:
    cmd = ["asciinema", "rec", "--overwrite", "-q", "-c", "make try", REC]
pid, fd = pty.fork()
if pid == 0:
    fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 120, 0, 0))
    os.chdir(REPO)
    os.execvpe(cmd[0], cmd, env)

buf = b""
lock = threading.Lock()


def reader():
    global buf
    while True:
        try:
            d = os.read(fd, 65536)
        except OSError:
            return
        if not d:
            return
        with lock:
            buf += d


threading.Thread(target=reader, daemon=True).start()


def text():
    with lock:
        return buf.decode(errors="replace")


def count(s):
    with lock:
        return buf.count(s.encode())


def wait_for(s, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if count(s):
            return True
        time.sleep(0.2)
    return False


if not wait_for("Approve here", 900):
    print(text())
    sys.exit("serve did not start")
kc = re.search(r"export KUBECONFIG=(\S+)", text()).group(1)
assets = re.search(r'export PATH="([^$]+):\$PATH"', text()).group(1)
os.makedirs(STATE + "/home", exist_ok=True)
agent_env = dict(os.environ, KUBECONFIG=kc, PATH=assets + ":" + os.environ["PATH"], HOME=STATE + "/home")
log = []


def agent(args, keys=(), stdin=None):
    """Run kubectl as the agent; answer each prompt with the next list of keys."""
    shown = count("Approve?")
    p = subprocess.Popen(["kubectl"] + args, env=agent_env, stdin=subprocess.PIPE if stdin else None,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if stdin:
        p.stdin.write(stdin.encode())
        p.stdin.close()
    for k in keys:
        while count("Approve?") == shown and p.poll() is None:
            time.sleep(0.1)
        shown = count("Approve?")
        time.sleep(0.8)
        for part in k:
            os.write(fd, part.encode())
            time.sleep(0.8)
    out = p.stdout.read().decode(errors="replace")
    p.wait(timeout=120)
    time.sleep(0.5)
    shown_args = " ".join(a if re.fullmatch(r"[\w./=:-]+", a) else "'" + a + "'" for a in args)
    log.append("$ kubectl " + shown_args + ("   # with three ConfigMaps on stdin" if stdin else "") + "\n" + out)


agent(["get", "pods", "-n", "shop"])
agent(["patch", "svc", "web", "-n", "shop", "-p", '{"spec":{"selector":{"app":"web-v2"}}}'], keys=[["m", "deploy v2 first\n"]])
agent(["scale", "deploy/web", "-n", "shop", "--replicas=0"], keys=[["n"]])
agent(["delete", "pvc", "data-postgres-0", "-n", "shop", "--wait=false"], keys=[["y", "no\n", "n"]])
agent(["get", "secrets", "-n", "shop"])
agent(["get", "secret", "db-creds", "-n", "shop", "-o", "yaml"], keys=[["n"]])
three = "".join("---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: cfg-%d, namespace: shop}\ndata: {k: v}\n" % i for i in range(1, 4))
agent(["apply", "-f", "-"], keys=[["y"], ["y"], ["y"]], stdin=three)
agent(["patch", "configmap", "app-config", "-n", "shop", "--type=merge", "-p", '{"data":{"mode":"fast"}}'])
time.sleep(1)
os.write(fd, b"\x03")
wait_for("Last log hash", 30)
time.sleep(2)
try:
    os.kill(pid, signal.SIGTERM)
except OSError:
    pass

serve = text()
serve = re.sub(r"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", "", serve)  # terminal queries (OSC)
serve = re.sub(r"\r\x1b\[K", "", serve).replace("\r\n", "\n").replace("\r", "").replace("\x07", "")
serve = re.sub(r"\x1b\[[0-9;?>]*[A-Za-z]", "", serve)
agentout = "\n".join(log)


def shorten(s):
    s = s.replace(STATE + "/home", "~").replace(STATE, "~/.local/state")
    s = s.replace(assets, "<envtest assets>")
    s = s.replace(REPO, "<repo>")  # the checkout's own path says nothing about kube-belay
    s = s.replace(os.path.expanduser("~"), "~")
    return s


DEMO_NOTE = """**A demo cluster: anything on this machine can read and write it; never put real data in it.** envtest's etcd listens
on `127.0.0.1` without TLS or a password (`ps` shows its port), so any local process, of any user, reads and writes
every object with one `curl`; the round-3 review read the demo Secret that way. envtest gives no way to change it. The
admin kubeconfig is opened as descriptor 3 only by the subshell that becomes `serve`, deleted before `serve` starts,
and closed once `serve` has read it (on Linux an open descriptor of a deleted file is readable through
`/proc/<pid>/fd` by the same user). The credential still sits in `serve`'s and envcluster's memory.
"""

with open(OUT, "w") as f:
    f.write("# `make try`, driven once\n\n")
    f.write("A real run of `make try` on %s, driven through a pseudo-terminal by `test/drive-try.py`: the keys were typed\n"
            "into the serve terminal by the script, and kubectl played the agent in a second process. Paths are\n"
            "shortened (`~`, `<envtest assets>`, `<repo>` for the checkout); nothing else was edited.\n\n" % time.strftime("%d.%m.%Y"))
    f.write("Keys typed, in order: `m` + note `deploy v2 first` (the Service patch); `n` (the scale to 0); `y`, then\n"
            "`no` at the typed-yes question, then `n` (the PVC delete, which is critical); `n` (the Secret read); `y`\n"
            "three times (the three ConfigMaps of the apply, each asked on its own); Ctrl-C at the end.\n\n")
    f.write(DEMO_NOTE + "\n")
    f.write("## The serve terminal\n\n```\n" + shorten(serve).strip() + "\n```\n\n")
    f.write("## The agent's terminal\n\n```\n" + shorten(agentout).strip() + "\n```\n")
shutil.rmtree(STATE, ignore_errors=True)  # this run's state folder (its log too)
print("wrote", OUT)
