#!/usr/bin/env python3
"""Writes internal/cli/previewflags_gen.go: every flag kubectl and helm
accept on the commands `kube-belay preview` runs, with whether it takes
the next argument as its value.

    python3 -I scripts/gen_preview_flags.py <kubectl> <helm> > internal/cli/previewflags_gen.go

The names come from each command's --help. Whether a flag takes a value is
not read from the help text (kubectl does not show flags such as
--dry-run, --validate or --cascade that take a value only with "="); it
is measured: `<command> --flag --help` prints the help when the flag
takes no value, and does not when the flag swallows "--help" as its
value. The run uses an empty HOME and a kubeconfig that points nowhere,
in an empty folder, so a command that does start reaches nothing.

The envtest test TestW3PreviewFlagTableMatchesClients measures again
against the binaries the tests use.
"""
import os
import re
import subprocess
import sys
import tempfile

KUBECTL_PATHS = [
    "apply", "apply set-last-applied", "apply view-last-applied",
    "create", "create clusterrole", "create clusterrolebinding", "create configmap", "create cronjob",
    "create deployment", "create ingress", "create job", "create namespace", "create poddisruptionbudget",
    "create priorityclass", "create quota", "create role", "create rolebinding", "create secret generic",
    "create secret tls", "create secret docker-registry", "create service clusterip", "create service nodeport",
    "create service loadbalancer", "create service externalname", "create serviceaccount",
    "delete", "patch", "replace", "scale",
    "set env", "set image", "set resources", "set selector", "set serviceaccount", "set subject",
    "label", "annotate",
    "rollout history", "rollout pause", "rollout restart", "rollout resume", "rollout status", "rollout undo",
    "autoscale", "expose", "taint", "cordon", "uncordon", "drain", "run", "get", "describe", "diff",
    "auth can-i", "auth reconcile", "auth whoami",
]
HELM_PATHS = [
    "install", "upgrade", "uninstall", "rollback", "test", "status", "list", "history",
    "get all", "get hooks", "get manifest", "get metadata", "get notes", "get values",
]

KUBECTL_FLAG = re.compile(r"^\s+(?:-(\w), )?--([\w-]+)=.*:$")
HELM_FLAG = re.compile(r"^\s+(?:-(\w), )?--([\w-]+)(?: [\w\[\]=\".]+)?\s{2,}")


def env(tmp):
    e = {"PATH": os.environ["PATH"], "HOME": tmp, "KUBECONFIG": os.path.join(tmp, "none"), "KUBECTL_KUBERC": "false",
         "HELM_CACHE_HOME": tmp, "HELM_CONFIG_HOME": tmp, "HELM_DATA_HOME": tmp}
    return e


def run(argv, tmp):
    p = subprocess.run(argv, cwd=tmp, env=env(tmp), stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    return p.stdout + p.stderr


def flags(client, path, tmp):
    # `kubectl options` prints the flags every command takes.
    out = run([client] + path.split() + ([] if path == "options" else ["--help"]), tmp)
    found = []
    pat = KUBECTL_FLAG if "kubectl" in os.path.basename(client) else HELM_FLAG
    for line in out.splitlines():
        m = pat.match(line)
        if m:
            found.append((m.group(1) or "", m.group(2)))
    return found


def help_marker(client):
    return "Options:" if "kubectl" in os.path.basename(client) else "Flags:"


def takes_value(client, path, flag, tmp):
    out = run([client] + path.split() + [flag, "--help"], tmp)
    return help_marker(client) not in out


def table(client, paths, tmp):
    rows = {}
    globals_ = flags(client, "options", tmp) if "kubectl" in os.path.basename(client) else []
    if "kubectl" in os.path.basename(client) and not globals_:
        sys.exit(f"{client} options: no flags parsed (an older or newer help format?)")
    for path in paths:
        names = flags(client, path, tmp)
        if not names:
            # An old help format (kubectl 1.21 prints flags differently) or
            # a command this client does not have: fail, do not write an
            # empty row that would refuse or misread every flag.
            sys.exit(f"{client} {path}: no flags parsed from --help (an older or newer help format, or no such command)")
        names += globals_
        ent = []
        seen = set()
        for short, long in names:
            if long in seen or long == "help":
                continue
            seen.add(long)
            v = takes_value(client, path, "--" + long, tmp)
            if short:
                sv = takes_value(client, path, "-" + short, tmp)
                if sv != v:
                    sys.exit(f"{client} {path}: -{short} and --{long} disagree")
            ent.append(("%s|%s" % (short, long) if short else long) + ("=v" if v else "=b"))
        rows[path] = " ".join(sorted(ent))
    return rows


def version(argv, tmp):
    out = run(argv, tmp).strip().splitlines()
    if not out:
        sys.exit(f"{argv}: no version")
    return out[0]


def major_minor(v):
    m = re.search(r"v?(\d+)\.(\d+)\.", v)
    if not m:
        sys.exit(f"cannot read a version from {v!r}")
    return f"{m.group(1)}.{m.group(2)}"


def main():
    kubectl, helm = sys.argv[1], sys.argv[2]
    with tempfile.TemporaryDirectory() as tmp:
        kv = version([kubectl, "version", "--client"], tmp)
        hv = version([helm, "version", "--short"], tmp)
        k = table(kubectl, KUBECTL_PATHS, tmp)
        h = table(helm, HELM_PATHS, tmp)
    print("// Code generated by scripts/gen_preview_flags.py; DO NOT EDIT.")
    print(f"// kubectl: {kv}; helm: {hv}.")
    print("")
    print("package cli")
    print("")
    print("// generatedFlags lists, for each command path preview runs, every flag the")
    print("// client accepts there (\"s|long\" when it has a one-letter form), \"=v\"")
    print("// when it takes the next argument as its value and \"=b\" when it takes a")
    print("// value only after \"=\" (booleans, and flags such as --dry-run).")
    print("")
    print("// generatedVersions are the major.minor versions the table was measured on.")
    print(f'var generatedVersions = map[string]string{{"kubectl": "{major_minor(kv)}", "helm": "{major_minor(hv)}"}}')
    print("")
    print("var generatedFlags = map[string]map[string]string{")
    for name, rows in (("kubectl", k), ("helm", h)):
        print(f"\t{name!r}: {{".replace("'", '"'))
        for path in sorted(rows):
            print(f'\t\t"{path}": "{rows[path]}",')
        print("\t},")
    print("}")


if __name__ == "__main__":
    main()
