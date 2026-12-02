# The log

Every request, finding, verdict and decision goes to `~/.local/state/kube-belay/audit/<date>-<session>.jsonl` (mode
`0600`), one JSON object per line, each line chained to the one before by a sha256 hash; every `serve` session has its
own chain, so two sessions can share the directory. Request bodies are not stored, only their hash; Secret values
never appear. Other values are stored as they are (ConfigMap values in diffs, the exec command line, dry-run error
texts).

```bash
kube-belay log --since 1h          # discovery requests hidden; --all shows them
kube-belay log --writes --json
kube-belay log --summary           # per session: passed, asked, approved, rejected, timed out, changes not through
                                   # kube-belay, and the writes with a high or critical finding and what became of each
kube-belay log verify
```

`log` and `serve` take the same `--log-dir` (`-dir` still works); `make try` logs to the default folder, so a plain
`kube-belay log` finds its session. When `serve` stops (Ctrl-C) it prints the same summary for its session.

The chain shows edited, removed and reordered lines, and `verify` says for each session whether it ended normally, is
still running, or has lost its end. Lines cut from the very end of a session are found only against the last hash
that `serve` prints when it stops: `kube-belay log verify --expect <hash>`. Nothing stops someone with write access to
the files (the agent runs as your user) from rewriting all of it consistently.
