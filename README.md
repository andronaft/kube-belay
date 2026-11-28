# kube-belay

A local proxy between AI coding agents and Kubernetes: reads pass, every write is
dry-run on the API server, explained in plain words, and waits for your yes.

**Status: work in progress.** There is no release yet and nothing here is ready to use.

kube-belay is a seat belt, not a security boundary: it reviews the changes an agent
sends through it and cannot stop an agent that uses another credential.

Licence: Apache-2.0.
