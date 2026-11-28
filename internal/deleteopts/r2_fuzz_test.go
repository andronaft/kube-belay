package deleteopts

// From the round-2 review's probes: no panic on hostile DeleteOptions
// bodies. Run:
//   go test -run XXX -fuzz FuzzR2Parse -fuzztime 20s ./internal/deleteopts/

import (
	"net/url"
	"testing"
)

func FuzzR2Parse(f *testing.F) {
	f.Add([]byte(`{"dryRun":["All"]}`))
	f.Add([]byte("k8s\x00\x0a\x0f\x0a\x02v1\x12\x0dDeleteOptions\x12\x05\x2a\x03All"))
	f.Add([]byte("k8s\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = Parse(b)
		_, _ = DryRunBody(b)
		_ = PropagationPolicy(b)
		_ = ServerDryRun("DELETE", url.Values{"dryRun": {"All"}}, b)
	})
}
