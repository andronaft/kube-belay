package proxy

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type sentinel struct{ got []*http.Request }

func (s *sentinel) RoundTrip(r *http.Request) (*http.Response, error) {
	s.got = append(s.got, r)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("{}")), Header: http.Header{}}, nil
}

// The transport guard of preview mode: a request that the API server would
// act on never reaches the wire.
func TestDryRunOnly(t *testing.T) {
	type c struct {
		method, url, body, upgrade string
		pass                       bool
	}
	base := "https://k8s/api/v1/namespaces/shop/configmaps"
	for _, tc := range []c{
		{"GET", base, "", "", true},
		{"HEAD", base, "", "", true},
		{"GET", base + "?watch=1", "", "", true},
		{"POST", base + "?dryRun=All", "{}", "", true},
		{"PATCH", base + "/x?dryRun=All&fieldManager=kubectl", "{}", "", true},
		{"PUT", base + "/x?dryRun=All", "{}", "", true},
		{"DELETE", base + "/x?dryRun=All", "", "", true},
		{"DELETE", base + "/x?dryRun=All", `{"kind":"DeleteOptions","apiVersion":"v1","dryRun":["All"]}`, "", true},
		{"DELETE", base + "/x", `{"dryRun":["All"]}`, "", true}, // the body decides
		// Refused.
		{"POST", base, "{}", "", false},
		{"POST", base + "?dryRun=", "{}", "", false},
		{"POST", base + "?dryRun=None", "{}", "", false},
		{"POST", base + "?dryRun=All&dryRun=None", "{}", "", false},
		{"POST", base + "?dryrun=All", "{}", "", false},
		{"POST", base + "?%64ryRun=All;x", "{}", "", false},
		{"PATCH", base + "/x", "{}", "", false},
		{"PUT", base + "/x", "{}", "", false},
		{"DELETE", base + "/x", "", "", false},
		{"DELETE", base + "/x?dryRun=All", `{"kind":"DeleteOptions"}`, "", false}, // the API server ignores the query here
		{"DELETE", base + "/x?dryRun=All", `{"DRYRUN":["All"]}`, "", false},
		{"DELETE", base + "/x?dryRun=All", ` `, "", false},
		{"DELETE", base + "?dryRun=All", `{"propagationPolicy":"Foreground"}`, "", false},
		{"GET", "https://k8s/api/v1/namespaces/shop/pods/p/exec?command=sh", "", "SPDY/3.1", false},
		{"POST", "https://k8s/api/v1/namespaces/shop/pods/p/exec?command=sh&dryRun=All", "", "websocket", false},
		{"CONNECT", base, "", "", false},
	} {
		s := &sentinel{}
		var body io.Reader
		if tc.body != "" {
			body = strings.NewReader(tc.body)
		}
		r, err := http.NewRequest(tc.method, tc.url, body)
		if err != nil {
			t.Fatal(err)
		}
		if tc.upgrade != "" {
			r.Header.Set("Connection", "Upgrade")
			r.Header.Set("Upgrade", tc.upgrade)
		}
		_, err = DryRunOnly(s).RoundTrip(r)
		switch {
		case tc.pass && (err != nil || len(s.got) != 1):
			t.Errorf("%s %s %q: should pass: %v", tc.method, tc.url, tc.body, err)
		case !tc.pass && (!errors.Is(err, ErrNotDryRun) || len(s.got) != 0):
			t.Errorf("%s %s %q: should be refused before the wire: err=%v sent=%d", tc.method, tc.url, tc.body, err, len(s.got))
		}
		if tc.pass && tc.body != "" && len(s.got) == 1 {
			b, _ := io.ReadAll(s.got[0].Body)
			if string(b) != tc.body {
				t.Errorf("the body that was checked is not the body that was sent: %q", b)
			}
		}
	}
}
