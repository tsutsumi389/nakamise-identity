package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTranslations(t *testing.T) {
	got, err := translations()
	if err != nil {
		t.Fatal(err)
	}
	if v := got["register"].(map[string]any)["title"]; v != "アカウントを作る" {
		t.Fatalf("got %v", v)
	}
}

// TestSendWaitsForReady は、準備が終わる前の断りだけを送り直すことを確かめる。
func TestSendWaitsForReady(t *testing.T) {
	type reply struct {
		status int
		body   string
	}
	for name, tc := range map[string]struct {
		first reply
		calls int
		ok    bool
	}{
		"中の処理につなげない":  {reply{503, `{"message":"connection error: dial tcp [::1]:8080: connect: connection refused"}`}, 2, true},
		"既定の言語の反映の前":  {reply{400, `{"message":"The default language must be allowed (COMMAND-L0m2u)"}`}, 2, true},
		"処理されたか分からない": {reply{503, `{"message":"timeout"}`}, 1, false},
		"内容の誤り":       {reply{400, `{"message":"invalid"}`}, 1, false},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if b, _ := io.ReadAll(r.Body); string(b) != `{"a":1}` {
					t.Errorf("%d回目の中身: %s", calls, b)
				}
				if calls == 1 {
					w.WriteHeader(tc.first.status)
					_, _ = io.WriteString(w, tc.first.body)
				}
			}))
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			err := (&zitadel{url: s.URL, http: s.Client()}).call(ctx, http.MethodPut, "/", map[string]int{"a": 1}, nil)
			if (err == nil) != tc.ok || calls != tc.calls {
				t.Fatalf("got %v, %d回", err, calls)
			}
		})
	}
}
