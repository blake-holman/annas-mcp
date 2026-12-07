package anna

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gocolly/colly/v2"
)

func TestMemberSearchReusesAndRenewsSession(t *testing.T) {
	const key = "test-secret-key"
	var signIns atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/account/":
			if r.Method != http.MethodPost || r.PostFormValue("key") != key {
				http.Error(w, "invalid login request", http.StatusBadRequest)
				return
			}
			loginNumber := signIns.Add(1)
			http.SetCookie(w, &http.Cookie{
				Name: accountCookieName, Value: fmt.Sprint(loginNumber), Path: "/",
			})
			http.Redirect(w, r, "/account/", http.StatusFound)
		case "/search":
			cookie, err := r.Cookie(accountCookieName)
			if err != nil {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.URL.Query().Has("expired") && cookie.Value == "1" {
				http.Redirect(w, r, "/search?check=1", http.StatusFound)
				return
			}
			if r.URL.Query().Has("blocked") {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprint(w, "search results")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	target, err := url.Parse(server.URL + "/search")
	if err != nil {
		t.Fatal(err)
	}
	var session memberSearchSession
	for _, search := range []struct {
		query       string
		key         string
		wantSignIns int32
		wantError   string
	}{
		{query: "blocked=1", wantError: "HTTP 403"},
		{key: key, wantSignIns: 1},
		{key: key, wantSignIns: 1},
		{query: "expired=1", key: key, wantSignIns: 2},
		{query: "blocked=1", key: key, wantSignIns: 3, wantError: "HTTP 403"},
	} {
		target.RawQuery = search.query
		collector := colly.NewCollector()
		collector.SetRequestTimeout(time.Second)
		err := session.visit(collector, target, search.key, time.Second)
		if search.wantError == "" && err != nil {
			t.Fatalf("unexpected search error: %v", err)
		}
		if search.wantError != "" && (err == nil || !strings.Contains(err.Error(), search.wantError)) {
			t.Fatalf("expected search error containing %q, got %v", search.wantError, err)
		}
		if got := signIns.Load(); got != search.wantSignIns {
			t.Fatalf("expected %d sign-ins, got %d", search.wantSignIns, got)
		}
	}
}
