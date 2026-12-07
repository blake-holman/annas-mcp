package anna

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gocolly/colly/v2"
	"github.com/iosifache/annas-mcp/internal/env"
)

const accountCookieName = "aa_account_id2"

var searchSession memberSearchSession

type memberSearchSession struct {
	mu     sync.Mutex
	origin string
	key    string
	jar    *cookiejar.Jar
}

func visitSearch(c *colly.Collector, query, content string, timeout time.Duration) error {
	searchURL := fmt.Sprintf(AnnasSearchEndpointFormat, env.GetAnnasBaseURL(), url.QueryEscape(query), content)
	return visitArchivePage(c, searchURL, timeout)
}

func visitArchivePage(c *colly.Collector, rawURL string, timeout time.Duration) error {
	target, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid archive page URL: %w", err)
	}
	key := strings.TrimSpace(os.Getenv("ANNAS_SECRET_KEY"))
	if !officialSearchOrigin(target) {
		key = ""
	}
	return searchSession.visit(c, target, key, timeout)
}

func officialSearchOrigin(target *url.URL) bool {
	if target.Scheme != "https" || target.User != nil {
		return false
	}
	switch strings.ToLower(target.Host) {
	case env.DefaultAnnasBaseURL, "annas-archive.pk", "annas-archive.gd":
		return true
	}
	return false
}

func (s *memberSearchSession) visit(c *colly.Collector, target *url.URL, key string, timeout time.Duration) error {
	var status int
	c.OnError(func(response *colly.Response, _ error) {
		status = response.StatusCode
	})
	visit := func() error {
		status = 0
		if err := c.Visit(target.String()); err != nil {
			if status != 0 {
				return fmt.Errorf("search on %s returned HTTP %d: %w", target.Host, status, err)
			}
			return fmt.Errorf("search on %s failed: %w", target.Host, err)
		}
		return nil
	}
	if key == "" {
		return visit()
	}

	jar, cookie, err := s.signIn(target, key, "", timeout)
	if err != nil {
		return err
	}
	c.SetCookieJar(jar)
	c.AllowURLRevisit = true
	var browserCheck bool
	c.SetRedirectHandler(func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != target.Scheme || req.URL.Host != target.Host {
			return errors.New("search redirected to a different origin")
		}
		if req.URL.Query().Get("check") == "1" || req.URL.Path == "/account/" {
			browserCheck = true
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return errors.New("too many search redirects")
		}
		return nil
	})

	err = visit()
	if err == nil || (!browserCheck && status != http.StatusUnauthorized && status != http.StatusForbidden) {
		return err
	}
	jar, _, err = s.signIn(target, key, cookie, timeout)
	if err != nil {
		return err
	}
	c.SetCookieJar(jar)
	return visit()
}

func (s *memberSearchSession) signIn(target *url.URL, key, rejectedCookie string, timeout time.Duration) (*cookiejar.Jar, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	origin := target.Scheme + "://" + target.Host
	if s.jar == nil || s.origin != origin || s.key != key {
		s.jar, _ = cookiejar.New(nil)
		s.origin, s.key = origin, key
	}

	if cookie := accountCookie(s.jar.Cookies(target)); cookie != "" && cookie != rejectedCookie {
		return s.jar, cookie, nil
	}

	loginURL := origin + "/account/"
	form := url.Values{"key": {key}}
	req, err := http.NewRequest(http.MethodPost, loginURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, "", fmt.Errorf("create Anna's Archive sign-in request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", BrowserUserAgent)
	client := http.Client{
		Jar:     s.jar,
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("sign in to Anna's Archive: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode >= http.StatusBadRequest || accountCookie(response.Cookies()) == "" {
		return nil, "", fmt.Errorf("sign in to Anna's Archive on %s returned HTTP %d without a member session", target.Host, response.StatusCode)
	}
	cookie := accountCookie(s.jar.Cookies(target))
	if cookie == "" {
		return nil, "", fmt.Errorf("Anna's Archive on %s did not set a member session for search", target.Host)
	}
	return s.jar, cookie, nil
}

func accountCookie(cookies []*http.Cookie) string {
	for _, cookie := range cookies {
		if cookie.Name == accountCookieName && cookie.MaxAge >= 0 {
			return cookie.Value
		}
	}
	return ""
}
