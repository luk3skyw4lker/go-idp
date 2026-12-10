package auth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
)

func TestGetLogin_EscapesPendingIDs(t *testing.T) {
	h := NewLoginHandlers(nil, time.Hour, false)
	app := fiber.New()
	app.Get("/login", h.GetLogin)

	payload := `"><script>alert(1)</script>`
	q := url.Values{}
	q.Set("pending_id", payload)
	q.Set("pending_saml_id", payload)
	req := httptest.NewRequest(http.MethodGet, "/login?"+q.Encode(), nil)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app test: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	body := string(b)

	if strings.Contains(body, "<script>") {
		t.Fatalf("login page reflected unescaped script tag:\n%s", body)
	}
	escaped := `&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;`
	if got := strings.Count(body, `value="`+escaped+`"`); got != 2 {
		t.Fatalf("expected both hidden inputs to contain escaped payload, found %d", got)
	}
	// CSS percent literals must still render correctly.
	if !strings.Contains(body, "width: 100%;") || strings.Contains(body, "%%") {
		t.Fatalf("CSS percent signs not rendered correctly")
	}
}
