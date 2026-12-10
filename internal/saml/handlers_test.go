package saml

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beevik/etree"
	"github.com/gofiber/fiber/v3"
	"github.com/luk3skyw4lker/go-idp/internal/config"
)

func TestXMLEscape(t *testing.T) {
	got := xmlEscape(`a&b<c>d"e'f`)
	want := `a&amp;b&lt;c&gt;d&#34;e&#39;f`
	if got != want {
		t.Fatalf("xmlEscape: got %q want %q", got, want)
	}
}

func TestURLQueryEscape(t *testing.T) {
	got := urlQueryEscape("a b&c=d+e/f?#")
	want := "a+b%26c%3Dd%2Be%2Ff%3F%23"
	if got != want {
		t.Fatalf("urlQueryEscape: got %q want %q", got, want)
	}
}

func TestHTMLEscape(t *testing.T) {
	got := htmlEscape(`a&b<c>d"e'f`)
	want := `a&amp;b&lt;c&gt;d&#34;e&#39;f`
	if got != want {
		t.Fatalf("htmlEscape: got %q want %q", got, want)
	}
}

func TestMetadata_IsWellFormedWithSpecialCharsInIssuer(t *testing.T) {
	h := NewHandlers(config.Config{PublicIssuerURL: `http://idp.example/?a=1&b=<x>"`}, nil)
	app := fiber.New()
	app.Get("/saml/metadata", h.Metadata)
	resp, err := app.Test(httptest.NewRequest(http.MethodGet, "/saml/metadata", nil))
	if err != nil {
		t.Fatalf("app test: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(body); err != nil {
		t.Fatalf("metadata is not well-formed XML: %v\n%s", err, body)
	}
	if got := doc.Root().SelectAttrValue("entityID", ""); got != `http://idp.example/?a=1&b=<x>"` {
		t.Fatalf("entityID round-trip mismatch: %q", got)
	}
}
