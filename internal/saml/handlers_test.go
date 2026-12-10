package saml

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/base64"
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

const sampleAuthnRequest = `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="id-1" Version="2.0"><saml:Issuer>sp</saml:Issuer></samlp:AuthnRequest>`

func zlibB64(t *testing.T, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w := zlib.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func flateB64(t *testing.T, data []byte) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestDecodeSAMLRequest_PlainXML(t *testing.T) {
	got, err := decodeSAMLRequest(base64.StdEncoding.EncodeToString([]byte(sampleAuthnRequest)))
	if err != nil || string(got) != sampleAuthnRequest {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDecodeSAMLRequest_Zlib(t *testing.T) {
	got, err := decodeSAMLRequest(zlibB64(t, []byte(sampleAuthnRequest)))
	if err != nil || string(got) != sampleAuthnRequest {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDecodeSAMLRequest_RawDeflate(t *testing.T) {
	got, err := decodeSAMLRequest(flateB64(t, []byte(sampleAuthnRequest)))
	if err != nil || string(got) != sampleAuthnRequest {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestDecodeSAMLRequest_RejectsDecompressionBomb(t *testing.T) {
	bomb := bytes.Repeat([]byte("A"), maxInflatedSAMLRequestBytes+1)
	if _, err := decodeSAMLRequest(zlibB64(t, bomb)); err == nil {
		t.Fatal("expected error for oversized zlib payload")
	}
	if _, err := decodeSAMLRequest(flateB64(t, bomb)); err == nil {
		t.Fatal("expected error for oversized raw deflate payload")
	}
	// Exactly at the limit is accepted.
	ok := bytes.Repeat([]byte("A"), maxInflatedSAMLRequestBytes)
	if got, err := decodeSAMLRequest(zlibB64(t, ok)); err != nil || len(got) != maxInflatedSAMLRequestBytes {
		t.Fatalf("expected payload at limit to decode, got len=%d err=%v", len(got), err)
	}
}
