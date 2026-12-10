package oidc

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v3"
)

func TestUserInfo_DoesNotLogOpaqueBearerToken(t *testing.T) {
	var buf bytes.Buffer
	orig := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(orig) })

	h := &Handlers{}
	app := fiber.New()
	app.Get("/userinfo", h.UserInfo)

	const secret = "super-secret-opaque-access-token-value"
	req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := app.Test(req)
	if err != nil {
		t.Fatalf("app test: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	logs := buf.String()
	if !strings.Contains(logs, "userinfo_bearer_not_jwt") {
		t.Fatalf("expected userinfo_bearer_not_jwt log entry, got:\n%s", logs)
	}
	if strings.Contains(logs, secret) {
		t.Fatalf("bearer token logged in plaintext:\n%s", logs)
	}
}
