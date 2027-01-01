package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Authio-com/authio_cli/internal/credentials"
)

const expiredKeyWant = "Your Authio CLI key has expired or was revoked. Run `authio login` again (add --profile NAME if you use a named profile)."

// rejectingAPI answers /v1/projects/me with the given status and a body
// that echoes the key it was sent, so the test can prove neither the key
// nor the body reaches the error text.
func rejectingAPI(t *testing.T, status int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/projects/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code":    "unauthorized",
			"message": "rejected: " + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "),
		})
	})
	return httptest.NewServer(mux)
}

func TestWhoamiReportsExpiredKeyWithLoginHint(t *testing.T) {
	const key = "expired-key-aaaaaaaaaaaaaaaa"
	srv := rejectingAPI(t, http.StatusUnauthorized)
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := &credentials.Store{Path: filepath.Join(home, ".authio", "credentials.toml")}
	if err := s.Save("default", credentials.Profile{APIKey: key, APIURL: srv.URL, AuthCoreURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	err := Whoami(nil)
	if err == nil {
		t.Fatal("expected an error for a rejected key")
	}
	if got := err.Error(); got != expiredKeyWant {
		t.Fatalf("error text = %q, want %q", got, expiredKeyWant)
	}
	if strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("error leaks the key or the response body: %q", err.Error())
	}
}

func TestOtherStatusesKeepTheirExistingMessage(t *testing.T) {
	srv := rejectingAPI(t, http.StatusInternalServerError)
	defer srv.Close()
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := &credentials.Store{Path: filepath.Join(home, ".authio", "credentials.toml")}
	if err := s.Save("default", credentials.Profile{APIKey: "some-key", APIURL: srv.URL, AuthCoreURL: srv.URL}); err != nil {
		t.Fatal(err)
	}

	err := Whoami(nil)
	if err == nil {
		t.Fatal("expected an error for a 500")
	}
	if strings.Contains(err.Error(), "expired or was revoked") {
		t.Fatalf("a 500 must not be reported as an expired key: %q", err.Error())
	}
	if !strings.HasPrefix(err.Error(), "GET /v1/projects/me returned 500") {
		t.Fatalf("unexpected error for a 500: %q", err.Error())
	}
}

func TestApplyHelpersReportExpiredKey(t *testing.T) {
	err := apiError(&apiResult{status: http.StatusUnauthorized, body: []byte(`{"code":"unauthorized"}`)}, "list redirect URIs")
	if err == nil || err.Error() != expiredKeyWant {
		t.Fatalf("apiError on 401 = %v, want %q", err, expiredKeyWant)
	}
	err = apiStatusError("GET /v1/custom-domains", http.StatusUnauthorized, []byte(`{"code":"unauthorized"}`))
	if err == nil || err.Error() != expiredKeyWant {
		t.Fatalf("apiStatusError on 401 = %v, want %q", err, expiredKeyWant)
	}
	err = apiError(&apiResult{status: http.StatusForbidden, body: []byte(`{"code":"forbidden"}`)}, "list redirect URIs")
	if err == nil || strings.Contains(err.Error(), "expired") {
		t.Fatalf("apiError on 403 must keep its own message, got %v", err)
	}
}
