package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// importServer answers POST /v1/users with whatever reply says for the
// given email and attempt (1-based), and records the attempts.
func importServer(t *testing.T, reply func(email string, attempt int) int) (*httptest.Server, map[string]int) {
	t.Helper()
	attempts := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Email string `json:"email"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		attempts[body.Email]++
		code := reply(body.Email, attempts[body.Email])
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "7")
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"id":"user_1"}`)
	}))
	t.Cleanup(srv.Close)
	return srv, attempts
}

func fileRunner(srv *httptest.Server, file string, slept *[]time.Duration) *ImportRunner {
	return &ImportRunner{
		Parser: clerkParser{}, File: file, APIURL: srv.URL, APIKey: "sk_test",
		RateLimit: 1_000_000, Out: io.Discard,
		SleepFunc: func(d time.Duration) {
			if slept != nil {
				*slept = append(*slept, d)
			}
		},
	}
}

func TestRunnerRetriesWhenServerIsBusy(t *testing.T) {
	srv, attempts := importServer(t, func(_ string, n int) int {
		if n < 3 {
			return http.StatusTooManyRequests
		}
		return http.StatusCreated
	})
	file := writeFile(t, "users.json", clerkFixture)
	var slept []time.Duration
	c, err := fileRunner(srv, file, &slept).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if c.Summary.Created != 2 || c.Summary.Errored != 0 || attempts["a@x.com"] != 3 {
		t.Fatalf("summary %+v, attempts %v", c.Summary, attempts)
	}
	if !slices.Contains(slept, 7*time.Second) {
		t.Fatalf("Retry-After not honored: %v", slept)
	}
}

func TestRunnerRerunRetriesOnlyTheFailed(t *testing.T) {
	down := true
	srv, attempts := importServer(t, func(email string, _ int) int {
		if down && email == "a@x.com" {
			return http.StatusServiceUnavailable
		}
		return http.StatusCreated
	})
	file := writeFile(t, "users.json", clerkFixture)

	c, err := fileRunner(srv, file, nil).Run(context.Background())
	if err == nil {
		t.Fatal("a run that left someone behind must fail")
	}
	if c.Completed || c.Summary.Errored != 1 || c.Summary.Created != 1 {
		t.Fatalf("first run: %+v", c)
	}

	down = false
	clear(attempts)
	c, err = fileRunner(srv, file, nil).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if attempts["a@x.com"] != 1 || attempts["b@x.com"] != 0 {
		t.Fatalf("second run should send only the failed one: %v", attempts)
	}
	if !c.Completed || c.Summary.Created != 2 || c.Summary.Errored != 0 || c.Summary.Skipped != 1 {
		t.Fatalf("second run: %+v", c)
	}
	if _, err := os.Stat(cursorPathFor(file)); !os.IsNotExist(err) {
		t.Fatalf("cursor should be gone: %v", err)
	}
}

// Versions up to 0.6.1 marked an import complete with failures in it.
func TestRunnerRestartsOldCursorThatHidFailures(t *testing.T) {
	srv, attempts := importServer(t, func(string, int) int { return http.StatusOK })
	file := writeFile(t, "users.json", clerkFixture)
	stat, _ := os.Stat(file)
	if err := saveCursor(cursorPathFor(file), &Cursor{
		Provider: "clerk", File: file, FileSize: stat.Size(), LastIndex: 3, Completed: true,
		Summary: CursorSummary{Created: 1, Skipped: 1, Errored: 1},
	}); err != nil {
		t.Fatal(err)
	}
	c, err := fileRunner(srv, file, nil).Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if attempts["a@x.com"] != 1 || attempts["b@x.com"] != 1 || c.Summary.Existed != 2 {
		t.Fatalf("attempts %v summary %+v", attempts, c.Summary)
	}
}

func TestRunnerStopsWhenKeyIsRefused(t *testing.T) {
	srv, attempts := importServer(t, func(string, int) int { return http.StatusUnauthorized })
	file := writeFile(t, "users.json", clerkFixture)
	c, err := fileRunner(srv, file, nil).Run(context.Background())
	if err == nil || err.Error() != expiredKeyWant {
		t.Fatalf("err = %v, want %q", err, expiredKeyWant)
	}
	if len(attempts) != 1 || c.LastIndex != 0 {
		t.Fatalf("should stop at the first record: %v %+v", attempts, c)
	}
}

func TestRunnerStopsWhenServerIsDown(t *testing.T) {
	srv, attempts := importServer(t, func(string, int) int { return http.StatusBadGateway })
	var users []string
	for _, n := range strings.Split("a b c d e f g h", " ") {
		users = append(users, `{"id":"`+n+`","email_addresses":[{"email_address":"`+n+`@x.com"}]}`)
	}
	file := writeFile(t, "users.json", "["+strings.Join(users, ",")+"]")
	c, err := fileRunner(srv, file, nil).Run(context.Background())
	if err == nil || len(attempts) != importStopAfter || len(c.Failed) != importStopAfter {
		t.Fatalf("err %v, attempts %v, cursor %+v", err, attempts, c)
	}
}

func TestRunnerDryRunLeavesCursorAlone(t *testing.T) {
	file := writeFile(t, "users.json", clerkFixture)
	stat, _ := os.Stat(file)
	if err := saveCursor(cursorPathFor(file), &Cursor{
		Provider: "clerk", File: file, FileSize: stat.Size(), LastIndex: 3,
		Summary: CursorSummary{Errored: 1}, Failed: []int{0},
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cursorPathFor(file))
	r := &ImportRunner{Parser: clerkParser{}, File: file, DryRun: true, Out: io.Discard}
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(cursorPathFor(file))
	if !bytes.Equal(before, after) {
		t.Fatalf("dry run changed the cursor:\n%s\n%s", before, after)
	}
}

func TestPlanRunnerRetriesWhenServerIsBusy(t *testing.T) {
	srv, attempts := importServer(t, func(_ string, n int) int {
		if n == 1 {
			return http.StatusTooManyRequests
		}
		return http.StatusCreated
	})
	r := &PlanRunner{APIURL: srv.URL, APIKey: "sk_test", Out: io.Discard, SleepFunc: func(time.Duration) {}}
	stats, err := r.Run(context.Background(), &ImportPlan{Provider: "auth0", Users: []UserRecord{{ExternalID: "1", Email: "a@x.com"}}})
	if err != nil || stats.UsersCreated != 1 || stats.Errored != 0 || attempts["a@x.com"] != 2 {
		t.Fatalf("err %v stats %+v attempts %v", err, stats, attempts)
	}
}

func TestMergedUserKeepsOnlyProvenIdentities(t *testing.T) {
	export := `[
	  {"user_id":"auth0|1","email":"ada@x.com","email_verified":false,"identities":[{"provider":"github","user_id":"claimed"}]},
	  {"user_id":"google|2","email":"ada@x.com","email_verified":true,"identities":[{"provider":"google-oauth2","user_id":"real"}]},
	  {"user_id":"auth0|3","email":"solo@x.com","email_verified":false,"identities":[{"provider":"github","user_id":"solo"}]}
	]`
	plan, err := auth0PlanParser{}.ParsePlan(context.Background(), strings.NewReader(export), PlanOptions{MergeDuplicateEmails: true})
	if err != nil {
		t.Fatal(err)
	}
	plan.dropUnprovenIdentities()
	plan.dropUnprovenIdentities()
	var got []string
	for _, i := range plan.Identities {
		got = append(got, i.Subject)
	}
	if !slices.Equal(got, []string{"real", "solo"}) {
		t.Fatalf("identities = %v", got)
	}
	if len(plan.Users) != 2 || !plan.Users[0].EmailVerified || len(plan.Warnings) != 1 {
		t.Fatalf("users %+v warnings %v", plan.Users, plan.Warnings)
	}
}
