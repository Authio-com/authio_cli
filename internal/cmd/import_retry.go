package cmd

import (
	"context"
	"io"
	"net/http"
	"time"
)

// importMaxAttempts is how often one write is tried before it counts as
// failed. With backoff() that is about 4 seconds of waiting, plus whatever
// the server asks for in Retry-After.
const importMaxAttempts = 5

// importMaxRetryAfter caps a server-supplied Retry-After so one odd
// response can't park an import for ten minutes.
const importMaxRetryAfter = time.Minute

// importStopAfter is how many records in a row may exhaust their retries
// before the import stops. By then the server is down or refusing us, and
// carrying on would only turn every remaining record into a failure.
const importStopAfter = 5

func transientStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

// sendWithRetry sends the request built by build, retrying on network
// errors, 429 and 5xx. build runs once per attempt so the body is fresh.
//
// Only use it for requests that are safe to repeat. Every import write is:
// the management API upserts on a natural key or answers 409.
//
// When the attempts run out it returns the last response, so the caller can
// report the server's own status and message.
func sendWithRetry(
	ctx context.Context,
	client *http.Client,
	sleep func(time.Duration),
	build func() (*http.Request, error),
) (*http.Response, []byte, error) {
	for attempt := 0; ; attempt++ {
		req, err := build()
		if err != nil {
			return nil, nil, err
		}
		var raw []byte
		resp, err := client.Do(req)
		if err == nil {
			raw, err = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		if err == nil && !transientStatus(resp.StatusCode) {
			return resp, raw, nil
		}
		if attempt == importMaxAttempts-1 {
			if err != nil {
				return nil, nil, err
			}
			return resp, raw, nil
		}

		wait := backoff(attempt)
		if err == nil {
			if ra := parseRetryAfter(resp.Header.Get("Retry-After")); ra > 0 {
				wait = min(ra, importMaxRetryAfter)
			}
		}
		if sleep != nil {
			sleep(wait)
			continue
		}
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}
