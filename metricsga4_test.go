package metricsga4_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"

	settings "github.com/jeffersongoncalves/laravel-go-settings"

	ga4 "github.com/jeffersongoncalves/laravel-go-metrics-ga4"
)

// Throwaway key generated once per test run.
var key, _ = rsa.GenerateKey(rand.Reader, 2048)

func pemKey() string {
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func credentials(email string) string {
	data, _ := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   email,
		"private_key":    pemKey(),
		"private_key_id": "kid",
		"token_uri":      "https://oauth2.example.test/token",
	})
	return string(data)
}

func client(email string) *ga4.GA4 {
	return ga4.WithSettings(ga4.Settings{PropertyID: "123", ServiceAccountJSON: credentials(email)})
}

func newApp(t *testing.T, env map[string]string) (*laraveltest.Client, *httpclienttest.Fake) {
	t.Helper()
	env["DATABASE_URL"] = "sqlite::memory:"
	env["APP_KEY"] = "base64:YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
	c := laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{settings.New(), ga4.New()},
	}, laraveltest.Env(env), laraveltest.RefreshDatabase)
	return c, httpclienttest.New(c)
}

func decode(t *testing.T, part string, v any) {
	t.Helper()
	data, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func TestSignsAVerifiableRS256Assertion(t *testing.T) {
	c, err := ga4.ParseCredentials(credentials("sa@p.iam.gserviceaccount.com"))
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := c.Assertion(1_700_000_000)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatalf("jwt = %s", jwt)
	}
	var header map[string]string
	decode(t, parts[0], &header)
	if header["alg"] != "RS256" || header["typ"] != "JWT" || len(header) != 2 {
		t.Errorf("header = %v", header)
	}
	var claims map[string]any
	decode(t, parts[1], &claims)
	if claims["iss"] != "sa@p.iam.gserviceaccount.com" || claims["scope"] != ga4.Scope ||
		claims["aud"] != "https://oauth2.example.test/token" || claims["exp"] != float64(1_700_003_600) {
		t.Errorf("claims = %v", claims)
	}
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Errorf("signature: %v", err)
	}

	if _, err := ga4.ParseCredentials(" "); !errors.Is(err, ga4.ErrMissingCredentials) {
		t.Errorf("blank = %v", err)
	}
	if _, err := ga4.ParseCredentials("{}"); !errors.Is(err, ga4.ErrInvalidCredentials) {
		t.Errorf("empty = %v", err)
	}
	broken, err := ga4.ParseCredentials(`{"client_email":"a","private_key":"nope"}`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := broken.Assertion(0); !errors.Is(err, ga4.ErrInvalidPrivateKey) {
		t.Errorf("broken key = %v", err)
	}
}

func TestExchangesTheTokenAndMapsTheReport(t *testing.T) {
	app, fake := newApp(t, map[string]string{})
	fake.Respond("oauth2.example.test/*", httpclienttest.JSON(map[string]any{"access_token": "ya29.token", "expires_in": 3600})).
		Respond("*", httpclienttest.JSON(map[string]any{
			"dimensionHeaders": []any{map[string]any{"name": "date"}},
			"metricHeaders":    []any{map[string]any{"name": "activeUsers"}, map[string]any{"name": "bounceRate"}},
			"rows": []any{map[string]any{
				"dimensionValues": []any{map[string]any{"value": "20260105"}},
				"metricValues":    []any{map[string]any{"value": "12"}, map[string]any{"value": "0.4567"}},
			}},
		}))
	ctx := app.Context()
	api := client("report@p.iam.gserviceaccount.com")
	rows, err := api.Timeseries(ctx, 7, []string{"visitors", "bounce_rate"}, "")
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows = %+v, %v", rows, err)
	}
	if rate, ok := rows[0].Metric("bounce_rate"); rows[0].Label != "2026-01-05" || rows[0].Visitors() != 12 || !ok || rate != 45.67 {
		t.Errorf("row = %+v (bounce %v)", rows[0], rate)
	}
	if _, err := api.Pages(ctx, 30, 5, ""); err != nil {
		t.Fatal(err)
	}

	sent := fake.Sent()
	if len(sent) != 3 {
		t.Fatalf("sent %d requests, want 3 (the token is cached after the first exchange)", len(sent))
	}
	if !strings.Contains(string(sent[0].Body), "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer") {
		t.Errorf("token body = %s", sent[0].Body)
	}
	if sent[1].URL != "https://analyticsdata.googleapis.com/v1beta/properties/123:runReport" || sent[1].Header.Get("Authorization") != "Bearer ya29.token" {
		t.Errorf("report = %s %v", sent[1].URL, sent[1].Header)
	}
	var body struct {
		DateRanges []struct{ StartDate string } `json:"dateRanges"`
		Metrics    json.RawMessage              `json:"metrics"`
		Limit      int                          `json:"limit"`
		OrderBys   []struct {
			Dimension struct{ DimensionName string } `json:"dimension"`
			Metric    struct{ MetricName string }    `json:"metric"`
		} `json:"orderBys"`
	}
	if err := json.Unmarshal(sent[1].Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.DateRanges[0].StartDate != "6daysAgo" || string(body.Metrics) != `[{"name":"activeUsers"},{"name":"bounceRate"}]` ||
		body.OrderBys[0].Dimension.DimensionName != "date" {
		t.Errorf("timeseries body = %s", sent[1].Body)
	}
	body.OrderBys = nil
	if err := json.Unmarshal(sent[2].Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Limit != 5 || body.OrderBys[0].Metric.MetricName != "activeUsers" {
		t.Errorf("pages body = %s", sent[2].Body)
	}
}

func TestReportsErrors(t *testing.T) {
	app, fake := newApp(t, map[string]string{})
	ctx := app.Context()
	fake.Respond("oauth2.example.test/*", httpclienttest.AnswerFunc(func(req *httpclienttest.Request) httpclienttest.Answer {
		if denied(req) {
			return httpclienttest.JSON(map[string]any{"error": "invalid_grant", "error_description": "Invalid JWT"}).WithStatus(400)
		}
		return httpclienttest.JSON(map[string]any{"access_token": "t"})
	})).Respond("*", httpclienttest.JSON(map[string]any{}).WithStatus(403))

	_, err := client("denied@p.iam.gserviceaccount.com").RealtimeVisitors(ctx, "")
	if err == nil || err.Error() != "Google rejected the service account token request: Invalid JWT" {
		t.Errorf("denied = %v", err)
	}
	if _, err := client("forbidden@p.iam.gserviceaccount.com").RealtimeVisitors(ctx, ""); !errors.Is(err, ga4.ErrForbidden) {
		t.Errorf("forbidden = %v", err)
	}
	if _, err := ga4.WithSettings(ga4.Settings{}).RealtimeVisitors(ctx, ""); !errors.Is(err, ga4.ErrMissingPropertyID) {
		t.Errorf("no property = %v", err)
	}
}

// denied reports whether the token request's assertion was issued for denied@.
func denied(req *httpclienttest.Request) bool {
	assertion, _ := req.Data()["assertion"].(string)
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return false
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	return strings.Contains(string(claims), "denied@")
}

func TestFromSettingsFallsBackToEnv(t *testing.T) {
	app, _ := newApp(t, map[string]string{"GA4_PROPERTY_ID": "999"})
	ctx := app.Context()
	stored := credentials("stored@p.iam.gserviceaccount.com")
	if err := settings.Save(ctx, ga4.Settings{ServiceAccountJSON: stored}); err != nil {
		t.Fatal(err)
	}
	api, err := ga4.FromSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := api.Settings(); got.PropertyID != "999" || got.ServiceAccountJSON != stored {
		t.Errorf("settings = %+v", got)
	}
}
