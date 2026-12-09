// Package metricsga4 is a Google Analytics 4 Data API client for Laravel for Go, authenticated
// with a service account whose JSON key is stored encrypted in the database. Same shape as the
// other metrics modules (visitors, visits, pageviews, bounce_rate, visit_duration).
package metricsga4

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"

	settings "github.com/jeffersongoncalves/laravel-go-settings"
)

const (
	// BaseURL is the Data API base URL.
	BaseURL = "https://analyticsdata.googleapis.com/v1beta"
	// Scope is the OAuth scope requested for the service account.
	Scope           = "https://www.googleapis.com/auth/analytics.readonly"
	defaultTokenURI = "https://oauth2.googleapis.com/token"
)

// Metrics maps this module's metric names to GA4 metric names, in order.
var Metrics = [][2]string{
	{"visitors", "activeUsers"},
	{"visits", "sessions"},
	{"pageviews", "screenPageViews"},
	{"bounce_rate", "bounceRate"},
	{"visit_duration", "averageSessionDuration"},
}

func ga4Metric(name string) string {
	for _, m := range Metrics {
		if m[0] == name {
			return m[1]
		}
	}
	return name
}

func ourMetric(name string) string {
	for _, m := range Metrics {
		if m[1] == name {
			return m[0]
		}
	}
	return name
}

// Settings is the metrics-ga4 settings group. Empty values fall back to the GA4_* env vars read
// by the [Package] (the PHP migration seeds them from there).
type Settings struct {
	// PropertyID is the numeric property id, with or without properties/. GA4_PROPERTY_ID.
	PropertyID string `json:"property_id"`
	// ServiceAccountJSON is the full JSON key of a service account that is a Viewer of the
	// property. Stored encrypted. GA4_SERVICE_ACCOUNT_JSON.
	ServiceAccountJSON string `json:"service_account_json"`
}

func (Settings) Group() string       { return "metrics-ga4" }
func (Settings) Encrypted() []string { return []string{"service_account_json"} }

var (
	ErrMissingCredentials = errors.New("Google Analytics service account credentials are not configured.")
	ErrInvalidCredentials = errors.New("The Google Analytics service account credentials are not a valid service account JSON key (client_email and private_key are required).")
	ErrInvalidPrivateKey  = errors.New("The private_key of the Google Analytics service account could not be used to sign the token request.")
	ErrMissingPropertyID  = errors.New("Google Analytics property id is not configured.")
	ErrForbidden          = errors.New("The service account has no access to this Google Analytics property. Add its client_email as a Viewer of the property.") // HTTP 403
	ErrRateLimited        = errors.New("Google Analytics Data API quota exceeded. Try again later.")                                                             // HTTP 429
)

// TokenRequestError is a rejected service account token request.
type TokenRequestError struct{ Reason string }

func (e *TokenRequestError) Error() string {
	return "Google rejected the service account token request: " + e.Reason
}

// APIError is any other failed Data API call.
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Google Analytics Data API error (%d): %s", e.Status, e.Message)
}

// Credentials are the fields of a service account JSON key this module uses.
type Credentials struct {
	ClientEmail  string `json:"client_email"`
	PrivateKey   string `json:"private_key"`
	PrivateKeyID string `json:"private_key_id"`
	TokenURI     string `json:"token_uri"`
}

// ParseCredentials parses a service account JSON key: [ErrMissingCredentials] when empty,
// [ErrInvalidCredentials] when not a service account key.
func ParseCredentials(data string) (Credentials, error) {
	var c Credentials
	if strings.TrimSpace(data) == "" {
		return c, ErrMissingCredentials
	}
	if json.Unmarshal([]byte(data), &c) != nil || c.ClientEmail == "" || c.PrivateKey == "" {
		return Credentials{}, ErrInvalidCredentials
	}
	if c.TokenURI == "" {
		c.TokenURI = defaultTokenURI
	}
	return c, nil
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

// Assertion is the signed RS256 JWT for the bearer grant, issued at now (Unix seconds). It
// fails with [ErrInvalidPrivateKey] when PrivateKey is not a PKCS#8 RSA PEM key.
func (c Credentials) Assertion(now int64) (string, error) {
	tokenURI := c.TokenURI
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}
	claims, _ := json.Marshal(map[string]any{"iss": c.ClientEmail, "scope": Scope, "aud": tokenURI, "iat": now, "exp": now + 3600})
	message := b64([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + b64(claims)
	block, _ := pem.Decode([]byte(c.PrivateKey))
	if block == nil {
		return "", ErrInvalidPrivateKey
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok {
		return "", ErrInvalidPrivateKey
	}
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", ErrInvalidPrivateKey
	}
	return message + "." + b64(signature), nil
}

type token struct {
	value   string
	expires time.Time
}

// ponytail: in-process token cache (PHP uses the app cache); one token exchange per process and
// key, which is enough since tokens live an hour.
var tokens sync.Map // client_email|private_key_id -> token

// AccessToken returns the OAuth access token of the service account, cached until two minutes
// before it expires.
func AccessToken(ctx context.Context, c Credentials) (string, error) {
	key := c.ClientEmail + "|" + c.PrivateKeyID
	if t, ok := tokens.Load(key); ok && t.(token).expires.After(time.Now()) {
		return t.(token).value, nil
	}
	assertion, err := c.Assertion(time.Now().Unix())
	if err != nil {
		return "", err
	}
	tokenURI := c.TokenURI
	if tokenURI == "" {
		tokenURI = defaultTokenURI
	}
	res, err := httpclient.Form(url.Values{
		"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"assertion":  {assertion},
	}).Post(ctx, tokenURI)
	if err != nil {
		return "", fmt.Errorf("Google Analytics request failed: %w", err)
	}
	var data struct {
		AccessToken      string  `json:"access_token"`
		ExpiresIn        float64 `json:"expires_in"`
		Error            any     `json:"error"`
		ErrorDescription any     `json:"error_description"`
	}
	_ = json.Unmarshal(res.Body, &data)
	if res.Failed() || data.AccessToken == "" {
		reason := res.Text()
		if s, ok := data.Error.(string); ok {
			reason = s
		}
		if s, ok := data.ErrorDescription.(string); ok {
			reason = s
		}
		return "", &TokenRequestError{Reason: reason}
	}
	ttl := int64(data.ExpiresIn)
	if ttl <= 0 {
		ttl = 3600
	}
	ttl = max(ttl-120, 60)
	tokens.Store(key, token{data.AccessToken, time.Now().Add(time.Duration(ttl) * time.Second)})
	return data.AccessToken, nil
}

// Normalize returns a numeric GA4 value (nil when not numeric); bounce_rate turns from a 0..1
// ratio into a percentage.
func Normalize(metric string, value any) *float64 {
	var n float64
	switch v := value.(type) {
	case float64:
		n = v
	case string:
		var err error
		if n, err = strconv.ParseFloat(strings.TrimSpace(v), 64); err != nil {
			return nil
		}
	default:
		return nil
	}
	if metric == "bounce_rate" {
		n = math.Round(n*10_000) / 100
	}
	return &n
}

func get(metrics map[string]*float64, name string) (float64, bool) {
	if v := metrics[name]; v != nil {
		return *v, true
	}
	return 0, false
}

func or0(metrics map[string]*float64, name string) float64 {
	v, _ := get(metrics, name)
	return v
}

// StatsRow is one report row; Label is the first dimension value. Metrics are nil when null.
type StatsRow struct {
	Label      string
	Dimensions map[string]string
	Metrics    map[string]*float64
}

func (r StatsRow) Metric(name string) (float64, bool) { return get(r.Metrics, name) }
func (r StatsRow) Visitors() int64                    { return int64(or0(r.Metrics, "visitors")) }
func (r StatsRow) Pageviews() int64                   { return int64(or0(r.Metrics, "pageviews")) }

// AggregateStats are property-wide totals.
type AggregateStats struct {
	Metrics map[string]*float64
}

func (s AggregateStats) Get(metric string) (float64, bool) { return get(s.Metrics, metric) }
func (s AggregateStats) Visitors() int64                   { return int64(or0(s.Metrics, "visitors")) }
func (s AggregateStats) Visits() int64                     { return int64(or0(s.Metrics, "visits")) }
func (s AggregateStats) Pageviews() int64                  { return int64(or0(s.Metrics, "pageviews")) }

// BounceRate is a percentage (0..100).
func (s AggregateStats) BounceRate() float64 { return or0(s.Metrics, "bounce_rate") }

// VisitDuration is the average session duration in seconds.
func (s AggregateStats) VisitDuration() float64 { return or0(s.Metrics, "visit_duration") }

type report struct {
	DimensionHeaders []struct{ Name string } `json:"dimensionHeaders"`
	MetricHeaders    []struct{ Name string } `json:"metricHeaders"`
	Rows             []struct {
		DimensionValues []struct{ Value any } `json:"dimensionValues"`
		MetricValues    []struct{ Value any } `json:"metricValues"`
	} `json:"rows"`
}

// Rows reads a runReport/runRealtimeReport response, GA4 metric names mapped to ours.
func Rows(response map[string]any) []StatsRow {
	var r report
	data, _ := json.Marshal(response)
	_ = json.Unmarshal(data, &r)
	var rows []StatsRow
	for _, row := range r.Rows {
		out := StatsRow{Dimensions: map[string]string{}, Metrics: map[string]*float64{}}
		for i, h := range r.DimensionHeaders {
			var v string
			if i < len(row.DimensionValues) {
				v, _ = row.DimensionValues[i].Value.(string)
			}
			if i == 0 {
				out.Label = v
			}
			out.Dimensions[h.Name] = v
		}
		for i, h := range r.MetricHeaders {
			name := ourMetric(h.Name)
			var v any
			if i < len(row.MetricValues) {
				v = row.MetricValues[i].Value
			}
			out.Metrics[name] = Normalize(name, v)
		}
		rows = append(rows, out)
	}
	return rows
}

// Package reads the GA4_* env vars, the fallback for empty settings.
type Package struct{ env Settings }

// New returns the package: add it to laravel.Options.Packages, next to settings.New().
func New() *Package { return &Package{} }

// Register reads GA4_PROPERTY_ID and GA4_SERVICE_ACCOUNT_JSON.
func (p *Package) Register(app *laravel.Registrar) error {
	env := app.Env()
	p.env = Settings{
		PropertyID:         env.String("GA4_PROPERTY_ID", ""),
		ServiceAccountJSON: env.String("GA4_SERVICE_ACCOUNT_JSON", ""),
	}
	app.Services(p)
	return nil
}

// GA4 is the Data API client.
type GA4 struct{ settings Settings }

// WithSettings returns a client for s (for use without the database).
func WithSettings(s Settings) *GA4 { return &GA4{settings: s} }

// FromSettings returns a client from the stored settings, empty values filled from the GA4_*
// env vars. The [Package] must be registered.
func FromSettings(ctx context.Context) (*GA4, error) {
	s, err := settings.Get[Settings](ctx)
	if err != nil {
		return nil, err
	}
	env := laravel.ServicesOf[*Package](ctx).env
	if s.PropertyID == "" {
		s.PropertyID = env.PropertyID
	}
	if s.ServiceAccountJSON == "" {
		s.ServiceAccountJSON = env.ServiceAccountJSON
	}
	return WithSettings(s), nil
}

// Settings returns the client's settings.
func (g *GA4) Settings() Settings { return g.settings }

func (g *GA4) property(propertyID string) (string, error) {
	id := strings.TrimSpace(propertyID)
	if id == "" {
		id = strings.TrimSpace(g.settings.PropertyID)
	}
	if id == "" {
		return "", ErrMissingPropertyID
	}
	if strings.HasPrefix(id, "properties/") {
		return id, nil
	}
	return "properties/" + id, nil
}

// Call posts body to properties/{id}:{method} (runReport, runRealtimeReport, ...). propertyID
// "" = the configured property.
func (g *GA4) Call(ctx context.Context, method string, body any, propertyID string) (map[string]any, error) {
	property, err := g.property(propertyID)
	if err != nil {
		return nil, err
	}
	credentials, err := ParseCredentials(g.settings.ServiceAccountJSON)
	if err != nil {
		return nil, err
	}
	accessToken, err := AccessToken(ctx, credentials)
	if err != nil {
		return nil, err
	}
	res, err := httpclient.AcceptJSON().Token(accessToken).JSON(body).Post(ctx, BaseURL+"/"+property+":"+method)
	if err != nil {
		return nil, fmt.Errorf("Google Analytics request failed: %w", err)
	}
	switch res.Status {
	case http.StatusForbidden:
		return nil, ErrForbidden
	case http.StatusTooManyRequests:
		return nil, ErrRateLimited
	}
	var data any
	_ = json.Unmarshal(res.Body, &data)
	if res.Failed() {
		var e struct {
			Error struct {
				Message *string `json:"message"`
			} `json:"error"`
		}
		message := res.Text()
		if json.Unmarshal(res.Body, &e) == nil && e.Error.Message != nil {
			message = *e.Error.Message
		}
		return nil, &APIError{Status: res.Status, Message: message}
	}
	if m, ok := data.(map[string]any); ok {
		return m, nil
	}
	return map[string]any{}, nil
}

// RunReport is a raw runReport.
func (g *GA4) RunReport(ctx context.Context, body any, propertyID string) (map[string]any, error) {
	return g.Call(ctx, "runReport", body, propertyID)
}

func named(names []string, key string) []map[string]string {
	out := make([]map[string]string, len(names))
	for i, name := range names {
		out[i] = map[string]string{key: name}
	}
	return out
}

// report runs a report over the last days days; limit 0 = no limit (and no metric ordering).
func (g *GA4) report(ctx context.Context, dimensions, metrics []string, days, limit int, propertyID string, orderBys any) ([]StatsRow, error) {
	ga4Metrics := make([]string, len(metrics))
	for i, m := range metrics {
		ga4Metrics[i] = ga4Metric(m)
	}
	start := "today"
	if days > 1 {
		start = strconv.Itoa(days-1) + "daysAgo"
	}
	body := map[string]any{
		"dateRanges": []map[string]string{{"startDate": start, "endDate": "today"}},
		"metrics":    named(ga4Metrics, "name"),
	}
	if len(dimensions) > 0 {
		body["dimensions"] = named(dimensions, "name")
	}
	if limit > 0 {
		var first any
		if len(ga4Metrics) > 0 {
			first = ga4Metrics[0]
		}
		body["limit"] = limit
		body["orderBys"] = []any{map[string]any{"metric": map[string]any{"metricName": first}, "desc": true}}
	} else if orderBys != nil {
		body["orderBys"] = orderBys
	}
	response, err := g.RunReport(ctx, body, propertyID)
	if err != nil {
		return nil, err
	}
	return Rows(response), nil
}

func or(metrics []string, fallback ...string) []string {
	if len(metrics) == 0 {
		return fallback
	}
	return metrics
}

// Aggregate returns property-wide totals over the last days days; no metrics = all of
// [Metrics].
func (g *GA4) Aggregate(ctx context.Context, metrics []string, days int, propertyID string) (AggregateStats, error) {
	if len(metrics) == 0 {
		for _, m := range Metrics {
			metrics = append(metrics, m[0])
		}
	}
	rows, err := g.report(ctx, nil, metrics, days, 0, propertyID, nil)
	if err != nil {
		return AggregateStats{}, err
	}
	if len(rows) == 0 {
		return AggregateStats{Metrics: map[string]*float64{}}, nil
	}
	return AggregateStats{Metrics: rows[0].Metrics}, nil
}

// Timeseries returns daily buckets over the last days days; labels are Y-m-d. No metrics =
// visitors, pageviews.
func (g *GA4) Timeseries(ctx context.Context, days int, metrics []string, propertyID string) ([]StatsRow, error) {
	order := []any{map[string]any{"dimension": map[string]any{"dimensionName": "date"}}}
	rows, err := g.report(ctx, []string{"date"}, or(metrics, "visitors", "pageviews"), days, 0, propertyID, order)
	if err != nil {
		return nil, err
	}
	for i, row := range rows {
		if len(row.Label) == 8 && strings.Trim(row.Label, "0123456789") == "" {
			rows[i].Label = row.Label[:4] + "-" + row.Label[4:6] + "-" + row.Label[6:]
		}
	}
	return rows, nil
}

// Breakdown returns the top values of any GA4 dimension, ordered by the first metric. No
// metrics = visitors, pageviews.
func (g *GA4) Breakdown(ctx context.Context, dimension string, days int, metrics []string, limit int, propertyID string) ([]StatsRow, error) {
	return g.report(ctx, []string{dimension}, or(metrics, "visitors", "pageviews"), days, limit, propertyID, nil)
}

func (g *GA4) Pages(ctx context.Context, days, limit int, propertyID string) ([]StatsRow, error) {
	return g.Breakdown(ctx, "pagePath", days, []string{"visitors", "pageviews"}, limit, propertyID)
}

func (g *GA4) Sources(ctx context.Context, days, limit int, propertyID string) ([]StatsRow, error) {
	return g.Breakdown(ctx, "sessionSource", days, []string{"visitors", "bounce_rate"}, limit, propertyID)
}

func (g *GA4) Countries(ctx context.Context, days, limit int, propertyID string) ([]StatsRow, error) {
	return g.Breakdown(ctx, "country", days, []string{"visitors"}, limit, propertyID)
}

func (g *GA4) Browsers(ctx context.Context, days, limit int, propertyID string) ([]StatsRow, error) {
	return g.Breakdown(ctx, "browser", days, []string{"visitors"}, limit, propertyID)
}

func (g *GA4) Devices(ctx context.Context, days, limit int, propertyID string) ([]StatsRow, error) {
	return g.Breakdown(ctx, "deviceCategory", days, []string{"visitors"}, limit, propertyID)
}

// RealtimeVisitors returns the active users of the last 30 minutes.
func (g *GA4) RealtimeVisitors(ctx context.Context, propertyID string) (int64, error) {
	response, err := g.Call(ctx, "runRealtimeReport", map[string]any{"metrics": []map[string]string{{"name": "activeUsers"}}}, propertyID)
	if err != nil {
		return 0, err
	}
	if rows := Rows(response); len(rows) > 0 {
		return rows[0].Visitors(), nil
	}
	return 0, nil
}
