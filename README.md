![Laravel Go Metrics GA4](banners/laravel-go-metrics-ga4.png)

# Laravel Go Metrics GA4

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-metrics-ga4?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-metrics-ga4/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-metrics-ga4/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-metrics-ga4/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-metrics-ga4?style=flat-square)](LICENSE.md)

[Google Analytics 4](https://developers.google.com/analytics/devguides/reporting/data/v1) Data API client for [Laravel for Go](https://go.laravel.com): visitors, sessions, pageviews, bounce rate, session duration, daily timeseries, top pages, sources, countries, browsers, devices and realtime users. Authenticated with a service account (RS256 JWT bearer grant, signed with the standard library).

The credentials are stored in the database with [laravel-go-settings](https://github.com/jeffersongoncalves/laravel-go-settings), in the same rows as the PHP package (group `metrics-ga4`, service account JSON encrypted with your `APP_KEY`).

Go port of [jeffersongoncalves/laravel-metrics-ga4](https://github.com/jeffersongoncalves/laravel-metrics-ga4). Where the PHP package returns `null`/`[]` on failure, every call here returns an `error`.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

> Looking for the Measurement Protocol or raw reports with an OAuth token instead? Use [laravel-go-ga4](https://github.com/jeffersongoncalves/laravel-go-ga4).

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-metrics-ga4
```

```go
import (
	metricsga4 "github.com/jeffersongoncalves/laravel-go-metrics-ga4"
	settings "github.com/jeffersongoncalves/laravel-go-settings"
)

laravel.Options{
	Packages: []laravel.Package{settings.New(), metricsga4.New()},
}
```

## Configuration

| Setting | Env fallback |
|---|---|
| `property_id` | `GA4_PROPERTY_ID` |
| `service_account_json` (encrypted) | `GA4_SERVICE_ACCOUNT_JSON` |

1. Create a service account in Google Cloud, enable the Google Analytics Data API and download its JSON key.
2. In GA4, Admin > Property access management, add the service account's `client_email` as a Viewer.
3. Save the property id (Admin > Property details) and the full JSON key.

An empty setting uses its env var, like the PHP settings migration that seeds them from `.env`. Change them with `settings.Save(ctx, metricsga4.Settings{...})`.

## Usage

```go
ga, err := metricsga4.FromSettings(r)

stats, err := ga.Aggregate(r, nil, 30, "")
stats.Visitors(); stats.Visits(); stats.Pageviews(); stats.BounceRate(); stats.VisitDuration()

days, err := ga.Timeseries(r, 30, nil, "") // labels are Y-m-d
pages, err := ga.Pages(r, 7, 10, "")       // []StatsRow
pages[0].Label; pages[0].Visitors()

ga.Breakdown(r, "city", 30, []string{"visitors"}, 20, "")
ga.RealtimeVisitors(r, "")
ga.RunReport(r, map[string]any{ /* any runReport body */ }, "")
```

Metric names `visitors`, `visits`, `pageviews`, `bounce_rate` and `visit_duration` map to `activeUsers`, `sessions`, `screenPageViews`, `bounceRate` (as a percentage) and `averageSessionDuration`; any other GA4 metric name passes through. Breakdowns: `Pages`, `Sources`, `Countries`, `Browsers`, `Devices`. The last argument picks another property (`""` = the configured one). Without the database, use `metricsga4.WithSettings(metricsga4.Settings{...})`.

The access token is cached in memory until two minutes before it expires.

## Errors

`ErrMissingCredentials`, `ErrInvalidCredentials`, `ErrInvalidPrivateKey`, `ErrMissingPropertyID`, `ErrForbidden` (403) and `ErrRateLimited` (429) are sentinels (`errors.Is`); a rejected token request is a `*metricsga4.TokenRequestError`, any other failed call a `*metricsga4.APIError` with Google's `error.message`.

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
