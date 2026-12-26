# pulumi-cloudflare-free-edge-protection

[![Develop](https://github.com/davidmontoyago/pulumi-cloudflare-free-edge-protection/actions/workflows/develop.yaml/badge.svg)](https://github.com/davidmontoyago/pulumi-cloudflare-free-edge-protection/actions/workflows/develop.yaml) [![Go Coverage](https://raw.githubusercontent.com/wiki/davidmontoyago/pulumi-cloudflare-free-edge-protection/coverage.svg)](https://raw.githack.com/wiki/davidmontoyago/pulumi-cloudflare-free-edge-protection/coverage.html) [![Go Reference](https://pkg.go.dev/badge/github.com/davidmontoyago/pulumi-cloudflare-free-edge-protection.svg)](https://pkg.go.dev/github.com/davidmontoyago/pulumi-cloudflare-free-edge-protection)

Pulumi component to setup internet-grade protection under the Cloudlflare free tier. Secure public endpoints in any cloud with Cloudflare's edge infrastructure.

## Features
- Traffic proxying through Cloudfare
- L4 and L7 DDoS protection
- Rate limits
- WAF rules to block common attack patterns
- HSTS via `security_header` (enabled by default)
- Automatic HTTPS Rewrites (enabled by default)
- Optional Hotlink Protection for images
- Optional DNSSEC zone signing
- URL normalization to close WAF-bypass encoding tricks (enabled by default, stronger than Cloudflare's default)
- TLS enforcement
- Browser integrity checks
- Cache web assets
- [Challenge requests](https://developers.cloudflare.com/cloudflare-challenges/) based on threat score
- Request header transforms to pass real client IP, geolocation, TLS, and transport headers to upstream
- Optional [Bot Fight Mode](https://developers.cloudflare.com/bots/get-started/bot-fight-mode/)
- Optional [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) connector: origins need no public ingress
- Optional [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/) identity-aware auth per upstream or path

### Pre-requisites
- A cloudflare free tier account
- A domain registered with cloudflare
- Pulumi & Go

## Getting Started
```
go get github.com/davidmontoyago/pulumi-cloudflare-free-edge-protection
```
#### GCP integration

Secure a couple Cloud Run instances running in GCP:

```go
cloudflareEdgeProxy, err := cloudflare.NewEdgeProtection(ctx, "my-endpoint-edge-waf", &cloudflare.EdgeProtectionArgs{
  Upstreams: []cloudflare.Upstream{
    // DNS entries of the Domain Mapping config for each Cloud Run instance
    {
      DomainURL:         "myfrontend.mydomain.dev",
      CanonicalNameURL:  "ghs.googlehosted.com",
    },
    {
      DomainURL:         "mybackend.mydomain.dev",
      CanonicalNameURL:  "ghs.googlehosted.com",
    },
  },
  CloudflareZone: cloudflare.Zone{
    CloudflareAccountID: os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
    Protected:           true,
  },
  // Required for GCP Cloud Run instances with Domain Mapping
  AlwaysUseHTTPS:    pulumi.Bool(false),
  TLSEncryptionMode: pulumi.String("full"),
  // Optional: disable default HSTS behavior
  HSTSEnabled: pulumi.Bool(true),
  // Optional: disable default Automatic HTTPS Rewrites behavior
  AutomaticHTTPSRewritesEnabled: pulumi.Bool(true),
  // Optional: enable Hotlink Protection for image embedding control
  HotlinkProtectionEnabled: pulumi.Bool(false),
  // Optional: enable DNSSEC zone signing
  DNSSECEnabled: pulumi.Bool(false),
  // Optional: relax default URL normalization back to Cloudflare's own zone defaults
  URLNormalizationType:  pulumi.String("rfc3986"),
  URLNormalizationScope: pulumi.String("incoming"),
  // Optional: enable Cloudflare Bot Fight Mode (can challenge API/mobile clients)
  BotFightModeEnabled: true,
})
if err != nil {
  return fmt.Errorf("failed to setup cloudflare protection: %w", err)
}
```

#### GCP integration with Cloudflare Tunnel

Same Cloud Run instances, but with no public ingress: Cloudflare reaches them through a `cloudflared` connector deployed with [pulumi-gcp-fullstack](https://github.com/davidmontoyago/pulumi-gcp-fullstack). See [Tunnel connector](#tunnel-connector-connector-cloudflareconnectortunnel).

```go
// 1. Cloud Run instances with internal-only ingress and no domain mappings
fullstack, err := gcp.NewFullStack(ctx, "my-fullstack", &gcp.FullStackArgs{
  // ...
  Network: &gcp.NetworkArgs{
    DomainURL:            "myfrontend.mydomain.dev",
    ExternalWAFConnector: gcp.ExternalWAFConnectorTunnel,
  },
})
if err != nil {
  return err
}

// 2. Edge protection routing each hostname through the tunnel to its run.app URL
cloudflareEdgeProxy, err := cloudflare.NewEdgeProtection(ctx, "my-endpoint-edge-waf", &cloudflare.EdgeProtectionArgs{
  Upstreams: []cloudflare.Upstream{
    {
      DomainURL: "myfrontend.mydomain.dev",
      Connector: cloudflare.ConnectorTunnel,
      OriginURL: fullstack.GetFrontendService().Uri,
    },
    {
      DomainURL: "mybackend.mydomain.dev",
      Connector: cloudflare.ConnectorTunnel,
      OriginURL: fullstack.GetBackendService().Uri,
      // Optional: require an Access login for /admin
      Access: &cloudflare.AccessConfig{
        Paths:         []string{"/admin"},
        AllowedEmails: []string{"me@mydomain.dev"},
      },
    },
  },
  CloudflareZone: cloudflare.Zone{
    CloudflareAccountID: os.Getenv("CLOUDFLARE_ACCOUNT_ID"),
    Protected:           true,
  },
  // Required with Access on a tunnel upstream: an existing Zero Trust organization
  ZeroTrust: &cloudflare.ZeroTrust{TeamName: "myteam"},
})
if err != nil {
  return fmt.Errorf("failed to setup cloudflare protection: %w", err)
}

// 3. cloudflared connector (Cloud Run worker pool) running with the tunnel token
_, err = fullstack.DeployTunnelConnector(ctx, connector.Cloudflared(cloudflareEdgeProxy.GetTunnelToken()))
if err != nil {
  return fmt.Errorf("failed to deploy cloudflared connector: %w", err)
}
```

The tunnel token is a secret output and is passed in memory; don't export it as a stack output.

## Architecture

### DNS connector (default)

The origin is publicly reachable; Cloudflare proxies a CNAME to it.

```
            Internet
                │
                ▼
    CNAME record proxied through
      Cloudflare Global Network
      (Anycast Edge Servers)
                │
                ▼
          Upstream Cloud
(e.g. for GCP, ghs.googlehosted.com)
                │
                ▼
  Internal Cloud DNS Resolution
                │
                ▼
      App Server Container
    (e.g. Cloud Run instance)
```

### Tunnel connector (`Connector: cloudflare.ConnectorTunnel`)

The origin has no public ingress. `cloudflared` runs next to it and opens outbound-only connections to Cloudflare, which sends requests back over them.

```
               Internet
                   │
                   ▼
  CNAME <tunnel-id>.cfargotunnel.com
  proxied through Cloudflare Global Network
  (WAF, rate limits, optional Access login)
                   │
                   ▼
          Cloudflare Tunnel
                   │  requests travel over connections
                   │  that cloudflared opened outbound
                   ▼
         cloudflared connector
 (e.g. Cloud Run worker pool, no inbound ports;
  validates the Access JWT when Access is on)
                   │
                   ▼
      Private network path to the origin
 (e.g. Direct VPC egress + Private Google Access
  + private run.app DNS zone)
                   │
                   ▼
         App Server Container
 (e.g. Cloud Run, internal-only ingress)
```

The origin side (`cloudflared`, network, ingress) is deployed by the cloud's own component, e.g. [pulumi-gcp-fullstack](https://github.com/davidmontoyago/pulumi-gcp-fullstack) tunnel connectors, using the token from `GetTunnelToken()`.

### Cloudflare free tier

- Unmetered application layer DDoS protection
- IP-based rate limiting
- Protect against high severity and widespread vulnerabilities with WAF
- Detect and challenge common bots only
- Universal SSL certificate
- Fast, easy-to-use DNS
- Global CDN

#### Free Managed Ruleset (default)

This component does not manage the Free Managed Ruleset. Cloudflare automatically deploys the Free Managed Ruleset on free zones (including zones provisioned via API/IaC) hence not managed by this component. This ruleset provides baseline managed WAF protection against high-impact, widely exploited vulnerabilities (for example, major RCE and injection exploit patterns).

See: https://developers.cloudflare.com/waf/managed-rules/

#### HSTS (default)

This component enables HSTS by default with Cloudflare `security_header` (`strictTransportSecurity`) using:
- `enabled: true`
- `maxAge: 31536000` (1 year)
- `includeSubdomains: true`
- `nosniff: true`
- `preload: false`

Disable by setting `HSTSEnabled: pulumi.Bool(false)`.

#### Automatic HTTPS Rewrites (default)

This component enables `automatic_https_rewrites` by default to help fix mixed-content references in HTML by rewriting eligible `http://` asset URLs to `https://`.

This is different from:
- `AlwaysUseHTTPS`, which redirects incoming HTTP requests to HTTPS.
- Redirect rules, which canonicalize host/path URLs.

Disable by setting `AutomaticHTTPSRewritesEnabled: pulumi.Bool(false)`.

See: https://developers.cloudflare.com/ssl/edge-certificates/additional-options/automatic-https-rewrites/

#### Hotlink Protection (optional)

Enable with `HotlinkProtectionEnabled: pulumi.Bool(true)`.
This turns on Cloudflare `hotlink_protection` to block image embedding from external referrers.

Use carefully: this can block legitimate external image usage (for example social platforms, partner embeds, or external previews) unless you add specific exceptions using Configuration Rules or custom rules.

See:
- https://developers.cloudflare.com/waf/tools/scrape-shield/hotlink-protection/
- https://developers.cloudflare.com/waf/custom-rules/use-cases/exempt-partners-hotlink-protection/

#### DNSSEC (optional)

Enable with `DNSSECEnabled: pulumi.Bool(true)` to sign DNS responses against spoofing and cache poisoning.

Cloudflare Registrar domains get the DS (Delegation Signer) record added automatically. External registrars require copying it manually from the outputs (`cloudflare_dnssec_ds`, `cloudflare_dnssec_key_tag`, `cloudflare_dnssec_algorithm`, `cloudflare_dnssec_digest_type`, `cloudflare_dnssec_digest`) into the registrar's DNSSEC settings — until then, the zone is unsigned even though `cloudflare_dnssec_status` reports `active`.

See:
- https://developers.cloudflare.com/dns/dnssec/

#### URL Normalization (default, stronger than Cloudflare's own default)

Cloudflare's own zone default (`type: rfc3986`, `scope: incoming`) normalizes the URL that WAF/Rules see but leaves the raw URL sent to the origin unchanged. This component defaults to `type: cloudflare` (also collapses repeated slashes and backslashes) and `scope: both` (origin sees the same normalized URL), closing common encoding-based WAF bypasses end-to-end.

Only the URL path is affected — headers, body, and query strings pass through unchanged, so most route definitions and query-based signature schemes are unaffected. Watch for handlers that parse the raw path outside the framework's router, or legacy gateways expecting percent-encoded paths as-is.

See: https://developers.cloudflare.com/rules/normalization/

#### Bot Fight Mode (optional)

Enable with `BotFightModeEnabled: true` in `EdgeProtectionArgs`.
Bot Fight Mode runs outside the Ruleset Engine and cannot be skipped by custom rules, so evaluate impact on API/mobile/automation traffic before enabling.
When enabled, JavaScript Detections are automatically enabled by Cloudflare and cannot be disabled.

If your app enforces CSP, ensure your policy allows Cloudflare challenge scripts under `/cdn-cgi/challenge-platform/` (for example with `script-src 'self'`). If your CSP uses script `nonce` values, Cloudflare can reuse them from the response header; avoid relying on `unsafe-inline`.

See:
- https://developers.cloudflare.com/bots/get-started/bot-fight-mode/
- https://developers.cloudflare.com/waf/feature-interoperability/

#### Zero Trust: Tunnel and Access (optional)

Free for up to 50 users on the Zero Trust Free plan. Requires an existing Zero Trust organization (team name).

- `Connector: cloudflare.ConnectorTunnel` routes the upstream through a Cloudflare Tunnel instead of a CNAME to `CanonicalNameURL`. `OriginURL` is the origin as seen from `cloudflared`; its host is sent as the Host header and SNI. Run `cloudflared` next to the origin with the token from `GetTunnelToken()`.
- `Access` creates a self-hosted Access application with policies for emails, email domains and service tokens, optionally scoped to `Paths`. With a tunnel, `cloudflared` also rejects requests without a valid Access JWT.

```go
Upstreams: []cloudflare.Upstream{
  {DomainURL: "myapp.mydomain.dev", Connector: cloudflare.ConnectorTunnel, OriginURL: frontend.Uri},
  {DomainURL: "api-myapp.mydomain.dev", Connector: cloudflare.ConnectorTunnel, OriginURL: backend.Uri,
    Access: &cloudflare.AccessConfig{Paths: []string{"/admin"}, AllowedEmails: []string{"me@mydomain.dev"}}},
},
ZeroTrust: &cloudflare.ZeroTrust{TeamName: "myteam"},
```

The tunnel token is a secret output and is not exported by the component. Store it in the origin cloud's secret manager and don't add it to stack outputs. See [docs/design/zero-trust-endpoints.md](docs/design/zero-trust-endpoints.md).

Rules
- 70 Cloudflare Rules
- 5 WAF Rules
- 10 Transform Rules

### Upstream security

Make sure the upstream services allow-list Cloudflare IPs to only allow traffic from the edge proxies. With the tunnel connector, disable public ingress on the origin instead (e.g. Cloud Run `internal` ingress).

### Client IP, geolocation, TLS, and transport forwarding

To make origin-side client context handling explicit, this component creates a request header transform rule that sets:

- `X-Real-Client-IP: <client-ip>`
- `X-Real-Client-Country: <ISO 3166-1 Alpha-2 country code>`
- `X-Real-Client-Continent: <continent code>`
- `X-Real-Client-City: <city>`
- `X-Real-Client-Region: <region/state>`
- `X-Real-Client-Region-Code: <region code>`
- `X-Real-Client-Postal-Code: <postal code>`
- `X-Real-Client-Metro-Code: <metro code>`
- `X-Real-Client-Lat: <latitude>`
- `X-Real-Client-Lon: <longitude>`
- `X-Real-Client-Timezone: <IANA timezone>`
- `X-Real-Client-TLS-Version: <TLS version>`
- `X-Real-Client-TLS-Cipher: <TLS cipher suite>`
- `X-Real-Client-TLS-Client-Hello-Length: <client hello length>`
- `X-Real-Client-TLS-Client-Random: <base64 client random>`
- `X-Real-Client-TLS-Client-Extensions-SHA1: <sha1 fingerprint>`
- `X-Real-Client-TLS-Client-Extensions-SHA1-LE: <sha1 fingerprint little-endian>`
- `X-Real-Client-TLS-Client-Ciphers-SHA1: <sha1 fingerprint>`
- `X-Real-Client-RTT: <tcp rtt in ms>`
- `X-Real-Client-QUIC-RTT: <quic rtt in ms for HTTP/3>`
- `X-Real-Client-TCP: <true if TCP, false if QUIC>`
- `X-Real-Client-Delivery-Rate: <estimated bytes/sec>`

Values are derived from Cloudflare trusted `ip.src.*` request fields (with `ip.src` equivalent to `CF-Connecting-IP` for proxied traffic), instead of parsing `X-Forwarded-For`.

TLS header values are derived from Cloudflare `cf.tls_*` request fields available for request header transform expressions.
Transport and RTT headers are derived from Cloudflare `cf.timings.*` and `cf.edge.*` request fields available for request header transform expressions.

This approach avoids trusting intermediary-provided `X-Forwarded-For` chains while keeping the configuration compatible with the Cloudflare free tier.

See:
- https://developers.cloudflare.com/dns/proxy-status
