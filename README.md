# Passkey Downgrade using Cloudflare Workers

This repository contains the operator code for a Cloudflare Worker that acts as a reverse proxy for the Microsoft login portal. The Worker intercepts the login flow in real time and applies four separate techniques to strip or suppress FIDO2/passkey-based MFA options from the victim's session, pushing the authentication flow toward weaker fallback methods such as push notifications or TOTP.

This code implements and extends the techniques originally documented by Carlos Gomez of IOActive in his research titled "Authentication Downgrade Attacks: Deep Dive into MFA Bypass."

---

## Background

Microsoft's login portal uses a set of request and response signals to determine which authentication methods to present to a user. When a browser that supports FIDO2 or Windows Hello for Business initiates the login flow, it sends specific fields in its requests that tell the backend to surface passkey-based MFA options.

The key entry point is the POST request sent to:

```
https://login.microsoftonline.com/common/GetCredentialType
```

This request body carries a field named `isFidoSupported` set to `true`, which signals the server to include FIDO parameters in its response. Subsequent responses from the server embed an auth method configuration JSON that lists available second-factor methods along with an `isDefault` flag that controls which option gets presented first.

By manipulating these signals, an attacker operating an Adversary-in-the-Middle setup can prevent the passkey flow from ever being offered to the victim, regardless of what the victim's device actually supports. The victim is then pushed to authenticate using a fallback method such as the Microsoft Authenticator push notification, which the attacker can relay or capture.

---

## Techniques

The Worker implements four distinct techniques. All four are applied on every request that passes through the proxy.

### Technique 1: GetCredentialType Body Rewrite

When the victim's browser sends a POST request to `/common/GetCredentialType`, the Worker intercepts the request body before forwarding it. It parses the JSON payload and sets:

- `isFidoSupported` to `false`
- `isAccessPassKeySupported` to `false` if the field is present

The modified body is then forwarded to Microsoft's servers. Because the server now believes the client does not support FIDO2, it will not include FIDO parameters in its response and will not surface the passkey option to the victim.

**What changes in the request:**

```json
// Before (sent by victim's browser)
{ "isFidoSupported": true, "isAccessPassKeySupported": true }

// After (forwarded by Worker)
{ "isFidoSupported": false, "isAccessPassKeySupported": false }
```

### Technique 2: User-Agent Spoofing

In addition to modifying the request body, the Worker replaces the `User-Agent` header on all outgoing requests with a generic string that Microsoft does not recognise as a FIDO2-capable client:

```
Mozilla/5.0 (compatible; non-fido-agent)
```

Microsoft performs server-side eligibility checks based on the browser and OS combination reported by the User-Agent. Sending an unrecognised agent string causes these checks to fail, providing a second layer of assurance that the FIDO flow is suppressed at the server side.

### Technique 3: JSON Auth Config Manipulation

When Microsoft's server returns HTML pages containing the authentication method configuration, the response body includes a JSON block that lists all available MFA methods along with an `isDefault` field for each. The Worker scans the response text using regex patterns and rewrites the `isDefault` values before the page is returned to the victim's browser.

The following changes are applied:

| Auth Method | isDefault Before | isDefault After |
|---|---|---|
| FidoKey | true | false |
| WindowsHello | true | false |
| AccessPass | true | false |
| PhoneAppNotification | false | true |
| PhoneAppOTP (fallback) | false | true |

This means the victim's browser renders the page with push notification as the default MFA prompt. The victim is never shown the passkey option as the recommended or default choice.

### Technique 4: CSS Injection

As a final layer, the Worker injects a `<style>` block into every HTML response just before the closing `</head>` tag. The injected CSS targets every FIDO and passkey-related DOM element by attribute selector and sets them to `display: none`.

The selectors covered include:

- `div[data-value="FidoKey"]`
- `div[data-test-cred-id="7"]`
- `div[aria-label*="security key"]`
- `div[aria-label*="passkey"]`
- `div[aria-label*="Face, fingerprint, PIN or security key"]`
- `button[aria-label*="security key"]`
- `button[aria-label*="passkey"]`

Even if Techniques 1, 2, or 3 partially fail and the server returns FIDO-related UI elements, the victim will not see them because the CSS hides them completely. This technique operates purely on the client-side rendered output and requires no knowledge of server-side logic.

---

## Credential and Cookie Capture

Beyond the MFA downgrade techniques, the Worker also handles credential and session data capture and forwards it to a configured C2 webhook endpoint.

**Password capture:** For every POST request, the Worker inspects the form body for `login` and `passwd` keys. When both are found, the username and password are forwarded to the webhook.

**Session cookie capture:** After Microsoft issues session cookies in its response, the Worker checks for the presence of `ESTSAUTH` and `ESTSAUTHPERSISTENT` in the `Set-Cookie` headers. When both are present, the full cookie string is forwarded to the webhook. These cookies represent an authenticated session and can be used to access the victim's account without needing credentials or MFA.

**Cookie domain rewriting:** All `Set-Cookie` headers have their domain attribute rewritten from `login.microsoftonline.com` to the phishing domain, so the victim's browser stores the cookies against the phishing site and they remain accessible to the Worker on subsequent requests.

---

## Infrastructure

The Worker also handles the following proxy behaviour:

- All requests are forwarded to `login.microsoftonline.com` over HTTPS
- The `Host` and `Referer` headers are rewritten on outgoing requests to match the upstream domain
- All references to `login.microsoftonline.com` in response bodies are replaced with the phishing hostname
- `Content-Security-Policy`, `Content-Security-Policy-Report-Only`, and `Clear-Site-Data` headers are stripped from all responses to prevent the browser from blocking the proxied content
- `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` are set permissively to prevent CORS errors
- WebSocket upgrade connections are passed through without modification
- Optional IP and region-based blocking is available via the `blocked_ip_address` and `blocked_region` config arrays

---

## Configuration

Before deploying, set the following values at the top of `worker.js`:

| Variable | Description |
|---|---|
| `upstream` | The proxied domain. Default is `login.microsoftonline.com` |
| `webhook` | The C2 webhook URL where credentials and alerts are sent |
| `blocked_region` | Array of country codes (CF-IPCountry format) to block |
| `blocked_ip_address` | Array of IPs to deny access |

---

## Prerequisites

- A Cloudflare account (free tier works)
- Optionally, a domain added to Cloudflare if you want to use a custom phishing domain instead of a `workers.dev` subdomain

---

## Deployment

1. Log in to the Cloudflare Dashboard at https://dash.cloudflare.com
2. Navigate to **Build** > **Compute** > **Workers & Pages**
3. Click **Create Application** > **Create a Worker** > select **Start with Hello World**
4. On the next page you will see a Worker name and a `workers.dev` domain assigned to it, along with a preview panel
5. Click **Deploy** and wait for the deployment to complete
6. On the next page click **Edit Code**, paste the contents of `worker.js` into the editor, and update the `webhook` variable with your C2 URL
7. Click the **Deploy** button in the top-right corner of the editor

Once deployed, any requests to your Worker's domain will be transparently proxied through to Microsoft's login portal with all four downgrade techniques applied in real time.

---

## References

- [Carlos Gomez](https://es.linkedin.com/in/cgomezquintana/es), [IOActive](https://www.ioactive.com) — "[Authentication Downgrade Attacks: Deep Dive into MFA Bypass](https://www.ioactive.com/authentication-downgrade-attacks-deep-dive-into-mfa-bypass/)"
- [Cloudflare Workers documentation](https://developers.cloudflare.com/workers/)
