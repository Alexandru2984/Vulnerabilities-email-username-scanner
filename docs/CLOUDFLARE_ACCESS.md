# Cloudflare Access recommendation for scanner.micutu.com

Use one Access application for the exact hostname `scanner.micutu.com`, covering
all paths, including `/api/*`. Tunnel transports requests to the VPS; Access
adds identity checks before requests reach the dashboard and API.

## Proposed configuration

- Allow only the owner's exact email address and explicitly approved operators.
  Other identities remain denied. Avoid an entire-domain or everyone policy.
- Start with email One-time PIN plus independent MFA. Prefer a WebAuthn security
  key or device biometrics; TOTP is also supported. Register a recovery method
  before depending on a single device.
- Set an eight-hour application session and MFA duration as an initial balance
  for a personal dashboard. Review the organization session duration as well;
  a still-valid global session can renew an application session.
- Enable **Protect with Access** on the scanner's tunnel route, using this
  application's audience. That validates the Access token before forwarding
  traffic to Nginx. Keep the loopback bind and current origin firewall/guard.
- Retain the existing API key while app-side human identity/RBAC is developed.
  Access does not create per-user scan ownership inside this application.
- For CLI jobs or monitoring, create a separate Service Auth policy/token.
  Keep it out of browser JavaScript and use both the Access service credentials
  and the existing application API key for protected API calls.

These choices follow Cloudflare's documentation for
[self-hosted applications](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/self-hosted-public-app/),
[independent MFA](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/independent-mfa/),
[session management](https://developers.cloudflare.com/cloudflare-one/access-controls/access-settings/session-management/),
and [service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/).

## Rollout and acceptance

Create the exact-hostname application in the Zero Trust dashboard and configure
the owner identity. Enable the available independent MFA methods at organization
level, then require them specifically on this application; do not apply a new
global requirement to unrelated hosted sites.

Enroll and test the owner's MFA, then enable tunnel token validation. Keep an
authenticated administrative session available during the rollout so a policy
mistake can be corrected through the Cloudflare dashboard.

Verify in an unauthenticated browser that both `/` and `/api/health` require
Access authentication or return a denial. Verify that the authorized owner can
authenticate and still use scan history/start/cancel/delete normally. Confirm
that an unauthorized email is rejected and that local container readiness still
works. Test service tokens separately if automation needs public API access.

No Access application or policy has been changed by the recommendation stage.
Activation needs the chosen owner identity and access to the Cloudflare account;
an existing tunnel connector credential is not an Access administration token.
