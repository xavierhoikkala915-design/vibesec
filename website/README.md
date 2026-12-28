# VibeSec public website

This folder contains a self-contained static marketing site for VibeSec AI Studio. It is intentionally separate from the desktop application and local AI/security services.

## Local preview

From the repository root:

```bash
python3 -m http.server 8080 --directory website
```

Open `http://localhost:8080`.

## Cloudflare Pages deployment

Before changing the live `vibesec-official.pages.dev` project, verify its current Git provider/repository, production branch, build command, output directory, and deployment type in the Cloudflare dashboard. The current repository did not contain the existing live homepage source, so do not assume this folder is already connected to that production project.

For a new or deliberately reconfigured Git-connected Pages project using this repository, the static website can be deployed with:

- Build command: leave blank (no build step required).
- Build output directory: `website`.
- Production branch: `main` only after the website change has been reviewed and approved.
- For Git-connected Pages projects, a pull request or non-production branch can provide a preview deployment when branch previews are enabled.

Do not point the existing production hostname at this site until the project owner has checked the current Cloudflare project settings and reviewed the preview.

## Accept one-time and recurring support

1. Create or sign in to the project's Stripe account.
2. In Stripe Payment Links, create a one-time contribution link for the suggested $5 supporter contribution.
3. Create a recurring subscription link for the suggested $5/month supporter contribution.
4. Copy the public `https://buy.stripe.com/...` URLs into `config.js`:
   - `stripeOneTimeUrl`
   - `stripeMonthlyUrl`
5. Test both links in Stripe's hosted checkout before publishing them.

Stripe-hosted links keep payment card details off this static website. Never put Stripe secret API keys in `config.js` or any browser-delivered file.

These are suggested contribution amounts, not a promise of special access or support response times. Keep the project source available under its existing GPL-3.0-only license.

## Enable advertising

EthicalAds requires a publisher application and a publisher ID. It actively seeks developer-focused sites with substantial traffic (its publisher guide currently cites 50,000+ monthly pageviews). Approval is not guaranteed, and payment depends on actual ad delivery and eligible earnings.

After acceptance:

1. Follow the publisher dashboard instructions and review EthicalAds' current publisher and privacy policies.
2. Add the publisher ID to `ethicalAdsPublisher` in `config.js`.
3. Deploy and confirm that the labelled placement renders correctly on desktop and mobile.
4. Request paid-ad approval and configure an available payout method in the publisher dashboard.

This site loads the EthicalAds client only when a publisher ID is present. Without an accepted account and ID, no ad-network script is loaded. The layout supports one contextual placement, not pop-ups or tracking-heavy ad stacks.

Publisher information: https://www.ethicalads.io/publisher-guide/

## Direct sponsorships

A direct sponsor can be displayed instead of an EthicalAds placement. After agreeing on the placement and receiving approval to publish the sponsor details, fill all three values in `config.js`:

- `sponsorName`
- `sponsorDescription`
- `sponsorUrl`

The site marks the placement as sponsored and uses `rel="sponsored"` on the outbound link. Do not endorse security products without evaluating them, and do not accept sponsors whose claims or practices would undermine user trust.

To add a sponsor contact destination, set `sponsorInquiryUrl` to an HTTPS contact page controlled by the project owner. Do not add a guessed email address or expose a private contact address without permission.

## Public configuration only

`config.js` is downloaded by every visitor. Only put public URLs, provider publisher identifiers, and sponsor display information there. Never put passwords, secret keys, API tokens, customer data, or Cloudflare credentials in this file.

## Privacy and trust

- The desktop app and local services do not load website ads.
- No analytics package is included by default.
- Advertising is opt-in and disabled until a publisher ID is supplied.
- Checkout buttons remain inactive until valid Stripe Payment Links are supplied.
- The privacy page explains when advertising and hosted payments are enabled.
- Review all third-party policies and applicable tax, business, consumer-protection, and advertising disclosure obligations before accepting payments.
