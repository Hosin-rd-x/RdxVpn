# RDX VPN subscription beta — internal validation only

The app has no free tier beyond the first 24-hour trial. Trial time starts at successful server activation. Each plan opens the same features inside the app: Foxy, Aether, servers and Cloudflare. Plans last 30, 90 or 180 days and have no byte quota in the entitlement service. Renewal adds days to the later of the current expiry and server time.

| Plan | Indicative price (toman) | Discount vs repeated monthly purchases |
| --- | ---: | ---: |
| 30 days | 79,000 | — |
| 90 days | 199,000 | ~16% |
| 180 days | 349,000 | ~26% |

No payments, receipts or real purchases in this beta. The bot administrator issues test codes manually. If sales are later implemented inside the bot, follow Telegram's official digital-goods Stars policy. Keep test and live bot tokens separate.

## Isolated test environment

1. Run `python3 -m unittest discover -s subscription_beta/tests -v` from the repository root. For API tests, use a disposable SQLite database. No real bot or VPN service is needed.
2. For phone tests, run `python3 -m subscription_beta.api --db /private/beta.sqlite3` as a restricted account, using private database directory permissions. Keep the listener loopback-only. Use a dedicated TLS reverse proxy that exposes only the public POST endpoints with rate limits and no logging of credentials or request bodies. Do not point it at a production database.
3. Run `python3 -m subscription_beta.bot` as a single poller. Supply `SUBSCRIPTION_BETA_DB` pointing at the same SQLite file, a separate `TELEGRAM_BOT_TOKEN`, and `TELEGRAM_ADMIN_IDS` through the deployment secret store. Do not commit credentials. Confirm admin actions are rejected from groups and from a non-admin private chat.
4. Build from the candidate SHA using `android-release` on GitHub Actions, `publish_release=false`, arm64 only. Supply the isolated HTTPS origin in `subscription_beta_origin` for phone testing. Empty origin is intentionally locked and only suitable for artifact validation. Do not publish to the stable channel or updater. Repository and GitHub Actions artifacts are not a private distribution channel for authorized testers.
5. On test hardware: leave the main app (`com.rdx.vpn`) installed and install **RDX VPN Beta** (`com.rdx.vpn.beta`). Confirm both launcher entries open independently and the main app keeps its settings and import links. Import in the beta using its own picker, clipboard, or QR scanner. App updates are manual for the beta. Android allows only one active VPN per user; disconnect one before starting the other. Boot auto-connect is off by default in the beta.
6. Start the trial, confirm that clearing/reinstalling cannot grant another trial for the same device identity, exercise each feature, activate/renew with a test code, retry redemption after a network interruption, and check expiry/teardown from an active tunnel, after process death, and under Doze.

## Release blockers

- The client and beta API do not invalidate previously distributed configurations, public feeds, or credentials used outside the app. This needs separately managed per-customer credentials and server-side expiry enforcement. Do not migrate existing production users or publish production secrets.
- Android app/device identifiers are not attested. A lost installation secret cannot currently be recovered, and the device identifier alone is not proof of ownership. Add ownership/recovery rules and suitable anti-abuse controls before paid rollout.
- Android local expiry cannot guarantee an exact cutoff when an OS-managed tunnel outlives the app or the OS defers an alarm. Validate device behavior, and rely on server-side enforcement for production.
