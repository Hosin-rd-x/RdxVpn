# Android subscription beta

## Platform IKEv2

Do not enable platform-managed IKEv2 in the subscription beta. Android's `VpnManager` can run a provisioned session independently of the app process. An in-process lease watcher, an elapsed-realtime alarm (which Android can defer or suppress), and cleanup on the next app start cannot enforce a hard cutoff after process death or under always-on/lockdown. The platform API does not attach the app's lease deadline to a session.

The subscription build blocks provisioning and start, keeps imported profiles, and explains the pause when a tester selects IKEv2. Use an app-managed protocol in beta. Stable IKEv2 is unchanged. On upgrade, the beta attempts to stop and delete any previously provisioned profile at app startup; if Android still has the prior app set as an always-on VPN, turn that off in Android Settings and disconnect before testing. Do not count best-effort upgrade cleanup as enforcement for an already running legacy session.

Re-enable IKEv2 for subscriptions only with a gateway that enforces expiry/revocation for *existing* sessions, or with an app-managed implementation whose tunnel lifetime is bound to the app/service. New handshakes alone are not sufficient.

## Device checks before distribution

- Upgrade in place from stable with an existing FCM token and notification delegation; verify beta does not register or receive either data or notification payloads, including in the background. Test a fresh beta install and a subsequent stable install as well.
- Upgrade from stable with IKEv2 provisioned; check that the prior session is torn down, no new session can start from the beta, and the imported profile still exists.
- With an app-managed tunnel active, interrupt the entitlement endpoint; check that the tunnel survives only to the original lease deadline and that a valid inactive response stops it sooner. Repeat under device sleep and verify the actual tunnel, not just the UI.