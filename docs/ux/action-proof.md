# U03 endpoint-action evidence

Task: [U03 in Epic 004](../../fleet/epics/004-container-lan-adoption.md#u03--open-services-and-preserve-identity-through-change).

## Mission Deslop milestone 2 · 2026-12-14

The [catalog contract](../reference/http-api.md) carries each current address's
Open decision, Copy permission and binding generation. The Services row opens
a single eligible destination directly. Choose reveals all addresses in the
existing inspector. A TCP address offers Copy. The inspector separates current
destinations, probe targets and previous observations.

Both operator adapters resolve the service ID, endpoint ID and generation
against a fresh catalog before Open or Copy. The authenticated browser asks
the daemon to resolve a selection and reserves a separate tab during the
click. It closes the tab if the choice has expired. Desktop reads the typed
catalog in Rust and dispatches a validated URL through the platform opener.
Pond only receives read-only links supported by current mDNS observations.

The shared renderer tests cover a copy-only address before a web address,
multiple destinations, same-port replacement, withdrawal and malformed input.
The native tests inject a recorder in place of the platform opener. The browser
transport tests exercise the authenticated lookup and stale selection response.
An isolated Chrome run used 36 invented rows, an intercepted resolver and
a local destination fixture at desktop and mobile widths. It verified the
displayed URL, separate tab, clipboard, stale choice and keyboard focus return.

A second Chrome run used the authenticated HTTP adapter, an isolated data
directory and disposable Docker containers bound to loopback. A single click
reached the first application. After replacement with two published ports,
choosing the second address returned the expected port-specific response.
With an unsent filter keeping the previous view on screen, withdrawing the
container caused the old choice to return HTTP 409. Open and Copy for that
address became disabled and the filter survived.

Current services with unambiguous identity expose Favorite and friendly-name
eligibility in the composed catalog. The browser renders those controls only when the
preferences core is mounted and the authenticated request comes from a loopback
peer. An explicit action reads the typed preferences document and writes the one
fixed, percent-encoded service route with its expected revision. The mutation
preserves the other field: Favorite keeps the friendly name, and name editing
keeps Favorite. A blank friendly name restores the discovered label. Revision
conflicts remain visible and retryable instead of claiming success from stale
state; other failures keep the current rendered catalog and memory-only token.

A temporary catalog failure retains the last rendered snapshot, view query and
memory-only token for an explicit Refresh retry. A successful retry replaces it
with a complete authoritative snapshot and restores the matching focus key.
Authentication rejection and an unexpected content type still fail closed by
clearing the catalog and token.

## Earlier verification from September 2026

The original [native integration patches](../../tools/koi-ui-native/README.md)
were tested before the shared pane exposed native Open. The following results
describe that earlier implementation.

- `cargo test -p koi-compose -p koi-ui -p koi-serve --locked`: 275 tests
  passed; two tests were explicitly ignored, including the live Windows Firewall
  check.
- Renderer coverage proves catalog gating, adapter opt-in, one exact valid Open
  link, rejection of a user-info-shaped hostile host, inert rendering without
  action eligibility, per-endpoint Copy values and escaped hostile input.
- Composition coverage proves that current, unambiguous services permit
  Favorite and alias intent while ambiguous identity cannot be personalized.
  Adapter coverage proves browser preference controls require both the mounted
  preferences core and an observed loopback peer.
- `node --test crates/koi-serve/assets/ui-transport.test.mjs`: 25 tests passed.
  The cases cover exact clipboard content, no extra Copy request or token
  transmission, feedback and retained state, typed Favorite/friendly-name
  read/write, cross-field preservation, rerendered focus, visible revision
  conflict recovery and transient daemon-loss/reconnect behavior.
- The production renderer and transport were inspected in Chromium against the
  explicitly invented 36-service fixture. The wide pane displayed complete
  endpoint text with 44px Open, Copy address, Favorite and Save name controls
  while the dense list remained operable. Mutations and Open were not invoked
  because the stand-in does not implement preferences and its targets are not
  live applications; this check proves presentation, not reachability.
- `cargo fmt --all --check` and `git diff --check` passed.
- The paired desktop patches pass `git apply --check`. In an isolated Windows
  worktree, all 25 desktop tests passed with one existing cross-host test ignored;
  strict Clippy and formatting passed. A release-mode development workbench was
  subsequently packaged through Tauri's npx NSIS route, installed and launched
  against the real installed daemon. This is a local unsigned development
  deployment, not a selected candidate or physical Open receipt.

## Remaining U03 acceptance

The remaining release trials cover process lifecycle, the L03
restart/recreation/removal fixture, installed keyboard focus and Open, and
access from a second device. Dispatching a URL proves only an attempt.
