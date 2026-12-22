# Server list UX

Reference: Happ's official [ping guide](https://www.happ.su/main/ru/faq/ping) and [subscription management documentation](https://github.com/Flyfrog-LLC/Happ-docs/blob/main/dev-docs/app-management.md).

Vento adapts the interaction patterns, not the branding or implementation:
- Home opens and collapses subscription folders independently of the selected connection.
- A collapsed folder is a single header. It exposes count, active status, search, update, and direct TCP ping.
- The all-server screen is reachable directly from Home. It supports source filtering, source-local labels, search, protocol filtering, and provider/name/ping ordering.
- A profile may appear in multiple sources under different labels; it remains a single connection identity.
- Standalone imports have their own Home section and are included in the all-server screen.
- Tap a Home row to connect; tap its ping value separately to run the existing TCP check. No row swipe is introduced because Home uses horizontal navigation gestures.
- AUTO is one selectable row in provider order, never an expandable nested tab. Pressing it checks only that group's candidates. The explicit flat/search view can still inspect underlying endpoints. A separately published LTE node stays visible even if it is also a member of AUTO.

The change does not alter libbox configuration, connection logic, or probe implementation. JVM tests cover source labels, filtering, stable ordering, and restoring an expanded or explicitly collapsed folder. Device validation must still check touch targets, accessibility, scroll behavior with large subscriptions, and real connections before shipping.
