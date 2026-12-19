# Архитектура Vento — фактическое состояние `main`

Документ описывает **текущий** код, а не желаемую архитектуру.
Наличие экрана или модели не означает, что функция полностью проверена на устройстве.

## Текущая схема

1. **Presentation:** `MainActivity`, Jetpack Compose (`VentoApp`, `VentoScreens`, `VentoShell`). Главная, профили/серверы, подписки, настройки, диагностика, обновления APK.
2. **Profile storage/import:** `VpnProfileStore`, `VlessProfileStore`, парсеры share-link / subscription / Clash YAML / sing-box JSON.
3. **Android VPN lifecycle:** `VentoVpnService` — разрешение, foreground service, start/stop/reconnect, статусы, fail-closed Connected.
4. **Tunnel engine (production):** `SingBoxEngine` + `VentoLibboxRuntime` → libbox `CommandServer` / `PlatformInterface`.
5. **Data plane:** libbox владеет TUN. FD через `VpnService.Builder.establish()` в `openTun()`; исходящие сокеты — `VpnService.protect()`.
6. **Config:** `VlessSingBoxConfig`, `ProtocolSingBoxConfig` → sing-box JSON. Production вызывает `fullRoute = true`.
7. **Acceptance:** `FullRouteConnectivityCheck` (DNS/TCP/TLS/HTTPS через активный full-route TUN) до публикации Connected.
8. **Legacy (не production path):** `TunPacketPump`, `VlessTcpPacketBridge`, `VlessTcpFlowDispatcher`, `VlessDnsTcpRelay`, `VlessTcpTlsClient` — помечены `@Deprecated`, не стартуют из `VentoVpnService`.

## Подтверждённое и неподтверждённое

- CI собирает APK и гоняет unit-тесты (парсеры, codecs, config fingerprints, connectivity helpers).
- Unit-тесты **не** доказывают TUN + handshake + двунаправленный пользовательский трафик на железе.
- Ping в UI (прямой TCP) и acceptance через VPN — разные смыслы; не смешивать в статусе.
- Per-app routing, MUX, Noise и расширенные флаги не считаются готовыми без device-тестов и явного статуса поддержки.
- Release ABI: только `arm64-v8a` (см. `app/build.gradle.kts`).

## Инварианты безопасности и статуса

- CONNECTED только после успешной передачи данных через туннель и проверки protect().
- Исходящие транспортные сокеты защищаются от VPN-петли через `protect()`.
- TLS verification имени/сертификата не отключается штатной настройкой.
- UUID, ключи, пароли, полные subscription URL не пишутся в `DiagnosticsStore` (есть redaction).
- Функция без рабочего обработчика не должна выглядеть как рабочий переключатель.

## Приоритет дальнейшей работы

1. Device-матрица: VLESS (TCP/WS/gRPC/Reality) + остальные протоколы на Android 13+.
2. UI per-app routing + корректное пересоздание TUN.
3. Надёжность AUTO / subscription refresh.
4. После подтверждения отсутствия production-ссылок — удаление legacy packet path.
