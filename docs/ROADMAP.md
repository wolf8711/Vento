# План реализации

Статус синхронизирован с кодом ветки `main` (v0.1.3, декабрь 2026).
Функция считается реализованной только после unit-тестов/сборки **и** проверки на реальном Android-устройстве, где это применимо.

## Этап 0 — независимый каркас
- [x] Создать отдельный репозиторий.
- [x] Зафиксировать границы архитектуры и правила честного статуса функций.
- [x] Минимальный собираемый Android-проект (Kotlin + Compose).
- [x] CI для debug/release APK и unit-тестов (GitHub Actions).

## Этап 1 — оболочка приложения
- [x] Compose UI: главная, серверы/профили, подписки, настройки, диагностика.
- [x] Навигация и модель состояния приложения.
- [x] Экран диагностики; пустые состояния списков.
- [x] Connected не публикуется без acceptance-проверки трафика.
- [ ] Полировка меню добавления (+) и экспериментальные экраны (issues #4, #5).

## Этап 2 — VPN lifecycle
- [x] Android `VpnService`, системное разрешение, foreground service (`specialUse`).
- [x] Start / Stop / Restart, отмена, защита от гонок startGeneration.
- [x] Foreground notification и обработка отзыва.
- [x] Мониторинг смены сети и `resetNetwork()` в libbox.
- [ ] Расширенные device-тесты handover Wi‑Fi ↔ mobile на матрице устройств.

## Этап 3 — первый реальный движок
- [x] Выбран sing-box / libbox (`app/libs/libbox-1.14.7-lx.48.aar`).
- [x] Адаптер `SingBoxEngine` + `PlatformInterface` (TUN, protect, interfaces).
- [x] Full-route acceptance: DNS/TCP/TLS/HTTPS через активный TUN.
- [x] `SingBoxConfigValidator.requireValid` перед запуском libbox (VLESS и остальные протоколы; PR #14).
- [ ] Физическая проверка VLESS TCP/TLS + WS/Reality по чеклисту `docs/DEVICE_VALIDATION.md`.
- [ ] Матрица device-тестов по всем транспортам на Android 13+ (ongoing).
- [ ] Удаление или жёсткая изоляция legacy TUN/packet path после финальной проверки ссылок.

## Этап 4 — профили и подписки
- [x] Импорт URL, share-links, Clash/YAML, sing-box JSON.
- [x] Парсеры/конвертеры: VLESS, VMess, Trojan, Shadowsocks, Hysteria, Hysteria2, TUIC, WireGuard (+ AmneziaWG поля модели).
- [x] Обновление подписок, дедупликация, диагностика без секретов в логе.
- [ ] Стабильность AUTO / Ping / subscription refresh (issue #8).

## Этап 5 — маршрутизация и диагностика
- [x] Модель per-app routing (allow **или** exclude по правилам Android).
- [x] Latency/ping probe с разделением смыслов (прямой TCP vs через туннель).
- [x] Acceptance-check доступности через туннель; счётчики/статы каркаса.
- [ ] Полноценный UI per-app routing + пересоздание TUN при смене списка.
- [ ] Автовыбор сервера по throughput/latency — довести надёжность (issues #3, #7).

## Этап 6 — расширение и релиз-гигиена
- [x] Документация GPL/NOTICE для bundled libbox.
- [x] Базовые launcher / notification icons и strings.
- [x] ProGuard keep-правила для `io.nekohasekai.libbox.**`.
- [ ] WireGuard/AmneziaWG — device-тесты и явный статус в UI.
- [ ] Матрица совместимости Android (minSdk 24, target 35) и ABI (сейчас release: arm64-v8a only).
- [ ] Дополнительные движки — только отдельный прототип (ADR-002).

## Критерий готовности

Переключатель или поле в UI **не** считаются реализацией. Нужны: сборка, релевантные тесты и проверка на физическом устройстве (для VPN path — полный маршрут и реальный трафик).
