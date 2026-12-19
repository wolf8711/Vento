# CI / CD

## Workflows

| Workflow | File | Trigger | Purpose |
| --- | --- | --- | --- |
| **Android CI** | `.github/workflows/main.yml` | push/`main`, PR → `main`, manual | Unit tests + debug APK artifact |
| **Android Release** | `.github/workflows/release.yml` | tag `v*`, manual | Signed arm64-v8a release APK + GitHub Release |

## Required repository secrets

| Secret | Used by | Description |
| --- | --- | --- |
| `VENTO_KEYSTORE_BASE64` | CI (main), Release | Base64 of the `.jks` / `.keystore` file |
| `VENTO_KEYSTORE_PASSWORD` | CI (main), Release | Keystore password |
| `VENTO_KEY_ALIAS` | CI (main), Release | Key alias |
| `VENTO_KEY_PASSWORD` | CI (main), Release | Key password |

On **pull requests**, signing secrets are optional: if absent, the debug APK is built with the default debug keystore so forks/PRs still get a green pipeline.

On **push to `main`**, signing secrets are **required** so published debug artifacts stay installable over previous signed builds.

## Local parity

```bash
# unit tests (needs libbox AAR in app/libs/)
./gradlew :app:testDebugUnitTest

# debug APK
./gradlew :app:assembleDebug

# release (needs VENTO_KEYSTORE_* env vars)
./gradlew :app:assembleRelease
```

Pinned core: `libbox-1.14.7-lx.48.aar` (SHA-256 checked in CI).
