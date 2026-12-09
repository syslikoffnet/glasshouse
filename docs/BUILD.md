# Сборка GLASSHOUSE

## Локально

```bash
# нужен JDK 21 и Android SDK (compileSdk 37)
echo "sdk.dir=$HOME/Android/Sdk" > local.properties
./gradlew :app:assembleDebug        # app/build/outputs/apk/debug/
./gradlew :app:assembleRelease      # R8 + shrink, подпись debug-ключом
```

Первый прогон скачивает Gradle 9.7 и зависимости (≈1.5 ГБ), дальше сборка из кэша.

## CI (GitHub Actions)

`.github/workflows/build.yml` на каждый push в `main`:

1. JDK 21 + кэш Gradle,
2. `assembleDebug` (**обязателен** — красный CI значит «не собирается»),
3. `assembleRelease` с R8 (`continue-on-error` — пока подпись debug-ключом),
4. APK выгружаются артефактом `glasshouse-apk` (хранится 14 дней),
5. размеры APK пишутся в Summary прогона.

## Подпись релиза

Сейчас release подписан debug-ключом — для внутренних сборок этого достаточно,
для раздачи нужен свой ключ:

```bash
keytool -genkeypair -v -keystore glasshouse.jks -alias glasshouse \
  -keyalg RSA -keysize 2048 -validity 10000
```

Затем добавьте в репозиторий секреты и раскомментируйте блок `signingConfigs` в
`app/build.gradle.kts` (поиск: `keystore.properties`). Пароли в git не коммитятся.
