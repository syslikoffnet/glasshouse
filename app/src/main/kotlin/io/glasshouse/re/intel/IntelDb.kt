/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.intel

/**
 * Knowledge base: permission weights, SDK fingerprints, secret patterns.
 * Everything here is data-only and versioned with the app.
 */
object IntelDb {

    /* ------------------------------------------------------------------ */
    /* Permissions                                                         */
    /* ------------------------------------------------------------------ */

    private val DANGEROUS = setOf(
        "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_MMS", "RECEIVE_MMS",
        "READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS",
        "READ_CALL_LOG", "WRITE_CALL_LOG", "CALL_PHONE", "READ_PHONE_STATE",
        "READ_PHONE_NUMBERS", "PROCESS_OUTGOING_CALLS", "ANSWER_PHONE_CALLS",
        "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION",
        "CAMERA", "RECORD_AUDIO", "BODY_SENSORS", "ACTIVITY_RECOGNITION",
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES",
        "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO", "MANAGE_EXTERNAL_STORAGE",
        "READ_CALENDAR", "WRITE_CALENDAR", "POST_NOTIFICATIONS",
        "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "NEARBY_WIFI_DEVICES",
        "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES", "REQUEST_DELETE_PACKAGES",
        "QUERY_ALL_PACKAGES", "PACKAGE_USAGE_STATS", "BIND_ACCESSIBILITY_SERVICE",
        "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE",
        "BIND_VPN_SERVICE", "MANAGE_ACCOUNTS", "AUTHENTICATE_ACCOUNTS"
    )

    private val SIGNATURE_LEVEL = setOf(
        "INSTALL_PACKAGES", "DELETE_PACKAGES", "WRITE_SECURE_SETTINGS",
        "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_VPN_SERVICE",
        "CAPTURE_AUDIO_OUTPUT", "MODIFY_PHONE_STATE", "READ_PRIVILEGED_PHONE_STATE",
        "BIND_NOTIFICATION_LISTENER_SERVICE", "PACKAGE_USAGE_STATS", "DUMP"
    )

    /** Permissions that show up in real malware families far more often than in clean apps. */
    private val MALWARE_FAVOURITES = mapOf(
        "RECEIVE_SMS" to "SMS-перехват — классический вектор кражи OTP/двухфакторных кодов",
        "READ_SMS" to "Чтение SMS — доступ к кодам подтверждения и личной переписке",
        "SEND_SMS" to "Скрытая отправка SMS — премиум-подписки и распространение",
        "SYSTEM_ALERT_WINDOW" to "Оверлеи поверх других приложений — кликджекинг и фишинг",
        "BIND_ACCESSIBILITY_SERVICE" to "Accessibility — полный контроль над интерфейсом и вводом",
        "BIND_DEVICE_ADMIN" to "Device Admin — блокировка/стирание устройства, обход удаления",
        "REQUEST_INSTALL_PACKAGES" to "Установка APK — дропперы и подмена приложений",
        "QUERY_ALL_PACKAGES" to "Видит все установленные приложения — профилирование и таргетинг",
        "READ_CALL_LOG" to "Журнал звонков — сбор контактов и активности",
        "READ_PHONE_STATE" to "IMEI/оператор — устойчивый идентификатор устройства",
        "MANAGE_EXTERNAL_STORAGE" to "Полный доступ к файлам — сбор документов и фото",
        "PACKAGE_USAGE_STATS" to "Статистика запусков — слежка за поведением пользователя",
        "BIND_NOTIFICATION_LISTENER_SERVICE" to "Чтение всех уведомлений — включая коды и сообщения",
        "RECORD_AUDIO" to "Микрофон — запись окружения",
        "ACCESS_BACKGROUND_LOCATION" to "Фоновое местоположение — постоянное отслеживание"
    )

    fun permissionInsight(rawName: String): PermissionInsight {
        val short = rawName.substringAfterLast('.')
        val dangerous = DANGEROUS.contains(short)
        val signature = SIGNATURE_LEVEL.contains(short)
        val abused = MALWARE_FAVOURITES.containsKey(short)
        val reason = when {
            abused -> MALWARE_FAVOURITES.getValue(short)
            dangerous -> "Опасное разрешение (runtime): запрашивается у пользователя отдельно"
            signature -> "Signature/privileged — выдаётся только системой или производителем"
            else -> "Обычное разрешение (normal): не требует подтверждения"
        }
        return PermissionInsight(
            name = rawName,
            isDangerous = dangerous,
            isSignature = signature,
            isAbusedByMalware = abused,
            reason = reason
        )
    }

    /* ------------------------------------------------------------------ */
    /* Third-party SDK fingerprints                                        */
    /* ------------------------------------------------------------------ */

    data class SdkFingerprint(val name: String, val category: String, val patterns: List<String>, val note: String? = null)

    val SDK_FINGERPRINTS: List<SdkFingerprint> = listOf(
        // Analytics / trackers
        SdkFingerprint("Google Analytics / Firebase", "Аналитика", listOf("com/google/firebase/analytics", "com/google/android/gms/analytics")),
        SdkFingerprint("Firebase Crashlytics", "Краш-репортинг", listOf("com/google/firebase/crashlytics")),
        SdkFingerprint("Firebase Remote Config", "Конфигурация", listOf("com/google/firebase/remoteconfig")),
        SdkFingerprint("Facebook SDK", "Аналитика/реклама", listOf("com/facebook/appevents", "com/facebook/login")),
        SdkFingerprint("Adjust", "Атрибуция", listOf("com/adjust/sdk")),
        SdkFingerprint("AppsFlyer", "Атрибуция", listOf("com/appsflyer")),
        SdkFingerprint("Amplitude", "Аналитика", listOf("com/amplitude/api")),
        SdkFingerprint("Mixpanel", "Аналитика", listOf("com/mixpanel/android")),
        SdkFingerprint("Segment", "Аналитика", listOf("com/segment/analytics")),
        SdkFingerprint("Sentry", "Краш-репортинг", listOf("io/sentry")),
        SdkFingerprint("Bugfender", "Краш-репортинг", listOf("com/bugfender/sdk")),
        SdkFingerprint("New Relic", "Мониторинг", listOf("com/newrelic/agent/android")),
        SdkFingerprint("Datadog", "Мониторинг", listOf("com/datadog/android")),

        // Ads
        SdkFingerprint("Google AdMob", "Реклама", listOf("com/google/android/gms/ads")),
        SdkFingerprint("Unity Ads", "Реклама", listOf("com/unity3d/ads")),
        SdkFingerprint("AppLovin", "Реклама", listOf("com/applovin")),
        SdkFingerprint("IronSource", "Реклама", listOf("com/ironsource")),
        SdkFingerprint("Vungle", "Реклама", listOf("com/vungle")),
        SdkFingerprint("Mintegral", "Реклама", listOf("com/mbridge/msdk")),
        SdkFingerprint("Yandex Mobile Ads", "Реклама", listOf("com/yandex/mobile/ads")),

        // Push / messaging
        SdkFingerprint("Firebase Cloud Messaging", "Push", listOf("com/google/firebase/messaging")),
        SdkFingerprint("Huawei HMS Push", "Push", listOf("com/huawei/hms/push", "com/huawei/agconnect")),
        SdkFingerprint("OneSignal", "Push", listOf("com/onesignal")),

        // Payments / identity
        SdkFingerprint("Google Play Billing", "Платежи", listOf("com/android/billingclient")),
        SdkFingerprint("Stripe", "Платежи", listOf("com/stripe/android")),
        SdkFingerprint("Google Sign-In", "Идентификация", listOf("com/google/android/gms/auth")),
        SdkFingerprint("Facebook Login", "Идентификация", listOf("com/facebook/login")),

        // Crypto / protection
        SdkFingerprint("Google Tink", "Криптография", listOf("com/google/crypto/tink")),
        SdkFingerprint("BouncyCastle", "Криптография", listOf("org/bouncycastle")),
        SdkFingerprint("Conscrypt", "TLS", listOf("org/conscrypt")),
        SdkFingerprint("DexGuard / Guardsquare", "Защита кода", listOf("com/guardsquare")),
        SdkFingerprint("PairIP (Google Play)", "Защита кода", listOf("com/pairip")),

        // Frameworks
        SdkFingerprint("React Native", "Фреймворк", listOf("com/facebook/react")),
        SdkFingerprint("Flutter", "Фреймворк", listOf("io/flutter/embedding", "io/flutter/plugin")),
        SdkFingerprint("Cordova / Capacitor", "Фреймворк", listOf("org/apache/cordova", "com/getcapacitor")),
        SdkFingerprint("Unity (il2cpp)", "Движок", listOf("com/unity3d/player"), note = "Нативная логика в libil2cpp.so"),
        SdkFingerprint("Xamarin / .NET", "Фреймворк", listOf("mono/android", "crc64")),
        SdkFingerprint("Kotlin Coroutines", "Библиотека", listOf("kotlinx/coroutines")),
        SdkFingerprint("OkHttp", "Сеть", listOf("okhttp3")),
        SdkFingerprint("Retrofit", "Сеть", listOf("retrofit2")),
        SdkFingerprint("Ktor", "Сеть", listOf("io/ktor")),
        SdkFingerprint("Room", "База данных", listOf("androidx/room")),
        SdkFingerprint("Realm", "База данных", listOf("io/realm")),
        SdkFingerprint("SQLCipher", "База данных", listOf("net/sqlcipher")),
        SdkFingerprint("ExoPlayer / Media3", "Медиа", listOf("androidx/media3", "com/google/android/exoplayer2")),
        SdkFingerprint("Coil", "Изображения", listOf("coil3", "coil/")),
        SdkFingerprint("Glide", "Изображения", listOf("com/bumptech/glide")),
        SdkFingerprint("Dagger / Hilt", "DI", listOf("dagger/hilt", "dagger/internal")),
        SdkFingerprint("Koin", "DI", listOf("org/koin")),
        SdkFingerprint("Lottie", "Анимация", listOf("com/airbnb/lottie"))
    )

    /* ------------------------------------------------------------------ */
    /* Secret patterns                                                     */
    /* ------------------------------------------------------------------ */

    data class SecretPattern(val kind: String, val regex: Regex, val severity: Severity, val maskHint: String)

    val SECRET_PATTERNS: List<SecretPattern> = listOf(
        SecretPattern("Google API key", Regex("AIza[0-9A-Za-z_\\-]{35}"), Severity.HIGH, "AIza…"),
        SecretPattern("AWS Access Key ID", Regex("(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"), Severity.CRITICAL, "AKIA…"),
        SecretPattern("GitHub token", Regex("gh[pousr]_[A-Za-z0-9]{36,}"), Severity.CRITICAL, "ghp_…"),
        SecretPattern("Slack token", Regex("xox[baprs]-[A-Za-z0-9\\-]{10,72}"), Severity.HIGH, "xox…"),
        SecretPattern("Stripe live key", Regex("(?:sk|pk|rk)_live_[A-Za-z0-9]{16,}"), Severity.CRITICAL, "sk_live_…"),
        SecretPattern("Stripe test key", Regex("(?:sk|pk|rk)_test_[A-Za-z0-9]{16,}"), Severity.MEDIUM, "sk_test_…"),
        SecretPattern("SendGrid key", Regex("SG\\.[A-Za-z0-9_\\-]{16,}\\.[A-Za-z0-9_\\-]{16,}"), Severity.HIGH, "SG.…"),
        SecretPattern("Twilio SID", Regex("AC[a-z0-9]{32}"), Severity.MEDIUM, "AC…"),
        SecretPattern("Telegram bot token", Regex("\\d{8,10}:[A-Za-z0-9_\\-]{35}"), Severity.HIGH, "…:AA…"),
        SecretPattern("Firebase URL", Regex("[a-z0-9\\-]+(?:-default)?\\.firebaseio\\.com"), Severity.MEDIUM, "*.firebaseio.com"),
        SecretPattern("Private key block", Regex("-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), Severity.CRITICAL, "-----BEGIN PRIVATE KEY-----"),
        SecretPattern("JWT", Regex("eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,}"), Severity.MEDIUM, "eyJ…"),
        SecretPattern("Mapbox token", Regex("pk\\.eyJ[A-Za-z0-9_\\-]{20,}"), Severity.MEDIUM, "pk.eyJ…"),
        SecretPattern("Возможный API-ключ", Regex("\\b[A-F0-9]{32}\\b"), Severity.LOW, "32 hex"),
        SecretPattern("Hardcoded password", Regex("(?i)(?:password|passwd|pwd|secret)\\s*[=:]\\s*[\"']([^\"'\\s]{6,64})[\"']"), Severity.MEDIUM, "password=…"),
        SecretPattern("Basic auth header", Regex("(?i)basic\\s+[A-Za-z0-9+/=]{16,}"), Severity.MEDIUM, "Basic …")
    )

    /* ------------------------------------------------------------------ */
    /* Suspicious host suffixes (telemetry, pastebins, exfiltration)       */
    /* ------------------------------------------------------------------ */

    val SUSPICIOUS_HOSTS: Map<String, String> = mapOf(
        "pastebin.com" to "Публичный пейстбин — часто используется для C2/конфигов",
        "hastebin.com" to "Пейстбин — возможная доставка полезной нагрузки",
        "transfer.sh" to "Анонимный файлообмен — эксфильтрация",
        "ngrok.io" to "Туннель на localhost разработчика",
        "ngrok-free.app" to "Туннель на localhost разработчика",
        "requestbin.net" to "Коллектор запросов — сбор данных",
        "webhook.site" to "Коллектор запросов — сбор данных",
        "firebaseio.com" to "Realtime DB — проверьте правила доступа",
        "herokuapp.com" to "Временный бэкенд",
        "000webhostapp.com" to "Бесплатный хостинг — частый в фишинге"
    )

    val TRACKER_HOST_HINTS: Map<String, String> = mapOf(
        "app-measurement.com" to "Google Analytics",
        "google-analytics.com" to "Google Analytics",
        "firebase-settings.crashlytics.com" to "Crashlytics",
        "graph.facebook.com" to "Facebook SDK",
        "appsflyer.com" to "AppsFlyer",
        "adjust.com" to "Adjust",
        "amplitude.com" to "Amplitude",
        "api.mixpanel.com" to "Mixpanel",
        "sentry.io" to "Sentry",
        "onesignal.com" to "OneSignal",
        "applovin.com" to "AppLovin",
        "unityads.unity3d.com" to "Unity Ads",
        "appmetrica.yandex.net" to "AppMetrica"
    )

    /* ------------------------------------------------------------------ */
    /* Obfuscation / anti-analysis hints                                   */
    /* ------------------------------------------------------------------ */

    val ANTI_ANALYSIS_SIGNALS: List<Pair<String, String>> = listOf(
        "com/pairip" to "Google Play PairIP — проверка целостности и защита от модификации",
        "com/guardsquare" to "DexGuard — усиленная обфускация и шифрование строк",
        "libjiagu" to "360 Jiagu — китайский упаковщик",
        "libmobisec" to "Mobisec — нативная защита",
        "libDexHelper" to "DexHelper — нативная защита",
        "libnsecure" to "Nagain/Nsecure — протектор",
        "libchaosvmp" to "ChaosVMP — виртуализация кода",
        "libsgmain" to "Alibaba SecurityGuard",
        "libshella" to "Shell-протектор",
        "libtup.so" to "Tencent Legu — упаковщик",
        "libexec.so" to "Legacy-протектор",
        "lv/:ptrace" to "ptrace-антидебаг",
        "isDebuggerConnected" to "Проверка отладчика в рантайме",
        "XposedBridge" to "Детект Xposed-хуков",
        "frida" to "Детект Frida",
        "ro.debuggable" to "Проверка debuggable-флага"
    )
}
