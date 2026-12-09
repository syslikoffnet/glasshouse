# Проверка ядра GLASSHOUSE на реальном APK

Песочница без Android SDK, поэтому проверялась не сборка в APK, а **компиляция и работа
Kotlin-ядра** (тот же код, что лежит в `app/src/main/kotlin`).

* Компилятор: `kotlinc 2.1.0`, `-jvm-target 11`
* Зависимости: ARSCLib 1.4.0 (из `app/libs`), dexlib2 2.5.2 + Guava, kotlinx-coroutines, org.json
* Тестовый образец: `com.simplemobiletools.calculator` 5.9.0 (F-Droid, 6.6 МБ, 1 dex, 2986 классов)

## Что подтвердилось

| Модуль | Результат |
|---|---|
| `ApkIntelAnalyzer` | пакет, версия, min/target SDK, метка (`Calculator` из ресурсов), 6 эндпоинтов, 3 SDK, 5 находок, риск 84/100 |
| `ApkSignatureReader` | v2 + v3, сертификат `CN=FDroid`, SHA-256 `A62ADA0D…8B25AB1D` — совпал с `openssl x509 -fingerprint` |
| `SmaliEngine.openDex/search/xrefs/smaliFor/callGraph` | 2986 классов, поиск `onCreate` → 20 попаданий, xrefs → 5, граф → 25 узлов / 23 ребра |
| `ApkDiffer` | сравнение APK с самим собой: 0 изменений, сертификат совпал |
| `IntelReportExporter/Json` | Markdown и JSON без ошибок, `report.json` рядом |

## Что НЕ проверено

* Gradle-сборка (`assembleDebug`) — нет Android SDK, AGP и сети для него.
* Compose-экраны — компилировались отдельно с `compose-compiler-plugin.jar` и реальными
  compose-артефактами: ошибок нет, но на устройстве не запускались.
* `MainActivity` (полный файл) — проверен только глазами: нужны `DecompilerActivity`,
  `UpdateManager`, `UserPreferences`, которых нет в песочнице.

Воспроизвести ядро:

```bash
kotlinc -jvm-target 11 -cp "android.jar:dexlib2.jar:guava.jar:kotlinx-coroutines.jar:json.jar:ARSCLib.jar" \
  app/src/main/kotlin/io/glasshouse/re/intel/*.kt \
  app/src/main/kotlin/io/glasshouse/re/engines/SmaliEngine.kt \
  app/src/main/kotlin/io/glasshouse/re/lab/ApkDiffer.kt -d out
```
