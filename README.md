# BioUnlock — Разблокировка ноутбука Windows по отпечатку пальца с Android (через Render.com)

Полный комплект для безопасной разблокировки экрана блокировки Windows с помощью сканера отпечатков пальцев на Android — **работает по 4G/5G и любому Wi-Fi**, **не конфликтует с вашим VPN на телефоне** и разворачивается бесплатно на **Render.com** (без банковской карты и без своего домена).

---

## Как это работает

```
[Android App]  <-- WSS поверх вашего VPN -->  [Render.com Relay]  <-- WSS -->  [BioUnlockService на Windows]  <-- Named Pipe (SYSTEM ACL) -->  [Credential Provider DLL (LogonUI)]
```

- **Render.com Relay (`relay-server/`)**: бесплатный WebSocket-сервер (`wss://...onrender.com`). **Никогда не видит пароль Windows** и **не может подделать разблокировку** — он лишь передаёт криптографические сообщения.
- **Android (`android-app/`)**: хранит аппаратный ключ **ECDSA P-256** в `AndroidKeyStore`. Каждая разблокировка требует свежего сканирования отпечатка пальца (`BiometricPrompt.CryptoObject`) для подписи одноразового `challenge` от ноутбука.
- **Windows (`windows-service/` + `windows-credential-provider/`)**: хранит пароль Windows локально в DPAPI (`LocalMachine`) и разблокирует экран блокировки через нативный `ICredentialProvider` (`BioUnlockCredentialProvider.dll`). Стандартный вход по паролю/PIN полностью сохраняется.

---

## Пошаговая настройка (5 шагов)

### Шаг 1. Разверните Relay-сервер на Render.com (бесплатно, 2 минуты)

1. Загрузите папку `BioUnlock` (или только `render.yaml` + папку `relay-server/`) в ваш (можно **приватный**) репозиторий на GitHub.
2. Зайдите на [dashboard.render.com](https://dashboard.render.com/) (вход через GitHub, карта не нужна).
3. Нажмите **New + -> Blueprint** и выберите ваш репозиторий.
4. Render автоматически прочитает файл [render.yaml](render.yaml), выберет бесплатный тариф **Free** и сам сгенерирует случайный секретный `RELAY_TOKEN`. Нажмите **Apply**.
5. После деплоя скопируйте:
   - адрес сервиса (например, `https://biounlock-relay-xxxx.onrender.com` — для приложения замените `https://` на **`wss://`**);
   - значение `RELAY_TOKEN` во вкладке **Environment**.

---

### Шаг 2. Установите BioUnlock на Windows

Оба бинарных файла уже скомпилированы:
- `windows-service\bin\Release\net8.0-windows\BioUnlock.Service.exe`
- `windows-credential-provider\BioUnlockCredentialProvider.dll`

Откройте **PowerShell от имени администратора** в папке `BioUnlock` и выполните:
```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
```

---

### Шаг 3. Соберите и установите Android-приложение

1. Откройте папку `android-app` в **Android Studio**.
2. Подключите телефон по USB или соберите APK (`Build -> Build Bundle(s) / APK(s) -> Build APK(s)`).
3. Установите **BioUnlock** на Android (нужен Android 8.0+ и настроенный в системе отпечаток пальца).

---

### Шаг 4. Привяжите телефон к ноутбуку

1. В PowerShell **от имени администратора** запустите мастер привязки:
   ```powershell
   & "C:\Program Files\BioUnlock\BioUnlock.Service.exe" pair
   ```
2. Выберите режим **`1` (Cloud Relay Server)**.
3. Введите:
   - **Relay WebSocket URL:** `wss://ваш-сервис.onrender.com`
   - **Relay Token:** ваш `RELAY_TOKEN` из Render
   - **Windows Username** и **Windows Password** (шифруется локально в DPAPI, в сеть не отправляется)
4. Откройте `C:\ProgramData\BioUnlock\pairing-qr.html` в браузере и отсканируйте QR-код в приложении **BioUnlock** на телефоне.

---

### Шаг 5. Запустите службу Windows

В PowerShell от имени администратора:
```powershell
Start-Service BioUnlockService
```

Готово! Заблокируйте ноутбук (`Win + L`), откройте **BioUnlock** на телефоне (поверх вашего обычного VPN, на 4G/5G или любом Wi-Fi), нажмите **«Разблокировать по отпечатку»** и приложите палец.

---

## Удаление с Windows

Откройте PowerShell от имени администратора:
```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-windows.ps1
```
