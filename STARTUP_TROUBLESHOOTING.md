# Tornex VPN Windows 2.0.4 — диагностика запуска

Если `TornexVPN.exe` запросил UAC и затем не показал окно, не удаляйте `%LocalAppData%\TornexVPN` и не удаляйте `vault.dat`.

## Журнал запуска

После этой версии Tornex пишет журнал сюда:

```text
%LocalAppData%\TornexVPN\logs\startup.log
```

В журнале есть этапы WPF bootstrap, загрузки ресурсов XAML, создания MainWindow, чтения DPAPI-хранилища, загрузки настроек и создания системного трея. Секреты и содержимое VPN-профилей в него не записываются.

## Автоматический сбор отчёта

После сборки выполните из корня проекта:

```powershell
.\DIAGNOSE_STARTUP.ps1
```

Скрипт запускает EXE, через 10 секунд проверяет состояние процесса, прикладывает startup.log и последние события `.NET Runtime` / `Application Error` в файл `%TEMP%\TornexVPN-startup-report.txt`.

## Ручное открытие журнала

```powershell
notepad "$env:LOCALAPPDATA\TornexVPN\logs\startup.log"
```

## Аварийное восстановление WFP

Если Kill Switch уже был включён и сеть заблокирована, выполните от имени администратора:

```powershell
& "$env:LOCALAPPDATA\Programs\TornexVPN\TornexVPN.exe" --disable-killswitch
```

Фактический путь к EXE может отличаться; используйте путь установленного или собранного приложения. Не удаляйте WFP-фильтры вручную через сторонние утилиты.
