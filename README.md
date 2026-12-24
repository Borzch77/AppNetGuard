# AppNet Guard

KernelSU-модуль пер-приложенческого файрвола для Android (arm64):
мониторинг сети по UID, блокировка доменов через iptables (`-m owner` +
string SNI/Host), IP-правила, охота на рекламные хосты, разбор приложений
и компонентов, отключение компонентов, WebUI и CLI `guard`.

## Установка

1. Скопировать файлы модуля в `/data/adb/modules/appnet_guard/`
   (или распаковать ZIP из раздела Releases).
2. Перезагрузить устройство.
3. Открыть WebUI модуля в KernelSU / KernelSU Next.

CLI: `su -c guard`.

## Версия

Текущая версия — **v1.20.2** (`versionCode 12002`), см. `module.prop`.

Изменения — в [CHANGELOG.md](CHANGELOG.md).
