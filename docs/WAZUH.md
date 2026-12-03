# Wazuh (экспериментально)

Статус: **не проверялось** в среде разработки. Встроенный IDS/SIEM CYBERLAB X работает без Wazuh;
Wazuh нужен только если вы хотите параллельно смотреть события в нём.

Как это устроено: сборщик логов `mon-01` (10.66.0.50) при заданной переменной `WAZUH_SYSLOG`
дублирует каждое событие телеметрии как JSON-сообщение syslog (UDP) на `10.66.0.70:514`.

1. Запуск: `./start.sh --wazuh` (добавит `WAZUH_SYSLOG=10.66.0.70:514` в `.env` и поднимет `wazuh/wazuh-manager`).
2. Включите приём syslog в менеджере: `docker compose exec wazuh bash`, добавьте в
   `/var/ossec/etc/ossec.conf` внутрь `<ossec_config>`:

   ```xml
   <remote>
     <connection>syslog</connection>
     <port>514</port>
     <protocol>udp</protocol>
     <allowed-ips>10.66.0.0/24</allowed-ips>
   </remote>
   ```

   затем `/var/ossec/bin/wazuh-control restart`.
3. События появятся в `/var/ossec/logs/archives/` (при включённом `logall`) и обрабатываются JSON-декодером Wazuh.

Wazuh indexer/dashboard в compose не входят (требуют 8+ ГБ RAM); при необходимости разверните
официальный single-node стек отдельно и подключите его к сети `cyberlabx_labnet`.
