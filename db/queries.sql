-- Запросы для отчёта по стенду (методичка 4). Выполняются после прогона сценариев и тестового трафика.
SET NOCOUNT ON;

-- 1. Группировка: итоги тестового трафика по сервисам (протокол и порт)
SELECT proto, port, COUNT(*) AS flows,
       SUM(CASE WHEN outcome = 'DELIVERED' THEN 1 ELSE 0 END) AS delivered,
       SUM(CASE WHEN outcome = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked,
       SUM(CASE WHEN outcome = 'UNREACHABLE' THEN 1 ELSE 0 END) AS unreachable
FROM dbo.flow
GROUP BY proto, port
ORDER BY flows DESC;

-- 2. Соединение: строки ACL и сколько раз каждая совпала с пакетом тестового трафика.
--    LEFT JOIN: строка без срабатываний тоже в списке - это кандидат на удаление.
SELECT d.code AS device, d.acl_name, e.seq, e.action, e.proto, e.src, e.dst, e.port, COUNT(h.flow_id) AS hits
FROM dbo.acl_entry e
JOIN dbo.device d ON d.id = e.device_id
LEFT JOIN dbo.flow_hit h ON h.device_id = e.device_id AND h.seq = e.seq
GROUP BY d.code, d.acl_name, e.seq, e.action, e.proto, e.src, e.dst, e.port
ORDER BY d.code, e.seq;

-- 3. Фильтр по времени: тестовый трафик за последний час по 10-минутным интервалам
SELECT DATEADD(MINUTE, DATEDIFF(MINUTE, 0, ts_utc) / 10 * 10, 0) AS slot_utc,
       SUM(CASE WHEN outcome = 'DELIVERED' THEN 1 ELSE 0 END) AS delivered,
       SUM(CASE WHEN outcome = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked,
       SUM(CASE WHEN outcome = 'UNREACHABLE' THEN 1 ELSE 0 END) AS unreachable
FROM dbo.flow
WHERE ts_utc >= DATEADD(HOUR, -1, SYSUTCDATETIME())
GROUP BY DATEADD(MINUTE, DATEDIFF(MINUTE, 0, ts_utc) / 10 * 10, 0)
ORDER BY slot_utc;

-- 4. Фильтр по времени: прогоны сценариев за последние 7 дней
SELECT id, suite, started_at, total, passed, failed, errors,
       DATEDIFF(MILLISECOND, started_at, finished_at) AS duration_ms
FROM dbo.run
WHERE started_at >= DATEADD(DAY, -7, SYSUTCDATETIME())
ORDER BY id;
