-- Схема базы netlab: тестовый стенд сетевого оборудования.
-- Скрипт идемпотентный: повторный запуск ничего не ломает и не дублирует данные.
IF DB_ID(N'netlab') IS NULL CREATE DATABASE netlab;
GO
USE netlab;
GO

-- Оборудование стенда. Код - естественный ключ, по нему справочник приходит из 1С.
IF OBJECT_ID(N'dbo.device') IS NULL
CREATE TABLE dbo.device (
    id         INT IDENTITY PRIMARY KEY,
    code       NVARCHAR(20)  NOT NULL CONSTRAINT uq_device_code UNIQUE,
    name       NVARCHAR(100) NOT NULL,
    role       NVARCHAR(20)  NOT NULL CONSTRAINT ck_device_role
               CHECK (role IN (N'core', N'distribution', N'access', N'firewall')),
    model      NVARCHAR(60)  NOT NULL CONSTRAINT df_device_model DEFAULT N'',
    mgmt_ip    VARCHAR(15)   NULL,
    inventory  NVARCHAR(20)  NULL,
    acl_name   NVARCHAR(30)  NULL,          -- ACL на входе устройства; NULL - трафик не фильтруется
    updated_at DATETIME2     NOT NULL CONSTRAINT df_device_updated DEFAULT SYSUTCDATETIME()
);
GO

-- Линки между устройствами. enabled = 0 - линк отключён на стенде (ручной отказ).
IF OBJECT_ID(N'dbo.link') IS NULL
CREATE TABLE dbo.link (
    id      INT IDENTITY PRIMARY KEY,
    a_id    INT NOT NULL CONSTRAINT fk_link_a REFERENCES dbo.device(id),
    a_port  NVARCHAR(20) NOT NULL,
    b_id    INT NOT NULL CONSTRAINT fk_link_b REFERENCES dbo.device(id),
    b_port  NVARCHAR(20) NOT NULL,
    enabled BIT NOT NULL CONSTRAINT df_link_enabled DEFAULT 1,
    CONSTRAINT ck_link_ends CHECK (a_id <> b_id),
    CONSTRAINT uq_link UNIQUE (a_id, b_id)
);
GO

-- Сети за устройствами: по самому длинному префиксу адрес пакета привязывается к устройству.
IF OBJECT_ID(N'dbo.network') IS NULL
CREATE TABLE dbo.network (
    id        INT IDENTITY PRIMARY KEY,
    cidr      VARCHAR(18)  NOT NULL CONSTRAINT uq_network_cidr UNIQUE,
    name      NVARCHAR(60) NOT NULL,
    vlan      INT          NULL CONSTRAINT ck_network_vlan CHECK (vlan BETWEEN 1 AND 4094),
    device_id INT          NOT NULL CONSTRAINT fk_network_device REFERENCES dbo.device(id)
);
GO

-- Строки ACL устройства: просматриваются по возрастанию seq, срабатывает первая совпавшая.
IF OBJECT_ID(N'dbo.acl_entry') IS NULL
CREATE TABLE dbo.acl_entry (
    id        INT IDENTITY PRIMARY KEY,
    device_id INT          NOT NULL CONSTRAINT fk_acl_device REFERENCES dbo.device(id),
    seq       INT          NOT NULL CONSTRAINT ck_acl_seq CHECK (seq BETWEEN 1 AND 9999),
    action    VARCHAR(6)   NOT NULL CONSTRAINT ck_acl_action CHECK (action IN ('permit', 'deny')),
    proto     VARCHAR(4)   NOT NULL CONSTRAINT ck_acl_proto CHECK (proto IN ('ip', 'tcp', 'udp', 'icmp')),
    src       VARCHAR(18)  NOT NULL,
    dst       VARCHAR(18)  NOT NULL,
    port      INT          NOT NULL CONSTRAINT df_acl_port DEFAULT 0 CONSTRAINT ck_acl_port CHECK (port BETWEEN 0 AND 65535),
    remark    NVARCHAR(100) NOT NULL CONSTRAINT df_acl_remark DEFAULT N'',
    CONSTRAINT uq_acl_seq UNIQUE (device_id, seq)
);
GO

-- Сценарии: вид, устройство, параметры (JSON) и ожидаемый результат.
IF OBJECT_ID(N'dbo.scenario') IS NULL
CREATE TABLE dbo.scenario (
    id          INT IDENTITY PRIMARY KEY,
    code        NVARCHAR(20)  NOT NULL CONSTRAINT uq_scenario_code UNIQUE,
    suite       NVARCHAR(30)  NOT NULL,
    name        NVARCHAR(150) NOT NULL,
    kind        VARCHAR(10)   NOT NULL CONSTRAINT ck_scenario_kind CHECK (kind IN ('acl', 'path', 'failover', 'config')),
    device_code NVARCHAR(20)  NOT NULL,     -- не внешний ключ: сценарий может ссылаться на ещё не заведённое устройство
    params      NVARCHAR(MAX) NOT NULL CONSTRAINT ck_scenario_params CHECK (ISJSON(params) = 1),
    expect      NVARCHAR(30)  NOT NULL,
    enabled     BIT           NOT NULL CONSTRAINT df_scenario_enabled DEFAULT 1
);
GO

-- Прогон набора сценариев и итог по каждому сценарию.
IF OBJECT_ID(N'dbo.run') IS NULL
CREATE TABLE dbo.run (
    id          INT IDENTITY PRIMARY KEY,
    suite       NVARCHAR(30) NOT NULL,
    started_at  DATETIME2    NOT NULL,
    finished_at DATETIME2    NOT NULL,
    total       INT          NOT NULL,
    passed      INT          NOT NULL,
    failed      INT          NOT NULL,
    errors      INT          NOT NULL,
    CONSTRAINT ck_run_counts CHECK (total = passed + failed + errors)
);
GO

IF OBJECT_ID(N'dbo.run_result') IS NULL
CREATE TABLE dbo.run_result (
    run_id      INT           NOT NULL CONSTRAINT fk_result_run REFERENCES dbo.run(id) ON DELETE CASCADE,
    scenario_id INT           NOT NULL CONSTRAINT fk_result_scenario REFERENCES dbo.scenario(id),
    status      VARCHAR(5)    NOT NULL CONSTRAINT ck_result_status CHECK (status IN ('PASS', 'FAIL', 'ERROR')),
    expect      NVARCHAR(30)  NOT NULL,
    got         NVARCHAR(60)  NOT NULL,
    details     NVARCHAR(MAX) NOT NULL,
    CONSTRAINT pk_run_result PRIMARY KEY (run_id, scenario_id)
);
GO

-- Журнал тестового трафика (команда simulate): итог потока; при BLOCKED - строка ACL, которая его остановила.
IF OBJECT_ID(N'dbo.flow') IS NULL
CREATE TABLE dbo.flow (
    id         BIGINT IDENTITY PRIMARY KEY,
    ts_utc     DATETIME2     NOT NULL,
    src_ip     VARCHAR(15)   NOT NULL,
    dst_ip     VARCHAR(15)   NOT NULL,
    proto      VARCHAR(4)    NOT NULL,
    port       INT           NOT NULL,
    outcome    VARCHAR(11)   NOT NULL CONSTRAINT ck_flow_outcome CHECK (outcome IN ('DELIVERED', 'BLOCKED', 'UNREACHABLE')),
    acl_device_id INT        NULL CONSTRAINT fk_flow_device REFERENCES dbo.device(id),
    acl_seq    INT           NULL,          -- NULL при BLOCKED - неявный deny в конце списка
    hops       INT           NOT NULL,
    down       NVARCHAR(200) NOT NULL CONSTRAINT df_flow_down DEFAULT N''
);
GO
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'ix_flow_ts')
CREATE INDEX ix_flow_ts ON dbo.flow (ts_utc) INCLUDE (outcome);
GO

-- Срабатывания строк ACL: поток проходит через несколько устройств, каждое ACL на пути считает пакет,
-- как счётчики show access-lists в реальном оборудовании.
IF OBJECT_ID(N'dbo.flow_hit') IS NULL
CREATE TABLE dbo.flow_hit (
    flow_id   BIGINT NOT NULL CONSTRAINT fk_hit_flow REFERENCES dbo.flow(id) ON DELETE CASCADE,
    device_id INT    NOT NULL CONSTRAINT fk_hit_device REFERENCES dbo.device(id),
    seq       INT    NOT NULL,
    CONSTRAINT pk_flow_hit PRIMARY KEY (flow_id, device_id)
);
GO

-- Данные, не прошедшие проверку: источник, исходная запись и причина.
IF OBJECT_ID(N'dbo.rejected_input') IS NULL
CREATE TABLE dbo.rejected_input (
    id          INT IDENTITY PRIMARY KEY,
    received_at DATETIME2      NOT NULL CONSTRAINT df_rejected_at DEFAULT SYSUTCDATETIME(),
    source      VARCHAR(10)    NOT NULL CONSTRAINT ck_rejected_source
                CHECK (source IN ('api', 'web', 'simulate', 'import1c', 'load')),
    raw         NVARCHAR(4000) NOT NULL,
    reason      NVARCHAR(500)  NOT NULL
);
GO

-- Оборудование учебного стенда. Добавляются только отсутствующие коды: данные из 1С не затираются.
MERGE dbo.device AS t
USING (VALUES
    (N'CORE-1', N'Коммутатор ядра',                       N'core',         N'Eltex MES5324', '10.0.99.2',  N'ОС-000101', NULL),
    (N'DIST-1', N'Коммутатор распределения, корпус А',    N'distribution', N'Eltex MES3324', '10.0.99.11', N'ОС-000102', N'GUEST-IN'),
    (N'DIST-2', N'Коммутатор распределения, серверная',   N'distribution', N'Eltex MES3324', '10.0.99.12', N'ОС-000103', N'SERVERS-IN'),
    (N'ACC-1',  N'Коммутатор доступа, отдел продаж',      N'access',       N'Eltex MES2324', '10.0.99.21', N'ОС-000104', NULL),
    (N'ACC-2',  N'Коммутатор доступа, серверная стойка',  N'access',       N'Eltex MES2324', '10.0.99.22', N'ОС-000105', NULL),
    (N'ACC-3',  N'Коммутатор доступа, гостевой Wi-Fi',    N'access',       N'Eltex MES2324', '10.0.99.23', N'ОС-000106', NULL),
    (N'FW-1',   N'Межсетевой экран, выход в Интернет',    N'firewall',     N'Eltex ESR-200', '10.0.99.3',  N'ОС-000107', N'INTERNET-IN')
) AS s (code, name, role, model, mgmt_ip, inventory, acl_name)
ON t.code = s.code
WHEN NOT MATCHED THEN INSERT (code, name, role, model, mgmt_ip, inventory, acl_name)
    VALUES (s.code, s.name, s.role, s.model, s.mgmt_ip, s.inventory, s.acl_name);
GO

-- Линки: ядро, два коммутатора распределения с перемычкой, коммутаторы доступа и межсетевой экран.
MERGE dbo.link AS t
USING (
    SELECT a.id AS a_id, v.a_port, b.id AS b_id, v.b_port
    FROM (VALUES
        (N'CORE-1', N'te1/0/1', N'DIST-1', N'te1/0/1'),
        (N'CORE-1', N'te1/0/2', N'DIST-2', N'te1/0/1'),
        (N'DIST-1', N'te1/0/2', N'DIST-2', N'te1/0/2'),
        (N'DIST-1', N'gi1/0/1', N'ACC-1',  N'gi1/0/25'),
        (N'DIST-2', N'gi1/0/1', N'ACC-2',  N'gi1/0/25'),
        (N'DIST-1', N'gi1/0/2', N'ACC-3',  N'gi1/0/25'),
        (N'CORE-1', N'te1/0/3', N'FW-1',   N'gi1/0/1')
    ) AS v (a_code, a_port, b_code, b_port)
    JOIN dbo.device a ON a.code = v.a_code
    JOIN dbo.device b ON b.code = v.b_code
) AS s
ON t.a_id = s.a_id AND t.b_id = s.b_id
WHEN NOT MATCHED THEN INSERT (a_id, a_port, b_id, b_port) VALUES (s.a_id, s.a_port, s.b_id, s.b_port);
GO

MERGE dbo.network AS t
USING (
    SELECT v.cidr, v.name, v.vlan, d.id AS device_id
    FROM (VALUES
        ('10.0.10.0/24', N'Пользователи', 10, N'ACC-1'),
        ('10.0.20.0/24', N'Серверы',      20, N'ACC-2'),
        ('10.0.40.0/24', N'Гости',        40, N'ACC-3'),
        ('10.0.99.0/24', N'Управление',   99, N'CORE-1'),
        ('0.0.0.0/0',    N'Интернет',   NULL, N'FW-1')
    ) AS v (cidr, name, vlan, device_code)
    JOIN dbo.device d ON d.code = v.device_code
) AS s
ON t.cidr = s.cidr
WHEN NOT MATCHED THEN INSERT (cidr, name, vlan, device_id) VALUES (s.cidr, s.name, s.vlan, s.device_id);
GO

-- ACL заполняются один раз, когда таблица пуста: правки оператора повторный запуск не затирает.
-- В GUEST-IN намеренно оставлена ошибка, которую должен найти стенд: строка 10 пропускает гостей
-- куда угодно, поэтому запрет строки 20 никогда не срабатывает.
IF NOT EXISTS (SELECT 1 FROM dbo.acl_entry)
INSERT INTO dbo.acl_entry (device_id, seq, action, proto, src, dst, port, remark)
SELECT d.id, v.seq, v.action, v.proto, v.src, v.dst, v.port, v.remark
FROM (VALUES
    (N'DIST-1', 10, 'permit', 'ip',  '10.0.40.0/24', '0.0.0.0/0',     0,    N'гостям - Интернет'),
    (N'DIST-1', 20, 'deny',   'ip',  '10.0.40.0/24', '10.0.0.0/8',    0,    N'гостям нельзя во внутреннюю сеть'),
    (N'DIST-1', 30, 'permit', 'ip',  '0.0.0.0/0',    '0.0.0.0/0',     0,    N''),
    (N'DIST-2', 10, 'permit', 'tcp', '10.0.10.0/24', '10.0.20.0/24',  443,  N'пользователи - веб-приложения'),
    (N'DIST-2', 20, 'permit', 'udp', '10.0.0.0/16',  '10.0.20.53/32', 53,   N'DNS'),
    (N'DIST-2', 30, 'permit', 'tcp', '10.0.10.0/24', '10.0.20.15/32', 1541, N'сервер 1С'),
    (N'DIST-2', 40, 'permit', 'tcp', '10.0.99.0/24', '10.0.20.0/24',  22,   N'администрирование по SSH'),
    (N'DIST-2', 50, 'permit', 'tcp', '0.0.0.0/0',    '10.0.20.10/32', 443,  N'опубликованный веб-сервер'),
    (N'DIST-2', 60, 'deny',   'ip',  '0.0.0.0/0',    '10.0.20.0/24',  0,    N'остальное к серверам запрещено'),
    (N'DIST-2', 70, 'permit', 'ip',  '0.0.0.0/0',    '0.0.0.0/0',     0,    N''),
    (N'FW-1',   10, 'deny',   'ip',  '10.0.99.0/24', '0.0.0.0/0',     0,    N'сеть управления не выходит в Интернет'),
    (N'FW-1',   20, 'permit', 'tcp', '10.0.0.0/16',  '0.0.0.0/0',     443,  N'HTTPS'),
    (N'FW-1',   30, 'permit', 'tcp', '10.0.0.0/16',  '0.0.0.0/0',     80,   N'HTTP'),
    (N'FW-1',   40, 'permit', 'udp', '10.0.0.0/16',  '0.0.0.0/0',     53,   N'DNS'),
    (N'FW-1',   50, 'permit', 'tcp', '0.0.0.0/0',    '10.0.20.10/32', 443,  N'публикация веб-сервера')
) AS v (device_code, seq, action, proto, src, dst, port, remark)
JOIN dbo.device d ON d.code = v.device_code;
GO

-- Сводка по устройству за последний прогон: устройства без сценариев тоже попадают (LEFT JOIN).
CREATE OR ALTER VIEW dbo.v_device_last_run AS
SELECT d.code, d.name,
       lr.id AS run_id, lr.started_at,
       COUNT(rr.scenario_id) AS total,
       SUM(CASE WHEN rr.status = 'PASS' THEN 1 ELSE 0 END) AS passed,
       SUM(CASE WHEN rr.status = 'FAIL' THEN 1 ELSE 0 END) AS failed,
       SUM(CASE WHEN rr.status = 'ERROR' THEN 1 ELSE 0 END) AS errors
FROM dbo.device d
OUTER APPLY (SELECT TOP 1 id, started_at FROM dbo.run ORDER BY id DESC) lr
LEFT JOIN dbo.scenario s ON s.device_code = d.code
LEFT JOIN dbo.run_result rr ON rr.scenario_id = s.id AND rr.run_id = lr.id
GROUP BY d.code, d.name, lr.id, lr.started_at;
GO
