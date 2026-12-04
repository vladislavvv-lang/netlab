-- Восстановление базы netlab из backup/netlab.bak. Открытые соединения закрываются.
USE master;
GO
ALTER DATABASE netlab SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
GO
RESTORE DATABASE netlab FROM DISK = N'/var/opt/mssql/backup/netlab.bak' WITH REPLACE;
GO
ALTER DATABASE netlab SET MULTI_USER;
GO
