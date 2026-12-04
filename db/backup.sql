-- Полная резервная копия базы netlab в папку backup проекта (том ./backup:/var/opt/mssql/backup).
BACKUP DATABASE netlab TO DISK = N'/var/opt/mssql/backup/netlab.bak' WITH INIT, FORMAT, NAME = N'netlab full';
GO
RESTORE VERIFYONLY FROM DISK = N'/var/opt/mssql/backup/netlab.bak';
GO
