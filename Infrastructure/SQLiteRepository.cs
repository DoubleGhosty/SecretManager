using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SQLite;
using SecretManager.Core;

namespace SecretManager.Infrastructure
{
    public sealed class SQLiteRepository : ISecretsRepository
    {
        private readonly string _connectionString;

        public SQLiteRepository(string databasePath)
        {
            // Exemple : "Data Source=secrets.db;Version=3;"
            _connectionString = $"Data Source={databasePath};Version=3;";
        }

        public void Initialize()
        {
            using var connection = new SQLiteConnection(_connectionString);
            connection.Open();

            string createTableSql = @"
CREATE TABLE IF NOT EXISTS Secrets (
    Id TEXT PRIMARY KEY,
    PlatformName TEXT NOT NULL,
    HashValue TEXT NOT NULL,
    TimestampCreation TEXT NOT NULL,
    SecurityEntropyScore REAL NOT NULL
);";

            using var cmd = new SQLiteCommand(createTableSql, connection);
            cmd.ExecuteNonQuery();
        }

        public void Save(SecretRecord record)
        {
            using var connection = new SQLiteConnection(_connectionString);
            connection.Open();

            const string insertSql = @"
INSERT INTO Secrets (Id, PlatformName, HashValue, TimestampCreation, SecurityEntropyScore)
VALUES (@Id, @PlatformName, @HashValue, @TimestampCreation, @SecurityEntropyScore);";

            using var cmd = new SQLiteCommand(insertSql, connection);
            cmd.Parameters.AddWithValue("@Id", record.Id.ToString());
            cmd.Parameters.AddWithValue("@PlatformName", record.PlatformName);
            cmd.Parameters.AddWithValue("@HashValue", record.HashValue);
            cmd.Parameters.AddWithValue("@TimestampCreation", record.TimestampCreationUtc.ToString("o"));
            cmd.Parameters.AddWithValue("@SecurityEntropyScore", record.SecurityEntropyScore);
            cmd.ExecuteNonQuery();
        }

        public SecretRecord? GetByPlatformName(string platformName)
        {
            using var connection = new SQLiteConnection(_connectionString);
            connection.Open();

            const string selectSql = @"
SELECT Id, PlatformName, HashValue, TimestampCreation, SecurityEntropyScore
FROM Secrets
WHERE PlatformName = @PlatformName
LIMIT 1;";

            using var cmd = new SQLiteCommand(selectSql, connection);
            cmd.Parameters.AddWithValue("@PlatformName", platformName);

            using SQLiteDataReader reader = cmd.ExecuteReader();
            if (!reader.Read())
                return null;

            return new SecretRecord
            {
                Id = Guid.Parse(reader.GetString(0)),
                PlatformName = reader.GetString(1),
                HashValue = reader.GetString(2),
                TimestampCreationUtc = DateTime.Parse(reader.GetString(3), null,
                    System.Globalization.DateTimeStyles.RoundtripKind),
                SecurityEntropyScore = reader.GetDouble(4)
            };
        }

        public IEnumerable<SecretRecord> GetAll()
        {
            var list = new List<SecretRecord>();

            using var connection = new SQLiteConnection(_connectionString);
            connection.Open();

            const string selectSql = @"
SELECT Id, PlatformName, HashValue, TimestampCreation, SecurityEntropyScore
FROM Secrets;";

            using var cmd = new SQLiteCommand(selectSql, connection);
            using SQLiteDataReader reader = cmd.ExecuteReader();

            while (reader.Read())
            {
                list.Add(new SecretRecord
                {
                    Id = Guid.Parse(reader.GetString(0)),
                    PlatformName = reader.GetString(1),
                    HashValue = reader.GetString(2),
                    TimestampCreationUtc = DateTime.Parse(reader.GetString(3), null,
                        System.Globalization.DateTimeStyles.RoundtripKind),
                    SecurityEntropyScore = reader.GetDouble(4)
                });
            }

            return list;
        }
    }
}
