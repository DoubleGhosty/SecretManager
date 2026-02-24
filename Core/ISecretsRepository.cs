using System.Collections.Generic;

namespace SecretManager.Core
{
    public interface ISecretsRepository
    {
        void Initialize();
        void Save(SecretRecord record);
        SecretRecord? GetByPlatformName(string platformName);
        IEnumerable<SecretRecord> GetAll();
    }
}
