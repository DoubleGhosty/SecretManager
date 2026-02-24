using System;

namespace SecretManager.Core
{
    public sealed class SecretRecord
    {
        public Guid Id { get; set; }
        public string PlatformName { get; set; } = string.Empty;
        public string HashValue { get; set; } = string.Empty;
        public DateTime TimestampCreationUtc { get; set; }
        public double SecurityEntropyScore { get; set; }
    }
}
