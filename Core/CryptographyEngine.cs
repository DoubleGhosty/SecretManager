using System;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace SecretManager.Core
{
    public sealed class CryptographyEngine
    {
        private const string DomainTag = "SECRET_MANAGER_V1";

        private readonly byte[] _pepperA;
        private readonly byte[] _pepperB;
        private readonly byte[] _pepperC;

        public CryptographyEngine(byte[] pepperA, byte[] pepperB, byte[] pepperC)
        {
            _pepperA = (byte[])pepperA.Clone();
            _pepperB = (byte[])pepperB.Clone();
            _pepperC = (byte[])pepperC.Clone();
        }

        // Crée un enregistrement complet prêt à être stocké
        public SecretRecord CreateSecretRecord(
            string platformName,
            string password,
            double entropyBits)
        {
            if (string.IsNullOrWhiteSpace(platformName))
                throw new ArgumentException("Le nom de plateforme est obligatoire.", nameof(platformName));

            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] domainBytes = Encoding.UTF8.GetBytes(DomainTag);
            byte[] nonce = new byte[64];
            RandomNumberGenerator.Fill(nonce);

            try
            {
                // base = password || DOMAIN_TAG || nonce
                byte[] baseInput = Concat(passwordBytes, domainBytes, nonce);

                // Cascade HMAC-SHA3-512 avec PEPPER_A, B, C
                byte[] step1 = HmacSha3_512(_pepperA, baseInput);
                byte[] step2 = HmacSha3_512(_pepperB, step1);
                byte[] step3 = HmacSha3_512(_pepperC, step2);

                // Memory whitening : SHA3-512 et Blake2b-512 + nonce
                byte[] whitened = MemoryWhitening(step3, nonce);

                // Argon2id final
                byte[] finalHash = Argon2idDerive(whitened, nonce);

                string encodedHash = HashEncoding.Encode(nonce, finalHash);

                return new SecretRecord
                {
                    Id = Guid.NewGuid(),
                    PlatformName = platformName.Trim(),
                    HashValue = encodedHash,
                    TimestampCreationUtc = DateTime.UtcNow,
                    SecurityEntropyScore = entropyBits
                };
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
                CryptographicOperations.ZeroMemory(nonce);
            }
        }

        // Vérifie qu'un secret correspond au hash stocké
        public bool VerifySecret(string password, string storedHash)
        {
            if (!HashEncoding.TryDecode(storedHash, out var nonce, out var storedBytes))
                return false;

            byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
            byte[] domainBytes = Encoding.UTF8.GetBytes(DomainTag);

            try
            {
                byte[] baseInput = Concat(passwordBytes, domainBytes, nonce);

                byte[] step1 = HmacSha3_512(_pepperA, baseInput);
                byte[] step2 = HmacSha3_512(_pepperB, step1);
                byte[] step3 = HmacSha3_512(_pepperC, step2);

                byte[] whitened = MemoryWhitening(step3, nonce);
                byte[] derived = Argon2idDerive(whitened, nonce);

                bool result = CryptographicOperations.FixedTimeEquals(storedBytes, derived);
                return result;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
        }

        private static byte[] Concat(params byte[][] arrays)
        {
            int len = 0;
            foreach (var a in arrays) len += a.Length;

            byte[] result = new byte[len];
            int offset = 0;
            foreach (var a in arrays)
            {
                Buffer.BlockCopy(a, 0, result, offset, a.Length);
                offset += a.Length;
            }
            return result;
        }

        private static byte[] HmacSha3_512(byte[] key, byte[] data)
        {
            var digest = new Sha3Digest(512);
            var hmac = new HMac(digest);
            hmac.Init(new KeyParameter(key));
            hmac.BlockUpdate(data, 0, data.Length);
            byte[] result = new byte[digest.GetDigestSize()];
            hmac.DoFinal(result, 0);
            return result;
        }

        private static byte[] Sha3_512(byte[] data)
        {
            var digest = new Sha3Digest(512);
            digest.BlockUpdate(data, 0, data.Length);
            byte[] result = new byte[digest.GetDigestSize()];
            digest.DoFinal(result, 0);
            return result;
        }

        private static byte[] Blake2b_512(byte[] data)
        {
            var digest = new Blake2bDigest(512);
            digest.BlockUpdate(data, 0, data.Length);
            byte[] result = new byte[digest.GetDigestSize()];
            digest.DoFinal(result, 0);
            return result;
        }

        private static byte[] MemoryWhitening(byte[] data, byte[] nonce)
        {
            byte[] sha3 = Sha3_512(data);
            byte[] blake = Blake2b_512(data);

            // XOR des deux digest puis concat du nonce
            byte[] xored = new byte[sha3.Length];
            for (int i = 0; i < xored.Length; i++)
            {
                xored[i] = (byte)(sha3[i] ^ blake[i]);
            }

            byte[] combined = new byte[xored.Length + nonce.Length];
            Buffer.BlockCopy(xored, 0, combined, 0, xored.Length);
            Buffer.BlockCopy(nonce, 0, combined, xored.Length, nonce.Length);
            return combined;
        }

        private static byte[] Argon2idDerive(byte[] whitened, byte[] nonce)
        {
            // Argon2id avec paramètres forts (TimeCost, MemoryCost, Parallelism)
            using var argon2 = new Argon2id(whitened)
            {
                Salt = (byte[])nonce.Clone(),
                Iterations = 6,
                MemorySize = 262_144,     // ≈ 256 MB
                DegreeOfParallelism = 8
            };

            return argon2.GetBytes(96);
        }
    }
}
