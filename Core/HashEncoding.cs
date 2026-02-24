using System;

namespace SecretManager.Core
{
    internal static class HashEncoding
    {
        private const string Version = "v1";
        private const string Algorithm = "argon2id";
        private const string Params = "t=6,m=262144,p=8";

        // Format : v1|argon2id|t=6,m=262144,p=8|nonceBase64|hashBase64
        public static string Encode(byte[] nonce, byte[] hash)
        {
            string nonceB64 = Convert.ToBase64String(nonce);
            string hashB64 = Convert.ToBase64String(hash);
            return $"{Version}|{Algorithm}|{Params}|{nonceB64}|{hashB64}";
        }

        public static bool TryDecode(
            string encoded,
            out byte[] nonce,
            out byte[] hash)
        {
            nonce = Array.Empty<byte>();
            hash = Array.Empty<byte>();

            if (string.IsNullOrWhiteSpace(encoded))
                return false;

            string[] parts = encoded.Split('|');
            if (parts.Length != 5)
                return false;

            if (parts[0] != Version || parts[1] != Algorithm)
                return false;

            try
            {
                nonce = Convert.FromBase64String(parts[3]);
                hash = Convert.FromBase64String(parts[4]);
                return true;
            }
            catch
            {
                return false;
            }
        }
    }
}
