using System;

namespace SecretManager.Core
{
    public static class EntropyChecker
    {
        // Estimation d'entropie : longueur * log2(taille alphabet effectif)
        public static double EstimateEntropyBits(string password)
        {
            if (string.IsNullOrEmpty(password))
                return 0;

            bool hasLower = false;
            bool hasUpper = false;
            bool hasDigit = false;
            bool hasSymbol = false;

            foreach (char c in password)
            {
                if (char.IsLower(c)) hasLower = true;
                else if (char.IsUpper(c)) hasUpper = true;
                else if (char.IsDigit(c)) hasDigit = true;
                else hasSymbol = true;
            }

            int charsetSize = 0;
            if (hasLower) charsetSize += 26;
            if (hasUpper) charsetSize += 26;
            if (hasDigit) charsetSize += 10;

            // Approximons les symboles ASCII imprimables hors alphanum à ~32
            if (hasSymbol) charsetSize += 32;

            if (charsetSize == 0)
                return 0;

            double entropyPerChar = Math.Log2(charsetSize);
            return entropyPerChar * password.Length;
        }

        // Vérifie longueur minimale et entropie minimale (≈70 bits)
        public static void EnsureStrongPassword(string password, out double entropyBits)
        {
            if (string.IsNullOrEmpty(password) || password.Length < 14)
                throw new ArgumentException("Le secret doit contenir au minimum 14 caractères.");

            entropyBits = EstimateEntropyBits(password);

            if (entropyBits < 70.0)
                throw new ArgumentException("Entropie estimée insuffisante (≥ 70 bits requise).");
        }
    }
}
