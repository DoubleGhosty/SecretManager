using System;
using System.Security.Cryptography;

namespace SecretManager.Infrastructure
{
    public static class EnvironmentSecretProvider
    {
        public static (byte[] PepperA, byte[] PepperB, byte[] PepperC) LoadPeppers()
        {
            byte[] pepperA = LoadPepper("PEPPER_A");
            byte[] pepperB = LoadPepper("PEPPER_B");
            byte[] pepperC = LoadPepper("PEPPER_C");

            return (pepperA, pepperB, pepperC);
        }

        private static byte[] LoadPepper(string name)
        {
            string? value = Environment.GetEnvironmentVariable(name);

            if (string.IsNullOrWhiteSpace(value))
                throw new InvalidOperationException(
                    $"Variable d'environnement manquante ou vide : {name}.");

            string hex = value.Trim();

            if (hex.Length % 2 != 0)
                throw new InvalidOperationException(
                    $"La variable {name} doit être une chaîne hex valide (longueur paire).");

            try
            {
                // .NET 5+ : Convert.FromHexString
                return Convert.FromHexString(hex);
            }
            catch (FormatException)
            {
                throw new InvalidOperationException(
                    $"La variable {name} ne contient pas une valeur hex valide.");
            }
        }
    }
}
