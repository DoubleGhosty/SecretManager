using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Threading;
using System.Windows;
using Org.BouncyCastle.Crypto.Digests;

namespace SecretManager.Infrastructure
{
    public static class IntegrityWatchdog
    {
        private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

        public static void Start()
        {
            try
            {
                string assemblyPath = Assembly.GetExecutingAssembly().Location;
                byte[] baseline = ComputeSha3_512(File.ReadAllBytes(assemblyPath));

                Thread watcher = new Thread(() => RunLoop(assemblyPath, baseline))
                {
                    IsBackground = true,
                    Name = "IntegrityWatchdog"
                };
                watcher.Start();
            }
            catch
            {
                // En production, journaliser discrètement, ne pas exposer de détails.
            }
        }

        private static void RunLoop(string assemblyPath, byte[] baseline)
        {
            while (true)
            {
                Thread.Sleep(Interval);

                try
                {
                    byte[] currentBytes = File.ReadAllBytes(assemblyPath);
                    byte[] currentHash = ComputeSha3_512(currentBytes);

                    if (!CryptographicOperations.FixedTimeEquals(baseline, currentHash))
                    {
                        Application.Current.Dispatcher.Invoke(() =>
                        {
                            MessageBox.Show(
                                "Alerte sécurité : intégrité du binaire compromise. L'application va se fermer.",
                                "Intégrité",
                                MessageBoxButton.OK,
                                MessageBoxImage.Error);
                        });

                        Environment.Exit(-1);
                    }
                }
                catch
                {
                    // Éviter de crasher ou de divulguer des infos internes.
                }
            }
        }

        private static byte[] ComputeSha3_512(byte[] data)
        {
            var digest = new Sha3Digest(512);
            digest.BlockUpdate(data, 0, data.Length);
            byte[] result = new byte[digest.GetDigestSize()];
            digest.DoFinal(result, 0);
            return result;
        }
    }
}
