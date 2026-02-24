using System;
using System.Windows;
using SecretManager.Core;
using SecretManager.Infrastructure;

namespace SecretManager.UI
{
    public partial class MainWindow : Window
    {
        private readonly ISecretsRepository _repository;
        private readonly CryptographyEngine _cryptoEngine;

        public MainWindow()
        {
            InitializeComponent();

            try
            {
                // Chargement des peppers depuis les variables d'environnement
                var peppers = EnvironmentSecretProvider.LoadPeppers();

                _cryptoEngine = new CryptographyEngine(
                    peppers.PepperA,
                    peppers.PepperB,
                    peppers.PepperC);

                _repository = new SQLiteRepository("secrets.db");
                _repository.Initialize();
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Erreur critique d'initialisation (peut-être des variables d'environnement manquantes). " +
                    "Détails internes non affichés pour des raisons de sécurité.",
                    "Erreur",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);

                // En pratique, journaliser ex en local sécurisé.
                Close();
            }
        }

        private void HashButton_Click(object sender, RoutedEventArgs e)
        {
            InfoTextBlock.Text = string.Empty;

            string platform = PlatformTextBox.Text.Trim();
            string password = PasswordBox.Password;

            try
            {
                if (string.IsNullOrWhiteSpace(platform))
                    throw new ArgumentException("La plateforme est obligatoire.");

                // Vérification de la force du mot de passe
                EntropyChecker.EnsureStrongPassword(password, out double entropyBits);

                var record = _cryptoEngine.CreateSecretRecord(platform, password, entropyBits);
                _repository.Save(record);

                StatusTextBlock.Text =
                    $"Secret hashé et sauvegardé pour la plateforme '{record.PlatformName}'. " +
                    $"Entropie estimée : {record.SecurityEntropyScore:F1} bits.";

                PasswordBox.Clear();
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch
            {
                MessageBox.Show(
                    "Une erreur s'est produite lors du hachage ou de la sauvegarde.",
                    "Erreur",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }

        private void VerifyButton_Click(object sender, RoutedEventArgs e)
        {
            InfoTextBlock.Text = string.Empty;

            string platform = PlatformTextBox.Text.Trim();
            string password = PasswordBox.Password;

            try
            {
                if (string.IsNullOrWhiteSpace(platform))
                    throw new ArgumentException("La plateforme est obligatoire.");

                var record = _repository.GetByPlatformName(platform);
                if (record is null)
                {
                    MessageBox.Show(
                        "Aucun secret trouvé pour cette plateforme.",
                        "Information",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                    return;
                }

                bool match = _cryptoEngine.VerifySecret(password, record.HashValue);

                if (match)
                {
                    MessageBox.Show(
                        "Le secret saisi correspond au hash stocké.",
                        "Succès",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
                else
                {
                    MessageBox.Show(
                        "Le secret saisi ne correspond pas au hash stocké.",
                        "Échec",
                        MessageBoxButton.OK,
                        MessageBoxImage.Warning);
                }
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch
            {
                MessageBox.Show(
                    "Une erreur s'est produite lors de la vérification.",
                    "Erreur",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }

        private void InfoButton_Click(object sender, RoutedEventArgs e)
        {
            string platform = PlatformTextBox.Text.Trim();

            try
            {
                if (string.IsNullOrWhiteSpace(platform))
                    throw new ArgumentException("La plateforme est obligatoire.");

                var record = _repository.GetByPlatformName(platform);
                if (record is null)
                {
                    MessageBox.Show(
                        "Aucun secret trouvé pour cette plateforme.",
                        "Information",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                    return;
                }

                string status = ComputeSecurityStatus(record.SecurityEntropyScore);

                InfoTextBlock.Text =
                    $"Plateforme : {record.PlatformName}\n" +
                    $"Date de création (UTC) : {record.TimestampCreationUtc:O}\n" +
                    $"Score d'entropie : {record.SecurityEntropyScore:F1} bits\n" +
                    $"Statut sécurité : {status}\n\n" +
                    "Le hash stocké est irréversible. " +
                    "Le mot de passe en clair ou les peppers ne sont jamais enregistrés.";
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(ex.Message, "Validation", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            catch
            {
                MessageBox.Show(
                    "Une erreur s'est produite lors de la récupération des informations.",
                    "Erreur",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }

        private static string ComputeSecurityStatus(double entropyBits)
        {
            if (entropyBits >= 90) return "Très fort";
            if (entropyBits >= 80) return "Fort";
            if (entropyBits >= 70) return "Correct (minimum requis)";
            return "Faible";
        }
    }
}
