// UI/App.xaml.cs
using System.Windows;
using SecretManager.Infrastructure;

namespace SecretManager.UI
{
    public partial class App : Application
    {
        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            // Démarre le watchdog d'intégrité en arrière-plan
            IntegrityWatchdog.Start();
        }
    }
}
