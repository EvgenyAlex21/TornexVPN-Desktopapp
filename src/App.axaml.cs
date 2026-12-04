using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using TornexVPN.Desktop.Core;

namespace TornexVPN.Desktop;

public sealed partial class App : Application
{
    private SecureProfileStore? _store;
    private SingBoxEngine? _engine;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override async void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            _store = new SecureProfileStore();
            _engine = new SingBoxEngine(_store.DataDirectory);
            AppSnapshot snapshot;
            try
            {
                snapshot = await _store.LoadAsync();
            }
            catch (Exception ex)
            {
                snapshot = new AppSnapshot();
                // The window displays the startup error and does not silently overwrite an unreadable vault.
                desktop.MainWindow = new MainWindow(_store, _engine, snapshot, ex.Message);
                base.OnFrameworkInitializationCompleted();
                return;
            }

            desktop.MainWindow = new MainWindow(_store, _engine, snapshot);
            desktop.Exit += async (_, _) =>
            {
                if (_engine is not null)
                    await _engine.DisposeAsync();
            };
        }
        base.OnFrameworkInitializationCompleted();
    }
}
