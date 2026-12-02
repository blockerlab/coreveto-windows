using System.Threading;
using System.Windows;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace CoreGuard.App;

public partial class App : Application
{
    private const string SingleInstanceMutexName = @"Local\CoreGuard.App.SingleInstance";
    private const string ActivateEventName = @"Local\CoreGuard.App.Activate";

    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _activateEvent;
    private RegisteredWaitHandle? _activateWaitHandle;

    protected override void OnStartup(StartupEventArgs e)
    {
        _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
        if (!createdNew)
        {
            TrySignalExistingInstance();
            Shutdown();
            return;
        }

        try
        {
            _activateEvent = new EventWaitHandle(initialState: false, EventResetMode.AutoReset, ActivateEventName);
            _activateWaitHandle = ThreadPool.RegisterWaitForSingleObject(
                _activateEvent,
                static (state, _) =>
                {
                    var app = (App)state!;
                    app.Dispatcher.InvokeAsync(() =>
                    {
                        if (app.MainWindow is MainWindow mw)
                        {
                            mw.RestoreFromTray();
                        }
                    });
                },
                this,
                Timeout.Infinite,
                executeOnlyOnce: false);
        }
        catch
        {
            // Continue normally even if named event creation is restricted.
        }

        base.OnStartup(e);
        ApplicationThemeManager.Apply(ApplicationTheme.Dark, WindowBackdropType.None, updateAccent: true);

        var mainWindow = new MainWindow();
        MainWindow = mainWindow;
        mainWindow.Show();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _activateWaitHandle?.Unregister(null);
        _activateWaitHandle = null;
        _activateEvent?.Dispose();
        _activateEvent = null;

        try
        {
            _singleInstanceMutex?.ReleaseMutex();
        }
        catch
        {
            // Ignore if not owned.
        }
        finally
        {
            _singleInstanceMutex?.Dispose();
            _singleInstanceMutex = null;
        }

        base.OnExit(e);
    }

    private static void TrySignalExistingInstance()
    {
        try
        {
            using var activate = EventWaitHandle.OpenExisting(ActivateEventName);
            activate.Set();
        }
        catch
        {
            // Existing instance may still be initializing or closing.
        }
    }
}
