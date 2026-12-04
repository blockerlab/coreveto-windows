using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Threading;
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
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        _singleInstanceMutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
        if (!createdNew && IsAnotherUiRunningInCurrentSession())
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

    private static bool IsAnotherUiRunningInCurrentSession()
    {
        try
        {
            using var current = Process.GetCurrentProcess();
            foreach (var proc in Process.GetProcessesByName(current.ProcessName))
            {
                using (proc)
                {
                    if (proc.Id != current.Id && proc.SessionId == current.SessionId)
                    {
                        return true;
                    }
                }
            }
        }
        catch
        {
            // Ignore process enumeration errors.
        }

        return false;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        try
        {
            Trace.TraceError($"[CoreGuard.App] Dispatcher unhandled exception: {e.Exception}");
            e.Handled = true;
            if (MainWindow is MainWindow mw && mw.DataContext is ViewModels.MainViewModel vm)
            {
                vm.ReportUiError(e.Exception);
            }
        }
        catch
        {
            // Keep UI alive if reporting itself fails.
        }
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        Trace.TraceError($"[CoreGuard.App] AppDomain unhandled exception (Terminating={e.IsTerminating}): {e.ExceptionObject}");
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        Trace.TraceWarning($"[CoreGuard.App] Unobserved task exception: {e.Exception}");
        e.SetObserved();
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
