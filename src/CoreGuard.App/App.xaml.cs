using System.Runtime.InteropServices;
using System.Windows;
using Wpf.Ui.Appearance;
using Wpf.Ui.Controls;

namespace CoreGuard.App;

public partial class App : Application
{
    private const int SwRestore = 9;
    private Mutex? _singleInstanceMutex;

    protected override void OnStartup(StartupEventArgs e)
    {
        _singleInstanceMutex = new Mutex(initiallyOwned: true, @"Local\CoreGuard.App.SingleInstance", out var createdNew);
        if (!createdNew)
        {
            TryActivateExistingInstance();
            Shutdown();
            return;
        }

        base.OnStartup(e);
        ApplicationThemeManager.Apply(ApplicationTheme.Dark, WindowBackdropType.None, updateAccent: true);
    }

    protected override void OnExit(ExitEventArgs e)
    {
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
        }

        base.OnExit(e);
    }

    private static void TryActivateExistingInstance()
    {
        try
        {
            var hwnd = FindWindow(null, "CoreGuard for Windows");
            if (hwnd != nint.Zero)
            {
                ShowWindow(hwnd, SwRestore);
                SetForegroundWindow(hwnd);
            }
        }
        catch
        {
            // Ignore activation errors on restricted desktops.
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint FindWindow(string? lpClassName, string lpWindowName);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(nint hWnd);
}
