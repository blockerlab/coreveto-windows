namespace CoreGuard.Agent;

/// <summary>
/// Interactive user-session (Session 1+) companion agent monitored by CoreGuard.Service.
/// Hosts COM UI Automation (Interop.UIAutomationClient), Element Picker, keyword/window scanner,
/// WH_MOUSE_LL / WH_KEYBOARD_LL Settings guard, and system tray notifications.
/// </summary>
internal static class Program
{
    [STAThread]
    private static async Task Main(string[] args)
    {
        using var cts = new CancellationTokenSource();
        AppDomain.CurrentDomain.ProcessExit += (_, _) => cts.Cancel();

        // Milestone 4: Connect to \\.\pipe\CoreGuard.IPC, emit 15s heartbeats,
        // initialize COM UIA scanner, Element Picker listener, and WH_MOUSE_LL hook.
        try
        {
            await Task.Delay(Timeout.Infinite, cts.Token);
        }
        catch (OperationCanceledException)
        {
            // Normal exit.
        }
    }
}
