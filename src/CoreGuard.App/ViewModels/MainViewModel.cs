using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using CoreGuard.App.Services;
using CoreGuard.Core;

namespace CoreGuard.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
    private readonly NamedPipeIpcClient _ipcClient = new();

    public ObservableCollection<string> NavigationTabs { get; } =
    [
        "Dashboard",
        "Cooldown & Anti-Tampering",
        "Settings & System Locks",
        "Element Picker",
        "DNS & Firewall",
        "Web & Keyword Filter",
        "Browser Hardening",
        "App Blocker",
        "Focus & Schedules",
        "App & Folder Protector",
        "Recovery & Backups",
        "Audit Log"
    ];

    [ObservableProperty]
    private string _selectedTab = "Dashboard";

    [ObservableProperty]
    private string _serviceStatusSummary =
        $"IPC Target: \\\\.\\pipe\\{CoreGuardConstants.IpcPipeName} | Shared Blocklists: {CoreGuardConstants.DefaultRemoteListsBaseUrl}";

    [ObservableProperty]
    private bool _isServiceConnected;

    [RelayCommand]
    private async Task RefreshStatusAsync(CancellationToken cancellationToken)
    {
        try
        {
            var status = await _ipcClient.GetStatusAsync(cancellationToken);
            if (status is null)
            {
                IsServiceConnected = false;
                ServiceStatusSummary = "CoreGuard.Service returned an empty status payload.";
                return;
            }

            IsServiceConnected = status.ServiceHealthy;
            ServiceStatusSummary =
                $"CoreGuard v{status.Version} | DNS: {(status.LocalDnsActive ? "Active" : "Off")} | " +
                $"WFP: {(status.WfpActive ? "Active" : "Off")} | Agent: {(status.AgentConnected ? "Connected" : "Idle")} | " +
                $"Pending Changes: {status.PendingChangeCount}";
        }
        catch (Exception ex)
        {
            IsServiceConnected = false;
            ServiceStatusSummary = $"CoreGuard.Service unreachable ({ex.Message}).";
        }
    }
}
