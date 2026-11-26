using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CoreGuard.Core;

namespace CoreGuard.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject
{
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
}
