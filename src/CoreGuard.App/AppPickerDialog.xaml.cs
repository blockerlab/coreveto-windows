using System.Collections.Concurrent;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CoreGuard.App.Services;
using Forms = System.Windows.Forms;

namespace CoreGuard.App;

public sealed record AppPickerRow(AppPickerEntry Entry, ImageSource? IconSource);

public enum AppPickerInitialTab
{
    ActiveWindows = 0,
    RunningProcesses = 1,
    InstalledApps = 2
}

public partial class AppPickerDialog : Window
{
    private static readonly ConcurrentDictionary<string, ImageSource?> IconCache = new(StringComparer.OrdinalIgnoreCase);

    private readonly bool _includeDeveloperTools;
    private List<AppPickerRow> _windows = [];
    private List<AppPickerRow> _processes = [];
    private List<AppPickerRow> _installed = [];

    public string? SelectedExecutablePath { get; private set; }

    public AppPickerDialog(
        bool includeDeveloperTools = false,
        AppPickerInitialTab initialTab = AppPickerInitialTab.ActiveWindows,
        string? title = null)
    {
        InitializeComponent();
        _includeDeveloperTools = includeDeveloperTools;
        if (!string.IsNullOrWhiteSpace(title))
        {
            Title = title;
        }

        Loaded += async (_, _) =>
        {
            switch (initialTab)
            {
                case AppPickerInitialTab.RunningProcesses:
                    RunningProcessesRadio.IsChecked = true;
                    break;
                case AppPickerInitialTab.InstalledApps:
                    InstalledAppsRadio.IsChecked = true;
                    break;
                default:
                    ActiveWindowsRadio.IsChecked = true;
                    break;
            }

            await ReloadAllAsync();
            SearchTextBox.Focus();
        };
    }

    private async Task ReloadAllAsync()
    {
        CountSummaryText.Text = "Scanning active windows and running processes...";
        var includeDev = _includeDeveloperTools;

        var (winEntries, procEntries, instEntries) = await Task.Run(() =>
        {
            var wins = AppIdentityInspector.ListActiveWindows();
            var procs = AppIdentityInspector.ListRunningProcessesDetailed(includeDev);
            var insts = AppIdentityInspector.ListInstalledAppsDetailed();
            return (wins, procs, insts);
        });

        _windows = winEntries.Select(e => new AppPickerRow(e, TryGetExeIcon(e.ExecutablePath))).ToList();
        _processes = procEntries.Select(e => new AppPickerRow(e, TryGetExeIcon(e.ExecutablePath))).ToList();
        _installed = instEntries.Select(e => new AppPickerRow(e, TryGetExeIcon(e.ExecutablePath))).ToList();

        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (AppsListBox is null)
        {
            return;
        }

        IReadOnlyList<AppPickerRow> source =
            RunningProcessesRadio.IsChecked == true ? _processes :
            InstalledAppsRadio.IsChecked == true ? _installed :
            _windows;

        var query = SearchTextBox?.Text?.Trim() ?? string.Empty;
        if (!string.IsNullOrWhiteSpace(query))
        {
            var terms = query.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            source = source.Where(r =>
            {
                var hay = $"{r.Entry.DisplayName} {r.Entry.ProcessName} {r.Entry.ExecutablePath}";
                return terms.All(t => hay.Contains(t, StringComparison.OrdinalIgnoreCase));
            }).ToList();
        }

        AppsListBox.ItemsSource = source;
        CountSummaryText.Text = $"{source.Count} item(s) shown ({_windows.Count} active windows, {_processes.Count} processes, {_installed.Count} installed)";
        SelectButton.IsEnabled = AppsListBox.SelectedItem is AppPickerRow;
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        await ReloadAllAsync();
    }

    private void OnBrowseClick(object sender, RoutedEventArgs e)
    {
        using var dlg = new Forms.OpenFileDialog
        {
            Title = "Select Executable (.exe)",
            Filter = "Executables (*.exe)|*.exe|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog() == Forms.DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.FileName))
        {
            SelectedExecutablePath = dlg.FileName;
            DialogResult = true;
            Close();
        }
    }

    private void OnFilterModeChanged(object sender, RoutedEventArgs e)
    {
        ApplyFilter();
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        ApplyFilter();
    }

    private void OnAppsListSelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (SelectButton is not null)
        {
            SelectButton.IsEnabled = AppsListBox.SelectedItem is AppPickerRow;
        }
    }

    private void OnAppsListMouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        ConfirmSelection();
    }

    private void OnSelectClick(object sender, RoutedEventArgs e)
    {
        ConfirmSelection();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ConfirmSelection()
    {
        if (AppsListBox.SelectedItem is AppPickerRow row &&
            !string.IsNullOrWhiteSpace(row.Entry.ExecutablePath))
        {
            SelectedExecutablePath = row.Entry.ExecutablePath;
            DialogResult = true;
            Close();
        }
    }

    private static ImageSource? TryGetExeIcon(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        if (IconCache.TryGetValue(executablePath, out var cached))
        {
            return cached;
        }

        ImageSource? loaded = null;
        try
        {
            if (File.Exists(executablePath))
            {
                using var ico = System.Drawing.Icon.ExtractAssociatedIcon(executablePath);
                if (ico is not null)
                {
                    var hIcon = ico.Handle;
                    var bmp = Imaging.CreateBitmapSourceFromHIcon(
                        hIcon,
                        Int32Rect.Empty,
                        BitmapSizeOptions.FromEmptyOptions());
                    bmp.Freeze();
                    loaded = bmp;
                }
            }
        }
        catch
        {
            loaded = null;
        }

        if (IconCache.Count > 512)
        {
            IconCache.Clear();
        }

        IconCache[executablePath] = loaded;
        return loaded;
    }
}
