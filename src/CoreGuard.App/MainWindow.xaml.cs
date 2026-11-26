using System.Windows;
using CoreGuard.App.ViewModels;
using Wpf.Ui.Controls;

namespace CoreGuard.App;

public partial class MainWindow : FluentWindow
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel();
        DataContext = _viewModel;
        Loaded += OnLoaded;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        Loaded -= OnLoaded;
        await _viewModel.RefreshStatusCommand.ExecuteAsync(null);
    }
}
