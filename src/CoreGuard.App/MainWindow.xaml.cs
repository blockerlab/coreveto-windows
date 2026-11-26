using CoreGuard.App.ViewModels;
using Wpf.Ui.Controls;

namespace CoreGuard.App;

public partial class MainWindow : FluentWindow
{
    public MainWindow()
    {
        InitializeComponent();
        DataContext = new MainViewModel();
    }
}
