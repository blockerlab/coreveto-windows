using System.Windows;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class ElementPickerRuleDialog : Window
{
    public ElementPickerRuleDialog(MainViewModel viewModel)
    {
        InitializeComponent();
        MaxHeight = Math.Max(360, SystemParameters.WorkArea.Height - 32);
        DataContext = viewModel;
        SourceInitialized += (_, _) => MainWindow.ApplyDarkCaption(this);
    }

    private void OnAddRuleClick(object sender, RoutedEventArgs e)
    {
        DialogResult = true;
        Close();
    }

    private void OnCancelClick(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }
}
