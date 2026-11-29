using System.Windows;
using CoreGuard.App.ViewModels;

namespace CoreGuard.App;

public partial class ElementPickerRuleDialog : Window
{
    public ElementPickerRuleDialog(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = viewModel;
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
