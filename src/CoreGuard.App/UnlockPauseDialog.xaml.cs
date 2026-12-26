using System.Windows;
using System.Windows.Threading;

namespace CoreGuard.App;

public partial class UnlockPauseDialog : Window
{
    private readonly int _totalSeconds;
    private readonly DispatcherTimer _timer;
    private int _remainingSeconds;

    public string OptionalReflectionNote => NoteTextBox.Text?.Trim() ?? string.Empty;

    public UnlockPauseDialog(string changeSummary, int pauseSeconds, string? commitmentNote)
    {
        InitializeComponent();

        _totalSeconds = Math.Max(0, pauseSeconds);
        _remainingSeconds = _totalSeconds;

        SummaryTextBlock.Text = $"About to confirm: {changeSummary}";

        if (!string.IsNullOrWhiteSpace(commitmentNote))
        {
            CommitmentNoteTextBlock.Text = commitmentNote.Trim();
            CommitmentNoteCard.Visibility = Visibility.Visible;
        }

        CountdownProgressBar.Maximum = Math.Max(1, _totalSeconds);
        CountdownProgressBar.Value = 0;

        _timer = new DispatcherTimer
        {
            Interval = TimeSpan.FromSeconds(1)
        };
        _timer.Tick += OnTick;

        UpdateCountdownUi();
        if (_remainingSeconds > 0)
        {
            Loaded += (_, _) => _timer.Start();
        }

        Closed += (_, _) => _timer.Stop();
    }

    protected override void OnSourceInitialized(EventArgs e)
    {
        base.OnSourceInitialized(e);
        MainWindow.ApplyDarkCaption(this);
    }

    private void OnTick(object? sender, EventArgs e)
    {
        _remainingSeconds = Math.Max(0, _remainingSeconds - 1);
        CountdownProgressBar.Value = _totalSeconds - _remainingSeconds;
        UpdateCountdownUi();

        if (_remainingSeconds <= 0)
        {
            _timer.Stop();
        }
    }

    private void UpdateCountdownUi()
    {
        if (_remainingSeconds > 0)
        {
            CountdownStatusTextBlock.Text = $"Please wait {_remainingSeconds}s before confirming…";
            ConfirmButton.Content = $"Wait {_remainingSeconds}s…";
            ConfirmButton.IsEnabled = false;
        }
        else
        {
            CountdownProgressBar.Value = CountdownProgressBar.Maximum;
            CountdownStatusTextBlock.Text = "Ready — click Confirm Change to apply.";
            ConfirmButton.Content = "Confirm Change";
            ConfirmButton.IsEnabled = true;
        }
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e)
    {
        if (_remainingSeconds > 0)
        {
            return;
        }

        DialogResult = true;
    }
}
