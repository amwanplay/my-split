using System.Collections.Specialized;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using Microsoft.Win32;
using SplitBox.Services;
using SplitBox.ViewModels;

namespace SplitBox.Views;

public partial class MainWindow : Window
{
    private const int DwmwaUseImmersiveDarkMode = 20;

    private readonly MainViewModel _viewModel;
    private readonly ProcessScannerService _processScanner;

    public MainWindow(MainViewModel viewModel, ProcessScannerService processScanner)
    {
        InitializeComponent();

        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        _processScanner = processScanner ?? throw new ArgumentNullException(nameof(processScanner));
        DataContext = _viewModel;

        var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "1.0.0";
        Title = $"SplitBox v{version}";

        SourceInitialized += OnSourceInitialized;
        Closed += OnWindowClosed;
        _viewModel.LogEntries.CollectionChanged += OnLogEntriesChanged;
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        EnableDarkTitleBar(this);
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        _viewModel.LogEntries.CollectionChanged -= OnLogEntriesChanged;
    }

    private void OnLogEntriesChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (NavSettings.IsChecked == true && LogsListBox.Items.Count > 0)
        {
            LogsListBox.ScrollIntoView(LogsListBox.Items[^1]);
        }
    }

    private void OnServerListMouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (sender is ListBox { SelectedItem: ServerItemViewModel serverVm } &&
            _viewModel.ConnectServerCommand.CanExecute(serverVm))
        {
            _viewModel.ConnectServerCommand.Execute(serverVm);
        }
    }

    private void OnPickRunningProcessesClick(object sender, RoutedEventArgs e)
    {
        var existingNames = _viewModel.AppRules.Select(r => r.ProcessName);
        var dialog = new ProcessPickerDialog(_processScanner, existingNames)
        {
            Owner = this
        };

        if (dialog.ShowDialog() != true)
        {
            return;
        }

        foreach (var proc in dialog.SelectedProcesses)
        {
            if (_viewModel.AddProcessRuleCommand.CanExecute(proc))
            {
                _viewModel.AddProcessRuleCommand.Execute(proc);
            }
        }
    }

    private void OnBrowseExeClick(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выберите исполняемый файл приложения (.exe)",
            Filter = "Приложения (*.exe)|*.exe|Все файлы (*.*)|*.*",
            CheckFileExists = true,
            Multiselect = true
        };

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        foreach (var fileName in dialog.FileNames)
        {
            _viewModel.AddManualExecutableRule(fileName);
        }
    }

    internal static void EnableDarkTitleBar(Window window)
    {
        try
        {
            var hwnd = new WindowInteropHelper(window).Handle;
            if (hwnd == IntPtr.Zero)
            {
                return;
            }

            var useDark = 1;
            _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref useDark, sizeof(int));
        }
        catch
        {
            // На старых сборках Windows 10 атрибут может отсутствовать — игнорируем.
        }
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
}
