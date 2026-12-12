using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Media3D;
using SplitBox.Services;
using SplitBox.ViewModels;

namespace SplitBox.Views;

public partial class ProcessPickerDialog : Window
{
    private readonly ProcessScannerService _scanner;
    private readonly HashSet<string> _alreadyAddedNames;
    private readonly ObservableCollection<SelectableProcessItem> _items = new();
    private readonly ICollectionView _filteredView;

    private CancellationTokenSource? _scanCts;
    private bool _isLoaded;

    public IReadOnlyList<RunningProcessInfo> SelectedProcesses { get; private set; } = Array.Empty<RunningProcessInfo>();

    public ProcessPickerDialog(ProcessScannerService scanner, IEnumerable<string>? alreadyAddedProcessNames = null)
    {
        InitializeComponent();

        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _alreadyAddedNames = new HashSet<string>(
            alreadyAddedProcessNames ?? Array.Empty<string>(),
            StringComparer.OrdinalIgnoreCase);

        _filteredView = CollectionViewSource.GetDefaultView(_items);
        _filteredView.Filter = FilterItem;
        ProcessesListBox.ItemsSource = _filteredView;

        SourceInitialized += (_, _) => MainWindow.EnableDarkTitleBar(this);
        Loaded += OnDialogLoaded;
        Closed += OnDialogClosed;
    }

    private async void OnDialogLoaded(object sender, RoutedEventArgs e)
    {
        _isLoaded = true;
        await ReloadProcessesAsync();
    }

    private void OnDialogClosed(object? sender, EventArgs e)
    {
        CancelActiveScan();
    }

    private async void OnRefreshClick(object sender, RoutedEventArgs e)
    {
        await ReloadProcessesAsync();
    }

    private async void OnShowSystemToggled(object sender, RoutedEventArgs e)
    {
        if (_isLoaded)
        {
            await ReloadProcessesAsync();
        }
    }

    private void OnSearchTextChanged(object sender, TextChangedEventArgs e)
    {
        _filteredView.Refresh();
    }

    private void OnProcessRowClick(object sender, MouseButtonEventArgs e)
    {
        if (e.OriginalSource is DependencyObject dep && IsInsideCheckBox(dep))
        {
            return;
        }

        if (sender is FrameworkElement { DataContext: SelectableProcessItem item })
        {
            item.IsSelected = !item.IsSelected;
        }
    }

    private void OnAddSelectedClick(object sender, RoutedEventArgs e)
    {
        SelectedProcesses = _items
            .Where(i => i.IsSelected)
            .Select(i => i.Info)
            .ToList();

        DialogResult = true;
        Close();
    }

    private async Task ReloadProcessesAsync()
    {
        CancelActiveScan();
        _scanCts = new CancellationTokenSource();
        var ct = _scanCts.Token;

        var selectedNames = new HashSet<string>(
            _items.Where(i => i.IsSelected).Select(i => i.Info.ProcessName),
            StringComparer.OrdinalIgnoreCase);

        RefreshButton.IsEnabled = false;
        StatusHintText.Text = "Сканирование запущенных процессов...";
        StatusHintText.Visibility = Visibility.Visible;

        try
        {
            var includeSystem = ShowSystemCheckBox.IsChecked == true;
            var list = await _scanner.ScanRunningProcessesAsync(includeSystem, ct);

            _items.Clear();
            foreach (var proc in list)
            {
                var item = new SelectableProcessItem(
                    proc,
                    alreadyAdded: _alreadyAddedNames.Contains(proc.ProcessName),
                    onSelectionChanged: UpdateSelectionSummary);

                if (selectedNames.Contains(proc.ProcessName))
                {
                    item.IsSelected = true;
                }

                _items.Add(item);
            }

            _filteredView.Refresh();
            UpdateSelectionSummary();

            if (_items.Count == 0)
            {
                StatusHintText.Text = "Запущенные пользовательские приложения не найдены.";
                StatusHintText.Visibility = Visibility.Visible;
            }
            else
            {
                StatusHintText.Visibility = Visibility.Collapsed;
            }
        }
        catch (OperationCanceledException)
        {
            // Диалог закрыт или запущено повторное сканирование.
        }
        catch (Exception ex)
        {
            StatusHintText.Text = $"Ошибка сканирования: {ex.Message}";
            StatusHintText.Visibility = Visibility.Visible;
        }
        finally
        {
            RefreshButton.IsEnabled = true;
        }
    }

    private bool FilterItem(object obj)
    {
        if (obj is not SelectableProcessItem item)
        {
            return false;
        }

        var query = SearchBox.Text?.Trim();
        if (string.IsNullOrEmpty(query))
        {
            return true;
        }

        return item.Info.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.Info.ProcessName.Contains(query, StringComparison.OrdinalIgnoreCase) ||
               item.Info.ExecutablePath.Contains(query, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateSelectionSummary()
    {
        var count = _items.Count(i => i.IsSelected);
        SelectionSummaryText.Text = $"Выбрано: {count}";
        AddSelectedButton.IsEnabled = count > 0;
        AddSelectedButton.Content = count > 0
            ? $"Добавить выбранные ({count})"
            : "Добавить выбранные";
    }

    private void CancelActiveScan()
    {
        var cts = Interlocked.Exchange(ref _scanCts, null);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch
            {
                // Игнорируем повторную отмену.
            }

            cts.Dispose();
        }
    }

    private static bool IsInsideCheckBox(DependencyObject? current)
    {
        while (current is not null)
        {
            if (current is CheckBox)
            {
                return true;
            }

            current = current is Visual or Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        return false;
    }

    private sealed class SelectableProcessItem(
        RunningProcessInfo info,
        bool alreadyAdded,
        Action onSelectionChanged) : ObservableObject
    {
        private bool _isSelected;

        public RunningProcessInfo Info { get; } = info;
        public bool AlreadyAdded { get; } = alreadyAdded;

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                if (SetProperty(ref _isSelected, value))
                {
                    onSelectionChanged();
                }
            }
        }
    }
}
