using System.Windows.Input;

namespace SplitBox.ViewModels;

public sealed class RelayCommand(Action execute, Func<bool>? canExecute = null) : ICommand
{
    private readonly Action _execute = execute ?? throw new ArgumentNullException(nameof(execute));

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => canExecute?.Invoke() ?? true;

    public void Execute(object? parameter)
    {
        if (CanExecute(parameter))
        {
            _execute();
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class RelayCommand<T>(Action<T?> execute, Predicate<T?>? canExecute = null) : ICommand
{
    private readonly Action<T?> _execute = execute ?? throw new ArgumentNullException(nameof(execute));

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter)
    {
        if (canExecute is null)
        {
            return true;
        }

        return parameter is T typed
            ? canExecute(typed)
            : canExecute(default);
    }

    public void Execute(object? parameter)
    {
        var typed = parameter is T value ? value : default;
        if (canExecute is null || canExecute(typed))
        {
            _execute(typed);
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class AsyncRelayCommand(
    Func<Task> executeAsync,
    Func<bool>? canExecute = null,
    Action<Exception>? onError = null) : ICommand
{
    private readonly Func<Task> _executeAsync = executeAsync ?? throw new ArgumentNullException(nameof(executeAsync));
    private bool _isExecuting;

    public bool IsExecuting => _isExecuting;

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter) => !_isExecuting && (canExecute?.Invoke() ?? true);

    public async void Execute(object? parameter)
    {
        if (!CanExecute(parameter))
        {
            return;
        }

        _isExecuting = true;
        RaiseCanExecuteChanged();
        try
        {
            await _executeAsync();
        }
        catch (OperationCanceledException)
        {
            // Штатная отмена операции.
        }
        catch (Exception ex)
        {
            onError?.Invoke(ex);
        }
        finally
        {
            _isExecuting = false;
            RaiseCanExecuteChanged();
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed class AsyncRelayCommand<T>(
    Func<T?, Task> executeAsync,
    Predicate<T?>? canExecute = null,
    Action<Exception>? onError = null) : ICommand
{
    private readonly Func<T?, Task> _executeAsync = executeAsync ?? throw new ArgumentNullException(nameof(executeAsync));
    private bool _isExecuting;

    public bool IsExecuting => _isExecuting;

    public event EventHandler? CanExecuteChanged;

    public bool CanExecute(object? parameter)
    {
        if (_isExecuting)
        {
            return false;
        }

        if (canExecute is null)
        {
            return true;
        }

        return parameter is T typed
            ? canExecute(typed)
            : canExecute(default);
    }

    public async void Execute(object? parameter)
    {
        var typed = parameter is T value ? value : default;
        if (_isExecuting || (canExecute is not null && !canExecute(typed)))
        {
            return;
        }

        _isExecuting = true;
        RaiseCanExecuteChanged();
        try
        {
            await _executeAsync(typed);
        }
        catch (OperationCanceledException)
        {
            // Штатная отмена операции.
        }
        catch (Exception ex)
        {
            onError?.Invoke(ex);
        }
        finally
        {
            _isExecuting = false;
            RaiseCanExecuteChanged();
        }
    }

    public void RaiseCanExecuteChanged() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}
