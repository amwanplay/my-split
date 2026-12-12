namespace SplitBox.Core;

/// <summary>
/// Одна запись журнала работы приложения или ядра sing-box.
/// </summary>
public sealed record LogEntry(
    DateTimeOffset Timestamp,
    string Level,
    string Source,
    string Message)
{
    public string FormattedLine => $"[{Timestamp.ToLocalTime():HH:mm:ss}] [{Level}] [{Source}] {Message}";
}

/// <summary>
/// Потокобезопасный кольцевой буфер логов фиксированной ёмкости (по умолчанию 500 строк).
/// Исключает неограниченный рост памяти при длительной работе клиента.
/// </summary>
public sealed class RingLogBuffer
{
    public const int DefaultCapacity = 500;

    private readonly LogEntry[] _buffer;
    private readonly object _syncRoot = new();
    private int _writeIndex;
    private int _count;

    public int Capacity { get; }

    public event Action<LogEntry>? EntryAdded;

    public RingLogBuffer(int capacity = DefaultCapacity)
    {
        Capacity = Math.Max(16, capacity);
        _buffer = new LogEntry[Capacity];
    }

    public int Count
    {
        get
        {
            lock (_syncRoot)
            {
                return _count;
            }
        }
    }

    public LogEntry Append(string level, string source, string message)
    {
        var entry = new LogEntry(
            DateTimeOffset.UtcNow,
            string.IsNullOrWhiteSpace(level) ? "INFO" : level.Trim().ToUpperInvariant(),
            string.IsNullOrWhiteSpace(source) ? "app" : source.Trim(),
            message ?? string.Empty);

        lock (_syncRoot)
        {
            _buffer[_writeIndex] = entry;
            _writeIndex = (_writeIndex + 1) % Capacity;
            if (_count < Capacity)
            {
                _count++;
            }
        }

        // Уведомляем подписчиков вне блокировки, чтобы исключить взаимоблокировки с UI-потоком.
        EntryAdded?.Invoke(entry);
        return entry;
    }

    /// <summary>
    /// Возвращает снимок всех накопленных записей в хронологическом порядке.
    /// </summary>
    public LogEntry[] Snapshot()
    {
        lock (_syncRoot)
        {
            if (_count == 0)
            {
                return Array.Empty<LogEntry>();
            }

            var result = new LogEntry[_count];
            var start = (_writeIndex - _count + Capacity) % Capacity;
            for (var i = 0; i < _count; i++)
            {
                result[i] = _buffer[(start + i) % Capacity];
            }

            return result;
        }
    }

    public void Clear()
    {
        lock (_syncRoot)
        {
            Array.Clear(_buffer, 0, _buffer.Length);
            _writeIndex = 0;
            _count = 0;
        }
    }
}
