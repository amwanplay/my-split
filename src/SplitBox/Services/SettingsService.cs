using System.Text.Json;
using System.Text.Json.Serialization;
using SplitBox.Models;

namespace SplitBox.Services;

/// <summary>
/// Portable-сервис хранения настроек в data/settings.json рядом с исполняемым файлом.
/// Обеспечивает атомарную запись через временный файл, сброс файлового кэша на диск и резервную копию .bak.
/// </summary>
public sealed class SettingsService
{
    private const int MaxIoRetries = 3;
    private const int RetryDelayMs = 60;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters =
        {
            new JsonStringEnumConverter(JsonNamingPolicy.CamelCase)
        }
    };

    private readonly object _syncRoot = new();

    public string BaseDirectory { get; }
    public string DataDirectory { get; }
    public string CoreDirectory { get; }
    public string SingBoxExePath { get; }
    public string SettingsFilePath { get; }
    public string BackupFilePath { get; }
    public string ActiveConfigPath { get; }
    public string RuntimeConfigPath => ActiveConfigPath;

    /// <summary>
    /// Предупреждение о последнем восстановлении настроек (например, при откате на .bak), если оно произошло.
    /// </summary>
    public string? LastLoadWarning { get; private set; }

    public SettingsService(string? baseDirectory = null)
    {
        BaseDirectory = string.IsNullOrWhiteSpace(baseDirectory)
            ? AppContext.BaseDirectory
            : Path.GetFullPath(baseDirectory);

        DataDirectory = Path.Combine(BaseDirectory, "data");
        CoreDirectory = Path.Combine(BaseDirectory, "core");
        SingBoxExePath = Path.Combine(CoreDirectory, "sing-box.exe");
        SettingsFilePath = Path.Combine(DataDirectory, "settings.json");
        BackupFilePath = Path.Combine(DataDirectory, "settings.json.bak");
        ActiveConfigPath = Path.Combine(DataDirectory, "active-config.json");
    }

    public bool SettingsFileExists => File.Exists(SettingsFilePath);

    /// <summary>
    /// Загружает настройки из data/settings.json. При повреждении файла автоматически восстанавливает из .bak.
    /// </summary>
    public AppSettings Load()
    {
        lock (_syncRoot)
        {
            LastLoadWarning = null;
            EnsureDataDirectory();

            if (TryReadFile(SettingsFilePath, out var primarySettings, out var primaryError))
            {
                primarySettings.Normalize();
                return primarySettings;
            }

            if (File.Exists(SettingsFilePath) && primaryError is not null)
            {
                TryPreserveCorruptFile();
            }

            if (TryReadFile(BackupFilePath, out var backupSettings, out _))
            {
                backupSettings.Normalize();
                LastLoadWarning = primaryError is not null
                    ? $"Основной файл настроек повреждён ({primaryError.Message}). Выполнено восстановление из резервной копии."
                    : "Основной файл настроек отсутствовал. Выполнено восстановление из резервной копии.";

                SaveInternal(backupSettings);
                return backupSettings;
            }

            if (primaryError is not null)
            {
                LastLoadWarning = $"Не удалось прочитать настройки ({primaryError.Message}). Создана конфигурация по умолчанию.";
            }

            var defaults = new AppSettings();
            defaults.Normalize();
            SaveInternal(defaults);
            return defaults;
        }
    }

    /// <summary>
    /// Синхронно и атомарно сохраняет настройки на диск с обновлением резервной копии .bak.
    /// </summary>
    public void Save(AppSettings settings)
    {
        ArgumentNullException.ThrowIfNull(settings);

        lock (_syncRoot)
        {
            settings.Normalize();
            SaveInternal(settings);
        }
    }

    /// <summary>
    /// Асинхронно сохраняет настройки на диск, не блокируя UI-поток.
    /// </summary>
    public Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            Save(settings);
        }, cancellationToken);
    }

    private void SaveInternal(AppSettings settings)
    {
        EnsureDataDirectory();

        var tempFilePath = Path.Combine(
            DataDirectory,
            $"settings.{Guid.NewGuid():N}.tmp");

        try
        {
            var jsonBytes = JsonSerializer.SerializeToUtf8Bytes(settings, SerializerOptions);

            using (var stream = new FileStream(
                tempFilePath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 4096,
                FileOptions.WriteThrough))
            {
                stream.Write(jsonBytes, 0, jsonBytes.Length);
                stream.Flush(flushToDisk: true);
            }

            ReplaceOrMoveWithRetry(tempFilePath);
        }
        catch
        {
            TryDeleteQuietly(tempFilePath);
            throw;
        }
    }

    private void ReplaceOrMoveWithRetry(string tempFilePath)
    {
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                if (File.Exists(SettingsFilePath))
                {
                    File.Replace(
                        sourceFileName: tempFilePath,
                        destinationFileName: SettingsFilePath,
                        destinationBackupFileName: BackupFilePath,
                        ignoreMetadataErrors: true);
                }
                else
                {
                    File.Move(tempFilePath, SettingsFilePath, overwrite: true);
                }

                return;
            }
            catch (Exception ex) when ((ex is IOException or UnauthorizedAccessException) && attempt < MaxIoRetries)
            {
                Thread.Sleep(RetryDelayMs * attempt);
            }
        }
    }

    private static bool TryReadFile(string path, out AppSettings settings, out Exception? error)
    {
        settings = default!;
        error = null;

        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read);

            var deserialized = JsonSerializer.Deserialize<AppSettings>(stream, SerializerOptions);
            if (deserialized is null)
            {
                error = new JsonException("JSON deserialized to null.");
                return false;
            }

            settings = deserialized;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            error = ex;
            return false;
        }
    }

    private void EnsureDataDirectory()
    {
        Directory.CreateDirectory(DataDirectory);
    }

    private void TryPreserveCorruptFile()
    {
        try
        {
            var corruptPath = Path.Combine(
                DataDirectory,
                $"settings.corrupt.{DateTime.UtcNow:yyyyMMddHHmmss}.json");
            File.Copy(SettingsFilePath, corruptPath, overwrite: true);
        }
        catch
        {
            // Ошибка копирования повреждённого файла не должна препятствовать восстановлению из бэкапа.
        }
    }

    private static void TryDeleteQuietly(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Игнорируем ошибку очистки временного файла.
        }
    }
}
