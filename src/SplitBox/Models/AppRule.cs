namespace SplitBox.Models;

/// <summary>
/// Правило раздельного туннелирования для отдельного Windows-приложения.
/// </summary>
public sealed class AppRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");

    public string DisplayName { get; set; } = string.Empty;

    /// <summary>
    /// Имя исполняемого файла процесса (например, "chrome.exe").
    /// </summary>
    public string ProcessName { get; set; } = string.Empty;

    /// <summary>
    /// Полный путь к исполняемому файлу (например, "C:\Program Files\Google\Chrome\Application\chrome.exe").
    /// </summary>
    public string ExecutablePath { get; set; } = string.Empty;

    /// <summary>
    /// Если true и указан ExecutablePath, сопоставление выполняется по полному пути (process_path);
    /// иначе — по имени процесса (process_name).
    /// </summary>
    public bool MatchByPath { get; set; }

    public bool Enabled { get; set; } = true;

    public void Normalize()
    {
        Id = string.IsNullOrWhiteSpace(Id) ? Guid.NewGuid().ToString("N") : Id.Trim();
        ExecutablePath = ExecutablePath?.Trim() ?? string.Empty;
        ProcessName = ProcessName?.Trim() ?? string.Empty;

        if (string.IsNullOrEmpty(ProcessName) && !string.IsNullOrEmpty(ExecutablePath))
        {
            ProcessName = Path.GetFileName(ExecutablePath);
        }

        if (string.IsNullOrWhiteSpace(DisplayName))
        {
            DisplayName = !string.IsNullOrEmpty(ProcessName)
                ? Path.GetFileNameWithoutExtension(ProcessName)
                : "Application";
        }
        else
        {
            DisplayName = DisplayName.Trim();
        }
    }
}
