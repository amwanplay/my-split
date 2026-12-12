namespace SplitBox.Models;

/// <summary>
/// Режим раздельного туннелирования по приложениям.
/// </summary>
public enum RoutingMode
{
    /// <summary>
    /// Белый список (по умолчанию): только выбранные приложения идут через VPN, остальной трафик — напрямую.
    /// </summary>
    Whitelist = 0,

    /// <summary>
    /// Чёрный список: весь трафик идёт через VPN, кроме выбранных приложений.
    /// </summary>
    Blacklist = 1
}
