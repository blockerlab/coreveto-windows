using Microsoft.Win32;

namespace CoreGuard.Service.Platform;

/// <summary>
/// Opens native (non-WOW64-redirected) 64-bit registry base keys when running on 64-bit Windows
/// even if CoreGuard.Service is built as 32-bit (win-x86), ensuring browser/OS policies are always
/// written to the same hive Windows and 64-bit browsers read. Cached as static lazies (never disposed).
/// </summary>
internal static class NativeRegistry
{
    private static readonly Lazy<RegistryKey> CachedLocalMachine = new(() =>
        RegistryKey.OpenBaseKey(
            RegistryHive.LocalMachine,
            Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default));

    private static readonly Lazy<RegistryKey> CachedUsers = new(() =>
        RegistryKey.OpenBaseKey(
            RegistryHive.Users,
            Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default));

    public static RegistryKey LocalMachine() => CachedLocalMachine.Value;
    public static RegistryKey Users() => CachedUsers.Value;
}
