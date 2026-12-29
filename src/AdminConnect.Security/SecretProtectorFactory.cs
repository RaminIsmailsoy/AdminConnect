using AdminConnect.Core;
using AdminConnect.Infrastructure;
using System.Runtime.Versioning;

namespace AdminConnect.Security;

public static class SecretProtectorFactory
{
    /// <summary>
    /// Installed mode uses DPAPI with no extra input. Portable mode needs a master password that
    /// the caller must already have obtained from the user, since portable secrets cannot use
    /// DPAPI and still travel with the folder.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static ISecretProtector Create(AppPaths paths, string? portableMasterPassword)
    {
        if (!paths.IsPortable) return new DpapiSecretProtector();

        if (string.IsNullOrEmpty(portableMasterPassword))
            throw new InvalidOperationException("Portable mode requires a master password to protect secrets.");

        return new MasterPasswordSecretProtector(portableMasterPassword);
    }
}


