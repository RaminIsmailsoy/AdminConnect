using System.Runtime.Versioning;
using System.Security.Cryptography;
using AdminConnect.Core;

namespace AdminConnect.Security;

/// <summary>
/// Protects secrets with Windows DPAPI for the current Windows user. Used in installed mode.
/// Secrets protected this way cannot be moved to another machine or user account, which is why
/// portable-folder mode uses MasterPasswordSecretProtector instead.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiSecretProtector : ISecretProtector
{
    private static readonly byte[] Entropy = "AdminConnect.v1"u8.ToArray();

    public byte[] Protect(byte[] plaintext) =>
        ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.CurrentUser);

    public byte[] Unprotect(byte[] protectedData)
    {
        try
        {
            return ProtectedData.Unprotect(protectedData, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new SecretProtectionException(
                "The secret could not be unprotected. It may have been created by a different Windows user or machine.", ex);
        }
    }
}


