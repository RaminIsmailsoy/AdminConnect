namespace AdminConnect.Core;

/// <summary>
/// Protects secrets at rest. Implementations take and return bytes, never strings,
/// so callers decide how long plaintext stays in managed memory.
/// </summary>
public interface ISecretProtector
{
    byte[] Protect(byte[] plaintext);
    byte[] Unprotect(byte[] protectedData);
}

public sealed class SecretProtectionException(string message, Exception? inner = null) : Exception(message, inner);

