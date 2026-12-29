using System.Security.Cryptography;
using System.Text;
using AdminConnect.Core;

namespace AdminConnect.Security;

/// <summary>
/// Protects secrets with a master password instead of DPAPI, so portable-folder mode can move
/// with the folder. Each Protect call uses a fresh random salt and nonce, packed with the
/// ciphertext, so Unprotect needs only the password and the stored bytes.
/// Layout: salt(16) || nonce(12) || tag(16) || ciphertext.
/// </summary>
public sealed class MasterPasswordSecretProtector : ISecretProtector
{
    private const int SaltSize = 16;
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int KeySize = 32;
    private const int Iterations = 600_000;

    private readonly byte[] _password;

    public MasterPasswordSecretProtector(string masterPassword)
    {
        if (string.IsNullOrEmpty(masterPassword))
            throw new ArgumentException("A master password is required.", nameof(masterPassword));
        _password = Encoding.UTF8.GetBytes(masterPassword);
    }

    public byte[] Protect(byte[] plaintext)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var key = DeriveKey(salt);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, ciphertext, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }

        return [.. salt, .. nonce, .. tag, .. ciphertext];
    }

    public byte[] Unprotect(byte[] protectedData)
    {
        if (protectedData.Length < SaltSize + NonceSize + TagSize)
            throw new SecretProtectionException("The stored secret is corrupt.");

        var salt = protectedData[..SaltSize];
        var nonce = protectedData[SaltSize..(SaltSize + NonceSize)];
        var tag = protectedData[(SaltSize + NonceSize)..(SaltSize + NonceSize + TagSize)];
        var ciphertext = protectedData[(SaltSize + NonceSize + TagSize)..];
        var key = DeriveKey(salt);
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            throw new SecretProtectionException(
                "The master password is incorrect, or the stored secret is corrupt.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private byte[] DeriveKey(byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(_password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
}

