namespace AdminConnect.SSH;

public enum AuthMethod
{
    Password,
    PrivateKey
}

public sealed record SshConnectionOptions(
    string Host,
    int Port,
    string Username,
    AuthMethod AuthMethod,
    string? Password = null,
    string? PrivateKeyPath = null,
    string? PrivateKeyPassphrase = null,
    int ConnectTimeoutSeconds = 15)
{
    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(Host)) return "Host is required.";
        if (Port is < 1 or > 65535) return "Port must be between 1 and 65535.";
        if (string.IsNullOrWhiteSpace(Username)) return "Username is required.";
        if (ConnectTimeoutSeconds < 1) return "Connection timeout must be at least 1 second.";

        return AuthMethod switch
        {
            AuthMethod.Password when string.IsNullOrEmpty(Password) =>
                "Password is required for password authentication.",
            AuthMethod.PrivateKey when string.IsNullOrWhiteSpace(PrivateKeyPath) =>
                "A private key path is required for key authentication.",
            _ => null
        };
    }
}

