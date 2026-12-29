namespace AdminConnect.SSH;

public sealed class UnknownHostKeyException(string host, int port, string sha256Fingerprint)
    : Exception($"The host key for {host}:{port} is not recognized. SHA256 fingerprint: {sha256Fingerprint}")
{
    public string Host { get; } = host;
    public int Port { get; } = port;
    public string Fingerprint { get; } = sha256Fingerprint;
}

public sealed class ChangedHostKeyException(string host, int port, string sha256Fingerprint)
    : Exception($"WARNING: the host key for {host}:{port} has changed. SHA256 fingerprint: {sha256Fingerprint}. " +
                "This can mean the server was reinstalled, or it can mean someone is intercepting the connection.")
{
    public string Host { get; } = host;
    public int Port { get; } = port;
    public string Fingerprint { get; } = sha256Fingerprint;
}

