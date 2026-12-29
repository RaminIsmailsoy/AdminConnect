using AdminConnect.Core;
using Renci.SshNet;

namespace AdminConnect.SSH;

/// <summary>
/// The only place an SshClient is created, so host key verification cannot be bypassed
/// elsewhere in the application. Never sets CanTrust = true except on an exact, previously
/// stored fingerprint match.
/// </summary>
public sealed class SshConnectionFactory
{
    public async Task<SshClient> ConnectAsync(
        SshConnectionOptions options, HostKeyVerifier verifier, CancellationToken ct = default)
    {
        if (options.Validate() is { } error) throw new ArgumentException(error, nameof(options));

        var client = new SshClient(BuildConnectionInfo(options))
        {
            KeepAliveInterval = TimeSpan.FromSeconds(15)
        };

        Exception? rejection = null;
        client.HostKeyReceived += (_, e) =>
        {
            var fingerprint = HostKeyFingerprint.Sha256(e.HostKey);
            var status = verifier.Evaluate(options.Host, options.Port, fingerprint);
            e.CanTrust = status == HostKeyStatus.Matched;
            if (status != HostKeyStatus.Matched)
            {
                rejection = status == HostKeyStatus.Unknown
                    ? new UnknownHostKeyException(options.Host, options.Port, fingerprint)
                    : new ChangedHostKeyException(options.Host, options.Port, fingerprint);
            }
        };

        try
        {
            await Task.Run(client.Connect, ct);
        }
        catch when (rejection is not null)
        {
            // SSH.NET throws its own exception when CanTrust is false; surface our
            // more specific one instead.
        }

        if (rejection is not null)
        {
            client.Dispose();
            throw rejection;
        }

        return client;
    }

    private static ConnectionInfo BuildConnectionInfo(SshConnectionOptions options)
    {
        AuthenticationMethod auth;
        if (options.AuthMethod == AuthMethod.Password)
        {
            auth = new PasswordAuthenticationMethod(options.Username, options.Password);
        }
        else
        {
            var keyFile = string.IsNullOrEmpty(options.PrivateKeyPassphrase)
                ? new PrivateKeyFile(options.PrivateKeyPath!)
                : new PrivateKeyFile(options.PrivateKeyPath!, options.PrivateKeyPassphrase);
            auth = new PrivateKeyAuthenticationMethod(options.Username, keyFile);
        }

        return new ConnectionInfo(options.Host, options.Port, options.Username, auth)
        {
            Timeout = TimeSpan.FromSeconds(options.ConnectTimeoutSeconds)
        };
    }
}

