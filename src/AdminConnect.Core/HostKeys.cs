namespace AdminConnect.Core;

public enum HostKeyStatus
{
    Unknown,
    Matched,
    Changed
}

public sealed record KnownHostEntry(string Host, int Port, string Sha256Fingerprint, DateTimeOffset AddedUtc);

public interface IKnownHostsRepository
{
    Task<IReadOnlyList<KnownHostEntry>> GetAllAsync(CancellationToken ct = default);
    Task AddOrUpdateAsync(KnownHostEntry entry, CancellationToken ct = default);
}

public static class HostKeyFingerprint
{
    public static string Sha256(byte[] hostKey) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(hostKey));
}

/// <summary>
/// Pure, synchronous comparison against an already-loaded set of known hosts.
/// Load the set once per connection attempt. Unknown and Changed are never auto-trusted;
/// only the caller, after explicit user approval, may add a new entry and retry.
/// </summary>
public sealed class HostKeyVerifier(IReadOnlyDictionary<(string Host, int Port), string> knownFingerprints)
{
    public static HostKeyVerifier From(IEnumerable<KnownHostEntry> entries) =>
        new(entries.ToDictionary(e => (e.Host, e.Port), e => e.Sha256Fingerprint));

    public HostKeyStatus Evaluate(string host, int port, string fingerprint)
    {
        if (!knownFingerprints.TryGetValue((host, port), out var known))
            return HostKeyStatus.Unknown;
        return known == fingerprint ? HostKeyStatus.Matched : HostKeyStatus.Changed;
    }
}

