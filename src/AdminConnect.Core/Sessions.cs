namespace AdminConnect.Core;

public sealed class SessionGroup
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
}

/// <summary>Connection settings only. Secrets never go here.</summary>
public sealed class Session
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 22;
    public string Username { get; set; } = "";
    public int? GroupId { get; set; }
    public SessionGroup? Group { get; set; }

    public string? Validate()
    {
        if (string.IsNullOrWhiteSpace(Name)) return "Name is required.";
        if (Uri.CheckHostName(Host) == UriHostNameType.Unknown) return "Host is not a valid name or IP address.";
        if (Port is < 1 or > 65535) return "Port must be between 1 and 65535.";
        return null;
    }
}

public interface ISessionRepository
{
    Task<IReadOnlyList<Session>> GetAllAsync(CancellationToken ct = default);
    Task AddAsync(Session session, CancellationToken ct = default);
}
