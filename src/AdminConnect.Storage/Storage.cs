using AdminConnect.Core;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace AdminConnect.Storage;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<Session> Sessions => Set<Session>();
    public DbSet<SessionGroup> SessionGroups => Set<SessionGroup>();
    public DbSet<KnownHostEntity> KnownHosts => Set<KnownHostEntity>();
}

public sealed class DesignTimeFactory : IDesignTimeDbContextFactory<AppDbContext>
{
    public AppDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<AppDbContext>().UseSqlite("Data Source=design.db").Options);
}

public sealed class SessionRepository(IDbContextFactory<AppDbContext> factory) : ISessionRepository
{
    public async Task<IReadOnlyList<Session>> GetAllAsync(CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        return await db.Sessions.AsNoTracking().OrderBy(s => s.Name).ToListAsync(ct);
    }

    public async Task AddAsync(Session session, CancellationToken ct = default)
    {
        if (session.Validate() is { } error) throw new ArgumentException(error);
        await using var db = await factory.CreateDbContextAsync(ct);
        db.Sessions.Add(session);
        await db.SaveChangesAsync(ct);
    }
}

public sealed class KnownHostEntity
{
    public int Id { get; set; }
    public string Host { get; set; } = "";
    public int Port { get; set; }
    public string Sha256Fingerprint { get; set; } = "";
    public DateTimeOffset AddedUtc { get; set; }
}

/// <summary>Persists the known-hosts table that HostKeyVerifier is loaded from.</summary>
public sealed class KnownHostsRepository(IDbContextFactory<AppDbContext> factory) : IKnownHostsRepository
{
    public async Task<IReadOnlyList<KnownHostEntry>> GetAllAsync(CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        return await db.KnownHosts
            .AsNoTracking()
            .Select(h => new KnownHostEntry(h.Host, h.Port, h.Sha256Fingerprint, h.AddedUtc))
            .ToListAsync(ct);
    }

    public async Task AddOrUpdateAsync(KnownHostEntry entry, CancellationToken ct = default)
    {
        await using var db = await factory.CreateDbContextAsync(ct);
        var existing = await db.KnownHosts
            .FirstOrDefaultAsync(h => h.Host == entry.Host && h.Port == entry.Port, ct);

        if (existing is null)
        {
            db.KnownHosts.Add(new KnownHostEntity
            {
                Host = entry.Host,
                Port = entry.Port,
                Sha256Fingerprint = entry.Sha256Fingerprint,
                AddedUtc = entry.AddedUtc
            });
        }
        else
        {
            existing.Sha256Fingerprint = entry.Sha256Fingerprint;
            existing.AddedUtc = entry.AddedUtc;
        }

        await db.SaveChangesAsync(ct);
    }
}

