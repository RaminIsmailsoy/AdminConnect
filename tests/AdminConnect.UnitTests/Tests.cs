using AdminConnect.Core;
using AdminConnect.Infrastructure;
using AdminConnect.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Xunit;

public sealed class Tests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Portable_flag_keeps_data_beside_app()
    {
        Assert.False(AppPaths.Resolve(_dir, "local").IsPortable);
        File.WriteAllText(Path.Combine(_dir, "portable.flag"), "");
        Assert.Equal(Path.Combine(_dir, "data"), AppPaths.Resolve(_dir, "local").Data);
    }

    [Theory]
    [InlineData("bad host!", 22)]
    [InlineData("server", 0)]
    public void Invalid_session_is_rejected(string host, int port) =>
        Assert.NotNull(new Session { Name = "x", Host = host, Port = port }.Validate());

    [Fact]
    public async Task Session_survives_a_new_repository()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(_dir, "t.db")};Pooling=False").Options;
        var factory = new PooledDbContextFactory<AppDbContext>(options);
        await using (var db = factory.CreateDbContext()) await db.Database.EnsureCreatedAsync();

        await new SessionRepository(factory).AddAsync(new Session { Name = "web", Host = "10.0.0.5" });

        Assert.Equal("web", Assert.Single(await new SessionRepository(factory).GetAllAsync()).Name);
    }
}
