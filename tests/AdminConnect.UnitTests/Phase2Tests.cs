using AdminConnect.Core;
using AdminConnect.Security;
using AdminConnect.SSH;
using AdminConnect.Storage;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using System.Runtime.Versioning;
using Xunit;

public sealed class HostKeyVerifierTests
{
    private static readonly HostKeyVerifier Verifier = HostKeyVerifier.From(
    [
        new KnownHostEntry("10.0.0.5", 22, "AABBCC", DateTimeOffset.UtcNow)
    ]);

    [Fact]
    public void Unknown_host_is_flagged()
        => Assert.Equal(HostKeyStatus.Unknown, Verifier.Evaluate("10.0.0.9", 22, "112233"));

    [Fact]
    public void Matching_fingerprint_is_trusted()
        => Assert.Equal(HostKeyStatus.Matched, Verifier.Evaluate("10.0.0.5", 22, "AABBCC"));

    [Fact]
    public void Changed_fingerprint_is_flagged_not_trusted()
        => Assert.Equal(HostKeyStatus.Changed, Verifier.Evaluate("10.0.0.5", 22, "DIFFERENT"));
}

public sealed class SshConnectionOptionsTests
{
    [Theory]
    [InlineData("", 22, "user")]
    [InlineData("host", 0, "user")]
    [InlineData("host", 22, "")]
    public void Invalid_options_are_rejected(string host, int port, string username)
        => Assert.NotNull(new SshConnectionOptions(host, port, username, AuthMethod.Password, Password: "x").Validate());

    [Fact]
    public void Password_auth_without_password_is_rejected()
        => Assert.NotNull(new SshConnectionOptions("host", 22, "user", AuthMethod.Password).Validate());

    [Fact]
    public void Key_auth_without_key_path_is_rejected()
        => Assert.NotNull(new SshConnectionOptions("host", 22, "user", AuthMethod.PrivateKey).Validate());
}

public sealed class MasterPasswordSecretProtectorTests
{
    [Fact]
    public void Roundtrips_a_secret()
    {
        var protector = new MasterPasswordSecretProtector("correct horse battery staple");
        var secret = "s3cr3t"u8.ToArray();

        var recovered = protector.Unprotect(protector.Protect(secret));

        Assert.Equal(secret, recovered);
    }

    [Fact]
    public void Wrong_password_fails_to_unprotect()
    {
        var protectedData = new MasterPasswordSecretProtector("right-password").Protect("s3cr3t"u8.ToArray());

        Assert.Throws<SecretProtectionException>(() =>
            new MasterPasswordSecretProtector("wrong-password").Unprotect(protectedData));
    }

    [Fact]
    public void Two_protections_of_the_same_secret_differ()
    {
        var protector = new MasterPasswordSecretProtector("pw");
        var secret = "s3cr3t"u8.ToArray();

        Assert.NotEqual(protector.Protect(secret), protector.Protect(secret));
    }
}

[SupportedOSPlatform("windows")]
public sealed class DpapiSecretProtectorTests
{
    [Fact]
    public void Roundtrips_a_secret()
    {
        var protector = new DpapiSecretProtector();
        var secret = "s3cr3t"u8.ToArray();

        Assert.Equal(secret, protector.Unprotect(protector.Protect(secret)));
    }
}

public sealed class KnownHostsRepositoryTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory().FullName;

    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public async Task Stores_and_updates_a_fingerprint()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseSqlite($"Data Source={Path.Combine(_dir, "t.db")};Pooling=False").Options;
        var factory = new PooledDbContextFactory<AppDbContext>(options);
        await using (var db = factory.CreateDbContext()) await db.Database.EnsureCreatedAsync();

        var repo = new KnownHostsRepository(factory);
        await repo.AddOrUpdateAsync(new KnownHostEntry("host", 22, "AA", DateTimeOffset.UtcNow));
        await repo.AddOrUpdateAsync(new KnownHostEntry("host", 22, "BB", DateTimeOffset.UtcNow));

        var all = await repo.GetAllAsync();
        Assert.Equal("BB", Assert.Single(all).Sha256Fingerprint);
    }
}


