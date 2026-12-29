<#
  Phase 2 additions for AdminConnect: SSH connection factory with mandatory host key
  verification, and a secret vault (DPAPI for installed mode, master password for portable mode).
  Run from the root of your cloned AdminConnect repo (where AdminConnect.slnx lives).
  Safe to re-run: every write below overwrites the same file with the same content.
#>
$ErrorActionPreference = 'Stop'
if (-not (Test-Path .\AdminConnect.slnx)) { throw 'Run this from the AdminConnect repo root (where AdminConnect.slnx lives).' }

New-Item -ItemType Directory -Force src\AdminConnect.SSH | Out-Null
New-Item -ItemType Directory -Force src\AdminConnect.Security | Out-Null

# ---- src/AdminConnect.Core ----
@'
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

'@ | Set-Content src\AdminConnect.Core\HostKeys.cs

@'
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

'@ | Set-Content src\AdminConnect.Core\Secrets.cs

# ---- src/AdminConnect.SSH ----
@'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../../src/AdminConnect.Core/AdminConnect.Core.csproj" />
    <PackageReference Include="SSH.NET" />
  </ItemGroup>
</Project>

'@ | Set-Content src\AdminConnect.SSH\AdminConnect.SSH.csproj

@'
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

'@ | Set-Content src\AdminConnect.SSH\SshConnectionOptions.cs

@'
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

'@ | Set-Content src\AdminConnect.SSH\Exceptions.cs

@'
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

'@ | Set-Content src\AdminConnect.SSH\SshConnectionFactory.cs

# ---- src/AdminConnect.Security ----
@'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="../../src/AdminConnect.Core/AdminConnect.Core.csproj" />
    <ProjectReference Include="../../src/AdminConnect.Infrastructure/AdminConnect.Infrastructure.csproj" />
    <PackageReference Include="System.Security.Cryptography.ProtectedData" />
  </ItemGroup>
</Project>

'@ | Set-Content src\AdminConnect.Security\AdminConnect.Security.csproj

@'
using System.Security.Cryptography;
using AdminConnect.Core;

namespace AdminConnect.Security;

/// <summary>
/// Protects secrets with Windows DPAPI for the current Windows user. Used in installed mode.
/// Secrets protected this way cannot be moved to another machine or user account, which is why
/// portable-folder mode uses MasterPasswordSecretProtector instead.
/// </summary>
public sealed class DpapiSecretProtector : ISecretProtector
{
    private static readonly byte[] Entropy = "AdminConnect.v1"u8.ToArray();

    public byte[] Protect(byte[] plaintext) =>
        ProtectedData.Protect(plaintext, Entropy, DataProtectionScope.CurrentUser);

    public byte[] Unprotect(byte[] protectedData)
    {
        try
        {
            return ProtectedData.Unprotect(protectedData, Entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new SecretProtectionException(
                "The secret could not be unprotected. It may have been created by a different Windows user or machine.", ex);
        }
    }
}

'@ | Set-Content src\AdminConnect.Security\DpapiSecretProtector.cs

@'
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

'@ | Set-Content src\AdminConnect.Security\MasterPasswordSecretProtector.cs

@'
using AdminConnect.Core;
using AdminConnect.Infrastructure;

namespace AdminConnect.Security;

public static class SecretProtectorFactory
{
    /// <summary>
    /// Installed mode uses DPAPI with no extra input. Portable mode needs a master password that
    /// the caller must already have obtained from the user, since portable secrets cannot use
    /// DPAPI and still travel with the folder.
    /// </summary>
    public static ISecretProtector Create(AppPaths paths, string? portableMasterPassword)
    {
        if (!paths.IsPortable) return new DpapiSecretProtector();

        if (string.IsNullOrEmpty(portableMasterPassword))
            throw new InvalidOperationException("Portable mode requires a master password to protect secrets.");

        return new MasterPasswordSecretProtector(portableMasterPassword);
    }
}

'@ | Set-Content src\AdminConnect.Security\SecretProtectorFactory.cs

# ---- src/AdminConnect.Storage (adds KnownHostEntity + repository; overwrites the whole file) ----
@'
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

'@ | Set-Content src\AdminConnect.Storage\Storage.cs

# ---- tests/AdminConnect.UnitTests ----
@'
using AdminConnect.Core;
using AdminConnect.Security;
using AdminConnect.SSH;
using AdminConnect.Storage;
using Microsoft.EntityFrameworkCore;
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

'@ | Set-Content tests\AdminConnect.UnitTests\Phase2Tests.cs

# ---- wire into the solution, the package catalogue, and the test project ----
$slnx = Get-Content .\AdminConnect.slnx -Raw
if ($slnx -notmatch 'AdminConnect\.SSH\.csproj') {
  $slnx = $slnx -replace '</Solution>', (
    '  <Project Path="src/AdminConnect.SSH/AdminConnect.SSH.csproj" />' + "`r`n" +
    '  <Project Path="src/AdminConnect.Security/AdminConnect.Security.csproj" />' + "`r`n" +
    '</Solution>')
  Set-Content .\AdminConnect.slnx $slnx
}

$pkgs = Get-Content .\Directory.Packages.props -Raw
if ($pkgs -notmatch 'SSH\.NET') {
  $pkgs = $pkgs -replace '</ItemGroup></Project>', (
    '  <PackageVersion Include="SSH.NET" Version="2026.0.1" />' +
    '<PackageVersion Include="System.Security.Cryptography.ProtectedData" Version="10.0.14" />' +
    '</ItemGroup></Project>')
  Set-Content .\Directory.Packages.props $pkgs
}

$testCsproj = 'tests\AdminConnect.UnitTests\AdminConnect.UnitTests.csproj'
$t = Get-Content $testCsproj -Raw
if ($t -notmatch 'AdminConnect\.SSH\.csproj') {
  $t = $t -replace '<PackageReference Include="xunit\.runner\.visualstudio" />', (
    '<PackageReference Include="xunit.runner.visualstudio" />' +
    '<ProjectReference Include="../../src/AdminConnect.SSH/AdminConnect.SSH.csproj" />' +
    '<ProjectReference Include="../../src/AdminConnect.Security/AdminConnect.Security.csproj" />')
  Set-Content $testCsproj $t
}

$appCs = 'src\AdminConnect.App\App.xaml.cs'
$a = Get-Content $appCs -Raw
if ($a -notmatch 'IKnownHostsRepository') {
  $a = $a -replace '\.AddSingleton<ISessionRepository, SessionRepository>\(\)', (
    '.AddSingleton<ISessionRepository, SessionRepository>()' + "`r`n" +
    '                .AddSingleton<IKnownHostsRepository, KnownHostsRepository>()')
  Set-Content $appCs $a
}

# ---- one-off workflow to generate and commit the KnownHosts migration ----
New-Item -ItemType Directory -Force .github\workflows | Out-Null
@'
name: add-knownhosts-migration
on: workflow_dispatch
permissions:
  contents: write
jobs:
  migrate:
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-dotnet@v5
        with:
          global-json-file: global.json
      - run: dotnet tool restore
      - run: dotnet restore AdminConnect.slnx
      - run: dotnet ef migrations add AddKnownHosts -p src/AdminConnect.Storage -s src/AdminConnect.App
      - run: |
          git config user.name github-actions
          git config user.email github-actions@github.com
          git add src/AdminConnect.Storage/Migrations
          git commit -m "Add KnownHosts migration"
          git push
'@ | Set-Content .github\workflows\migration2.yml

# ---- docs ----
$dev = Get-Content .\DEVELOPMENT.md -Raw
if ($dev -notmatch 'Phase 2') {
  $dev += @'

## Phase 2
- SshConnectionFactory is the only place an SshClient is created; HostKeyReceived always runs
  through HostKeyVerifier, which only trusts an exact fingerprint already in the KnownHosts table.
  Unknown and changed keys throw and never connect.
- Vault: DpapiSecretProtector for installed mode, MasterPasswordSecretProtector (AES-GCM,
  PBKDF2-SHA256, 600,000 iterations) for portable mode. SecretProtectorFactory picks one from
  AppPaths.IsPortable. Not yet wired into the UI or into Session - no credential screen exists yet.
- Gap, honestly: no integration test connects to a real SSH server. HostKeyVerifier and the
  vault are unit tested; SshConnectionFactory's wiring to SSH.NET is not. Set up a disposable
  test SSH server (container or VM) before relying on this against anything real.
'@
  Set-Content .\DEVELOPMENT.md $dev
}

$chg = Get-Content .\CHANGELOG.md -Raw
if ($chg -notmatch 'Phase 2') {
  $chg = $chg -replace '(?s)(## 0\.1\.0 \(unreleased\)\r?\n)', ('$1' + "- Phase 2: SSH host-key verification (SshConnectionFactory, HostKeyVerifier, KnownHosts table), secret vault (DPAPI and master-password providers).`n")
  Set-Content .\CHANGELOG.md $chg
}

Write-Host "Phase 2 files written. Review the diff with 'git status' / 'git diff', then commit and push:"
Write-Host "  git add ."
Write-Host "  git commit -m `"Phase 2: SSH host-key verification and secret vault`""
Write-Host "  git push"
Write-Host "After it pushes, go to Actions > add-knownhosts-migration > Run workflow, then 'git pull'."
