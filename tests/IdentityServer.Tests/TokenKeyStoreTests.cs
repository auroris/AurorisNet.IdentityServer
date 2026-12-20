using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;
using static IdentityServer.Tests.IdentityProviderTests;

namespace IdentityServer.Tests;

public sealed class TokenKeyStoreTests : IDisposable
{
    private readonly string _path = Path.Combine(Path.GetTempPath(), "identityserver-keys-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public void EncryptedKeysSurviveRestart_AndWrongPasswordsDoNotReplaceThem()
    {
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path),
            ("IdentityServer:KeyProtectionPassword", "a-separate-test-deployment-secret"));
        var firstKey = TokenKeyStore.LoadOrCreate(configuration, "signing-key");
        using var first = firstKey.Rsa;
        var encryptionKey = TokenKeyStore.LoadOrCreate(configuration, "encryption-key");
        using var encryption = encryptionKey.Rsa;
        byte[] data = Encoding.UTF8.GetBytes("restart continuity");
        byte[] signature = first.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] ciphertext = encryption.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
        var secondKey = TokenKeyStore.LoadOrCreate(configuration, "signing-key");
        using var second = secondKey.Rsa;
        using var secondEncryption = TokenKeyStore.LoadOrCreate(configuration, "encryption-key").Rsa;
        Assert.True(second.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
        Assert.Equal(data, secondEncryption.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256));
        // Applications cache the published keys by ID, so a restart must publish the same ID for the same key.
        Assert.False(string.IsNullOrWhiteSpace(firstKey.KeyId));
        Assert.Equal(firstKey.KeyId, secondKey.KeyId);
        Assert.NotEqual(firstKey.KeyId, encryptionKey.KeyId);
        string keyFile = Path.Combine(_path, "signing-key.pem");
        string original = File.ReadAllText(keyFile);
        Assert.Contains("BEGIN ENCRYPTED PRIVATE KEY", original);
        Assert.DoesNotContain("BEGIN PRIVATE KEY", original);
        var wrong = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path),
            ("IdentityServer:KeyProtectionPassword", "wrong-password"));
        Assert.ThrowsAny<CryptographicException>(() => TokenKeyStore.LoadOrCreate(wrong, "signing-key"));
        Assert.Equal(original, File.ReadAllText(keyFile));
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(keyFile));
    }

    [Theory]
    [InlineData("signing-key")]
    [InlineData("encryption-key")]
    public void WindowsKeysWithoutPasswordUseDpapiFiles_AndSurviveRestart(string name)
    {
        if (!OperatingSystem.IsWindows()) Assert.Skip("DPAPI requires Windows.");
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path));
        var originalKey = TokenKeyStore.LoadOrCreate(configuration, name);
        using var original = originalKey.Rsa;
        string keyFile = Path.Combine(_path, name + ".bin");
        byte[] saved = File.ReadAllBytes(keyFile);
        var loadedKey = TokenKeyStore.LoadOrCreate(configuration, name);
        using var loaded = loadedKey.Rsa;
        Assert.False(string.IsNullOrWhiteSpace(originalKey.KeyId));
        Assert.Equal(originalKey.KeyId, loadedKey.KeyId);
        Assert.True(new FileInfo(keyFile).GetAccessControl().AreAccessRulesProtected);
        Assert.Equal(original.ExportSubjectPublicKeyInfo(), loaded.ExportSubjectPublicKeyInfo());
        Assert.Equal(saved, File.ReadAllBytes(keyFile));
        Assert.False(File.Exists(Path.Combine(_path, name + ".pem")));
    }

    [Fact]
    public void MismatchedKeyProtectionConfigurationDoesNotCreateKeys()
    {
        Directory.CreateDirectory(_path);
        File.WriteAllText(Path.Combine(_path, "signing-key.bin"), "machine-protected-key");
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path),
            ("IdentityServer:KeyProtectionPassword", "separate-secret"));
        Assert.Throws<InvalidOperationException>(() => TokenKeyStore.LoadOrCreate(configuration, "signing-key"));
        Assert.False(File.Exists(Path.Combine(_path, "signing-key.pem")));
    }

    [Fact]
    public void WrongKeyPasswordFailsHostStartup_BeforeServingRequests()
    {
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path),
            ("IdentityServer:KeyProtectionPassword", "original-test-secret"));
        using var key = TokenKeyStore.LoadOrCreate(configuration, "signing-key").Rsa;
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            builder.ConfigureAppConfiguration((_, settings) => settings
                .AddConfiguration(LdapConfiguration())
                .AddConfiguration(configuration)
                .AddInMemoryCollection(new Dictionary<string, string?> { ["IdentityServer:KeyProtectionPassword"] = "wrong-test-secret" })));
        Assert.ThrowsAny<CryptographicException>(() => host.CreateClient());
    }

    [Fact]
    public void PersistentKeysOffWindows_RequireAProtectionPassword()
    {
        if (OperatingSystem.IsWindows()) Assert.Skip("Windows protects the keys with DPAPI when no password is set.");
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path));

        var error = Assert.Throws<InvalidOperationException>(() => TokenKeyStore.LoadOrCreate(configuration, "signing-key"));
        Assert.Contains("IdentityServer:KeyProtectionPassword", error.Message);
        Assert.False(Directory.Exists(_path));

        // The host refuses to start, so it never serves a request with keys it could not keep.
        using var host = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
            builder.ConfigureAppConfiguration((_, settings) => settings.AddConfiguration(LdapConfiguration()).AddConfiguration(configuration)));
        Assert.Throws<InvalidOperationException>(() => host.CreateClient());
        Assert.False(Directory.Exists(_path));
    }

    [Fact]
    public void DamagedKeyFile_StopsTheLoad_AndIsLeftAsItIs()
    {
        var configuration = Configuration(("IdentityServer:PersistKeys", "true"), ("IdentityServer:DataPath", _path),
            ("IdentityServer:KeyProtectionPassword", "a-separate-test-deployment-secret"));
        using (TokenKeyStore.LoadOrCreate(configuration, "signing-key").Rsa) { }
        string keyFile = Path.Combine(_path, "signing-key.pem");
        // A file cut short, as an interrupted copy leaves it.
        string damaged = File.ReadAllText(keyFile)[..200];
        File.WriteAllText(keyFile, damaged);

        Assert.NotNull(Record.Exception(() => TokenKeyStore.LoadOrCreate(configuration, "signing-key")));

        // A replacement key would sign tokens that no application can verify against the keys it cached.
        Assert.Equal(damaged, File.ReadAllText(keyFile));
        Assert.Equal(keyFile, Assert.Single(Directory.GetFiles(_path)));
    }

    [Fact]
    public async Task AuthorizationCode_FromAnotherHostWithTheSameKeys_IsRefused()
    {
        var keys = new Dictionary<string, string?>
        {
            ["IdentityServer:PersistKeys"] = "true",
            ["IdentityServer:DataPath"] = _path,
            ["IdentityServer:KeyProtectionPassword"] = "a-separate-test-deployment-secret",
        };
        using var issuer = SignInTests.CreateHost("ActiveDirectory", "Kerberos", new SignInTests.TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: keys);
        using var issuerClient = issuer.CreateClient(new() { AllowAutoRedirect = false });
        using var other = SignInTests.CreateHost("ActiveDirectory", "Kerberos", new SignInTests.TestProfiles("S-1-5-21-1-2-3-1001"), extraSettings: keys);
        using var otherClient = other.CreateClient(new() { AllowAutoRedirect = false });

        // Both hosts hold the same keys, so the second one can read a code the first one issued.
        string? keyId = await PublishedKeyId(issuerClient);
        Assert.False(string.IsNullOrWhiteSpace(keyId));
        Assert.Equal(keyId, await PublishedKeyId(otherClient));

        // It refuses the code all the same: a second process, or the same one after a restart, cannot tell a first use from a replay.
        string code = await SignInTests.Authorize(issuerClient);
        using var elsewhere = await SignInTests.Exchange(otherClient, code, SignInTests.Verifier);
        Assert.Equal(HttpStatusCode.BadRequest, elsewhere.StatusCode);
        Assert.Equal("invalid_grant", await SignInTests.ErrorOf(elsewhere));

        using var home = await SignInTests.Exchange(issuerClient, code, SignInTests.Verifier);
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
    }

    private static async Task<string?> PublishedKeyId(HttpClient client)
    {
        var discovery = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", TestContext.Current.CancellationToken);
        string keysPath = new Uri(discovery.GetProperty("jwks_uri").GetString()!).AbsolutePath;
        var keys = await client.GetFromJsonAsync<JsonElement>(keysPath, TestContext.Current.CancellationToken);
        return keys.GetProperty("keys")[0].GetProperty("kid").GetString();
    }

    public void Dispose()
    {
        // This path is a unique test-owned directory under the system temporary directory.
        if (Directory.Exists(_path)) Directory.Delete(_path, recursive: true);
    }
}
