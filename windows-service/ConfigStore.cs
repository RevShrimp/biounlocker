using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace BioUnlock.Service;

public sealed class BioUnlockConfig
{
    public string DeviceId { get; set; } = Guid.NewGuid().ToString("N");
    public string DeviceName { get; set; } = Environment.MachineName;

    /// <summary>
    /// "relay" (recommended — connects outbound to Render.com / cloud WSS relay, no VPN conflict on Android)
    /// or "direct" (hosts WebSocket directly on this laptop for LAN / VPN).
    /// </summary>
    public string Mode { get; set; } = "relay";
    public int ListenPort { get; set; } = 8080;
    public string RelayUrl { get; set; } = "wss://biounlock-relay.onrender.com";
    public string? RelayToken { get; set; }
    public string WindowsDomain { get; set; } = ".";
    public string WindowsUsername { get; set; } = Environment.UserName;

    /// <summary>
    /// Windows password encrypted with DPAPI (LocalMachine scope) so only this PC can decrypt it.
    /// Never transmitted to the relay server or phone.
    /// </summary>
    public string? EncryptedPasswordBase64 { get; set; }

    /// <summary>
    /// Phone's hardware-backed ECDSA P-256 public key in X.509 SubjectPublicKeyInfo (SPKI) DER format (Base64).
    /// </summary>
    public string? PhonePublicKeySpkiBase64 { get; set; }
    public string? PhoneName { get; set; }
    public DateTimeOffset? PairedAtUtc { get; set; }
}

public static class ConfigStore
{
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("BioUnlock-Windows-DPAPI-v1");
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public static string ConfigDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "BioUnlock");

    public static string ConfigPath => Path.Combine(ConfigDir, "config.json");

    public static BioUnlockConfig? Load()
    {
        if (!File.Exists(ConfigPath))
            return null;

        var json = File.ReadAllText(ConfigPath, Encoding.UTF8);
        return JsonSerializer.Deserialize<BioUnlockConfig>(json);
    }

    public static void Save(BioUnlockConfig config)
    {
        Directory.CreateDirectory(ConfigDir);
        var json = JsonSerializer.Serialize(config, JsonOpts);
        File.WriteAllText(ConfigPath, json, Encoding.UTF8);
        TryRestrictPermissions(ConfigPath);
    }

    public static string EncryptPassword(string plainPassword)
    {
        var bytes = Encoding.UTF8.GetBytes(plainPassword);
        var protectedBytes = ProtectedData.Protect(bytes, DpapiEntropy, DataProtectionScope.LocalMachine);
        Array.Clear(bytes);
        return Convert.ToBase64String(protectedBytes);
    }

    public static string DecryptPassword(string encryptedBase64)
    {
        var protectedBytes = Convert.FromBase64String(encryptedBase64);
        var bytes = ProtectedData.Unprotect(protectedBytes, DpapiEntropy, DataProtectionScope.LocalMachine);
        try
        {
            return Encoding.UTF8.GetString(bytes);
        }
        finally
        {
            Array.Clear(bytes);
        }
    }

    /// <summary>
    /// Restricts config.json ACL to SYSTEM and Administrators so unprivileged local users cannot read it.
    /// </summary>
    private static void TryRestrictPermissions(string path)
    {
        try
        {
            var fileInfo = new FileInfo(path);
            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch
        {
            // Non-admin test runs may not have SeSecurityPrivilege; ignore gracefully.
        }
    }
}
