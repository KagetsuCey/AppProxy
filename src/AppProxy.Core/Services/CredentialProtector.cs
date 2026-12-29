using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using AppProxy.Core.Models;

namespace AppProxy.Core.Services;

/// <summary>
/// Optional Windows DPAPI (CurrentUser scope) protector for sensitive credentials stored in
/// config.json and exported JSON backup files. Plaintext values without the prefix pass through
/// seamlessly for full backwards compatibility.
/// </summary>
public static class CredentialProtector
{
    public const string Prefix = "dpapi:v1:";
    private const uint CRYPTPROTECT_UI_FORBIDDEN = 0x01;
    private static readonly byte[] EntropyBytes = Encoding.UTF8.GetBytes("AppProxy.Credentials.v1");

    private static readonly JsonSerializerOptions CloneJsonOptions = new()
    {
        Converters = { new JsonStringEnumConverter() }
    };

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string? szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    public static bool IsProtected(string? value) =>
        !string.IsNullOrEmpty(value) && value.StartsWith(Prefix, StringComparison.Ordinal);

    public static string Protect(string? plaintext)
    {
        if (string.IsNullOrEmpty(plaintext))
        {
            return string.Empty;
        }
        if (IsProtected(plaintext))
        {
            return plaintext;
        }
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI credential encryption is only supported on Windows.");
        }

        byte[] plainBytes = Encoding.UTF8.GetBytes(plaintext);
        IntPtr inPtr = IntPtr.Zero;
        IntPtr entropyPtr = IntPtr.Zero;
        DATA_BLOB outBlob = default;
        try
        {
            inPtr = Marshal.AllocHGlobal(plainBytes.Length);
            Marshal.Copy(plainBytes, 0, inPtr, plainBytes.Length);
            entropyPtr = Marshal.AllocHGlobal(EntropyBytes.Length);
            Marshal.Copy(EntropyBytes, 0, entropyPtr, EntropyBytes.Length);

            var inBlob = new DATA_BLOB { cbData = plainBytes.Length, pbData = inPtr };
            var entropyBlob = new DATA_BLOB { cbData = EntropyBytes.Length, pbData = entropyPtr };

            if (!CryptProtectData(
                    ref inBlob,
                    szDataDescr: null,
                    ref entropyBlob,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    out outBlob))
            {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException($"CryptProtectData failed with Win32 error {err}.");
            }

            byte[] cipherBytes = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, cipherBytes, 0, outBlob.cbData);
            return Prefix + Convert.ToBase64String(cipherBytes);
        }
        finally
        {
            Array.Clear(plainBytes);
            if (inPtr != IntPtr.Zero) Marshal.FreeHGlobal(inPtr);
            if (entropyPtr != IntPtr.Zero) Marshal.FreeHGlobal(entropyPtr);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    public static bool TryUnprotect(string? value, out string plaintext)
    {
        if (string.IsNullOrEmpty(value))
        {
            plaintext = string.Empty;
            return true;
        }
        if (!IsProtected(value))
        {
            plaintext = value;
            return true;
        }
        if (!OperatingSystem.IsWindows())
        {
            plaintext = string.Empty;
            return false;
        }

        byte[] cipherBytes;
        try
        {
            cipherBytes = Convert.FromBase64String(value[Prefix.Length..]);
        }
        catch
        {
            plaintext = string.Empty;
            return false;
        }

        if (cipherBytes.Length == 0)
        {
            plaintext = string.Empty;
            return false;
        }

        IntPtr inPtr = IntPtr.Zero;
        IntPtr entropyPtr = IntPtr.Zero;
        DATA_BLOB outBlob = default;
        try
        {
            inPtr = Marshal.AllocHGlobal(cipherBytes.Length);
            Marshal.Copy(cipherBytes, 0, inPtr, cipherBytes.Length);
            entropyPtr = Marshal.AllocHGlobal(EntropyBytes.Length);
            Marshal.Copy(EntropyBytes, 0, entropyPtr, EntropyBytes.Length);

            var inBlob = new DATA_BLOB { cbData = cipherBytes.Length, pbData = inPtr };
            var entropyBlob = new DATA_BLOB { cbData = EntropyBytes.Length, pbData = entropyPtr };

            if (!CryptUnprotectData(
                    ref inBlob,
                    IntPtr.Zero,
                    ref entropyBlob,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CRYPTPROTECT_UI_FORBIDDEN,
                    out outBlob))
            {
                plaintext = string.Empty;
                return false;
            }

            byte[] plainBytes = new byte[outBlob.cbData];
            try
            {
                Marshal.Copy(outBlob.pbData, plainBytes, 0, outBlob.cbData);
                plaintext = Encoding.UTF8.GetString(plainBytes);
                return true;
            }
            finally
            {
                Array.Clear(plainBytes);
            }
        }
        catch
        {
            plaintext = string.Empty;
            return false;
        }
        finally
        {
            if (inPtr != IntPtr.Zero) Marshal.FreeHGlobal(inPtr);
            if (entropyPtr != IntPtr.Zero) Marshal.FreeHGlobal(entropyPtr);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    public static void ProtectProxyInPlace(ProxyProfile proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        proxy.Password = Protect(proxy.Password);
        if (proxy.Vless is { } v)
        {
            v.Uuid = Protect(v.Uuid);
            v.PublicKey = Protect(v.PublicKey);
            v.ShortId = Protect(v.ShortId);
        }
        if (proxy.Trojan is { } t)
        {
            t.Password = Protect(t.Password);
            t.PublicKey = Protect(t.PublicKey);
            t.ShortId = Protect(t.ShortId);
        }
        if (proxy.Vmess is { } vm)
        {
            vm.Uuid = Protect(vm.Uuid);
        }
        if (proxy.Shadowsocks is { } ss)
        {
            ss.Password = Protect(ss.Password);
        }
    }

    public static int UnprotectProxyInPlace(ProxyProfile proxy)
    {
        ArgumentNullException.ThrowIfNull(proxy);
        int failures = 0;
        if (!TryUnprotect(proxy.Password, out string pass)) failures++;
        proxy.Password = pass;

        if (proxy.Vless is { } v)
        {
            if (!TryUnprotect(v.Uuid, out string uuid)) failures++;
            v.Uuid = uuid;
            if (!TryUnprotect(v.PublicKey, out string pbk)) failures++;
            v.PublicKey = pbk;
            if (!TryUnprotect(v.ShortId, out string sid)) failures++;
            v.ShortId = sid;
        }
        if (proxy.Trojan is { } t)
        {
            if (!TryUnprotect(t.Password, out string tp)) failures++;
            t.Password = tp;
            if (!TryUnprotect(t.PublicKey, out string tpbk)) failures++;
            t.PublicKey = tpbk;
            if (!TryUnprotect(t.ShortId, out string tsid)) failures++;
            t.ShortId = tsid;
        }
        if (proxy.Vmess is { } vm)
        {
            if (!TryUnprotect(vm.Uuid, out string vuuid)) failures++;
            vm.Uuid = vuuid;
        }
        if (proxy.Shadowsocks is { } ss)
        {
            if (!TryUnprotect(ss.Password, out string sp)) failures++;
            ss.Password = sp;
        }

        return failures;
    }

    public static AppConfig CloneWithProtectedCredentials(AppConfig source)
    {
        ArgumentNullException.ThrowIfNull(source);
        string raw = JsonSerializer.Serialize(source, CloneJsonOptions);
        AppConfig clone = JsonSerializer.Deserialize<AppConfig>(raw, CloneJsonOptions)
            ?? throw new InvalidOperationException("Failed to clone AppConfig for credential encryption.");

        foreach (ProxyProfile proxy in clone.Proxies ?? [])
        {
            ProtectProxyInPlace(proxy);
        }
        foreach (ProxySubscription sub in clone.Subscriptions ?? [])
        {
            sub.Url = Protect(sub.Url);
        }
        clone.SharedProxyPassword = Protect(clone.SharedProxyPassword);
        return clone;
    }

    public static int UnprotectConfigInPlace(AppConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        int failures = 0;

        foreach (ProxyProfile proxy in config.Proxies ?? [])
        {
            failures += UnprotectProxyInPlace(proxy);
        }
        foreach (ProxySubscription sub in config.Subscriptions ?? [])
        {
            if (!TryUnprotect(sub.Url, out string url)) failures++;
            sub.Url = url;
        }
        if (!TryUnprotect(config.SharedProxyPassword, out string sp)) failures++;
        config.SharedProxyPassword = sp;

        return failures;
    }
}
