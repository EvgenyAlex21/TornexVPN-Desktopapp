using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;

namespace TornexVPN.Desktop.Data;

/// <summary>Protects the complete profile vault with Windows DPAPI (current Windows user).</summary>
public sealed class EncryptedStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false, PropertyNameCaseInsensitive = true };

    internal static byte[] ProtectForCurrentUser(byte[] value) => Dpapi.Protect(value);
    internal static byte[] UnprotectForCurrentUser(byte[] value) => Dpapi.Unprotect(value);

    public AppSnapshot Load()
    {
        AppPaths.EnsureDirectories();
        if (!File.Exists(AppPaths.VaultFile)) return new AppSnapshot();
        try
        {
            var encrypted = File.ReadAllBytes(AppPaths.VaultFile);
            try
            {
                var plain = Dpapi.Unprotect(encrypted);
                try { return JsonSerializer.Deserialize<AppSnapshot>(plain, JsonOptions) ?? new AppSnapshot(); }
                finally { CryptographicOperations.ZeroMemory(plain); }
            }
            finally { CryptographicOperations.ZeroMemory(encrypted); }
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or Win32Exception or IOException)
        {
            throw new InvalidOperationException("Не удалось расшифровать локальное хранилище Tornex. Данные не перезаписывались. Проверьте учётную запись Windows или восстановите резервную копию.", ex);
        }
    }

    public void Save(AppSnapshot snapshot)
    {
        AppPaths.EnsureDirectories();
        var plain = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
        var encrypted = Dpapi.Protect(plain);
        try
        {
            var temp = AppPaths.VaultFile + ".tmp";
            File.WriteAllBytes(temp, encrypted);
            if (File.Exists(AppPaths.VaultFile)) File.Replace(temp, AppPaths.VaultFile, null, ignoreMetadataErrors: true);
            else File.Move(temp, AppPaths.VaultFile);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(encrypted);
        }
    }

    private static class Dpapi
    {
        private const int UiForbidden = 0x1;
        [StructLayout(LayoutKind.Sequential)] private struct DataBlob { public int Length; public IntPtr Data; }

        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptProtectData(ref DataBlob input, string? description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob output);
        [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool CryptUnprotectData(ref DataBlob input, IntPtr description, IntPtr entropy, IntPtr reserved, IntPtr prompt, int flags, out DataBlob output);
        [DllImport("kernel32.dll")] private static extern IntPtr LocalFree(IntPtr memory);

        public static byte[] Protect(byte[] bytes) => Transform(bytes, encrypt: true);
        public static byte[] Unprotect(byte[] bytes) => Transform(bytes, encrypt: false);

        private static byte[] Transform(byte[] bytes, bool encrypt)
        {
            var inputPtr = Marshal.AllocHGlobal(bytes.Length);
            try
            {
                Marshal.Copy(bytes, 0, inputPtr, bytes.Length);
                var input = new DataBlob { Length = bytes.Length, Data = inputPtr };
                DataBlob output;
                var ok = encrypt
                    ? CryptProtectData(ref input, "Tornex VPN profile vault", IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output)
                    : CryptUnprotectData(ref input, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, UiForbidden, out output);
                if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error());
                try
                {
                    var result = new byte[output.Length];
                    Marshal.Copy(output.Data, result, 0, output.Length);
                    return result;
                }
                finally
                {
                    if (output.Data != IntPtr.Zero)
                    {
                        Marshal.Copy(new byte[output.Length], 0, output.Data, output.Length);
                        LocalFree(output.Data);
                    }
                }
            }
            finally
            {
                Marshal.Copy(new byte[bytes.Length], 0, inputPtr, bytes.Length);
                Marshal.FreeHGlobal(inputPtr);
            }
        }
    }
}
