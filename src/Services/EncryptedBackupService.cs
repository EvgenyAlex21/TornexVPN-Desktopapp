using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Services;

/// <summary>Portable password-encrypted backup; unlike the local vault it is not DPAPI-bound.</summary>
public static class EncryptedBackupService
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("TORNEXNXB");
    private const byte FormatVersion = 1;
    private const int SaltLength = 16;
    private const int NonceLength = 12;
    private const int TagLength = 16;
    private const int KeyLength = 32;
    private const int Pbkdf2Iterations = 600_000;
    private const int MaxBackupBytes = 32 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public static byte[] Encrypt(AppSnapshot snapshot, string passphrase)
    {
        ValidatePassphrase(passphrase);
        ValidateSnapshot(snapshot);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
        if (plaintext.Length > MaxBackupBytes)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new InvalidDataException("Резервная копия превышает 32 МБ.");
        }
        var salt = RandomNumberGenerator.GetBytes(SaltLength);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, KeyLength);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];
        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Magic.Concat(new[] { FormatVersion }).ToArray());
            var result = new byte[Magic.Length + 1 + SaltLength + NonceLength + TagLength + ciphertext.Length];
            var offset = 0;
            Buffer.BlockCopy(Magic, 0, result, offset, Magic.Length); offset += Magic.Length;
            result[offset++] = FormatVersion;
            Buffer.BlockCopy(salt, 0, result, offset, SaltLength); offset += SaltLength;
            Buffer.BlockCopy(nonce, 0, result, offset, NonceLength); offset += NonceLength;
            Buffer.BlockCopy(tag, 0, result, offset, TagLength); offset += TagLength;
            Buffer.BlockCopy(ciphertext, 0, result, offset, ciphertext.Length);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    public static AppSnapshot Decrypt(byte[] backup, string passphrase)
    {
        if (backup.Length > MaxBackupBytes + 128) throw new InvalidDataException("Резервная копия превышает допустимый размер.");
        var headerLength = Magic.Length + 1 + SaltLength + NonceLength + TagLength;
        if (backup.Length < headerLength || !backup.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new InvalidDataException("Это не резервная копия Tornex (.nxb).");
        var offset = Magic.Length;
        var version = backup[offset++];
        if (version != FormatVersion) throw new InvalidDataException($"Версия резервной копии {version} не поддерживается.");
        var salt = backup.AsSpan(offset, SaltLength).ToArray(); offset += SaltLength;
        var nonce = backup.AsSpan(offset, NonceLength).ToArray(); offset += NonceLength;
        var tag = backup.AsSpan(offset, TagLength).ToArray(); offset += TagLength;
        var ciphertext = backup.AsSpan(offset).ToArray();
        var plaintext = new byte[ciphertext.Length];
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, KeyLength);
        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, Magic.Concat(new[] { FormatVersion }).ToArray());
            var snapshot = JsonSerializer.Deserialize<AppSnapshot>(plaintext, JsonOptions)
                ?? throw new InvalidDataException("В резервной копии нет данных профилей.");
            snapshot.Nodes ??= [];
            snapshot.Subscriptions ??= [];
            snapshot.Settings ??= new AppSettings();
            snapshot.Settings.DirectDomains ??= [];
            snapshot.Settings.ProxyDomains ??= [];
            snapshot.Settings.BlockedDomains ??= [];
            snapshot.Settings.QuicMode ??= "proxy";
            if (snapshot.Subscriptions.Any(s => s is null))
                throw new InvalidDataException("В резервной копии обнаружена пустая запись подписки.");
            foreach (var subscription in snapshot.Subscriptions) subscription.NodeIds ??= [];
            ValidateSnapshot(snapshot);
            return snapshot;
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Неверная парольная фраза либо резервная копия повреждена.", ex);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("Содержимое резервной копии повреждено.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(ciphertext);
            CryptographicOperations.ZeroMemory(tag);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    private static void ValidatePassphrase(string passphrase)
    {
        if (string.IsNullOrWhiteSpace(passphrase) || passphrase.Length < 12)
            throw new ArgumentException("Для резервной копии используйте парольную фразу длиной не менее 12 символов.");
    }

    private static void ValidateSnapshot(AppSnapshot snapshot)
    {
        if (snapshot.Nodes is null || snapshot.Subscriptions is null || snapshot.Settings is null)
            throw new InvalidDataException("Структура резервной копии неполная.");
        snapshot.Settings.DirectDomains ??= [];
        snapshot.Settings.ProxyDomains ??= [];
        snapshot.Settings.BlockedDomains ??= [];
        if (snapshot.Nodes.Count > 20_000 || snapshot.Subscriptions.Count > 1_000)
            throw new InvalidDataException("В резервной копии слишком много профилей или подписок.");
        if (snapshot.Settings.DirectDomains.Count > 200 || snapshot.Settings.ProxyDomains.Count > 200 || snapshot.Settings.BlockedDomains.Count > 200)
            throw new InvalidDataException("В резервной копии превышено допустимое число доменных правил.");
        if (snapshot.Nodes.Any(n => n is null || string.IsNullOrWhiteSpace(n.RawConfig) || n.RawConfig.Length > 1_500_000 ||
            string.IsNullOrWhiteSpace(n.Name) || string.IsNullOrWhiteSpace(n.Protocol)))
            throw new InvalidDataException("В резервной копии обнаружен некорректный профиль.");
        if (snapshot.Subscriptions.Any(s => s is null || string.IsNullOrWhiteSpace(s.Url) || s.Url.Length > 8192 ||
            !Uri.TryCreate(s.Url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps))
            throw new InvalidDataException("В резервной копии обнаружена некорректная или не-HTTPS подписка.");
    }
}
