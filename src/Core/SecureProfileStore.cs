using System.Security.Cryptography;
using System.Buffers.Binary;
using System.Text;
using System.Text.Json;

namespace TornexVPN.Desktop.Core;

/// <summary>
/// Windows counterpart of the Android encrypted profile store.
/// The 256-bit data key is protected by Windows DPAPI for the current Windows user;
/// profile data itself is encrypted with AES-256-GCM.
/// </summary>
public sealed class SecureProfileStore
{
    private static readonly byte[] Magic = "TNXVAULT1"u8.ToArray();
    private static readonly byte[] Aad = "TornexVPN/Windows/Vault/v1"u8.ToArray();
    // Exact Android EncryptedBackup header: NXBK001\0 + big-endian PBKDF2 rounds + salt + IV.
    private static readonly byte[] BackupMagic = [0x4E, 0x58, 0x42, 0x4B, 0x30, 0x30, 0x31, 0x00];
    private const int BackupIterations = 310_000;
    private const int BackupMinIterations = 200_000;
    private const int BackupMaxIterations = 1_000_000;
    private const int BackupMaxPlaintext = 4 * 1024 * 1024;
    private const int MaxVaultPlaintext = 16 * 1024 * 1024;
    private const int BackupHeaderLength = 8 + 4 + 16 + 12;
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };
    private readonly SemaphoreSlim _gate = new(1, 1);

    public string DataDirectory { get; }
    private string VaultPath => Path.Combine(DataDirectory, "vault.dat");
    private string KeyPath => Path.Combine(DataDirectory, "vault.key.dpapi");

    public SecureProfileStore()
    {
        var root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        DataDirectory = Path.Combine(root, "TornexVPN");
        Directory.CreateDirectory(DataDirectory);
    }

    public async Task<AppSnapshot> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            RecoverInterruptedRestore();
            if (!File.Exists(VaultPath))
                return new AppSnapshot();

            if (!File.Exists(KeyPath))
                throw new CryptographicException("Не найден DPAPI-ключ хранилища. Данные не будут перезаписаны. Восстановите резервную копию .nxb.");

            var blob = await File.ReadAllBytesAsync(VaultPath, cancellationToken);
            if (blob.Length < Magic.Length + 12 + 16 || blob.Length > MaxVaultPlaintext + Magic.Length + 12 + 16 || !blob.AsSpan(0, Magic.Length).SequenceEqual(Magic))
                throw new CryptographicException("Файл защищённого хранилища повреждён или имеет неизвестный формат.");

            var key = UnprotectKey(await File.ReadAllBytesAsync(KeyPath, cancellationToken));
            try
            {
                var nonce = blob.AsSpan(Magic.Length, 12);
                var tag = blob.AsSpan(Magic.Length + 12, 16);
                var cipher = blob.AsSpan(Magic.Length + 28);
                var plain = new byte[cipher.Length];
                using var aes = new AesGcm(key, 16);
                aes.Decrypt(nonce, cipher, tag, plain, Aad);
                var snapshot = JsonSerializer.Deserialize<AppSnapshot>(plain, JsonOptions)
                    ?? throw new CryptographicException("В хранилище отсутствует снимок приложения.");
                snapshot.Nodes ??= [];
                snapshot.Subscriptions ??= [];
                snapshot.Settings ??= new AppSettings();
                return snapshot;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
            }
        }
        finally { _gate.Release(); }
    }

    public async Task SaveAsync(AppSnapshot snapshot, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var key = await GetOrCreateKeyAsync(cancellationToken);
            try
            {
                var plain = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
                if (plain.Length > MaxVaultPlaintext)
                    throw new InvalidDataException("Хранилище превышает допустимый размер 16 МиБ.");
                var nonce = RandomNumberGenerator.GetBytes(12);
                var cipher = new byte[plain.Length];
                var tag = new byte[16];
                using (var aes = new AesGcm(key, 16))
                    aes.Encrypt(nonce, plain, cipher, tag, Aad);

                var blob = new byte[Magic.Length + nonce.Length + tag.Length + cipher.Length];
                Magic.CopyTo(blob, 0);
                nonce.CopyTo(blob, Magic.Length);
                tag.CopyTo(blob, Magic.Length + nonce.Length);
                cipher.CopyTo(blob, Magic.Length + nonce.Length + tag.Length);
                await WriteAtomicAsync(VaultPath, blob, cancellationToken);
                CryptographicOperations.ZeroMemory(plain);
                CryptographicOperations.ZeroMemory(cipher);
            }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
        finally { _gate.Release(); }
    }

    public async Task ExportBackupAsync(string path, string passphrase, CancellationToken cancellationToken = default)
    {
        if (passphrase.Length is < 12 or > 128)
            throw new ArgumentException("Пароль резервной копии должен содержать от 12 до 128 символов.", nameof(passphrase));
        var snapshot = await LoadAsync(cancellationToken);
        var plain = AndroidSnapshotCodec.Serialize(snapshot);
        if (plain.Length is < 1 or > BackupMaxPlaintext)
            throw new InvalidDataException("Размер резервной копии должен быть от 1 байта до 4 МиБ.");

        var salt = RandomNumberGenerator.GetBytes(16);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var header = new byte[BackupHeaderLength];
        BackupMagic.CopyTo(header, 0);
        BinaryPrimitives.WriteInt32BigEndian(header.AsSpan(8, 4), BackupIterations);
        salt.CopyTo(header, 12);
        nonce.CopyTo(header, 28);
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, BackupIterations, HashAlgorithmName.SHA256, 32);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Encrypt(nonce, plain, cipher, tag, header);
            var output = header.Concat(cipher).Concat(tag).ToArray();
            if (output.Length > BackupMaxPlaintext + 128)
                throw new InvalidDataException("Резервная копия превышает допустимый размер 4 МиБ + заголовок.");
            await WriteAtomicAsync(path, output, cancellationToken);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
        }
    }

    public async Task ImportBackupAsync(string path, string passphrase, CancellationToken cancellationToken = default)
    {
        if (passphrase.Length is < 12 or > 128)
            throw new ArgumentException("Пароль резервной копии должен содержать от 12 до 128 символов.", nameof(passphrase));
        var blob = await File.ReadAllBytesAsync(path, cancellationToken);
        if (blob.Length < BackupHeaderLength + 16 || blob.Length > BackupMaxPlaintext + 128 ||
            !blob.AsSpan(0, BackupMagic.Length).SequenceEqual(BackupMagic))
            throw new CryptographicException("Это не резервная копия Tornex .nxb либо файл повреждён.");

        var iterations = BinaryPrimitives.ReadInt32BigEndian(blob.AsSpan(8, 4));
        if (iterations is < BackupMinIterations or > BackupMaxIterations)
            throw new CryptographicException("Параметры шифрования резервной копии не поддерживаются.");
        // Materialize the authenticated header and payload slices as byte arrays. This
        // keeps ref-struct spans out of this async method across the restore await.
        var header = blob.AsSpan(0, BackupHeaderLength).ToArray();
        var salt = blob.AsSpan(12, 16).ToArray();
        var nonce = blob.AsSpan(28, 12).ToArray();
        var cipherLength = blob.Length - BackupHeaderLength - 16;
        var cipher = blob.AsSpan(BackupHeaderLength, cipherLength).ToArray();
        var tag = blob.AsSpan(blob.Length - 16, 16).ToArray();
        var key = Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, iterations, HashAlgorithmName.SHA256, 32);
        var plain = new byte[cipherLength];
        try
        {
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, cipher, tag, plain, header);
            var snapshot = AndroidSnapshotCodec.Deserialize(plain);
            await RestoreSnapshotAsync(snapshot, cancellationToken);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Не удалось расшифровать резервную копию. Проверьте пароль или целостность файла.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);
            CryptographicOperations.ZeroMemory(salt);
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(header);
            CryptographicOperations.ZeroMemory(cipher);
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    /// <summary>
    /// A password-protected backup is an explicit recovery path. It may replace a lost
    /// DPAPI key, unlike ordinary SaveAsync, which never silently recreates that key.
    /// A small transaction marker lets startup roll back an interrupted two-file swap.
    /// </summary>
    private async Task RestoreSnapshotAsync(AppSnapshot snapshot, CancellationToken cancellationToken)
    {
        await _gate.WaitAsync(cancellationToken);
        var transaction = Path.Combine(DataDirectory, "restore.in-progress");
        var committed = Path.Combine(DataDirectory, "restore.committed");
        var keyNew = KeyPath + ".restore-new";
        var vaultNew = VaultPath + ".restore-new";
        var keyOld = KeyPath + ".restore-old";
        var vaultOld = VaultPath + ".restore-old";
        var dataKey = RandomNumberGenerator.GetBytes(32);
        byte[]? plain = null;
        byte[]? cipher = null;
        try
        {
            plain = JsonSerializer.SerializeToUtf8Bytes(snapshot, JsonOptions);
            if (plain.Length > MaxVaultPlaintext)
                throw new InvalidDataException("Хранилище превышает допустимый размер 16 МиБ.");
            var nonce = RandomNumberGenerator.GetBytes(12);
            cipher = new byte[plain.Length];
            var tag = new byte[16];
            using (var aes = new AesGcm(dataKey, 16))
                aes.Encrypt(nonce, plain, cipher, tag, Aad);

            var blob = new byte[Magic.Length + nonce.Length + tag.Length + cipher.Length];
            Magic.CopyTo(blob, 0);
            nonce.CopyTo(blob, Magic.Length);
            tag.CopyTo(blob, Magic.Length + nonce.Length);
            cipher.CopyTo(blob, Magic.Length + nonce.Length + tag.Length);

            if (File.Exists(KeyPath)) File.Copy(KeyPath, keyOld, overwrite: true);
            if (File.Exists(VaultPath)) File.Copy(VaultPath, vaultOld, overwrite: true);
            await File.WriteAllBytesAsync(keyNew, ProtectKey(dataKey), cancellationToken);
            await File.WriteAllBytesAsync(vaultNew, blob, cancellationToken);
            // Marker is written only after a complete rollback copy and both staged files exist.
            await File.WriteAllTextAsync(transaction, "restore", cancellationToken);

            File.Move(keyNew, KeyPath, overwrite: true);
            File.Move(vaultNew, VaultPath, overwrite: true);
            await File.WriteAllTextAsync(committed, "committed", cancellationToken);
            CleanupRestoreFiles(transaction, committed, keyNew, vaultNew, keyOld, vaultOld);
        }
        catch
        {
            RecoverInterruptedRestore();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
            if (cipher is not null) CryptographicOperations.ZeroMemory(cipher);
            _gate.Release();
        }
    }

    private void RecoverInterruptedRestore()
    {
        var transaction = Path.Combine(DataDirectory, "restore.in-progress");
        var committed = Path.Combine(DataDirectory, "restore.committed");
        var keyNew = KeyPath + ".restore-new";
        var vaultNew = VaultPath + ".restore-new";
        var keyOld = KeyPath + ".restore-old";
        var vaultOld = VaultPath + ".restore-old";
        if (!File.Exists(transaction))
        {
            CleanupRestoreFiles(keyNew, vaultNew, keyOld, vaultOld, committed);
            return;
        }

        if (!File.Exists(committed))
        {
            if (File.Exists(keyOld)) File.Copy(keyOld, KeyPath, overwrite: true);
            else if (File.Exists(KeyPath)) File.Delete(KeyPath);
            if (File.Exists(vaultOld)) File.Copy(vaultOld, VaultPath, overwrite: true);
            else if (File.Exists(VaultPath)) File.Delete(VaultPath);
        }
        CleanupRestoreFiles(transaction, committed, keyNew, vaultNew, keyOld, vaultOld);
    }

    private static void CleanupRestoreFiles(params string[] paths)
    {
        foreach (var path in paths)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }

    private async Task<byte[]> GetOrCreateKeyAsync(CancellationToken cancellationToken)
    {
        if (File.Exists(KeyPath))
            return UnprotectKey(await File.ReadAllBytesAsync(KeyPath, cancellationToken));
        if (File.Exists(VaultPath))
            throw new CryptographicException("Файл данных существует, но DPAPI-ключ отсутствует. Создание нового ключа запрещено.");

        var key = RandomNumberGenerator.GetBytes(32);
        var protectedKey = ProtectKey(key);
        await WriteAtomicAsync(KeyPath, protectedKey, cancellationToken);
        return key;
    }

    private static byte[] ProtectKey(byte[] key)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Защищённое хранилище Tornex использует Windows DPAPI.");
        return ProtectedData.Protect(
            key, "TornexVPN/Windows/DPAPI/v1"u8.ToArray(), DataProtectionScope.CurrentUser);
    }

    private static byte[] UnprotectKey(byte[] protectedKey)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Защищённое хранилище Tornex использует Windows DPAPI.");
        var key = ProtectedData.Unprotect(protectedKey, "TornexVPN/Windows/DPAPI/v1"u8.ToArray(), DataProtectionScope.CurrentUser);
        if (key.Length != 32)
            throw new CryptographicException("Некорректная длина ключа защищённого хранилища.");
        return key;
    }

    private static async Task WriteAtomicAsync(string destination, byte[] bytes, CancellationToken cancellationToken)
    {
        var temporary = destination + ".tmp";
        await File.WriteAllBytesAsync(temporary, bytes, cancellationToken);
        if (File.Exists(destination))
        {
            var backup = destination + ".old";
            File.Replace(temporary, destination, backup, ignoreMetadataErrors: true);
            try { File.Delete(backup); } catch { }
        }
        else File.Move(temporary, destination);
    }
}
