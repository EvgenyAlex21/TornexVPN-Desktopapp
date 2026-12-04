using System.Buffers.Binary;
using System.IO.Compression;
using System.Text;
using ZXing;
using ZXing.Common;

namespace TornexVPN.Desktop.Core;

/// <summary>Creates a portable PNG QR image using the same raw profile payload as Android.</summary>
public static class QrCodePngEncoder
{
    private static readonly byte[] PngSignature = [137, 80, 78, 71, 13, 10, 26, 10];

    public static byte[] Encode(string payload, int size = 640)
    {
        if (string.IsNullOrWhiteSpace(payload))
            throw new ArgumentException("QR payload is empty.", nameof(payload));
        if (Encoding.UTF8.GetByteCount(payload) > 2300)
            throw new InvalidDataException("Профиль слишком большой для QR-кода. Экспортируйте конфигурацию в файл.");
        if (size is < 128 or > 2048)
            throw new ArgumentOutOfRangeException(nameof(size));

        var hints = new Dictionary<EncodeHintType, object>
        {
            [EncodeHintType.MARGIN] = 3,
            [EncodeHintType.CHARACTER_SET] = "UTF-8",
            [EncodeHintType.ERROR_CORRECTION] = ZXing.QrCode.Internal.ErrorCorrectionLevel.M
        };
        var matrix = new MultiFormatWriter().encode(payload, BarcodeFormat.QR_CODE, size, size, hints);
        var width = matrix.Width;
        var height = matrix.Height;
        var rowBytes = checked(width * 3);
        var raw = new byte[checked((rowBytes + 1) * height)];

        for (var y = 0; y < height; y++)
        {
            var row = y * (rowBytes + 1);
            raw[row] = 0; // PNG filter: None
            for (var x = 0; x < width; x++)
            {
                var value = matrix[x, y] ? (byte)0 : (byte)255;
                var offset = row + 1 + x * 3;
                raw[offset] = value;
                raw[offset + 1] = value;
                raw[offset + 2] = value;
            }
        }

        byte[] compressed;
        using (var compressedStream = new MemoryStream())
        {
            using (var zlib = new ZLibStream(compressedStream, CompressionLevel.Optimal, leaveOpen: true))
                zlib.Write(raw, 0, raw.Length);
            compressed = compressedStream.ToArray();
        }

        using var png = new MemoryStream();
        png.Write(PngSignature);
        var ihdr = new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(0, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(4, 4), height);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // truecolour RGB
        ihdr[10] = 0;
        ihdr[11] = 0;
        ihdr[12] = 0;
        WriteChunk(png, "IHDR", ihdr);
        WriteChunk(png, "IDAT", compressed);
        WriteChunk(png, "IEND", []);
        return png.ToArray();
    }

    private static void WriteChunk(Stream destination, string type, byte[] data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        destination.Write(length);
        var typeBytes = Encoding.ASCII.GetBytes(type);
        destination.Write(typeBytes);
        destination.Write(data);
        var crc = 0xFFFFFFFFu;
        foreach (var value in typeBytes) crc = UpdateCrc(crc, value);
        foreach (var value in data) crc = UpdateCrc(crc, value);
        Span<byte> crcBytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBytes, crc ^ 0xFFFFFFFFu);
        destination.Write(crcBytes);
    }

    private static uint UpdateCrc(uint crc, byte value)
    {
        crc ^= value;
        for (var bit = 0; bit < 8; bit++)
            crc = (crc & 1) != 0 ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
        return crc;
    }
}
