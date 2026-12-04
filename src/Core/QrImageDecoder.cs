using System.Runtime.InteropServices;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using ZXing;
using ZXing.Common;

namespace TornexVPN.Desktop.Core;

/// <summary>Decodes QR payloads from PNG/JPEG/BMP images selected by the user.</summary>
public static class QrImageDecoder
{
    public static string DecodeFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            throw new FileNotFoundException("Изображение QR-кода не найдено.", path);

        using var bitmap = new Bitmap(path);
        var size = bitmap.PixelSize;
        if (size.Width is < 32 or > 10000 || size.Height is < 32 or > 10000 ||
            (long)size.Width * size.Height > 20_000_000)
            throw new InvalidDataException("Недопустимый размер изображения QR-кода (максимум 20 Мп).");

        // Bitmap in Avalonia 12 is immutable and doesn't expose Lock(). CopyPixels is
        // the supported API for reading decoded bitmap data.
        var pixelFormat = bitmap.Format;
        if (pixelFormat != PixelFormat.Bgra8888 && pixelFormat != PixelFormat.Rgba8888)
            throw new NotSupportedException(
                $"Формат изображения {pixelFormat?.ToString() ?? "unknown"} не поддерживается для декодирования QR.");

        const int bytesPerPixel = 4;
        var stride = checked(size.Width * bytesPerPixel);
        var source = new byte[checked(stride * size.Height)];
        var pinned = GCHandle.Alloc(source, GCHandleType.Pinned);
        try
        {
            bitmap.CopyPixels(new Avalonia.PixelRect(size), pinned.AddrOfPinnedObject(), source.Length, stride);
        }
        finally
        {
            pinned.Free();
        }

        var rgb = new byte[checked(size.Width * size.Height * 3)];
        for (var y = 0; y < size.Height; y++)
        {
            var srcRow = y * stride;
            var dstRow = y * size.Width * 3;
            for (var x = 0; x < size.Width; x++)
            {
                var si = srcRow + x * bytesPerPixel;
                var di = dstRow + x * 3;
                if (pixelFormat == PixelFormat.Bgra8888)
                {
                    rgb[di] = source[si + 2];
                    rgb[di + 1] = source[si + 1];
                    rgb[di + 2] = source[si];
                }
                else
                {
                    rgb[di] = source[si];
                    rgb[di + 1] = source[si + 1];
                    rgb[di + 2] = source[si + 2];
                }
            }
        }

        var luminance = new RGBLuminanceSource(
            rgb, size.Width, size.Height, RGBLuminanceSource.BitmapFormat.RGB24);
        var reader = new BarcodeReaderGeneric
        {
            AutoRotate = true,
            Options = new DecodingOptions
            {
                TryHarder = true,
                PossibleFormats = new List<BarcodeFormat> { BarcodeFormat.QR_CODE }
            }
        };
        var result = reader.Decode(luminance);
        var payload = result?.Text?.Trim();
        if (string.IsNullOrWhiteSpace(payload))
            throw new InvalidDataException("В выбранном изображении не найден QR-код с данными.");
        if (payload.Length > 1_500_000)
            throw new InvalidDataException("Данные QR-кода превышают допустимый размер.");
        return payload;
    }
}
