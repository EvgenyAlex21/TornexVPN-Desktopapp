using System.Windows.Media;
using System.Windows.Media.Imaging;
using QRCoder;
using ZXing;
using ZXing.Common;

namespace TornexVPN.Desktop.Services;

public static class QrCodeService
{
    public static byte[] CreatePng(string payload, int pixelsPerModule = 9)
    {
        if (string.IsNullOrWhiteSpace(payload)) throw new ArgumentException("QR payload is empty.", nameof(payload));
        if (System.Text.Encoding.UTF8.GetByteCount(payload) > 2100)
            throw new InvalidDataException("Профиль слишком большой для QR-кода. Экспортируйте его ссылкой или файлом конфигурации.");
        using var generator = new QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, QRCodeGenerator.ECCLevel.M);
        var png = new PngByteQRCode(data);
        return png.GetGraphic(pixelsPerModule);
    }

    public static string DecodeImage(string path)
    {
        using var stream = File.OpenRead(path);
        var decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
        var frame = decoder.Frames.FirstOrDefault() ?? throw new InvalidDataException("В файле изображения нет кадра.");
        if (frame.PixelWidth is < 1 or > 8000 || frame.PixelHeight is < 1 or > 8000 || (long)frame.PixelWidth * frame.PixelHeight > 25_000_000)
            throw new InvalidDataException("Размер изображения QR-кода вне допустимого диапазона (максимум 25 мегапикселей).");

        var rgb = new FormatConvertedBitmap(frame, PixelFormats.Rgb24, null, 0);
        var stride = checked(rgb.PixelWidth * 3);
        var bytes = new byte[checked(stride * rgb.PixelHeight)];
        rgb.CopyPixels(bytes, stride, 0);
        var luminance = new RGBLuminanceSource(bytes, rgb.PixelWidth, rgb.PixelHeight, RGBLuminanceSource.BitmapFormat.RGB24);
        var reader = new BarcodeReaderGeneric { Options = new DecodingOptions { TryHarder = true, PossibleFormats = [BarcodeFormat.QR_CODE] } };
        var result = reader.Decode(luminance);
        if (result is null || string.IsNullOrWhiteSpace(result.Text)) throw new InvalidDataException("QR-код не найден или не удалось прочитать его содержимое.");
        if (System.Text.Encoding.UTF8.GetByteCount(result.Text) > 1_500_000)
            throw new InvalidDataException("Данные QR превышают лимит импорта Tornex.");
        return result.Text;
    }
}
