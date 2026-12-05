using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Controls.Shapes;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Threading;

namespace TornexVPN.Desktop.UI;

/// <summary>
/// Дизайн-система Tornex. Значения палитр, радиусов, размеров и шрифтов перенесены 1:1 из Android
/// (NxTheme.kt / NxComponents.kt). 1 dp / 1 sp Android = 1 DIP Avalonia.
/// </summary>
internal static class Nx
{
    // ── Палитра (изменяемая, как Nx.* в Android) ───────────────────────────────────────────
    public static Color Bg, Surface, SurfaceHigh, Line, Text, Muted, Violet, Cyan, Green, Amber, Red;
    public static readonly Color OnBrand = Color.Parse("#FF0B0820");
    public static readonly Color OnPower = Color.Parse("#FF06070C");
    public static readonly Color NavSurface = Color.Parse("#F2141622");

    public static event Action? PaletteChanged;

    /// <summary>Масштаб шрифта, зеркалирующий Android uiFontScale.</summary>
    public static double FontScale { get; private set; } = 1.0;

    public static double ScaleFont(double size) => Math.Round(size * FontScale, 2);

    public static void ApplyFontScale(double scale) => FontScale = double.IsFinite(scale)
        ? Math.Clamp(scale, 0.85, 1.30)
        : 1.0;

    static Nx() => ApplyPalette(dark: true, themeMode: "dark");

    /// <summary>Эквивалент Nx.applyPalette(dark, themeMode).</summary>
    public static void ApplyPalette(bool dark, string themeMode)
    {
        switch (themeMode)
        {
            case "green":
                Set("#071A12", "#0D241A", "#163326", "#274A37", "#E7F2E9", "#9BB2A3", "#B8E34F", "#5CC8B0", "#B8E34F", "#F3C75B", "#FF7777");
                break;
            case "dendi":
                Set("#171006", "#251907", "#38240B", "#5C3C0B", "#FFF3D6", "#CAB78F", "#F7B51B", "#5AA6D9", "#B9D64C", "#F7B51B", "#E66B55");
                break;
            case "amoled":
                Set("#000000", "#050505", "#101010", "#202020", "#F4F4F4", "#9A9A9A", "#8B7BFF", "#22D3EE", "#34D399", "#FBBF24", "#FB7185");
                break;
            default:
                if (dark)
                    Set("#07080D", "#11131C", "#181B27", "#242839", "#F2F3F8", "#8A90A6", "#8B7BFF", "#22D3EE", "#34D399", "#FBBF24", "#FB7185");
                else
                    Set("#F5F6FA", "#FFFFFF", "#EEF0F7", "#D8DCE8", "#171927", "#626A7C", "#6655D8", "#087F9C", "#13865D", "#9A6500", "#CE4560");
                break;
        }
        PaletteChanged?.Invoke();
    }

    /// <summary>Desktop analogue of Material You: use the Windows system highlight/accent color.</summary>
    public static void ApplySystemAccent(Color accent)
    {
        // Avoid near-black or near-white system colors that would disappear on either theme.
        var luminance = (0.2126 * accent.R + 0.7152 * accent.G + 0.0722 * accent.B) / 255.0;
        if (luminance < 0.18 || luminance > 0.88) return;
        Violet = accent;
        // Keep the secondary hue readable and distinct while following the system accent.
        Cyan = Color.FromRgb(
            (byte)Math.Clamp((accent.R * 0.45) + (0x22 * 0.55), 0, 255),
            (byte)Math.Clamp((accent.G * 0.45) + (0xD3 * 0.55), 0, 255),
            (byte)Math.Clamp((accent.B * 0.45) + (0xEE * 0.55), 0, 255));
        PaletteChanged?.Invoke();
    }

    private static void Set(string bg, string surface, string high, string line, string text, string muted,
        string violet, string cyan, string green, string amber, string red)
    {
        Bg = Color.Parse(bg); Surface = Color.Parse(surface); SurfaceHigh = Color.Parse(high); Line = Color.Parse(line);
        Text = Color.Parse(text); Muted = Color.Parse(muted); Violet = Color.Parse(violet); Cyan = Color.Parse(cyan);
        Green = Color.Parse(green); Amber = Color.Parse(amber); Red = Color.Parse(red);
    }

    // ── Вспомогательные функции ────────────────────────────────────────────────────────────
    public static IBrush B(Color c) => new SolidColorBrush(c);
    public static Color A(Color c, double alpha) => Color.FromArgb((byte)Math.Clamp(Math.Round(alpha * 255), 0, 255), c.R, c.G, c.B);

    /// <summary>Brush.linearGradient(listOf(Violet, Cyan)) — по диагонали.</summary>
    public static LinearGradientBrush Brand() => Diagonal(Violet, Cyan);

    public static LinearGradientBrush Diagonal(Color from, Color to) => new()
    {
        StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
        EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
        GradientStops = [new GradientStop(from, 0), new GradientStop(to, 1)]
    };

    public static Color ProtocolColor(string protocol) => protocol.ToUpperInvariant() switch
    {
        "VLESS" => Violet,
        "VMESS" => Cyan,
        "TROJAN" => Amber,
        "SHADOWSOCKS" or "SS" => Green,
        "WIREGUARD" => Color.Parse("#FFF472B6"),
        "HYSTERIA2" or "HY2" or "TUIC" => Color.Parse("#FFFB923C"),
        _ => Muted
    };

    // ── Форматирование (MainActivity.kt: formatDuration/formatBytes/formatRate) ────────────
    public static string FormatDuration(TimeSpan span)
    {
        var seconds = (long)Math.Max(0, span.TotalSeconds);
        return $"{seconds / 3600:00}:{seconds % 3600 / 60:00}:{seconds % 60:00}";
    }

    public static string FormatBytes(long value)
    {
        if (value < 1024) return $"{value} Б";
        string[] units = ["КБ", "МБ", "ГБ", "ТБ"];
        double amount = value;
        var unit = -1;
        while (amount >= 1024.0 && unit < units.Length - 1) { amount /= 1024.0; unit++; }
        return string.Format(System.Globalization.CultureInfo.CurrentCulture, "{0:0.0} {1}", amount, units[unit]);
    }

    public static string FormatRate(long value) => FormatBytes(value) + "/с";

    // ── Базовые текстовые элементы ─────────────────────────────────────────────────────────
    public static TextBlock Label(string text, double size, Color color, FontWeight? weight = null, double letterSpacing = 0,
        int maxLines = 0, bool ellipsis = false, bool wrap = false)
    {
        var tb = new TextBlock
        {
            Text = text,
            FontSize = ScaleFont(size),
            Foreground = B(color),
            FontWeight = weight ?? FontWeight.Normal,
            LetterSpacing = letterSpacing,
            TextWrapping = wrap ? TextWrapping.Wrap : TextWrapping.NoWrap
        };
        if (maxLines > 0) tb.MaxLines = maxLines;
        if (ellipsis) tb.TextTrimming = TextTrimming.CharacterEllipsis;
        return tb;
    }

    // ── Иконки (Material Icons, viewBox 24×24 — те же, что использует Android) ─────────────
    public static class Icons
    {
        public const string Home = "M10 20v-6h4v6h5v-8h3L12 3 2 12h3v8z";
        public const string Public = "M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1 17.93c-3.95-.49-7-3.85-7-7.93 0-.62.08-1.21.21-1.79L9 15v1c0 1.1.9 2 2 2v1.93zm6.9-2.54c-.26-.81-1-1.39-1.9-1.39h-1v-3c0-.55-.45-1-1-1H8v-2h2c.55 0 1-.45 1-1V7h2c1.1 0 2-.9 2-2v-.41c2.93 1.19 5 4.06 5 7.41 0 2.08-.8 3.97-2.1 5.39z";
        public const string Store = "M20 4H4v2h16V4zm1 10v-2l-1-5H4l-1 5v2h1v6h10v-6h4v6h2v-6h1zm-9 4H6v-4h6v4z";
        public const string Tune = "M3 17v2h6v-2H3zM3 5v2h10V5H3zm10 16v-2h8v-2h-8v-2h-2v6h2zM7 9v2H3v2h4v2h2V9H7zm14 4v-2H11v2h10zm-6-4h2V7h4V5h-4V3h-2v6z";
        public const string Settings = "M19.14 12.94c.04-.3.06-.61.06-.94 0-.32-.02-.64-.07-.94l2.03-1.58c.18-.14.23-.41.12-.61l-1.92-3.32c-.12-.22-.37-.29-.59-.22l-2.39.96c-.5-.38-1.03-.7-1.62-.94l-.36-2.54c-.04-.24-.24-.41-.48-.41h-3.84c-.24 0-.43.17-.47.41l-.36 2.54c-.59.24-1.13.57-1.62.94l-2.39-.96c-.22-.08-.47 0-.59.22L2.74 8.87c-.12.21-.08.47.12.61l2.03 1.58c-.05.3-.09.63-.09.94s.02.64.07.94l-2.03 1.58c-.18.14-.23.41-.12.61l1.92 3.32c.12.22.37.29.59.22l2.39-.96c.5.38 1.03.7 1.62.94l.36 2.54c.05.24.24.41.48.41h3.84c.24 0 .44-.17.47-.41l.36-2.54c.59-.24 1.13-.56 1.62-.94l2.39.96c.22.08.47 0 .59-.22l1.92-3.32c.12-.22.07-.47-.12-.61l-2.01-1.58zM12 15.6c-1.98 0-3.6-1.62-3.6-3.6s1.62-3.6 3.6-3.6 3.6 1.62 3.6 3.6-1.62 3.6-3.6 3.6z";
        public const string Shield = "M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z";
        public const string Speed = "M20.38 8.57l-1.23 1.85a8 8 0 0 1-.22 7.58H5.07A8 8 0 0 1 15.58 6.85l1.85-1.23A10 10 0 0 0 3.35 19a2 2 0 0 0 1.72 1h13.85a2 2 0 0 0 1.74-1 10 10 0 0 0-.27-10.44zm-9.79 6.84a2 2 0 0 0 2.83 0l5.66-8.49-8.49 5.66a2 2 0 0 0 0 2.83z";
        public const string ChevronRight = "M10 6L8.59 7.41 13.17 12l-4.58 4.59L10 18l6-6z";
        public const string ArrowDownward = "M20 12l-1.41-1.41L13 16.17V4h-2v12.17l-5.58-5.59L4 12l8 8 8-8z";
        public const string ArrowUpward = "M4 12l1.41 1.41L11 7.83V20h2V7.83l5.58 5.59L20 12l-8-8-8 8z";
        public const string Add = "M19 13h-6v6h-2v-6H5v-2h6V5h2v6h6v2z";
        public const string FolderOpen = "M20 6h-8l-2-2H4c-1.1 0-1.99.9-1.99 2L2 18c0 1.1.9 2 2 2h16c1.1 0 2-.9 2-2V8c0-1.1-.9-2-2-2zm0 12H4V8h16v10z";
        public const string Lock = "M18 8h-1V6c0-2.76-2.24-5-5-5S7 3.24 7 6v2H6c-1.1 0-2 .9-2 2v10c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V10c0-1.1-.9-2-2-2zm-6 9c-1.1 0-2-.9-2-2s.9-2 2-2 2 .9 2 2-.9 2-2 2zm3.1-9H8.9V6c0-1.71 1.39-3.1 3.1-3.1 1.71 0 3.1 1.39 3.1 3.1v2z";
        public const string Router = "M20.2 5.9l.8-.8C19.6 3.7 17.8 3 16 3s-3.6.7-5 2.1l.8.8C13 4.8 14.5 4.2 16 4.2s3 .6 4.2 1.7zm-.9.8c-.9-.9-2.1-1.4-3.3-1.4s-2.4.5-3.3 1.4l.8.8c.7-.7 1.6-1 2.5-1 .9 0 1.8.3 2.5 1l.8-.8zM19 13h-2V9h-2v4H5c-1.1 0-2 .9-2 2v4c0 1.1.9 2 2 2h14c1.1 0 2-.9 2-2v-4c0-1.1-.9-2-2-2zM8 18H6v-2h2v2zm3.5 0h-2v-2h2v2zm3.5 0h-2v-2h2v2z";
        public const string PowerSettingsNew = "M13 3h-2v10h2V3zm4.83 2.17l-1.42 1.42C17.99 7.86 19 9.81 19 12c0 3.87-3.13 7-7 7s-7-3.13-7-7c0-2.19 1.01-4.14 2.58-5.42L6.17 5.17C4.23 6.82 3 9.26 3 12c0 4.97 4.03 9 9 9s9-4.03 9-9c0-2.74-1.23-5.18-3.17-6.83z";
        public const string Search = "M15.5 14h-.79l-.28-.27A6.471 6.471 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z";
    }

    /// <summary>Иконка Material (24×24) нужного размера и цвета.</summary>
    public static Control Icon(string pathData, Color color, double size = 24)
    {
        var path = new Avalonia.Controls.Shapes.Path
        {
            Data = Geometry.Parse(pathData),
            Fill = B(color),
            Width = 24,
            Height = 24,
            Stretch = Stretch.None
        };
        return new Viewbox { Width = size, Height = size, Child = path, Stretch = Stretch.Uniform };
    }

    // ── Интерактивность (курсор «рука» + hover) ────────────────────────────────────────────
    private static void MakeClickable(Border target, Action onClick, Func<bool>? enabled = null)
    {
        // A Border is not a ButtonBase: relying on InitialPressMouseButton in PointerReleased
        // loses clicks on some Windows/Avalonia pointer paths. Capture the pointer on press and
        // pair the release with that press; this also makes touch/pen input deterministic.
        var armed = false;
        target.Focusable = true;
        target.Cursor = new Cursor(StandardCursorType.Hand);
        target.Background ??= Brushes.Transparent;
        target.PointerEntered += (_, _) =>
        {
            if (enabled != null && !enabled()) return;
            target.Opacity = 0.92;
        };
        target.PointerExited += (_, _) => { if (!armed) target.Opacity = 1; };
        target.PointerPressed += (_, e) =>
        {
            if (enabled != null && !enabled()) return;
            if (!e.GetCurrentPoint(target).Properties.IsLeftButtonPressed) return;
            armed = true;
            e.Pointer.Capture(target);
            target.Opacity = 0.8;
            e.Handled = true;
        };
        target.PointerReleased += (_, e) =>
        {
            var shouldClick = armed && new Rect(target.Bounds.Size).Contains(e.GetPosition(target));
            armed = false;
            e.Pointer.Capture(null);
            target.Opacity = 1;
            if (shouldClick && (enabled == null || enabled())) onClick();
            if (shouldClick) e.Handled = true;
        };
        target.PointerCaptureLost += (_, _) =>
        {
            // Horizontal chip-rail dragging may take capture from this clickable border.
            // Disarm it so the next normal click starts from a clean state.
            armed = false;
            target.Opacity = 1;
        };
        target.KeyDown += (_, e) =>
        {
            if ((e.Key == Key.Enter || e.Key == Key.Space) && (enabled == null || enabled()))
            {
                onClick();
                e.Handled = true;
            }
        };
    }

    private static Button NavButton(Control content, Action onClick)
    {
        var button = new Button
        {
            Content = content,
            Background = Brushes.Transparent,
            BorderBrush = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            Padding = new Thickness(0),
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            VerticalContentAlignment = VerticalAlignment.Stretch,
            Cursor = new Cursor(StandardCursorType.Hand),
            Focusable = true
        };
        button.Click += (_, _) => onClick();
        return button;
    }

    // ── NxCard ─────────────────────────────────────────────────────────────────────────────
    public static Border Card(Control content, Action? onClick = null, Color? borderColor = null,
        Color? container = null, double padding = 16)
    {
        var card = new Border
        {
            CornerRadius = new CornerRadius(22),
            Background = B(container ?? Surface),
            BorderBrush = B(borderColor ?? Line),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(padding),
            Child = content,
            ClipToBounds = true
        };
        if (onClick != null) MakeClickable(card, onClick);
        return card;
    }

    public static StackPanel Column(double spacing = 0, params Control[] children)
    {
        var panel = new StackPanel { Orientation = Orientation.Vertical, Spacing = spacing };
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }

    public static StackPanel Row(double spacing = 0, params Control[] children)
    {
        var panel = new StackPanel { Orientation = Orientation.Horizontal, Spacing = spacing, VerticalAlignment = VerticalAlignment.Center };
        foreach (var child in children) panel.Children.Add(child);
        return panel;
    }

    // ── NxPill ─────────────────────────────────────────────────────────────────────────────
    public static Border Pill(string text, Color color) => new()
    {
        CornerRadius = new CornerRadius(50),
        Background = B(A(color, 0.14)),
        Padding = new Thickness(9, 3),
        Child = Label(text, 10, color, FontWeight.SemiBold, 0.4)
    };


    /// <summary>Android-подобный selectable chip для фильтров и вкладок.</summary>
    public static Border Chip(string text, bool selected, Action onClick, Color? accent = null)
    {
        var tint = accent ?? Violet;
        var label = Label(text, 12, selected ? Text : Muted, selected ? FontWeight.SemiBold : FontWeight.Medium);
        label.HorizontalAlignment = HorizontalAlignment.Center;
        label.VerticalAlignment = VerticalAlignment.Center;
        var chip = new Border
        {
            CornerRadius = new CornerRadius(22),
            Background = B(selected ? SurfaceHigh : Surface),
            BorderBrush = B(selected ? A(tint, 0.56) : Line),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(15, 9),
            Child = label,
            MinHeight = 38
        };
        MakeClickable(chip, onClick);
        return chip;
    }

    /// <summary>Короткий fade + slide, используемый при смене экранов и открытии диалогов.</summary>
    public static void AnimateIn(Control control, int durationMs = 220, double offsetY = 10)
    {
        control.Opacity = 0;
        control.RenderTransformOrigin = new RelativePoint(0.5, 0.5, RelativeUnit.Relative);
        control.RenderTransform = new TranslateTransform(0, offsetY);
        var started = DateTime.UtcNow;
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(16) };
        timer.Tick += (_, _) =>
        {
            var progress = Math.Clamp((DateTime.UtcNow - started).TotalMilliseconds / Math.Max(1, durationMs), 0, 1);
            var eased = 1 - Math.Pow(1 - progress, 3);
            control.Opacity = eased;
            control.RenderTransform = new TranslateTransform(0, offsetY * (1 - eased));
            if (progress >= 1)
            {
                timer.Stop();
                control.Opacity = 1;
                control.RenderTransform = new TranslateTransform(0, 0);
            }
        };
        timer.Start();
    }

    // ── NxScreenTitle / NxSectionLabel ─────────────────────────────────────────────────────
    public static Control ScreenTitle(string title, string? subtitle = null)
    {
        var col = new StackPanel { Margin = new Thickness(0, 8, 0, 4) };
        col.Children.Add(Label(title, 28, Text, FontWeight.Bold));
        if (subtitle != null)
        {
            var sub = Label(subtitle, 13, Muted);
            sub.Margin = new Thickness(0, 2, 0, 0);
            col.Children.Add(sub);
        }
        return col;
    }

    public static Control SectionLabel(string text)
    {
        var l = Label(text.ToUpperInvariant(), 11, Muted, FontWeight.SemiBold, 1.2);
        l.Margin = new Thickness(4, 8, 0, 0);
        return l;
    }

    // ── Кнопки ─────────────────────────────────────────────────────────────────────────────
    public static Border PrimaryButton(string text, Action onClick, string? icon = null, bool enabled = true, bool loading = false)
    {
        var tint = enabled ? OnBrand : Muted;
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Spacing = 8 };
        if (loading) row.Children.Add(new Spinner(18, tint));
        else if (icon != null) row.Children.Add(Icon(icon, tint, 18));
        var label = Label(text, 14, tint, FontWeight.Bold, wrap: true, maxLines: 2);
        label.HorizontalAlignment = HorizontalAlignment.Center;
        label.TextAlignment = TextAlignment.Center;
        row.Children.Add(label);
        // Симметричные боковые колонки удерживают группу иконка+текст ровно по центру,
        // даже если ширина кнопки меняется на адаптивном макете.
        var centered = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,*"), HorizontalAlignment = HorizontalAlignment.Stretch };
        Grid.SetColumn(row, 1);
        centered.Children.Add(row);
        var b = new Border
        {
            Height = 50,
            CornerRadius = new CornerRadius(16),
            Padding = new Thickness(18, 0),
            Background = enabled ? Brand() : B(SurfaceHigh),
            Child = centered
        };
        if (enabled) MakeClickable(b, onClick);
        return b;
    }

    public static Border GhostButton(string text, Action onClick, string? icon = null, bool enabled = true,
        Color? color = null, bool loading = false)
    {
        var tint = enabled ? (color ?? Text) : Muted;
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Center, VerticalAlignment = VerticalAlignment.Center, Spacing = 8 };
        if (loading) row.Children.Add(new Spinner(17, tint));
        else if (icon != null) row.Children.Add(Icon(icon, tint, 18));
        var label = Label(text, 13, tint, FontWeight.SemiBold, wrap: true, maxLines: 2);
        label.HorizontalAlignment = HorizontalAlignment.Center;
        label.TextAlignment = TextAlignment.Center;
        row.Children.Add(label);
        var centered = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto,*"), HorizontalAlignment = HorizontalAlignment.Stretch };
        Grid.SetColumn(row, 1);
        centered.Children.Add(row);
        var b = new Border
        {
            Height = 48,
            CornerRadius = new CornerRadius(16),
            Padding = new Thickness(16, 0),
            Background = B(enabled ? Surface : A(Surface, 0.6)),
            BorderBrush = B(enabled ? Line : A(Line, 0.5)),
            BorderThickness = new Thickness(1),
            Child = centered
        };
        if (enabled) MakeClickable(b, onClick);
        return b;
    }

    /// <summary>TextButton из Compose — текст без фона (используется на карточке выбранного сервера).</summary>
    public static Border TextButton(Control content, Action onClick, bool enabled = true)
    {
        var b = new Border { Padding = new Thickness(12, 8), CornerRadius = new CornerRadius(20), Child = content, Background = Brushes.Transparent };
        if (enabled) MakeClickable(b, onClick);
        else b.Opacity = 0.5;
        return b;
    }

    // ── NxSwitchRow ────────────────────────────────────────────────────────────────────────
    public static Control SwitchRow(string title, string subtitle, bool checkedValue, Action<bool> onChange, bool enabled = true)
    {
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("*,Auto"), Margin = new Thickness(0, 6) };
        var texts = new StackPanel { Margin = new Thickness(0, 0, 12, 0), VerticalAlignment = VerticalAlignment.Center };
        texts.Children.Add(Label(title, 15, Text, FontWeight.Medium, wrap: true));
        var sub = Label(subtitle, 12, Muted, wrap: true);
        sub.Margin = new Thickness(0, 2, 0, 0);
        texts.Children.Add(sub);
        grid.Children.Add(texts);
        var toggle = new NxSwitch(checkedValue, enabled);
        toggle.Changed += onChange;
        Grid.SetColumn(toggle, 1);
        grid.Children.Add(toggle);
        return grid;
    }

    // ── NxSegmented ────────────────────────────────────────────────────────────────────────
    public static Control Segmented(IReadOnlyList<string> options, int selectedIndex, Action<int> onSelect)
    {
        if (options.Count == 0) return new Panel();
        var rowsData = options.Count >= 4
            ? Enumerable.Range(0, (options.Count + 1) / 2).Select(r => Enumerable.Range(r * 2, Math.Min(2, options.Count - r * 2)).ToList()).ToList()
            : [Enumerable.Range(0, options.Count).ToList()];
        var outer = new StackPanel { Spacing = 4 };
        foreach (var rowItems in rowsData)
        {
            var grid = new Grid { ColumnDefinitions = new ColumnDefinitions(string.Join(",", Enumerable.Repeat("*", options.Count >= 4 ? 2 : options.Count))) };
            for (var i = 0; i < rowItems.Count; i++)
            {
                var index = rowItems[i];
                var selected = index == selectedIndex;
                var cell = new Border
                {
                    Height = options.Count >= 3 ? 48 : 40,
                    CornerRadius = new CornerRadius(12),
                    Margin = new Thickness(i == 0 ? 0 : 2, 0, i == rowItems.Count - 1 ? 0 : 2, 0),
                    Background = selected ? B(SurfaceHigh) : Brushes.Transparent,
                    BorderBrush = selected ? B(A(Violet, 0.5)) : Brushes.Transparent,
                    BorderThickness = new Thickness(1),
                    Child = new TextBlock
                    {
                        Text = options[index],
                        FontSize = ScaleFont(options.Count >= 3 ? 11 : 12),
                        FontWeight = selected ? FontWeight.Bold : FontWeight.Medium,
                        Foreground = B(selected ? Text : Muted),
                        TextAlignment = TextAlignment.Center,
                        TextWrapping = options.Count >= 3 ? TextWrapping.Wrap : TextWrapping.NoWrap,
                        MaxLines = options.Count >= 3 ? 2 : 1,
                        HorizontalAlignment = HorizontalAlignment.Center,
                        VerticalAlignment = VerticalAlignment.Center
                    }
                };
                MakeClickable(cell, () => onSelect(index));
                Grid.SetColumn(cell, i);
                grid.Children.Add(cell);
            }
            outer.Children.Add(grid);
        }
        return new Border
        {
            CornerRadius = new CornerRadius(16),
            Background = B(Bg),
            BorderBrush = B(Line),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(4),
            Child = outer
        };
    }

    // ── NxSearchField ──────────────────────────────────────────────────────────────────────
    public static Control SearchField(string value, Action<string> onChange, string placeholder, string leadingIcon)
    {
        var box = new TextBox
        {
            Text = value,
            PlaceholderText = placeholder,
            FontSize = ScaleFont(14),
            Foreground = B(Text),
            Background = Brushes.Transparent,
            BorderThickness = new Thickness(0),
            VerticalContentAlignment = VerticalAlignment.Center,
            CaretBrush = B(Violet),
            Padding = new Thickness(0, 14)
        };
        box.TextChanged += (_, _) => onChange(box.Text ?? "");
        var grid = new Grid { ColumnDefinitions = new ColumnDefinitions("Auto,*"), MinHeight = 56 };
        var icon = Icon(leadingIcon, Muted, 24);
        icon.Margin = new Thickness(16, 0, 12, 0);
        icon.VerticalAlignment = VerticalAlignment.Center;
        grid.Children.Add(icon);
        Grid.SetColumn(box, 1);
        grid.Children.Add(box);
        var border = new Border
        {
            CornerRadius = new CornerRadius(16),
            Background = B(Surface),
            BorderBrush = B(Line),
            BorderThickness = new Thickness(1),
            Child = grid
        };
        box.GotFocus += (_, _) => border.BorderBrush = B(Violet);
        box.LostFocus += (_, _) => border.BorderBrush = B(Line);
        return border;
    }

    // ── Боковая навигация (NxSideNav) ──────────────────────────────────────────────────────
    public sealed record NavItem(string Label, string Icon);

    public static Control SideNav(IReadOnlyList<NavItem> items, int selected, Action<int> onSelect)
    {
        // Compact desktop rail inspired by v2rayN: icon-first navigation keeps the
        // workspace wide even in a small resizable window. Labels remain available as tooltips.
        var column = new StackPanel
        {
            Spacing = 9,
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        for (var i = 0; i < items.Count; i++)
        {
            var index = i;
            var active = i == selected;
            var item = items[i];
            var icon = Icon(item.Icon, active ? Violet : Muted, 23);
            icon.HorizontalAlignment = HorizontalAlignment.Center;
            icon.VerticalAlignment = VerticalAlignment.Center;
            var cell = new Border
            {
                MinWidth = 48,
                MinHeight = 48,
                CornerRadius = new CornerRadius(14),
                Background = active ? B(A(Violet, 0.19)) : Brushes.Transparent,
                BorderBrush = active ? B(A(Violet, 0.34)) : Brushes.Transparent,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(8),
                Child = icon
            };
            ToolTip.SetTip(cell, item.Label);
            column.Children.Add(NavButton(cell, () => onSelect(index)));
        }
        return new Border
        {
            Width = 64,
            Margin = new Thickness(4, 8, 4, 8),
            CornerRadius = new CornerRadius(18),
            Background = B(NavSurface),
            BorderBrush = B(Line),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(5),
            Child = column
        };
    }

    // ── Нижняя навигация (NxBottomNav): Android portrait layout ───────────────────────────
    public static Control BottomNav(IReadOnlyList<NavItem> items, int selected, Action<int> onSelect)
    {
        var grid = new Grid
        {
            ColumnDefinitions = new ColumnDefinitions(string.Join(",", Enumerable.Repeat("*", Math.Max(1, items.Count))))
        };
        for (var i = 0; i < items.Count; i++)
        {
            var index = i;
            var active = i == selected;
            var item = items[i];
            var content = new StackPanel
            {
                Spacing = 2,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            var icon = Icon(item.Icon, active ? Violet : Muted, 22);
            icon.HorizontalAlignment = HorizontalAlignment.Center;
            content.Children.Add(icon);
            var label = Label(item.Label, 10, active ? Text : Muted,
                active ? FontWeight.Bold : FontWeight.Medium, maxLines: 1);
            label.HorizontalAlignment = HorizontalAlignment.Center;
            content.Children.Add(label);
            var cell = new Border
            {
                CornerRadius = new CornerRadius(24),
                Background = active ? B(A(Violet, 0.16)) : Brushes.Transparent,
                Padding = new Thickness(2, 8),
                Child = content
            };
            var navButton = NavButton(cell, () => onSelect(index));
            Grid.SetColumn(navButton, i);
            grid.Children.Add(navButton);
        }
        return new Border
        {
            Margin = new Thickness(18, 12),
            CornerRadius = new CornerRadius(30),
            Background = B(NavSurface),
            BorderBrush = B(Line),
            BorderThickness = new Thickness(1),
            Padding = new Thickness(6),
            Child = grid
        };
    }

    // ── Фон (NxBackground): Bg + вертикальный градиент акцента 16% → прозрачный (endY = 900) ─
    public static IBrush AccentWash(Color accent) => new LinearGradientBrush
    {
        StartPoint = new RelativePoint(0, 0, RelativeUnit.Absolute),
        EndPoint = new RelativePoint(0, 900, RelativeUnit.Absolute),
        GradientStops = [new GradientStop(A(accent, 0.16), 0), new GradientStop(Colors.Transparent, 1)]
    };

    // ── ProtocolBadge ──────────────────────────────────────────────────────────────────────
    public static Control ProtocolBadge(string protocol, double size = 44)
    {
        var color = ProtocolColor(protocol);
        var code = protocol.Length > 3 ? protocol[..3] : protocol;
        return new Border
        {
            Width = size,
            Height = size,
            CornerRadius = new CornerRadius(14),
            Background = B(A(color, 0.14)),
            BorderBrush = B(A(color, 0.35)),
            BorderThickness = new Thickness(1),
            Child = new TextBlock
            {
                Text = code.ToUpperInvariant(),
                FontSize = ScaleFont(11),
                FontWeight = FontWeight.Bold,
                Foreground = B(color),
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            }
        };
    }

    // ── Прогресс-линия (LinearProgressIndicator, высота 6) ─────────────────────────────────
    public static Control LinearProgress(double fraction)
    {
        fraction = Math.Clamp(fraction, 0, 1);
        var grid = new Grid { Height = 6, ColumnDefinitions = new ColumnDefinitions($"{fraction.ToString(System.Globalization.CultureInfo.InvariantCulture)}*,{(1 - fraction).ToString(System.Globalization.CultureInfo.InvariantCulture)}*") };
        grid.Children.Add(new Border { Background = B(Violet), CornerRadius = new CornerRadius(3) });
        return new Border { Height = 6, CornerRadius = new CornerRadius(3), Background = B(SurfaceHigh), ClipToBounds = true, Child = grid };
    }
}

/// <summary>Круговой индикатор загрузки (CircularProgressIndicator, strokeWidth 2).</summary>
internal sealed class Spinner : Control
{
    private readonly Color _color;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(16) };
    private double _angle;

    public Spinner(double size, Color color)
    {
        Width = size; Height = size; _color = color;
        _timer.Tick += (_, _) => { _angle = (_angle + 6) % 360; InvalidateVisual(); };
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e) { base.OnAttachedToVisualTree(e); _timer.Start(); }
    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e) { _timer.Stop(); base.OnDetachedFromVisualTree(e); }

    public override void Render(DrawingContext context)
    {
        var r = Math.Min(Bounds.Width, Bounds.Height) / 2 - 1;
        var c = new Point(Bounds.Width / 2, Bounds.Height / 2);
        var pen = new Pen(Nx.B(_color), 2, lineCap: PenLineCap.Round);
        var start = _angle * Math.PI / 180;
        var end = start + 270 * Math.PI / 180;
        var geo = new StreamGeometry();
        using (var g = geo.Open())
        {
            g.BeginFigure(new Point(c.X + r * Math.Cos(start), c.Y + r * Math.Sin(start)), false);
            g.ArcTo(new Point(c.X + r * Math.Cos(end), c.Y + r * Math.Sin(end)), new Size(r, r), 0, true, SweepDirection.Clockwise);
            g.EndFigure(false);
        }
        context.DrawGeometry(null, pen, geo);
    }
}

/// <summary>Switch в стиле Android Material3: thumb белый/Muted, трек Violet/SurfaceHigh с рамкой Line.</summary>
internal sealed class NxSwitch : Control
{
    private bool _checked;
    private bool _pointerArmed;
    private readonly bool _enabled;
    private double _visualValue;
    private double _targetValue;
    private readonly DispatcherTimer _transition = new() { Interval = TimeSpan.FromMilliseconds(16) };
    public event Action<bool>? Changed;

    public NxSwitch(bool value, bool enabled)
    {
        _checked = value; _enabled = enabled;
        _visualValue = _targetValue = value ? 1 : 0;
        Width = 52; Height = 32;
        Cursor = new Cursor(enabled ? StandardCursorType.Hand : StandardCursorType.Arrow);
        Opacity = enabled ? 1 : 0.5;
        Focusable = enabled;
        _transition.Tick += (_, _) =>
        {
            _visualValue += (_targetValue - _visualValue) * 0.27;
            if (Math.Abs(_targetValue - _visualValue) < 0.008)
            {
                _visualValue = _targetValue;
                _transition.Stop();
            }
            InvalidateVisual();
        };
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (Math.Abs(_targetValue - _visualValue) > 0.008) _transition.Start();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _transition.Stop();
        base.OnDetachedFromVisualTree(e);
    }

    private void AnimateState()
    {
        _targetValue = _checked ? 1 : 0;
        _transition.Start();
    }

    private static Color Mix(Color from, Color to, double amount)
    {
        var t = Math.Clamp(amount, 0, 1);
        return Color.FromArgb(
            (byte)Math.Round(from.A + (to.A - from.A) * t),
            (byte)Math.Round(from.R + (to.R - from.R) * t),
            (byte)Math.Round(from.G + (to.G - from.G) * t),
            (byte)Math.Round(from.B + (to.B - from.B) * t));
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!_enabled || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        _pointerArmed = true;
        e.Pointer.Capture(this);
        e.Handled = true;
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var activate = _pointerArmed && new Rect(Bounds.Size).Contains(e.GetPosition(this));
        _pointerArmed = false;
        e.Pointer.Capture(null);
        if (!_enabled || !activate) return;
        _checked = !_checked;
        AnimateState();
        InvalidateVisual();
        Changed?.Invoke(_checked);
        e.Handled = true;
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (!_enabled || (e.Key != Key.Enter && e.Key != Key.Space)) return;
        _checked = !_checked;
        AnimateState();
        InvalidateVisual();
        Changed?.Invoke(_checked);
        e.Handled = true;
    }

    public override void Render(DrawingContext context)
    {
        var track = new Rect(0, 0, 52, 32);
        var fill = Mix(Nx.SurfaceHigh, Nx.Violet, _visualValue);
        var pen = _visualValue > 0.98 ? null : new Pen(Nx.B(Nx.Line), 2);
        context.DrawRectangle(Nx.B(fill), pen, track, 16, 16);
        var thumbColor = Mix(Nx.Muted, Colors.White, _visualValue);
        var radius = 8.0 + 4.0 * _visualValue;
        var cx = 16.0 + 20.0 * _visualValue;
        context.DrawEllipse(Nx.B(thumbColor), null, new Point(cx, 16), radius, radius);
    }
}
