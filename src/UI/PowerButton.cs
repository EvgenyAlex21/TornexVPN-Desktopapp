using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;

namespace TornexVPN.Desktop.UI;

/// <summary>
/// Центральная кнопка подключения. Геометрия, размеры и анимации соответствуют Android PowerButton:
/// 244 / 184 (compact) внешний размер, круг 138 / 104, иконка 58 / 44; пульс 2200 мс, вращение 1100 мс,
/// смена акцентного цвета 450 мс.
/// </summary>
internal sealed class PowerButton : Control
{
    private bool _pointerArmed;
    private static readonly Geometry PowerIcon = Geometry.Parse(Nx.Icons.PowerSettingsNew);

    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(16) };
    private readonly DateTime _origin = DateTime.UtcNow;
    private Color _accent;
    private Color _target;
    private Color _transitionFrom;
    private DateTime _transitionStartedUtc = DateTime.UtcNow;
    private bool _colorTransitionActive;

    public bool Connected { get; private set; }
    public bool Starting { get; private set; }
    public bool Failed { get; private set; }
    public bool Paused { get; private set; }
    public bool Compact { get; }
    public event Action? Clicked;

    public PowerButton(bool connected, bool starting, bool failed, bool compact, Color? previousAccent = null, bool paused = false)
    {
        Compact = compact;
        _target = connected ? Nx.Green : starting || paused ? Nx.Amber : failed ? Nx.Red : Nx.Violet;
        _accent = previousAccent ?? _target;
        _transitionFrom = _accent;
        _colorTransitionActive = _accent != _target;
        var size = compact ? 184 : 244;
        Width = size; Height = size;
        HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Center;
        _timer.Tick += (_, _) =>
        {
            var now = DateTime.UtcNow;
            if (_colorTransitionActive)
            {
s                var progress = Math.Clamp((now - _transitionStartedUtc).TotalMilliseconds / 450.0, 0, 1);
                var eased = FastOutSlowIn(progress);
                _accent = Color.FromArgb(
                    Lerp(_transitionFrom.A, _target.A, eased), Lerp(_transitionFrom.R, _target.R, eased),
                    Lerp(_transitionFrom.G, _target.G, eased), Lerp(_transitionFrom.B, _target.B, eased));
                if (progress >= 1)
                {
                    _accent = _target;
                    _colorTransitionActive = false;
                }
            }
            InvalidateVisual();
            if (!IsLive && !_colorTransitionActive) _timer.Stop();
        };
        UpdateState(connected, starting, failed, paused);
    }

    private bool IsLive => Connected || Starting;

    /// <summary>Updates the live VPN state without replacing the control or resetting its animation phase.</summary>
    public void UpdateState(bool connected, bool starting, bool failed, bool paused, bool enabled = true)
    {
        Connected = connected;
        Starting = starting;
        Failed = failed;
        Paused = paused;
        IsEnabled = enabled;
        var nextTarget = connected ? Nx.Green : starting || paused ? Nx.Amber : failed ? Nx.Red : Nx.Violet;
        if (nextTarget != _target)
        {
            _transitionFrom = _accent;
            _transitionStartedUtc = DateTime.UtcNow;
            _target = nextTarget;
            _colorTransitionActive = _transitionFrom != _target;
        }
        if (IsLive || _colorTransitionActive)
        {
            _timer.Start();
        }
        else
        {
            _timer.Stop();
        }
        InvalidateVisual();
    }

    public Color CurrentAccent => _accent;

    private static byte Lerp(byte a, byte b, double k) => (byte)Math.Clamp(Math.Round(a + (b - a) * k), 0, 255);

    private static double FastOutSlowIn(double x)
    {
        if (x <= 0) return 0;
        if (x >= 1) return 1;
        const double x1 = 0.4, y1 = 0.0, x2 = 0.2, y2 = 1.0;
        var low = 0.0;
        var high = 1.0;
        var t = x;
        for (var i = 0; i < 10; i++)
        {
            var oneMinus = 1 - t;
            var sampleX = 3 * oneMinus * oneMinus * t * x1 + 3 * oneMinus * t * t * x2 + t * t * t;
            if (sampleX < x) low = t; else high = t;
            t = (low + high) * 0.5;
        }
        var u = 1 - t;
        return 3 * u * u * t * y1 + 3 * u * t * t * y2 + t * t * t;
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        if (Connected || Starting || _colorTransitionActive) _timer.Start();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _timer.Stop();
        base.OnDetachedFromVisualTree(e);
    }

    private Point Center => new(Bounds.Width / 2, Bounds.Height / 2);
    private double InnerRadius => (Compact ? 104 : 138) / 2.0;

    protected override void OnPointerMoved(PointerEventArgs e)
    {
        base.OnPointerMoved(e);
        var p = e.GetPosition(this);
        var inside = Distance(p, Center) <= InnerRadius;
        Cursor = new Cursor(inside ? StandardCursorType.Hand : StandardCursorType.Arrow);
    }

    protected override void OnPointerPressed(PointerPressedEventArgs e)
    {
        base.OnPointerPressed(e);
        if (!IsEnabled || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed) return;
        _pointerArmed = Distance(e.GetPosition(this), Center) <= InnerRadius;
        if (_pointerArmed)
        {
            e.Pointer.Capture(this);
            e.Handled = true;
        }
    }

    protected override void OnPointerReleased(PointerReleasedEventArgs e)
    {
        base.OnPointerReleased(e);
        var activate = IsEnabled && _pointerArmed && Distance(e.GetPosition(this), Center) <= InnerRadius;
        _pointerArmed = false;
        e.Pointer.Capture(null);
        if (activate) Clicked?.Invoke();
        if (activate) e.Handled = true;
    }

    private static double Distance(Point a, Point b) => Math.Sqrt((a.X - b.X) * (a.X - b.X) + (a.Y - b.Y) * (a.Y - b.Y));

    public override void Render(DrawingContext context)
    {
        var c = Center;
        var r = Math.Min(Bounds.Width, Bounds.Height) / 2.0;
        var elapsed = (DateTime.UtcNow - _origin).TotalMilliseconds;
        var pulse = elapsed % 2200.0 / 2200.0;
        var spin = elapsed % 1100.0 / 1100.0 * 360.0;
        var live = Connected || Starting;

        var glow = new RadialGradientBrush
        {
            Center = new RelativePoint(0.5, 0.5, RelativeUnit.Relative),
            GradientOrigin = new RelativePoint(0.5, 0.5, RelativeUnit.Relative),
            RadiusX = RelativeScalar.Parse("50%"),
            RadiusY = RelativeScalar.Parse("50%"),
            GradientStops = [new GradientStop(Nx.A(_accent, live ? 0.34 : 0.16), 0), new GradientStop(Colors.Transparent, 1)]
        };
        context.DrawEllipse(glow, null, c, r, r);

        if (live)
        {
            for (var i = 0; i < 2; i++)
            {
                var t = (pulse + i * 0.5) % 1.0;
                var radius = r * 0.56 + r * 0.44 * t;
                context.DrawEllipse(null, new Pen(Nx.B(Nx.A(_accent, (1 - t) * 0.4)), 2), c, radius, radius);
            }
        }

        context.DrawEllipse(null, new Pen(Nx.B(Nx.A(_accent, 0.22)), 1.5), c, r * 0.62, r * 0.62);

        if (Starting)
        {
            var arcRadius = r * 0.62;
            var start = spin * Math.PI / 180.0;
            var end = (spin + 100.0) * Math.PI / 180.0;
            var geometry = new StreamGeometry();
            using (var g = geometry.Open())
            {
                g.BeginFigure(new Point(c.X + arcRadius * Math.Cos(start), c.Y + arcRadius * Math.Sin(start)), false);
                g.ArcTo(new Point(c.X + arcRadius * Math.Cos(end), c.Y + arcRadius * Math.Sin(end)),
                    new Size(arcRadius, arcRadius), 0, false, SweepDirection.Clockwise);
                g.EndFigure(false);
            }
            context.DrawGeometry(null, new Pen(Nx.B(_accent), 4, lineCap: PenLineCap.Round), geometry);
        }

        var inner = InnerRadius;
        var fill = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0, 0, RelativeUnit.Relative),
            EndPoint = new RelativePoint(1, 1, RelativeUnit.Relative),
            GradientStops = [new GradientStop(_accent, 0), new GradientStop(Nx.A(_accent, 0.72), 1)]
        };
        context.DrawEllipse(fill, null, c, inner, inner);

        var iconSize = Compact ? 44.0 : 58.0;
        var scale = iconSize / 24.0;
        var matrix = Matrix.CreateScale(scale, scale) * Matrix.CreateTranslation(c.X - iconSize / 2, c.Y - iconSize / 2);
        using (context.PushTransform(matrix))
            context.DrawGeometry(Nx.B(Nx.OnPower), null, PowerIcon);
    }
}
