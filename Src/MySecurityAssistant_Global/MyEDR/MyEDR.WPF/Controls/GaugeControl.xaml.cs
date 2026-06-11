using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Shapes;

namespace MyEDR.WPF.Controls
{
    public partial class GaugeControl : UserControl
    {
        public static readonly DependencyProperty ScoreProperty =
            DependencyProperty.Register(nameof(Score), typeof(int), typeof(GaugeControl),
                new PropertyMetadata(0, OnScoreChanged));

        public int Score
        {
            get => (int)GetValue(ScoreProperty);
            set => SetValue(ScoreProperty, value);
        }

        // ═══════════════════════════════════════════════════════════════
        // Géométrie du demi-cercle (style speedometer).
        // Centre à (90, 90), rayon 70, demi-cercle complet 180°.
        // ═══════════════════════════════════════════════════════════════
        private const double CenterX = 90;
        private const double CenterY = 90;
        private const double Radius = 70;
        private const double StartAngle = 180;
        private const double TotalAngle = 180;

        // ═══════════════════════════════════════════════════════════════
        // SÉMANTIQUE DU SCORE :
        //   Score = niveau de MENACE (0 = sûr, 100 = critique)
        //   → 0    : aucun danger  → Low      → vert
        //   → 40+  : risque modéré → Medium   → bleu
        //   → 60+  : risque élevé  → High     → jaune
        //   → 80+  : critique      → Critical → rouge
        // ═══════════════════════════════════════════════════════════════
        private static readonly Color ColorCritical = Color.FromRgb(0xFF, 0x45, 0x60);
        private static readonly Color ColorHigh = Color.FromRgb(0xFB, 0xBF, 0x24);
        private static readonly Color ColorMedium = Color.FromRgb(0x4D, 0x9E, 0xFF);
        private static readonly Color ColorLow = Color.FromRgb(0x22, 0xD3, 0xA0);

        public GaugeControl()
        {
            InitializeComponent();
            Loaded += (_, _) => DrawGauge(Score);
        }

        private static void OnScoreChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
        {
            if (d is GaugeControl gauge)
                gauge.DrawGauge((int)e.NewValue);
        }

        private void DrawGauge(int score)
        {
            double pct = Math.Clamp(score / 100.0, 0, 1);
            double sweepAngle = TotalAngle * pct;

            // ── Arcs ────────────────────────────────────────────────────
            var bgGeo = CreateArc(CenterX, CenterY, Radius, StartAngle, TotalAngle);
            var fgGeo = CreateArc(CenterX, CenterY, Radius, StartAngle, sweepAngle);

            BgArc.Data = bgGeo;
            FgArc.Data = fgGeo;
            GlowArc.Data = fgGeo;

            // 🔧 FIX : couleur de l'arc selon le niveau de menace.
            //    Plus le score est élevé, plus la couleur de remplissage
            //    devient critique.
            var threatColor = GetThreatColor(score);
            FgArc.Stroke = new SolidColorBrush(threatColor);
            GlowArc.Stroke = new SolidColorBrush(threatColor);

            // ── Pastille indicateur (couleur synchronisée avec l'arc) ──
            double dotAngleRad = (StartAngle + sweepAngle) * Math.PI / 180.0;
            double dotX = CenterX + Radius * Math.Cos(dotAngleRad) - DotIndicator.Width / 2;
            double dotY = CenterY + Radius * Math.Sin(dotAngleRad) - DotIndicator.Height / 2;
            Canvas.SetLeft(DotIndicator, dotX);
            Canvas.SetTop(DotIndicator, dotY);

            // ── Score ────────────────────────────────────────────────────
            ScoreText.Text = score.ToString();

            // ── Badge ────────────────────────────────────────────────────
            UpdateBadge(score);
        }

        private static Geometry CreateArc(double cx, double cy, double r,
                                          double startDeg, double sweepDeg)
        {
            if (sweepDeg <= 0) return Geometry.Empty;
            if (sweepDeg >= 360) sweepDeg = 359.99;

            double startRad = startDeg * Math.PI / 180.0;
            double endRad = (startDeg + sweepDeg) * Math.PI / 180.0;

            var start = new Point(cx + r * Math.Cos(startRad), cy + r * Math.Sin(startRad));
            var end = new Point(cx + r * Math.Cos(endRad), cy + r * Math.Sin(endRad));
            bool isLarge = sweepDeg > 180;

            var geo = new StreamGeometry();
            using (var ctx = geo.Open())
            {
                ctx.BeginFigure(start, false, false);
                ctx.ArcTo(end, new Size(r, r), 0, isLarge, SweepDirection.Clockwise, true, false);
            }
            geo.Freeze();
            return geo;
        }

        // 🔧 Helper : retourne la couleur correspondant au niveau de menace.
        private static Color GetThreatColor(int score)
        {
            if (score >= 80) return ColorCritical;
            if (score >= 60) return ColorHigh;
            if (score >= 40) return ColorMedium;
            return ColorLow;
        }

        private void UpdateBadge(int score)
        {
            // 🔧 FIX : seuils dans le bon sens.
            //   score = niveau de menace → 0 est SAFE, 100 est CRITIQUE
            string label;
            Color accent;

            if (score >= 80)
            {
                label = "Critical";
                accent = ColorCritical;
            }
            else if (score >= 60)
            {
                label = "High";
                accent = ColorHigh;
            }
            else if (score >= 40)
            {
                label = "Medium";
                accent = ColorMedium;
            }
            else
            {
                label = "Low";    // 0-39 → safe
                accent = ColorLow;
            }

            var bgColor = Color.FromArgb(0x1A, accent.R, accent.G, accent.B);
            var borderColor = Color.FromArgb(0x30, accent.R, accent.G, accent.B);

            BadgeText.Text = label;
            BadgeText.Foreground = new SolidColorBrush(accent);
            BadgeBorder.Background = new SolidColorBrush(bgColor);

            if (BadgeBorder.BorderBrush is SolidColorBrush borderBrush)
                borderBrush.Color = borderColor;
            else
                BadgeBorder.BorderBrush = new SolidColorBrush(borderColor);

            if (BadgeDot.Fill is SolidColorBrush dotBrush)
                dotBrush.Color = accent;
            else
                BadgeDot.Fill = new SolidColorBrush(accent);

            if (DotIndicator.Effect is System.Windows.Media.Effects.DropShadowEffect glow)
                glow.Color = accent;
        }
    }
}
