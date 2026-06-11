using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using MyEDR.Core.Models;
using MyEDR.WPF.ViewModels;

namespace MyEDR.WPF.Views;

public partial class GraphView : UserControl
{
    private GraphViewModel? _vm;

    private readonly Dictionary<string, NodeVisual> _nodeVisuals = new();
    private readonly List<EdgeVisual> _edgeVisuals = new();

    private NodeVisual? _dragging;
    private Point _dragOffset;

    private TextBlock? _debugOverlay;

    private static readonly Dictionary<NodeType, Color> NodeColors = new()
    {
        [NodeType.Process] = Color.FromRgb(0x58, 0xA6, 0xFF),
        [NodeType.Network] = Color.FromRgb(0x3F, 0xB9, 0x50),
        [NodeType.File] = Color.FromRgb(0xD2, 0x99, 0x22),
        [NodeType.Registry] = Color.FromRgb(0xF8, 0x51, 0x49),
    };

    public GraphView()
    {
        InitializeComponent();

        GraphCanvas.MouseLeftButtonUp += Canvas_MouseLeftButtonUp;
        GraphCanvas.MouseMove += Canvas_MouseMove;
        GraphCanvas.SizeChanged += (_, __) => RebuildGraph();

        Loaded += (_, __) =>
        {
            Debug.WriteLine($"[GRAPH] Loaded — canvas {GraphCanvas.ActualWidth}x{GraphCanvas.ActualHeight}");
            RebuildGraph();
        };
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.OldValue is GraphViewModel oldVm)
        {
            oldVm.Nodes.CollectionChanged -= OnCollectionChanged;
            oldVm.Edges.CollectionChanged -= OnCollectionChanged;
        }

        if (e.NewValue is GraphViewModel vm)
        {
            _vm = vm;
            vm.Nodes.CollectionChanged += OnCollectionChanged;
            vm.Edges.CollectionChanged += OnCollectionChanged;
            RebuildGraph();
        }
        else
        {
            _vm = null;
        }
    }

    private void OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
        => RebuildGraph();

    private void RebuildGraph()
    {
        Dispatcher.Invoke(() =>
        {
            GraphCanvas.Children.Clear();
            _nodeVisuals.Clear();
            _edgeVisuals.Clear();

            var w = Math.Max(GraphCanvas.ActualWidth, 800);
            var h = Math.Max(GraphCanvas.ActualHeight, 500);

            // Overlay diag toujours présent
            _debugOverlay = new TextBlock
            {
                FontFamily = new FontFamily("Consolas"),
                FontSize = 11,
                Foreground = new SolidColorBrush(Color.FromRgb(0xA0, 0xFF, 0xA0)),
                IsHitTestVisible = false
            };
            Canvas.SetLeft(_debugOverlay, 10);
            Canvas.SetTop(_debugOverlay, 10);

            int nodeCount = _vm?.Nodes.Count ?? -1;
            int edgeCount = _vm?.Edges.Count ?? -1;

            _debugOverlay.Text =
                $"[DIAG GRAPHE]  {w:F0}x{h:F0}  |  " +
                $"Nœuds: {nodeCount}  Arêtes: {edgeCount}  |  " +
                $"{DateTime.Now:HH:mm:ss}";

            GraphCanvas.Children.Add(_debugOverlay);

            if (_vm == null || _vm.Nodes.Count == 0)
            {
                AddCenterMessage(
                    _vm == null
                        ? "⚠ Aucun ViewModel reçu"
                        : "Aucun nœud à afficher.\nLe backend n'a pas encore envoyé de données.",
                    w, h);
                return;
            }

            // ═════════════════════════════════════════════════════════
            // LAYOUT EN CERCLE —   pour 50 nœuds max
            // Rayon plus petit + nœuds plus petits + labels alternés
            // ═════════════════════════════════════════════════════════

            int count = _vm.Nodes.Count;
            double cx0 = w / 2;
            double cy0 = h / 2;

            // Rayon dynamique : plus de nœuds = plus grand cercle, mais
            // limité pour rester dans le canvas.
            double r0 = Math.Min(w, h) * 0.40;

            // Taille des nœuds qui s'adapte au nombre. Pour 5 nœuds gros
            // disques, pour 50 petits disques.
            double nodeRadius = Math.Max(8, Math.Min(20, 200.0 / Math.Max(count, 1)));

            for (int i = 0; i < count; i++)
            {
                var node = _vm.Nodes[i];
                double angle = (2 * Math.PI * i) / count - Math.PI / 2; // commence en haut
                double cx = cx0 + r0 * Math.Cos(angle);
                double cy = cy0 + r0 * Math.Sin(angle);

                var nv = CreateNodeVisual(node, cx, cy, nodeRadius, angle);
                _nodeVisuals[node.Id] = nv;
            }

            foreach (var edge in _vm.Edges)
            {
                if (_nodeVisuals.TryGetValue(edge.From, out var fromNv) &&
                    _nodeVisuals.TryGetValue(edge.To, out var toNv))
                {
                    var ev = CreateEdgeVisual(edge, fromNv, toNv);
                    _edgeVisuals.Add(ev);
                }
            }

            foreach (var nv in _nodeVisuals.Values)
            {
                GraphCanvas.Children.Add(nv.Circle);
                if (nv.Label != null)
                    GraphCanvas.Children.Add(nv.Label);
            }
        });
    }

    private void AddCenterMessage(string text, double w, double h)
    {
        var tb = new TextBlock
        {
            Text = text,
            FontSize = 13,
            Foreground = new SolidColorBrush(Color.FromRgb(0x88, 0xA8, 0xC8)),
            TextAlignment = TextAlignment.Center,
            IsHitTestVisible = false,
            Width = 400
        };
        Canvas.SetLeft(tb, w / 2 - 200);
        Canvas.SetTop(tb, h / 2 - 30);
        GraphCanvas.Children.Add(tb);
    }

    private NodeVisual CreateNodeVisual(Node node, double cx, double cy, double r, double angle)
    {
        var color = NodeColors.TryGetValue(node.Type, out var c) ? c : Colors.Gray;
        var brush = new SolidColorBrush(color);
        var bgBrush = new SolidColorBrush(Color.FromArgb(80, color.R, color.G, color.B));

        var circle = new Ellipse
        {
            Width = r * 2,
            Height = r * 2,
            Fill = bgBrush,
            Stroke = brush,
            StrokeThickness = 1.5,
            Cursor = Cursors.Hand,
            ToolTip = $"{node.Type}: {node.Name}\nPID: {node.Pid}\nDernier vu: {node.LastSeen:HH:mm:ss}"
        };

        Canvas.SetLeft(circle, cx - r);
        Canvas.SetTop(circle, cy - r);

        // ═══════════════════════════════════════════════════════════
        // Label POSITIONNÉ À L'EXTÉRIEUR du cercle, dans la direction
        // radiale → pas de chevauchement entre voisins.
        // ═══════════════════════════════════════════════════════════
        TextBlock? label = null;
        if (!string.IsNullOrEmpty(node.Name))
        {
            string labelText = node.Name.Length > 18 ? node.Name[..18] + "…" : node.Name;
            label = new TextBlock
            {
                Text = labelText,
                Foreground = brush,
                FontSize = 10,
                FontFamily = new FontFamily("Consolas"),
                IsHitTestVisible = false
            };

            // Mesure du texte pour le centrer correctement
            label.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            double labelWidth = label.DesiredSize.Width;
            double labelHeight = label.DesiredSize.Height;

            // Placement radial : à r + 15px du centre du nœud, dans la
            // direction (cos, sin) de l'angle du nœud.
            double labelDist = r + 12;
            double lx = cx + labelDist * Math.Cos(angle) - labelWidth / 2;
            double ly = cy + labelDist * Math.Sin(angle) - labelHeight / 2;

            Canvas.SetLeft(label, lx);
            Canvas.SetTop(label, ly);
        }

        var nv = new NodeVisual
        {
            Node = node,
            Circle = circle,
            Label = label,
            X = cx,
            Y = cy,
            Radius = r
        };

        circle.Tag = nv;
        circle.MouseLeftButtonDown += Node_MouseLeftButtonDown;

        return nv;
    }

    private EdgeVisual CreateEdgeVisual(Edge edge, NodeVisual from, NodeVisual to)
    {
        bool isDashed = edge.Action == "CREATES";

        var line = new Line
        {
            X1 = from.X,
            Y1 = from.Y,
            X2 = to.X,
            Y2 = to.Y,
            Stroke = new SolidColorBrush(Color.FromArgb(120, 0x60, 0x70, 0x80)),
            StrokeThickness = 1,
            IsHitTestVisible = false
        };

        if (isDashed)
            line.StrokeDashArray = new DoubleCollection { 4, 3 };

        // Insert AVANT les nœuds pour que les arêtes soient en dessous
        GraphCanvas.Children.Insert(0, line);

        var ev = new EdgeVisual { Line = line, From = from, To = to };
        from.Edges.Add(ev);
        to.Edges.Add(ev);
        return ev;
    }

    private void UpdateEdges(NodeVisual nv)
    {
        foreach (var ev in nv.Edges)
        {
            ev.Line.X1 = ev.From.X;
            ev.Line.Y1 = ev.From.Y;
            ev.Line.X2 = ev.To.X;
            ev.Line.Y2 = ev.To.Y;
        }
    }

    private void Node_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (sender is Ellipse el && el.Tag is NodeVisual nv)
        {
            _dragging = nv;
            _dragOffset = e.GetPosition(GraphCanvas);
            _dragOffset.X -= nv.X;
            _dragOffset.Y -= nv.Y;
            el.CaptureMouse();
            e.Handled = true;
        }
    }

    private void Canvas_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (_dragging != null)
        {
            _dragging.Circle.ReleaseMouseCapture();
            _dragging = null;
        }
    }

    private void Canvas_MouseMove(object sender, MouseEventArgs e)
    {
        if (_dragging == null) return;

        var pos = e.GetPosition(GraphCanvas);
        double nx = pos.X - _dragOffset.X;
        double ny = pos.Y - _dragOffset.Y;

        _dragging.X = nx;
        _dragging.Y = ny;

        Canvas.SetLeft(_dragging.Circle, nx - _dragging.Radius);
        Canvas.SetTop(_dragging.Circle, ny - _dragging.Radius);

        if (_dragging.Label != null)
        {
            _dragging.Label.Measure(new Size(double.PositiveInfinity, double.PositiveInfinity));
            Canvas.SetLeft(_dragging.Label, nx - _dragging.Label.DesiredSize.Width / 2);
            Canvas.SetTop(_dragging.Label, ny + _dragging.Radius + 4);
        }

        UpdateEdges(_dragging);
    }

    private class NodeVisual
    {
        public Node Node { get; set; } = null!;
        public Ellipse Circle { get; set; } = null!;
        public TextBlock? Label { get; set; }
        public double X { get; set; }
        public double Y { get; set; }
        public double Radius { get; set; }
        public List<EdgeVisual> Edges { get; } = new();
    }

    private class EdgeVisual
    {
        public Line Line { get; set; } = null!;
        public NodeVisual From { get; set; } = null!;
        public NodeVisual To { get; set; } = null!;
    }

    private void Button_Click(object sender, RoutedEventArgs e)
    {

    }
}
