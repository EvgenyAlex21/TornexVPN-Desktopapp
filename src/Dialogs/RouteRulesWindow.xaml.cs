using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using TornexVPN.Desktop.Core;
using TornexVPN.Desktop.Data;

namespace TornexVPN.Desktop.Dialogs;

public partial class RouteRulesWindow : Window
{
    private readonly ObservableCollection<TrafficRouteRule> _rules;
    private string? _editingId;

    public IReadOnlyList<TrafficRouteRule> ResultRules => _rules.Select(Clone).ToArray();

    public RouteRulesWindow(IEnumerable<TrafficRouteRule>? initialRules)
    {
        InitializeComponent();
        _rules = new ObservableCollection<TrafficRouteRule>((initialRules ?? []).Select(Clone));
        RulesGrid.ItemsSource = _rules;
        RulesGrid.SelectedIndex = _rules.Count > 0 ? 0 : -1;
        if (_rules.Count == 0) ClearEditor();
    }

    private static TrafficRouteRule Clone(TrafficRouteRule source) => new()
    {
        Id = source.Id,
        Name = source.Name,
        Domains = source.Domains?.ToList() ?? [],
        IpCidrs = source.IpCidrs?.ToList() ?? [],
        ProcessPaths = source.ProcessPaths?.ToList() ?? [],
        Ports = source.Ports,
        Network = source.Network,
        Outbound = source.Outbound
    };

    private void RulesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (RulesGrid.SelectedItem is TrafficRouteRule rule) LoadEditor(rule);
    }

    private void LoadEditor(TrafficRouteRule rule)
    {
        _editingId = rule.Id;
        NameBox.Text = rule.Name;
        DomainsBox.Text = string.Join(Environment.NewLine, rule.Domains ?? []);
        IpCidrsBox.Text = string.Join(Environment.NewLine, rule.IpCidrs ?? []);
        ProcessPathsBox.Text = string.Join(Environment.NewLine, rule.ProcessPaths ?? []);
        PortsBox.Text = rule.Ports ?? string.Empty;
        SelectCombo(OutboundBox, rule.Outbound, "proxy");
        SelectCombo(NetworkBox, rule.Network, "all");
    }

    private void NewRule_Click(object sender, RoutedEventArgs e)
    {
        RulesGrid.SelectedItem = null;
        ClearEditor();
    }

    private void ClearEditor()
    {
        _editingId = null;
        NameBox.Text = "Новое правило";
        DomainsBox.Clear();
        IpCidrsBox.Clear();
        ProcessPathsBox.Clear();
        PortsBox.Clear();
        SelectCombo(OutboundBox, "proxy", "proxy");
        SelectCombo(NetworkBox, "all", "all");
        NameBox.Focus();
    }

    private void BrowseProcessPath_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Выберите исполняемый файл Windows",
            Filter = "Приложения Windows (*.exe)|*.exe|Все файлы (*.*)|*.*",
            Multiselect = true,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) != true) return;
        var current = ParseLines(ProcessPathsBox.Text);
        foreach (var path in dialog.FileNames)
            if (!current.Contains(path, StringComparer.OrdinalIgnoreCase)) current.Add(path);
        ProcessPathsBox.Text = string.Join(Environment.NewLine, current);
    }

    private void SaveRule_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var rule = new TrafficRouteRule
            {
                Id = _editingId ?? Guid.NewGuid().ToString("N"),
                Name = NameBox.Text.Trim(),
                Domains = ParseLines(DomainsBox.Text),
                IpCidrs = ParseLines(IpCidrsBox.Text),
                ProcessPaths = ParseLines(ProcessPathsBox.Text),
                Ports = PortsBox.Text.Trim(),
                Network = SelectedTag(NetworkBox, "all"),
                Outbound = SelectedTag(OutboundBox, "proxy")
            };
            _ = RoutingPolicyCompiler.CompileOne(rule, "proxy");
            var index = _rules.ToList().FindIndex(x => x.Id == rule.Id);
            if (index >= 0) _rules[index] = rule;
            else _rules.Add(rule);
            RulesGrid.SelectedItem = rule;
            RulesGrid.ScrollIntoView(rule);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Некорректное правило", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void DeleteRule_Click(object sender, RoutedEventArgs e)
    {
        if (RulesGrid.SelectedItem is not TrafficRouteRule selected) return;
        var answer = MessageBox.Show(this, $"Удалить правило «{selected.Name}»?", "Удаление правила", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (answer != MessageBoxResult.Yes) return;
        _rules.Remove(selected);
        RulesGrid.SelectedIndex = _rules.Count > 0 ? 0 : -1;
        if (_rules.Count == 0) ClearEditor();
    }

    private void Accept_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            _ = RoutingPolicyCompiler.Compile(_rules, "proxy");
            DialogResult = true;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Проверка правил", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;

    private static List<string> ParseLines(string text) =>
        text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();

    private static string SelectedTag(ComboBox combo, string fallback) =>
        (combo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? fallback;

    private static void SelectCombo(ComboBox combo, string value, string fallback) =>
        combo.SelectedItem = combo.Items.OfType<ComboBoxItem>().FirstOrDefault(item =>
            string.Equals(item.Tag?.ToString(), value, StringComparison.OrdinalIgnoreCase))
            ?? combo.Items.OfType<ComboBoxItem>().First(item => string.Equals(item.Tag?.ToString(), fallback, StringComparison.OrdinalIgnoreCase));
}
