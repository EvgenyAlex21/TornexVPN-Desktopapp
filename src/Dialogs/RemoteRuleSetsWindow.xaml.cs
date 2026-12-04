using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using TornexVPN.Desktop.Data;
using TornexVPN.Desktop.Services;

namespace TornexVPN.Desktop.Dialogs;

public partial class RemoteRuleSetsWindow : Window
{
    private readonly RemoteRuleSetService _service = new();
    public ObservableCollection<RemoteRuleSetProfile> RuleSets { get; } = [];
    public IReadOnlyList<RemoteRuleSetProfile> Result { get; private set; } = [];

    public RemoteRuleSetsWindow(IEnumerable<RemoteRuleSetProfile> current)
    {
        InitializeComponent();
        foreach (var item in current)
        {
            RuleSets.Add(new RemoteRuleSetProfile
            {
                Id = item.Id,
                Name = item.Name,
                Tag = item.Tag,
                Url = item.Url,
                Format = item.Format,
                Outbound = item.Outbound,
                Enabled = item.Enabled,
                UpdateIntervalHours = item.UpdateIntervalHours,
                LastUpdatedAt = item.LastUpdatedAt,
                LastSha256 = item.LastSha256
            });
        }
        DataContext = this;
        TagBox.Text = "remote-rules";
    }

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var name = NameBox.Text.Trim();
            var tag = TagBox.Text.Trim();
            var url = UrlBox.Text.Trim();
            var format = (FormatBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "binary";
            var outbound = (OutboundBox.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "proxy";
            if (name.Length is < 1 or > 100) throw new FormatException("Название должно содержать от 1 до 100 символов.");
            if (tag.Length is < 1 or > 64 || tag.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))) throw new FormatException("Tag: только латинские буквы, цифры, дефис, точка и подчёркивание; максимум 64 символа.");
            if (RuleSets.Any(x => x.Tag.Equals(tag, StringComparison.OrdinalIgnoreCase))) throw new FormatException("Tag должен быть уникальным.");
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) throw new FormatException("Укажите HTTPS URL.");
            RuleSets.Add(new RemoteRuleSetProfile { Name = name, Tag = tag, Url = uri.AbsoluteUri, Format = format, Outbound = outbound });
            NameBox.Clear(); UrlBox.Clear(); TagBox.Text = $"rules-{RuleSets.Count + 1}";
            StatusText.Text = "Источник добавлен. Нажмите «Обновить выбранный», затем «Сохранить».";
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Параметры Rule Set", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void Remove_Click(object sender, RoutedEventArgs e)
    {
        if (RuleSetsGrid.SelectedItem is not RemoteRuleSetProfile selected) return;
        if (MessageBox.Show(this, $"Удалить источник «{selected.Name}»? Локальный файл будет удалён при сохранении.", "Удаление Rule Set", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        RuleSets.Remove(selected);
    }

    private async void UpdateSelected_Click(object sender, RoutedEventArgs e)
    {
        if (RuleSetsGrid.SelectedItem is not RemoteRuleSetProfile selected) { StatusText.Text = "Выберите источник."; return; }
        await UpdateAsync([selected]);
    }

    private async void UpdateAll_Click(object sender, RoutedEventArgs e) => await UpdateAsync(RuleSets.ToList());

    private async Task UpdateAsync(IReadOnlyCollection<RemoteRuleSetProfile> items)
    {
        SetBusy(true);
        try
        {
            foreach (var item in items)
            {
                StatusText.Text = $"Обновляется {item.Name}…";
                await _service.UpdateAsync(item, new Progress<string>(message => StatusText.Text = message));
                CollectionViewSourceRefresh();
            }
            StatusText.Text = $"Обновление завершено: {items.Count} источников.";
        }
        catch (Exception ex)
        {
            StatusText.Text = "Обновление завершилось с ошибкой.";
            MessageBox.Show(this, ex.Message, "Не удалось обновить Rule Set", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally { SetBusy(false); }
    }

    private void CollectionViewSourceRefresh() => RuleSetsGrid.Items.Refresh();
    private void SetBusy(bool busy)
    {
        AddButtonState(busy);
        RuleSetsGrid.IsEnabled = !busy;
    }
    private void AddButtonState(bool busy)
    {
        foreach (var button in FindVisualChildren<Button>(this)) button.IsEnabled = !busy;
    }
    private static IEnumerable<T> FindVisualChildren<T>(DependencyObject root) where T : DependencyObject
    {
        for (var i = 0; i < System.Windows.Media.VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = System.Windows.Media.VisualTreeHelper.GetChild(root, i);
            if (child is T target) yield return target;
            foreach (var nested in FindVisualChildren<T>(child)) yield return nested;
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            foreach (var item in RuleSets)
            {
                if (item.Enabled && !File.Exists(item.FilePath))
                    throw new InvalidOperationException($"Источник «{item.Name}» включён, но ещё не загружен. Сначала обновите его или отключите.");
            }
            Result = RuleSets.ToList();
            DialogResult = true;
        }
        catch (Exception ex) { MessageBox.Show(this, ex.Message, "Сохранение Rule Sets", MessageBoxButton.OK, MessageBoxImage.Warning); }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => DialogResult = false;
}
