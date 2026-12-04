using System.Windows;

namespace TornexVPN.Desktop.Dialogs;

public partial class PasswordPromptWindow : Window
{
    private readonly bool _confirm;
    private readonly bool _requireStrong;
    public string Password => PasswordInput.Password;

    public PasswordPromptWindow(string title, string hint, bool confirm, bool requireStrong)
    {
        InitializeComponent();
        _confirm = confirm;
        _requireStrong = requireStrong;
        PromptTitle.Text = title;
        PromptHint.Text = hint;
        ConfirmPanel.Visibility = confirm ? Visibility.Visible : Visibility.Collapsed;
        PasswordInput.Focus();
    }

    private void Accept_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(PasswordInput.Password))
        {
            MessageBox.Show(this, "Введите парольную фразу.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (_requireStrong && PasswordInput.Password.Length < 12)
        {
            MessageBox.Show(this, "Парольная фраза должна содержать не менее 12 символов.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        if (_confirm && !string.Equals(PasswordInput.Password, ConfirmInput.Password, StringComparison.Ordinal))
        {
            MessageBox.Show(this, "Парольные фразы не совпадают.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Warning);
            ConfirmInput.Clear();
            ConfirmInput.Focus();
            return;
        }
        DialogResult = true;
    }
}
