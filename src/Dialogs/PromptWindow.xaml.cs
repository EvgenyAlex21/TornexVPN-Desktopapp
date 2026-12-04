using System.Windows;

namespace TornexVPN.Desktop.Dialogs;

public partial class PromptWindow : Window
{
    public string Value => PromptInput.Text;
    public PromptWindow(string title, string hint, string initial = "")
    {
        InitializeComponent();
        PromptTitle.Text = title;
        PromptHint.Text = hint;
        PromptInput.Text = initial;
        PromptInput.Focus();
        PromptInput.CaretIndex = PromptInput.Text.Length;
    }
    private void Accept_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(PromptInput.Text))
        {
            MessageBox.Show(this, "Поле не должно быть пустым.", "Tornex VPN", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        DialogResult = true;
    }
}
