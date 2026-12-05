using IpGuard.Core;

namespace IpGuard.ConfigUi;

static class Program
{
    [STAThread]
    static void Main()
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        string? password = null;
        Response resp;
        while (true)
        {
            try
            {
                resp = PipeClient.SendAsync(Protocol.AdminPipe, new Request { Cmd = "getConfig", Password = password }, 10000)
                                 .GetAwaiter().GetResult();
            }
            catch
            {
                MessageBox.Show("Служба IpGuard не запущена. Запустите install.ps1 или службу «IpGuard».",
                    "IpGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            if (resp.Ok) break;
            if (resp.Error != "auth")
            {
                MessageBox.Show(resp.Error, "IpGuard", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            password = Prompt.Password(password is null ? "Пароль:" : "Неверный пароль. Пароль:");
            if (password is null) return;
        }

        Application.Run(new MainForm(resp.Config ?? new GuardConfig(), resp.Status, password));
    }
}

static class Prompt
{
    public static string? Password(string label)
    {
        using var f = new Form
        {
            Text = "IpGuard", FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterScreen,
            MinimizeBox = false, MaximizeBox = false, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12),
        };
        var lbl = new Label { Text = label, AutoSize = true, Dock = DockStyle.Top };
        var box = new TextBox { UseSystemPasswordChar = true, Width = 280, Dock = DockStyle.Top };
        var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Dock = DockStyle.Top };
        f.Controls.Add(ok); f.Controls.Add(box); f.Controls.Add(lbl);
        f.AcceptButton = ok;
        return f.ShowDialog() == DialogResult.OK ? box.Text : null;
    }
}
