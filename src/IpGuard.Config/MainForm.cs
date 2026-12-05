using IpGuard.Core;

namespace IpGuard.ConfigUi;

sealed class MainForm : Form
{
    readonly GuardConfig _cfg;
    string? _password;
    string? _newPassword;

    readonly Label _status = new() { AutoSize = true, Padding = new Padding(0, 6, 0, 6) };
    readonly ComboBox _adapter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Fill };
    readonly TextBox _ips = new() { Multiline = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Height = 70 };
    readonly TextBox _urls = new() { Multiline = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Height = 55 };
    readonly NumericUpDown _interval = new() { Minimum = 10, Maximum = 3600, Width = 90 };
    readonly DataGridView _grid = new()
    {
        Dock = DockStyle.Fill, AllowUserToAddRows = false, RowHeadersVisible = false,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill, SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize,
    };

    static readonly string[] WrongIpText = { "Не запускать", "Без интернета" };
    static readonly string[] ChangeText = { "Отключить интернет", "Закрыть приложение" };

    public MainForm(GuardConfig cfg, StatusInfo? status, string? password)
    {
        _cfg = cfg;
        _password = password;
        Text = "IpGuard — настройки";
        Width = 900; Height = 680;
        StartPosition = FormStartPosition.CenterScreen;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, Padding = new Padding(10) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void Row(string label, Control c, SizeType st = SizeType.AutoSize, float h = 0)
        {
            layout.RowStyles.Add(new RowStyle(st, h));
            layout.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left | AnchorStyles.Top, Padding = new Padding(0, 6, 8, 0) });
            layout.Controls.Add(c);
        }

        var statusPanel = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        var recheck = new Button { Text = "Проверить сейчас", AutoSize = true };
        recheck.Click += async (_, _) => await Send(new Request { Cmd = "recheck" });
        statusPanel.Controls.Add(recheck);
        statusPanel.Controls.Add(_status);
        Row("Состояние:", statusPanel);

        var adapterPanel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, AutoSize = true };
        adapterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        adapterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var refresh = new Button { Text = "Обновить", AutoSize = true };
        refresh.Click += (_, _) => FillAdapters();
        adapterPanel.Controls.Add(_adapter);
        adapterPanel.Controls.Add(refresh);
        Row("VPN-адаптер:", adapterPanel);

        Row("Разрешённые\nвнешние IP:", _ips);
        Row("Адреса проверки IP\n(через VPN):", _urls);
        Row("Интервал проверки, с:", _interval);

        var appsPanel = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 2 };
        appsPanel.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        appsPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        appsPanel.Controls.Add(_grid);
        var appButtons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill };
        var addExe = new Button { Text = "Добавить .exe…", AutoSize = true };
        var addDir = new Button { Text = "Добавить папку…", AutoSize = true };
        var remove = new Button { Text = "Удалить", AutoSize = true };
        addExe.Click += (_, _) => AddExe();
        addDir.Click += (_, _) => AddFolder();
        remove.Click += (_, _) => { foreach (DataGridViewRow r in _grid.SelectedRows) _grid.Rows.Remove(r); };
        appButtons.Controls.AddRange(new Control[] { addExe, addDir, remove });
        appsPanel.Controls.Add(appButtons);
        Row("Приложения:", appsPanel, SizeType.Percent, 100);

        var bottom = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var save = new Button { Text = "Сохранить", AutoSize = true };
        var pwd = new Button { Text = "Пароль…", AutoSize = true };
        save.Click += async (_, _) => await SaveAsync();
        pwd.Click += (_, _) =>
        {
            var p = Prompt.Password("Новый пароль (пусто — без пароля). Применится после «Сохранить»:");
            if (p is not null) _newPassword = p;
        };
        bottom.Controls.Add(save);
        bottom.Controls.Add(pwd);
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(new Label());
        layout.Controls.Add(bottom);

        Controls.Add(layout);

        BuildGrid();
        LoadFromConfig();
        ShowStatus(status);
    }

    void BuildGrid()
    {
        _grid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "Вкл", FillWeight = 7 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Путь к программе", FillWeight = 45 });
        var c1 = new DataGridViewComboBoxColumn { HeaderText = "Если IP не тот", FillWeight = 22 };
        c1.Items.AddRange(WrongIpText);
        var c2 = new DataGridViewComboBoxColumn { HeaderText = "При смене IP во время работы", FillWeight = 26 };
        c2.Items.AddRange(ChangeText);
        _grid.Columns.Add(c1);
        _grid.Columns.Add(c2);
    }

    void AddRow(AppRule r) =>
        _grid.Rows.Add(r.Enabled, r.Path, WrongIpText[(int)r.OnWrongIp], ChangeText[(int)r.OnChange]);

    void FillAdapters()
    {
        var selected = (_adapter.SelectedItem as AdapterItem)?.Info.Id ?? _cfg.VpnAdapterId;
        _adapter.Items.Clear();
        foreach (var a in NetInfo.ListAdapters()) _adapter.Items.Add(new AdapterItem(a));
        foreach (AdapterItem it in _adapter.Items)
            if (string.Equals(it.Info.Id, selected, StringComparison.OrdinalIgnoreCase)) _adapter.SelectedItem = it;
        if (_adapter.SelectedItem is null && !string.IsNullOrEmpty(_cfg.VpnAdapterId))
        {
            var missing = new AdapterItem(new AdapterInfo(_cfg.VpnAdapterId, _cfg.VpnAdapterName, "сейчас не найден", false));
            _adapter.Items.Add(missing);
            _adapter.SelectedItem = missing;
        }
    }

    void LoadFromConfig()
    {
        FillAdapters();
        _ips.Text = string.Join(Environment.NewLine, _cfg.AllowedIps);
        _urls.Text = string.Join(Environment.NewLine, _cfg.CheckUrls);
        _interval.Value = Math.Clamp(_cfg.CheckIntervalSec, 10, 3600);
        foreach (var r in _cfg.Apps) AddRow(r);
    }

    void AddExe()
    {
        using var d = new OpenFileDialog { Filter = "Программы (*.exe)|*.exe", Multiselect = true };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        foreach (var f in d.FileNames) AddRow(new AppRule { Path = f });
    }

    void AddFolder()
    {
        using var d = new FolderBrowserDialog { Description = "Все .exe в папке (с подпапками) — удобно для браузеров и мессенджеров" };
        if (d.ShowDialog(this) != DialogResult.OK) return;
        foreach (var f in Directory.EnumerateFiles(d.SelectedPath, "*.exe", SearchOption.AllDirectories))
            AddRow(new AppRule { Path = f });
    }

    GuardConfig Collect()
    {
        static List<string> Lines(string s) =>
            s.Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0).ToList();

        var cfg = new GuardConfig
        {
            AllowedIps = Lines(_ips.Text),
            CheckUrls = Lines(_urls.Text),
            CheckIntervalSec = (int)_interval.Value,
            VpnAdapterId = (_adapter.SelectedItem as AdapterItem)?.Info.Id ?? "",
            VpnAdapterName = (_adapter.SelectedItem as AdapterItem)?.Info.Name ?? "",
        };
        foreach (DataGridViewRow row in _grid.Rows)
        {
            var path = row.Cells[1].Value as string;
            if (string.IsNullOrWhiteSpace(path)) continue;
            cfg.Apps.Add(new AppRule
            {
                Enabled = row.Cells[0].Value is true,
                Path = path,
                OnWrongIp = (WrongIpMode)Math.Max(0, Array.IndexOf(WrongIpText, row.Cells[2].Value as string)),
                OnChange = (ChangeAction)Math.Max(0, Array.IndexOf(ChangeText, row.Cells[3].Value as string)),
            });
        }
        return cfg;
    }

    async Task SaveAsync()
    {
        var cfg = Collect();
        foreach (var bad in cfg.AllowedIps.Where(ip => !NetInfo.IpAllowed(ip.Split('/')[0], new[] { ip })))
        {
            MessageBox.Show(this, $"Неверный IP: {bad}", Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        if (string.IsNullOrEmpty(cfg.VpnAdapterId))
            MessageBox.Show(this, "VPN-адаптер не выбран — выбранным приложениям сеть будет закрыта всегда.",
                Text, MessageBoxButtons.OK, MessageBoxIcon.Information);

        var ok = await Send(new Request { Cmd = "setConfig", Config = cfg, NewPassword = _newPassword });
        if (ok && _newPassword is not null) { _password = _newPassword; _newPassword = null; }
        if (ok) MessageBox.Show(this, "Сохранено и применено.", Text);
    }

    async Task<bool> Send(Request req)
    {
        req.Password = _password;
        UseWaitCursor = true;
        try
        {
            var resp = await PipeClient.SendAsync(Protocol.AdminPipe, req, 60000);
            if (!resp.Ok)
            {
                MessageBox.Show(this, "Ошибка: " + resp.Error, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                return false;
            }
            ShowStatus(resp.Status);
            return true;
        }
        catch (Exception e)
        {
            MessageBox.Show(this, "Служба недоступна: " + e.Message, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
        finally { UseWaitCursor = false; }
    }

    void ShowStatus(StatusInfo? s)
    {
        if (s is null) { _status.Text = "нет данных"; return; }
        var head = s.Allowed ? "IP разрешён: приложениям открыта сеть только через VPN"
                             : "Приложения без сети";
        _status.Text = $"{head}\nVPN: {(s.VpnUp ? "подключён" : "нет")}   Внешний IP: {s.ExternalIp ?? "—"}   " +
                       $"Причина: {s.Reason}" + (s.LastError is null ? "" : $"\nОшибка: {s.LastError}");
        _status.ForeColor = s.Allowed ? Color.DarkGreen : Color.DarkRed;
    }

    sealed record AdapterItem(AdapterInfo Info)
    {
        public override string ToString() =>
            $"{Info.Name} — {Info.Description}{(Info.Up ? "" : " (отключён)")}";
    }
}
