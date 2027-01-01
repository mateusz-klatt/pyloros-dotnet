using Pyloros.Tray.Core;

namespace Pyloros.Tray;

internal sealed class AddClientDialog : Form
{
    private readonly TextBox _name;
    private readonly TextBox _folder;
    private readonly Button _add;

    public AddClientDialog()
    {
        SuspendLayout();
        // The positions and sizes below are for Segoe UI, 9 points, at 96 DPI.
        AutoScaleDimensions = new SizeF(7F, 15F);
        AutoScaleMode = AutoScaleMode.Font;
        Text = "Add a Pyloros client";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(440, 236);

        var nameLabel = new Label
        {
            Text = "Client &name, for example workstation-a:",
            Location = new Point(16, 14),
            Size = new Size(408, 20),
        };
        _name = new TextBox
        {
            Location = new Point(16, 36),
            Size = new Size(408, 24),
            MaxLength = ProxyConfigText.MaxClientNameLength,
        };
        var folderLabel = new Label
        {
            Text = "&Save the client files in:",
            Location = new Point(16, 70),
            Size = new Size(408, 20),
        };
        _folder = new TextBox
        {
            Location = new Point(16, 92),
            Size = new Size(312, 24),
            ReadOnly = true,
            // Not Documents: OneDrive can back that folder up, and then it uploads the private key.
            Text = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Pyloros", "clients"),
        };
        var browse = new Button { Text = "&Browse...", Location = new Point(336, 90), Size = new Size(88, 28) };
        browse.Click += (_, _) => Browse();
        var note = new Label
        {
            Text = "Windows will ask for administrator rights. The files include a private key: "
                + "do not choose a folder that OneDrive or another cloud program synchronizes. "
                + "Move the files to the client, then delete them here.",
            Location = new Point(16, 128),
            Size = new Size(408, 54),
        };
        _add = new Button
        {
            Text = "&Add client",
            DialogResult = DialogResult.OK,
            Enabled = false,
            Location = new Point(224, 194),
            Size = new Size(96, 30),
        };
        var cancel = new Button
        {
            Text = "Cancel",
            DialogResult = DialogResult.Cancel,
            Location = new Point(328, 194),
            Size = new Size(96, 30),
        };
        _name.TextChanged += (_, _) => UpdateAddButton();
        AcceptButton = _add;
        CancelButton = cancel;
        Controls.AddRange([nameLabel, _name, folderLabel, _folder, browse, note, _add, cancel]);
        ResumeLayout(performLayout: true);
    }

    public string ClientName => _name.Text.Trim();

    public string Folder => _folder.Text;

    private void Browse()
    {
        // The suggested folder may not exist yet, and the dialog would refuse its path.
        using var dialog = new FolderBrowserDialog
        {
            SelectedPath = Directory.Exists(Folder) ? Folder : string.Empty,
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            _folder.Text = dialog.SelectedPath;
        UpdateAddButton();
    }

    private void UpdateAddButton() =>
        _add.Enabled = ProxyConfigText.IsValidClientName(ClientName) && Folder.Length > 0;
}
