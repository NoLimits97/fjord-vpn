// Fjord VPN Setup - entry point, CLI modes, High-DPI branded WinForms UI,
// off-screen UI preview renderer, and isolated self-test suite.
//
// Compiled with /target:winexe /platform:x64.
// CLI modes (--list, --verify, --extract, --uninstall, --selftest, --render-preview)
// run headless and report via exit codes; with no mode argument the graphical
// installer opens.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace FjordSetup
{
    // ---------------- theme ----------------
    internal sealed class Theme
    {
        public bool Dark;
        public Color FormBg;
        public Color HeaderBg;
        public Color HeaderBorder;
        public Color FooterBorder;
        public Color CardBg;
        public Color Text;
        public Color MutedText;
        public Color InputBg;
        public Color InputText;
        public Color Border;
        public Color SecondaryBtnBg;
        public Color SecondaryBtnHover;
        public Color PrimaryBg;
        public Color PrimaryHover;
        public Color PrimaryText;
        public Color AccentText;
        public Color BadgeBg;
        public Color BadgeText;
        public Color DangerBorder;
        public Color DangerText;

        public static Theme Current()
        {
            bool dark = false;
            try
            {
                using (Microsoft.Win32.RegistryKey k = Microsoft.Win32.Registry.CurrentUser
                    .OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    if (k != null)
                    {
                        object v = k.GetValue("AppsUseLightTheme");
                        if (v != null)
                        {
                            int iv;
                            if (int.TryParse(Convert.ToString(v, CultureInfo.InvariantCulture), out iv))
                            {
                                dark = (iv == 0);
                            }
                        }
                    }
                }
            }
            catch (Exception) { }
            return FromMode(dark);
        }

        public static Theme FromMode(bool dark)
        {
            Theme t = new Theme();
            t.Dark = dark;
            if (dark)
            {
                // Fjord deep slate & Arctic mint palette
                t.FormBg = Color.FromArgb(15, 27, 36);
                t.HeaderBg = Color.FromArgb(20, 36, 48);
                t.HeaderBorder = Color.FromArgb(36, 63, 82);
                t.FooterBorder = Color.FromArgb(32, 54, 70);
                t.CardBg = Color.FromArgb(21, 38, 50);
                t.Text = Color.FromArgb(236, 244, 248);
                t.MutedText = Color.FromArgb(154, 179, 194);
                t.InputBg = Color.FromArgb(25, 44, 58);
                t.InputText = Color.FromArgb(240, 247, 250);
                t.Border = Color.FromArgb(48, 79, 100);
                t.SecondaryBtnBg = Color.FromArgb(28, 49, 64);
                t.SecondaryBtnHover = Color.FromArgb(38, 65, 84);
                t.PrimaryBg = Color.FromArgb(36, 150, 150);
                t.PrimaryHover = Color.FromArgb(45, 172, 172);
                t.PrimaryText = Color.FromArgb(255, 255, 255);
                t.AccentText = Color.FromArgb(107, 202, 199);
                t.BadgeBg = Color.FromArgb(27, 58, 68);
                t.BadgeText = Color.FromArgb(145, 226, 222);
                t.DangerBorder = Color.FromArgb(150, 74, 78);
                t.DangerText = Color.FromArgb(242, 160, 160);
            }
            else
            {
                // Fjord daylight ice & Nordic navy palette
                t.FormBg = Color.FromArgb(246, 250, 251);
                t.HeaderBg = Color.FromArgb(234, 244, 246);
                t.HeaderBorder = Color.FromArgb(201, 221, 227);
                t.FooterBorder = Color.FromArgb(212, 226, 231);
                t.CardBg = Color.FromArgb(255, 255, 255);
                t.Text = Color.FromArgb(16, 43, 59);
                t.MutedText = Color.FromArgb(84, 112, 128);
                t.InputBg = Color.FromArgb(255, 255, 255);
                t.InputText = Color.FromArgb(16, 43, 59);
                t.Border = Color.FromArgb(182, 204, 214);
                t.SecondaryBtnBg = Color.FromArgb(237, 244, 247);
                t.SecondaryBtnHover = Color.FromArgb(223, 235, 240);
                t.PrimaryBg = Color.FromArgb(21, 115, 119);
                t.PrimaryHover = Color.FromArgb(27, 136, 140);
                t.PrimaryText = Color.FromArgb(255, 255, 255);
                t.AccentText = Color.FromArgb(21, 115, 119);
                t.BadgeBg = Color.FromArgb(215, 237, 239);
                t.BadgeText = Color.FromArgb(18, 94, 98);
                t.DangerBorder = Color.FromArgb(196, 118, 120);
                t.DangerText = Color.FromArgb(158, 42, 46);
            }
            return t;
        }

        public static void StylePrimaryButton(Button b, Theme t)
        {
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = t.PrimaryHover;
            b.FlatAppearance.MouseDownBackColor = t.PrimaryHover;
            b.BackColor = t.PrimaryBg;
            b.ForeColor = t.PrimaryText;
            b.UseVisualStyleBackColor = false;
            b.Cursor = Cursors.Hand;
        }

        public static void StyleSecondaryButton(Button b, Theme t)
        {
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.BorderColor = t.Border;
            b.FlatAppearance.MouseOverBackColor = t.SecondaryBtnHover;
            b.FlatAppearance.MouseDownBackColor = t.SecondaryBtnHover;
            b.BackColor = t.SecondaryBtnBg;
            b.ForeColor = t.Text;
            b.UseVisualStyleBackColor = false;
            b.Cursor = Cursors.Hand;
        }

        public static void StyleDangerButton(Button b, Theme t)
        {
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.BorderColor = t.DangerBorder;
            b.FlatAppearance.MouseOverBackColor = t.SecondaryBtnHover;
            b.FlatAppearance.MouseDownBackColor = t.SecondaryBtnHover;
            b.BackColor = t.SecondaryBtnBg;
            b.ForeColor = t.DangerText;
            b.UseVisualStyleBackColor = false;
            b.Cursor = Cursors.Hand;
        }

        public static void ApplyTitleBarTheme(IntPtr hwnd, bool dark)
        {
            if (hwnd == IntPtr.Zero) return;
            try
            {
                int val = dark ? 1 : 0;
                if (DwmSetWindowAttribute(hwnd, 20, ref val, 4) != 0)
                {
                    DwmSetWindowAttribute(hwnd, 19, ref val, 4);
                }
            }
            catch (Exception) { }
        }

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);
    }

    // ---------------- icon ----------------
    internal static class AppIcon
    {
        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern uint PrivateExtractIconsW(
            string lpszFile,
            int nIconIndex,
            int cxIcon,
            int cyIcon,
            IntPtr[] phicon,
            uint[] piconid,
            uint nIcons,
            uint flags);

        [DllImport("user32.dll")]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon LoadWindowIcon()
        {
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                using (Icon i = Icon.ExtractAssociatedIcon(exe))
                {
                    if (i != null) return (Icon)i.Clone();
                }
            }
            catch (Exception) { }
            return null;
        }

        // Extracts the native 256x256 Win32 icon frame via PrivateExtractIconsW so the
        // header fox emblem renders razor-sharp on High-DPI displays (instead of upscaling 32x32).
        public static Bitmap RenderFoxBitmap(Icon fallbackIcon, int pixelSize)
        {
            IntPtr[] hIcons = new IntPtr[1];
            uint[] ids = new uint[1];
            try
            {
                string exe = Process.GetCurrentProcess().MainModule.FileName;
                uint extracted = PrivateExtractIconsW(exe, 0, 256, 256, hIcons, ids, 1, 0);
                if (extracted > 0 && hIcons[0] != IntPtr.Zero)
                {
                    using (Icon hi = Icon.FromHandle(hIcons[0]))
                    using (Bitmap src = hi.ToBitmap())
                    {
                        Bitmap bmp = new Bitmap(pixelSize, pixelSize, PixelFormat.Format32bppArgb);
                        using (Graphics g = Graphics.FromImage(bmp))
                        {
                            g.SmoothingMode = SmoothingMode.HighQuality;
                            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                            g.Clear(Color.Transparent);
                            g.DrawImage(src, new Rectangle(0, 0, pixelSize, pixelSize));
                        }
                        return bmp;
                    }
                }
            }
            catch (Exception) { }
            finally
            {
                if (hIcons[0] != IntPtr.Zero)
                {
                    try { DestroyIcon(hIcons[0]); } catch (Exception) { }
                }
            }

            try
            {
                if (fallbackIcon != null)
                {
                    Bitmap bmp = new Bitmap(pixelSize, pixelSize, PixelFormat.Format32bppArgb);
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.SmoothingMode = SmoothingMode.HighQuality;
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                        g.Clear(Color.Transparent);
                        using (Bitmap src = fallbackIcon.ToBitmap())
                        {
                            g.DrawImage(src, new Rectangle(0, 0, pixelSize, pixelSize));
                        }
                    }
                    return bmp;
                }
            }
            catch (Exception) { }
            return null;
        }
    }

    // Custom double-buffered header panel drawing the Fjord fox logo, title, version badge, and divider.
    internal sealed class HeaderBanner : Panel
    {
        private readonly Theme _theme;
        private readonly Bitmap _foxBmp;
        private readonly string _versionText;
        private readonly string _subtitleText;

        public HeaderBanner(Theme theme, Bitmap foxBmp, string versionText, string subtitleText)
        {
            _theme = theme;
            _foxBmp = foxBmp;
            _versionText = versionText;
            _subtitleText = subtitleText;
            DoubleBuffered = true;
            BackColor = theme.HeaderBg;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

            float scale = Height / 82f;
            if (scale <= 0f) scale = 1f;

            int padX = (int)Math.Round(24 * scale);
            int iconSize = (int)Math.Round(46 * scale);
            int iconY = (Height - iconSize) / 2;

            if (_foxBmp != null)
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.DrawImage(_foxBmp, new Rectangle(padX, iconY, iconSize, iconSize));
            }

            int textX = padX + iconSize + (int)Math.Round(14 * scale);
            int titleY = (int)Math.Round(15 * scale);

            using (Font titleFont = new Font("Segoe UI", 15F, FontStyle.Bold))
            using (SolidBrush titleBrush = new SolidBrush(_theme.Text))
            {
                g.DrawString("Fjord VPN", titleFont, titleBrush, textX, titleY);
                SizeF titleSz = g.MeasureString("Fjord VPN", titleFont);

                if (!string.IsNullOrEmpty(_versionText))
                {
                    using (Font badgeFont = new Font("Segoe UI Semibold", 8.25F, FontStyle.Bold))
                    {
                        SizeF bSz = g.MeasureString(_versionText, badgeFont);
                        int bx = textX + (int)Math.Ceiling(titleSz.Width) + (int)Math.Round(6 * scale);
                        int bw = (int)Math.Ceiling(bSz.Width) + (int)Math.Round(12 * scale);
                        int bh = (int)Math.Ceiling(bSz.Height) + (int)Math.Round(4 * scale);
                        int by = titleY + ((int)titleSz.Height - bh) / 2 + 1;
                        Rectangle badgeRect = new Rectangle(bx, by, bw, bh);
                        using (SolidBrush bb = new SolidBrush(_theme.BadgeBg))
                        using (SolidBrush bt = new SolidBrush(_theme.BadgeText))
                        using (StringFormat sf = new StringFormat())
                        {
                            g.FillRectangle(bb, badgeRect);
                            sf.Alignment = StringAlignment.Center;
                            sf.LineAlignment = StringAlignment.Center;
                            g.DrawString(_versionText, badgeFont, bt, badgeRect, sf);
                        }
                    }
                }
            }

            using (Font subFont = new Font("Segoe UI", 8.75F, FontStyle.Regular))
            using (SolidBrush subBrush = new SolidBrush(_theme.MutedText))
            {
                g.DrawString(_subtitleText, subFont, subBrush, textX + 1, (int)Math.Round(47 * scale));
            }

            using (Pen borderPen = new Pen(_theme.HeaderBorder, 1f))
            {
                g.DrawLine(borderPen, 0, Height - 1, Width, Height - 1);
            }
        }
    }

    // ---------------- main form ----------------
    public sealed class MainForm : Form
    {
        private readonly Theme _theme;
        private readonly IInstallStore _store;
        private readonly Icon _icon;
        private readonly Bitmap _foxBmp;

        private HeaderBanner _header;
        private Panel _footerDivider;

        // First-install view
        private Panel _firstPanel;
        private Label _dirLabel;
        private TextBox _dirBox;
        private Button _browseBtn;
        private Label _spaceLabel;
        private CheckBox _startChk;
        private CheckBox _desktopChk;
        private Button _installBtn;

        // Existing-install view
        private Panel _installedPanel;
        private Label _installedTitleLabel;
        private Label _installedInfoLabel;
        private CheckBox _repairStartChk;
        private CheckBox _repairDesktopChk;
        private Button _repairBtn;
        private Button _uninstallBtn;

        // Completion view
        private Panel _donePanel;
        private Label _doneTitleLabel;
        private Label _doneInfoLabel;
        private Button _launchBtn;
        private Button _finishBtn;

        // Non-overlapping footer controls
        private Label _statusLabel;
        private Button _closeBtn;

        private InstallInfo _info;
        private string _completedInstallDir;
        private bool _busy;

        public MainForm()
            : this(Theme.Current(), new RegistryStore())
        {
        }

        internal MainForm(Theme theme, IInstallStore store)
        {
            _theme = theme;
            _store = store;
            _icon = AppIcon.LoadWindowIcon();
            _foxBmp = AppIcon.RenderFoxBitmap(_icon, 128);

            Text = L.T("Установка Fjord VPN", "Fjord VPN Setup");
            if (_icon != null) Icon = _icon;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = true;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = _theme.FormBg;
            ForeColor = _theme.Text;
            Font = new Font("Segoe UI", 9F, FontStyle.Regular);

            SuspendLayout();
            BuildControls();
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(560, 384);
            ResumeLayout(false);
            PerformLayout();

            RefreshState();
            _dirBox.SelectionStart = _dirBox.Text.Length;
            _dirBox.SelectionLength = 0;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.ApplyTitleBarTheme(Handle, _theme.Dark);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_foxBmp != null) _foxBmp.Dispose();
                if (_icon != null) _icon.Dispose();
            }
            base.Dispose(disposing);
        }

        private void BuildControls()
        {
            string sub = L.T(
                "Установка для текущего пользователя · без прав администратора",
                "Per-user setup · no administrator rights required");
            _header = new HeaderBanner(_theme, _foxBmp, "v" + DeliveryMetadata.AppVersion, sub);
            _header.Location = new Point(0, 0);
            _header.Size = new Size(560, 84);

            // --- 1. First-install panel ---
            _firstPanel = new Panel();
            _firstPanel.Location = new Point(24, 96);
            _firstPanel.Size = new Size(512, 218);
            _firstPanel.BackColor = _theme.FormBg;

            _dirLabel = new Label();
            _dirLabel.Text = L.T("Папка установки:", "Installation folder:");
            _dirLabel.Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold);
            _dirLabel.Location = new Point(0, 2);
            _dirLabel.AutoSize = true;
            _dirLabel.ForeColor = _theme.Text;

            _dirBox = new TextBox();
            _dirBox.Location = new Point(0, 26);
            _dirBox.Size = new Size(402, 26);
            _dirBox.BorderStyle = BorderStyle.FixedSingle;
            _dirBox.BackColor = _theme.InputBg;
            _dirBox.ForeColor = _theme.InputText;
            _dirBox.Text = DefaultInstallDir();
            _dirBox.TabIndex = 1;

            _browseBtn = new Button();
            _browseBtn.Text = L.T("Обзор…", "Browse…");
            _browseBtn.Location = new Point(412, 23);
            _browseBtn.Size = new Size(100, 30);
            _browseBtn.TabIndex = 2;
            Theme.StyleSecondaryButton(_browseBtn, _theme);
            _browseBtn.Click += new EventHandler(BrowseClick);

            long rawMb = (DeliveryMetadata.TotalPayloadBytes + 1024 * 1024 - 1) / (1024 * 1024);
            long cabMb = (EmbeddedPayload.GetCabLength() + 1024 * 1024 - 1) / (1024 * 1024);
            _spaceLabel = new Label();
            _spaceLabel.Text = L.T(
                "Место на диске: ~" + rawMb + " МБ  ·  сжатый архив LZX: " + cabMb + " МБ",
                "Disk footprint: ~" + rawMb + " MB  ·  compressed LZX archive: " + cabMb + " MB");
            _spaceLabel.Location = new Point(0, 58);
            _spaceLabel.Size = new Size(512, 22);
            _spaceLabel.ForeColor = _theme.MutedText;

            _startChk = new CheckBox();
            _startChk.Text = L.T("Добавить ярлык в меню «Пуск»", "Add shortcut to Start menu");
            _startChk.Location = new Point(2, 88);
            _startChk.AutoSize = true;
            _startChk.ForeColor = _theme.Text;
            _startChk.Checked = true;   // SPEC: ON by default on first install
            _startChk.TabIndex = 3;

            _desktopChk = new CheckBox();
            _desktopChk.Text = L.T("Создать ярлык на рабочем столе", "Create desktop shortcut");
            _desktopChk.Location = new Point(2, 116);
            _desktopChk.AutoSize = true;
            _desktopChk.ForeColor = _theme.Text;
            _desktopChk.Checked = false; // SPEC: OFF by default on first install
            _desktopChk.TabIndex = 4;

            _installBtn = new Button();
            _installBtn.Text = L.T("Установить", "Install");
            _installBtn.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
            _installBtn.Location = new Point(0, 162);
            _installBtn.Size = new Size(176, 38);
            _installBtn.TabIndex = 0; // focus primary button first so path text isn't blue-selected
            Theme.StylePrimaryButton(_installBtn, _theme);
            _installBtn.Click += new EventHandler(InstallClick);

            _firstPanel.Controls.Add(_dirLabel);
            _firstPanel.Controls.Add(_dirBox);
            _firstPanel.Controls.Add(_browseBtn);
            _firstPanel.Controls.Add(_spaceLabel);
            _firstPanel.Controls.Add(_startChk);
            _firstPanel.Controls.Add(_desktopChk);
            _firstPanel.Controls.Add(_installBtn);

            // --- 2. Already-installed panel ---
            _installedPanel = new Panel();
            _installedPanel.Location = new Point(24, 96);
            _installedPanel.Size = new Size(512, 218);
            _installedPanel.BackColor = _theme.FormBg;
            _installedPanel.Visible = false;

            _installedTitleLabel = new Label();
            _installedTitleLabel.Font = new Font("Segoe UI Semibold", 10.5F, FontStyle.Bold);
            _installedTitleLabel.Location = new Point(0, 0);
            _installedTitleLabel.Size = new Size(512, 26);
            _installedTitleLabel.ForeColor = _theme.AccentText;

            _installedInfoLabel = new Label();
            _installedInfoLabel.Location = new Point(0, 30);
            _installedInfoLabel.Size = new Size(512, 74);
            _installedInfoLabel.AutoEllipsis = true;
            _installedInfoLabel.ForeColor = _theme.Text;

            // Both are opt-in so a routine update respects moved or deleted shortcuts.
            _repairStartChk = new CheckBox {
                Text = _startChk.Text, Location = new Point(2, 102), AutoSize = true, ForeColor = _theme.Text
            };
            _repairDesktopChk = new CheckBox {
                Text = _desktopChk.Text, Location = new Point(2, 128), AutoSize = true, ForeColor = _theme.Text
            };

            _repairBtn = new Button();
            _repairBtn.Text = L.T("Восстановить / обновить", "Repair / update");
            _repairBtn.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
            _repairBtn.Location = new Point(0, 162);
            _repairBtn.Size = new Size(236, 38);
            Theme.StylePrimaryButton(_repairBtn, _theme);
            _repairBtn.Click += new EventHandler(RepairClick);

            _uninstallBtn = new Button();
            _uninstallBtn.Text = L.T("Удалить", "Uninstall");
            _uninstallBtn.Location = new Point(248, 162);
            _uninstallBtn.Size = new Size(136, 38);
            Theme.StyleDangerButton(_uninstallBtn, _theme);
            _uninstallBtn.Click += new EventHandler(UninstallClick);

            _installedPanel.Controls.Add(_installedTitleLabel);
            _installedPanel.Controls.Add(_installedInfoLabel);
            _installedPanel.Controls.Add(_repairStartChk);
            _installedPanel.Controls.Add(_repairDesktopChk);
            _installedPanel.Controls.Add(_repairBtn);
            _installedPanel.Controls.Add(_uninstallBtn);

            // --- 3. Completion panel ---
            _donePanel = new Panel();
            _donePanel.Location = new Point(24, 96);
            _donePanel.Size = new Size(512, 218);
            _donePanel.BackColor = _theme.FormBg;
            _donePanel.Visible = false;

            _doneTitleLabel = new Label();
            _doneTitleLabel.Font = new Font("Segoe UI Semibold", 11F, FontStyle.Bold);
            _doneTitleLabel.Location = new Point(0, 2);
            _doneTitleLabel.Size = new Size(512, 28);
            _doneTitleLabel.ForeColor = _theme.AccentText;

            _doneInfoLabel = new Label();
            _doneInfoLabel.Location = new Point(0, 34);
            _doneInfoLabel.Size = new Size(512, 114);
            _doneInfoLabel.AutoEllipsis = true;
            _doneInfoLabel.ForeColor = _theme.Text;

            _launchBtn = new Button();
            _launchBtn.Text = L.T("Запустить Fjord VPN", "Launch Fjord VPN");
            _launchBtn.Font = new Font("Segoe UI Semibold", 9.5F, FontStyle.Bold);
            _launchBtn.Location = new Point(0, 162);
            _launchBtn.Size = new Size(224, 38);
            Theme.StylePrimaryButton(_launchBtn, _theme);
            _launchBtn.Click += new EventHandler(LaunchAndCloseClick);

            _finishBtn = new Button();
            _finishBtn.Text = L.T("Готово", "Finish");
            _finishBtn.Location = new Point(236, 162);
            _finishBtn.Size = new Size(128, 38);
            Theme.StyleSecondaryButton(_finishBtn, _theme);
            _finishBtn.Click += new EventHandler(FinishDoneClick);

            _donePanel.Controls.Add(_doneTitleLabel);
            _donePanel.Controls.Add(_doneInfoLabel);
            _donePanel.Controls.Add(_launchBtn);
            _donePanel.Controls.Add(_finishBtn);

            // --- Footer (strictly non-overlapping!) ---
            _footerDivider = new Panel();
            _footerDivider.Location = new Point(0, 326);
            _footerDivider.Size = new Size(560, 1);
            _footerDivider.BackColor = _theme.FooterBorder;

            _statusLabel = new Label();
            _statusLabel.Location = new Point(24, 341);
            _statusLabel.Size = new Size(396, 24);
            _statusLabel.AutoEllipsis = true;
            _statusLabel.ForeColor = _theme.MutedText;
            _statusLabel.Text = "";

            _closeBtn = new Button();
            _closeBtn.Text = L.T("Закрыть", "Close");
            _closeBtn.Location = new Point(432, 336);
            _closeBtn.Size = new Size(104, 32);
            Theme.StyleSecondaryButton(_closeBtn, _theme);
            _closeBtn.Click += new EventHandler(CloseClick);

            Controls.Add(_header);
            Controls.Add(_firstPanel);
            Controls.Add(_installedPanel);
            Controls.Add(_donePanel);
            Controls.Add(_footerDivider);
            Controls.Add(_statusLabel);
            Controls.Add(_closeBtn);
        }

        internal static string DefaultInstallDir()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs", "Fjord VPN");
        }

        internal void ShowCompletedPreview(string dir, string version)
        {
            _completedInstallDir = dir;
            _firstPanel.Visible = false;
            _installedPanel.Visible = false;
            _donePanel.Visible = true;
            _closeBtn.Visible = false;
            _doneTitleLabel.Text = L.T("Установка успешно завершена", "Installation completed successfully");
            _doneInfoLabel.Text = L.T("Версия: ", "Version: ") + version
                + "\r\n" + L.T("Папка: ", "Folder: ") + dir
                + "\r\n\r\n" + L.T("Все файлы проверены по SHA-256. Вы можете запустить клиент сейчас.",
                                   "All files passed SHA-256 verification. You can launch the client now.");
            _statusLabel.Text = L.T("Установлено успешно.", "Installed successfully.");
        }

        private void RefreshState()
        {
            _donePanel.Visible = false;
            _closeBtn.Visible = true;
            _info = InstallEngine.ReadInfo(_store);
            if (_info.RecordExists)
            {
                _firstPanel.Visible = false;
                _installedPanel.Visible = true;
                string loc = (_info.InstallLocation ?? "").TrimEnd('\\');
                string curVer = string.IsNullOrEmpty(_info.DisplayVersion) ? "?" : _info.DisplayVersion;
                string pkgVer = DeliveryMetadata.AppVersion;

                bool isUpdate = !string.Equals(curVer, pkgVer, StringComparison.OrdinalIgnoreCase);
                _installedTitleLabel.Text = isUpdate
                    ? L.T("Доступно обновление или восстановление", "Update or repair existing installation")
                    : L.T("Fjord VPN уже установлен", "Fjord VPN is already installed");
                _repairBtn.Text = isUpdate
                    ? L.T("Обновить до " + pkgVer, "Update to " + pkgVer)
                    : L.T("Восстановить / обновить", "Repair / update");

                StringBuilder sb = new StringBuilder();
                sb.Append(L.T("Папка: ", "Folder: ")).Append(loc.Length > 0 ? loc : "?");
                sb.Append("\r\n").Append(L.T("Установленная версия: ", "Installed version: ")).Append(curVer)
                  .Append("  →  ").Append(L.T("пакет: ", "package: ")).Append(pkgVer);
                if (!string.IsNullOrEmpty(_info.InstallId))
                {
                    sb.Append("\r\n").Append(L.T("ID установки: ", "Install ID: ")).Append(_info.InstallId);
                }
                _installedInfoLabel.Text = sb.ToString();
            }
            else
            {
                _firstPanel.Visible = true;
                _installedPanel.Visible = false;
            }
        }

        private void BrowseClick(object sender, EventArgs e)
        {
            using (FolderBrowserDialog dlg = new FolderBrowserDialog())
            {
                dlg.Description = L.T("Выберите папку установки Fjord VPN", "Select Fjord VPN installation folder");
                dlg.ShowNewFolderButton = true;
                string cur = _dirBox.Text.Trim();
                try
                {
                    if (!string.IsNullOrEmpty(cur) && Directory.Exists(cur))
                    {
                        dlg.SelectedPath = cur;
                    }
                    else if (!string.IsNullOrEmpty(cur))
                    {
                        string parent = Path.GetDirectoryName(Path.GetFullPath(cur));
                        if (!string.IsNullOrEmpty(parent) && Directory.Exists(parent))
                        {
                            dlg.SelectedPath = parent;
                        }
                    }
                }
                catch (Exception) { }
                if (dlg.ShowDialog(this) == DialogResult.OK)
                {
                    _dirBox.Text = dlg.SelectedPath;
                }
            }
        }

        // Runs ALL interactive validations & confirmation prompts synchronously on the
        // UI thread BEFORE opening ProgressForm (eliminates cross-thread MessageBox deadlocks
        // and leaves zero directories created if the user cancels).
        private bool RunPreflightOnUiThread(string rawDir, out string normalizedDir)
        {
            string dirErr;
            if (!InstallEngine.CanWriteDirectory(rawDir, out normalizedDir, out dirErr))
            {
                MessageBox.Show(this, dirErr, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return false;
            }

            while (InstallEngine.IsClientRunning(normalizedDir))
            {
                DialogResult ans = MessageBox.Show(this,
                    L.T("Fjord VPN сейчас запущен. Закрыть его перед установкой?\r\nАктивное VPN-соединение будет прервано.",
                        "Fjord VPN is currently running. Close it before installing?\r\nAny active VPN connection will be interrupted."),
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (ans != DialogResult.Yes)
                {
                    return false;
                }
                if (!InstallEngine.TryCloseClient(normalizedDir))
                {
                    DialogResult retry = MessageBox.Show(this,
                        L.T("Не удалось закрыть Fjord VPN (возможно, он запущен от имени администратора для режима TUN).\r\nЗакройте клиент вручную через трей и нажмите «Повтор».",
                            "Could not close Fjord VPN (it may be running as Administrator for TUN mode).\r\nPlease exit Fjord VPN from the system tray and click Retry."),
                        Text, MessageBoxButtons.RetryCancel, MessageBoxIcon.Warning);
                    if (retry != DialogResult.Retry)
                    {
                        return false;
                    }
                }
            }

            IList<string> foreign = InstallEngine.ForeignFiles(normalizedDir);
            if (foreign.Count > 0)
            {
                string msg = L.T(
                    "В выбранной папке уже есть " + foreign.Count + " файл(ов), не относящихся к установке.\r\nОни будут полностью сохранены. Продолжить?",
                    "The selected folder already contains " + foreign.Count + " file(s) that are not part of the installation.\r\nThey will be preserved. Continue?");
                if (MessageBox.Show(this, msg, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                {
                    return false;
                }
            }

            return true;
        }

        private void InstallClick(object sender, EventArgs e)
        {
            string dir;
            if (!RunPreflightOnUiThread(_dirBox.Text, out dir))
            {
                return;
            }

            RunInstall(dir, _startChk.Checked, _desktopChk.Checked);
        }

        private void RepairClick(object sender, EventArgs e)
        {
            string rawDir = (_info.InstallLocation ?? "").TrimEnd('\\');
            if (rawDir.Length == 0)
            {
                rawDir = DefaultInstallDir();
            }

            string dir;
            if (!RunPreflightOnUiThread(rawDir, out dir))
            {
                return;
            }

            RunInstall(dir, _repairStartChk.Checked, _repairDesktopChk.Checked);
        }

        private void RunInstall(string dir, bool startMenu, bool desktop)
        {
            InstallOptions opts = new InstallOptions();
            opts.InstallDir = dir;
            opts.CreateStartMenu = startMenu;
            opts.CreateDesktop = desktop;
            opts.StartMenuDir = StartMenuProgramsDir();
            opts.DesktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            RunWork(opts);
        }

        private void UninstallClick(object sender, EventArgs e)
        {
            string uninstallDir = (_info.InstallLocation ?? "").TrimEnd('\\', '/');
            if (uninstallDir.Length == 0)
            {
                uninstallDir = DefaultInstallDir();
            }

            DialogResult r = MessageBox.Show(this,
                L.T("Удалить Fjord VPN?\r\nБудут удалены только файлы установки; ярлыки, настройки и профили сохранятся.",
                    "Uninstall Fjord VPN?\r\nOnly installation files will be removed; shortcuts, settings and profiles will be kept."),
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (r != DialogResult.Yes) return;

            while (InstallEngine.IsClientRunning(uninstallDir))
            {
                DialogResult closeAns = MessageBox.Show(this,
                    L.T("Fjord VPN сейчас запущен. Закрыть его перед удалением?",
                        "Fjord VPN is currently running. Close it before uninstalling?"),
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
                if (closeAns != DialogResult.Yes) return;
                if (!InstallEngine.TryCloseClient(uninstallDir))
                {
                    DialogResult retry = MessageBox.Show(this,
                        L.T("Не удалось закрыть Fjord VPN (возможно, он запущен от имени администратора).\r\nЗакройте клиент вручную через трей и нажмите «Повтор».",
                            "Could not close Fjord VPN (it may be running as Administrator).\r\nPlease exit Fjord VPN from the system tray and click Retry."),
                        Text, MessageBoxButtons.RetryCancel, MessageBoxIcon.Warning);
                    if (retry != DialogResult.Retry) return;
                }
            }

            string selfExe = null;
            try { selfExe = Process.GetCurrentProcess().MainModule.FileName; } catch (Exception) { }
            bool deferred;
            InstallOutcome o = InstallEngine.Uninstall(_store, uninstallDir, selfExe, out deferred);
            if (o.Success)
            {
                _statusLabel.Text = L.T("Удаление завершено.", "Uninstall finished.");
                RefreshState();
                if (deferred && !string.IsNullOrEmpty(selfExe))
                {
                    InstallEngine.ScheduleSelfCleanup(selfExe, o.InstallDir);
                    Close();
                }
            }
            else
            {
                MessageBox.Show(this, o.Error, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void LaunchAndCloseClick(object sender, EventArgs e)
        {
            if (!string.IsNullOrEmpty(_completedInstallDir))
            {
                LaunchClient(_completedInstallDir);
            }
            Close();
        }

        private void FinishDoneClick(object sender, EventArgs e)
        {
            RefreshState();
            Close();
        }

        private void CloseClick(object sender, EventArgs e)
        {
            Close();
        }

        private static string StartMenuProgramsDir()
        {
            return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs");
        }

        // ---------------- background installation with live ProgressForm ----------------
        private void RunWork(InstallOptions opts)
        {
            if (_busy) return;
            _busy = true;
            SetBusy(true);

            InstallOutcome outcome = null;
            using (ProgressForm pf = new ProgressForm(_theme, _icon))
            {
                // Foreign files were already confirmed on the UI thread in RunPreflightOnUiThread;
                // leave ConfirmForeignFiles null so we never prompt the user twice!
                opts.ConfirmForeignFiles = null;
                // Keep thread-safe marshaled ConfirmCloseClient fallback in case fjord-vpn
                // starts during the brief window between pre-flight and file replacement.
                opts.ConfirmCloseClient = delegate()
                {
                    return pf.AskYesNoOnUiThread(
                        L.T("Fjord VPN запущен. Закрыть его перед заменой файлов?",
                            "Fjord VPN is running. Close it before replacing files?"));
                };
                opts.Progress = delegate(string phase, int current, int total)
                {
                    string txt = ProgressText(phase);
                    pf.PostProgress(txt, current, total);
                    PostFooterStatus(txt, current, total);
                };

                Thread t = new Thread(delegate()
                {
                    try
                    {
                        outcome = InstallEngine.Install(_store, opts);
                    }
                    catch (Exception ex)
                    {
                        InstallOutcome fail = new InstallOutcome();
                        fail.Success = false;
                        fail.Error = ex.Message;
                        outcome = fail;
                    }
                    pf.PostClose();
                });
                t.IsBackground = true;
                pf.Shown += delegate(object s, EventArgs e) { t.Start(); };
                pf.ShowDialog(this);
            }

            _busy = false;
            SetBusy(false);
            OnWorkDone(outcome);
        }

        private void SetBusy(bool busy)
        {
            _installBtn.Enabled = !busy;
            _startChk.Enabled = _desktopChk.Enabled = !busy;
            _repairStartChk.Enabled = _repairDesktopChk.Enabled = !busy;
            _browseBtn.Enabled = !busy;
            _dirBox.ReadOnly = busy;
            _repairBtn.Enabled = !busy;
            _uninstallBtn.Enabled = !busy;
            _closeBtn.Enabled = !busy;
        }

        private void PostFooterStatus(string text, int current, int total)
        {
            try
            {
                if (IsHandleCreated)
                {
                    BeginInvoke(new Action(delegate()
                    {
                        _statusLabel.Text = text + " (" + current + "/" + total + ")";
                    }));
                }
            }
            catch (Exception) { }
        }

        private static string ProgressText(string phase)
        {
            if (phase != null && phase.StartsWith("extract:", StringComparison.Ordinal))
            {
                string file = phase.Substring("extract:".Length);
                return L.T("Распаковка: ", "Extracting: ") + file;
            }
            switch (phase)
            {
                case "check": return L.T("Проверка каталога…", "Checking folder…");
                case "plan": return L.T("Проверка целостности…", "Planning update…");
                case "space": return L.T("Проверка свободного места…", "Checking disk space…");
                case "backup": return L.T("Резервное копирование…", "Creating backup…");
                case "extract": return L.T("Распаковка архива…", "Extracting archive…");
                case "replace": return L.T("Установка файлов…", "Installing files…");
                case "done": return L.T("Завершение…", "Finishing…");
                default: return phase ?? "";
            }
        }

        private void OnWorkDone(InstallOutcome o)
        {
            if (o == null) return;
            if (o.Success)
            {
                for (int i = 0; i < o.Shortcuts.Count; i++)
                {
                    ShortcutResult s = o.Shortcuts[i];
                    if (!s.Created)
                    {
                        o.Warnings.Add(L.T("Не удалось создать ярлык: ", "Failed to create shortcut: ")
                            + s.Path + " — " + s.Error);
                    }
                }

                _completedInstallDir = o.InstallDir;
                _firstPanel.Visible = false;
                _installedPanel.Visible = false;
                _donePanel.Visible = true;
                _closeBtn.Visible = false;

                _doneTitleLabel.Text = L.T("Установка Fjord VPN завершена", "Fjord VPN installation complete");
                StringBuilder details = new StringBuilder();
                details.Append(L.T("Версия: ", "Version: ")).Append(o.DisplayVersion);
                details.Append("\r\n").Append(L.T("Папка: ", "Folder: ")).Append(o.InstallDir);
                if (o.Warnings.Count > 0)
                {
                    details.Append("\r\n\r\n").Append(string.Join("\r\n", o.Warnings.ToArray()));
                }
                else
                {
                    details.Append("\r\n\r\n").Append(L.T(
                        "Все файлы проверены по SHA-256. Вы можете запустить клиент сейчас.",
                        "All files passed SHA-256 verification. You can launch the client now."));
                }
                _doneInfoLabel.Text = details.ToString();
                _statusLabel.Text = L.T("Установлено успешно.", "Installed successfully.");
            }
            else if (o.Canceled)
            {
                _statusLabel.Text = L.T("Установка отменена.", "Installation canceled.");
                RefreshState();
            }
            else
            {
                string msg = o.Error;
                if (o.RolledBack)
                {
                    msg = L.T("Ошибка установки (выполнен полный откат изменений):\r\n",
                              "Installation failed (all changes were rolled back):\r\n") + msg;
                }
                else
                {
                    msg = L.T("Ошибка установки:\r\n", "Installation failed:\r\n") + msg;
                }
                _statusLabel.Text = L.T("Ошибка установки.", "Installation failed.");
                MessageBox.Show(this, msg, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
                RefreshState();
            }
        }

        private void LaunchClient(string dir)
        {
            try
            {
                string exe = Path.Combine(dir, InstallEngine.ClientExeName);
                if (File.Exists(exe))
                {
                    ProcessStartInfo psi = new ProcessStartInfo();
                    psi.FileName = exe;
                    psi.WorkingDirectory = dir;
                    Process p = Process.Start(psi);
                    if (p != null) p.Dispose();
                }
            }
            catch (Exception ex)
            {
                MessageBox.Show(this,
                    L.T("Не удалось запустить клиент:\r\n", "Could not launch client:\r\n") + ex.Message,
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }
    }

    // ---------------- progress dialog ----------------
    internal sealed class ProgressForm : Form
    {
        private readonly Label _label;
        private readonly Label _percentLabel;
        private readonly ProgressBar _bar;
        private bool _running = true;

        public ProgressForm(Theme theme, Icon icon)
        {
            Text = L.T("Установка Fjord VPN", "Fjord VPN Setup");
            if (icon != null) Icon = icon;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ControlBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = theme.FormBg;
            ForeColor = theme.Text;
            Font = new Font("Segoe UI", 9F, FontStyle.Regular);

            SuspendLayout();
            _label = new Label();
            _label.Text = L.T("Подготовка…", "Preparing…");
            _label.Location = new Point(20, 20);
            _label.Size = new Size(346, 24);
            _label.AutoEllipsis = true;
            _label.BackColor = theme.FormBg;
            _label.ForeColor = theme.Text;

            _percentLabel = new Label();
            _percentLabel.Text = "0%";
            _percentLabel.TextAlign = ContentAlignment.MiddleRight;
            _percentLabel.Location = new Point(370, 20);
            _percentLabel.Size = new Size(60, 24);
            _percentLabel.BackColor = theme.FormBg;
            _percentLabel.ForeColor = theme.MutedText;

            _bar = new ProgressBar();
            _bar.Location = new Point(20, 56);
            _bar.Size = new Size(410, 26);
            _bar.Minimum = 0;
            _bar.Maximum = 100;
            _bar.Value = 0;
            _bar.Style = ProgressBarStyle.Continuous;

            Controls.Add(_label);
            Controls.Add(_percentLabel);
            Controls.Add(_bar);

            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(450, 118);
            ResumeLayout(false);
            PerformLayout();

            _dark = theme.Dark;
        }

        private readonly bool _dark;

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            Theme.ApplyTitleBarTheme(Handle, _dark);
        }

        public void PostProgress(string phaseText, int current, int total)
        {
            try
            {
                if (IsHandleCreated)
                {
                    BeginInvoke(new Action(delegate()
                    {
                        _label.Text = phaseText;
                        int pct = total > 0 ? Math.Max(0, Math.Min(100, (current * 100) / total)) : 0;
                        _bar.Value = pct;
                        _percentLabel.Text = pct + "%";
                    }));
                }
            }
            catch (Exception) { }
        }

        public bool AskYesNoOnUiThread(string message)
        {
            if (InvokeRequired)
            {
                object res = Invoke(new Func<string, bool>(AskYesNoOnUiThread), new object[] { message });
                return (bool)res;
            }
            return MessageBox.Show(this, message, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes;
        }

        public void PostClose()
        {
            try
            {
                if (IsHandleCreated)
                {
                    BeginInvoke(new Action(delegate()
                    {
                        _running = false;
                        Close();
                    }));
                }
            }
            catch (Exception) { }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_running && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                return;
            }
            base.OnFormClosing(e);
        }
    }

    // ---------------- entry point ----------------
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            L.EnableHighDpi();
            L.Detect();

            // Optional leading "--lang ru|en" flag works for both CLI and GUI modes.
            List<string> rest = new List<string>();
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--lang" && i + 1 < args.Length)
                {
                    L.SetOverride(args[++i]);
                }
                else
                {
                    rest.Add(args[i]);
                }
            }

            try
            {
                if (rest.Count >= 1)
                {
                    return CliMain(rest.ToArray());
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                return 1;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            using (MainForm f = new MainForm())
            {
                Application.Run(f);
            }
            return 0;
        }

        private static int CliMain(string[] args)
        {
            string mode = args[0];
            if (mode == "--list" && args.Length == 1)
            {
                return ListCommand();
            }
            if ((mode == "--verify" || mode == "--extract") && args.Length == 2)
            {
                return ExtractCommand(args[1]);
            }
            if (mode == "--uninstall" && args.Length <= 3)
            {
                string dir = null;
                for (int i = 1; i < args.Length; i++)
                {
                    if (args[i] == "--quiet" || args[i] == "--silent") continue;
                    if (dir == null) dir = args[i];
                    else { Usage(); return 2; }
                }
                return UninstallCommand(dir);
            }
            if (mode == "--selftest" && args.Length == 2)
            {
                return SelfTestCommand(args[1]);
            }
            if (mode == "--render-preview" && args.Length == 2)
            {
                return RenderPreviewCommand(args[1]);
            }
            Usage();
            return 2;
        }

        private static void Usage()
        {
            Console.WriteLine("Fjord VPN Setup (x64) v" + DeliveryMetadata.AppVersion);
            Console.WriteLine("Usage:");
            Console.WriteLine("  Fjord-Setup-x64.exe [--lang ru|en]             graphical installer");
            Console.WriteLine("  Fjord-Setup-x64.exe --list                     show embedded payload manifest");
            Console.WriteLine("  Fjord-Setup-x64.exe --verify <dir>             extract payload to <dir> and verify SHA-256");
            Console.WriteLine("  Fjord-Setup-x64.exe --extract <dir>            same as --verify");
            Console.WriteLine("  Fjord-Setup-x64.exe --uninstall [dir]          remove installation files + registry record");
            Console.WriteLine("  Fjord-Setup-x64.exe --selftest <root>          isolated install/update/rollback/uninstall test");
            Console.WriteLine("  Fjord-Setup-x64.exe --render-preview <dir>     render off-screen UI theme/lang PNG previews");
        }

        private static int ListCommand()
        {
            IList<PayloadFile> files = EmbeddedPayload.ReadManifest();
            for (int i = 0; i < files.Count; i++)
            {
                Console.WriteLine(files[i].Sha256 + "  " + files[i].RelativePath);
            }
            Console.WriteLine(files.Count + " files in embedded payload.");
            return 0;
        }

        private static int ExtractCommand(string dir)
        {
            IList<string> extracted = PayloadExtractor.Extract(dir, true);
            for (int i = 0; i < extracted.Count; i++)
            {
                Console.WriteLine("PASS " + extracted[i]);
            }
            Console.WriteLine("VERIFIED " + extracted.Count + " files into " + Path.GetFullPath(dir));
            return 0;
        }

        private static int UninstallCommand(string dir)
        {
            IInstallStore store = new RegistryStore();
            string selfExe = null;
            try { selfExe = Process.GetCurrentProcess().MainModule.FileName; } catch (Exception) { }
            bool deferred;
            InstallOutcome o = InstallEngine.Uninstall(store, dir, selfExe, out deferred);
            if (o.Success)
            {
                if (deferred && !string.IsNullOrEmpty(selfExe))
                {
                    InstallEngine.ScheduleSelfCleanup(selfExe, o.InstallDir);
                }
                Console.WriteLine("PASS uninstalled " + o.FilesInstalled + " payload files from " + o.InstallDir);
                return 0;
            }
            Console.Error.WriteLine("ERROR: " + o.Error);
            return 1;
        }

        // Off-screen UI renderer: uses FileStore in <dir>, never touches HKCU or real shortcuts,
        // and never enters an interactive message loop.
        private static int RenderPreviewCommand(string outDir)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            outDir = Path.GetFullPath(outDir);
            Directory.CreateDirectory(outDir);
            string emptyStorePath = Path.Combine(outDir, ".preview-empty.ini");
            if (File.Exists(emptyStorePath)) File.Delete(emptyStorePath);
            string instStorePath = Path.Combine(outDir, ".preview-installed.ini");

            FileStore instStore = new FileStore(instStorePath);
            instStore.Set("InstallId", "7f8b4a10-3e2c-4d9a-9b1f-0c5e2a14d801");
            instStore.Set("InstallLocation", MainForm.DefaultInstallDir() + "\\");
            instStore.Set("DisplayName", "Fjord VPN");
            instStore.Set("DisplayVersion", "0.5.0-rc.1");

            string[] langs = new string[] { "ru", "en" };
            bool[] darks = new bool[] { true, false };

            for (int li = 0; li < langs.Length; li++)
            {
                L.SetOverride(langs[li]);
                for (int di = 0; di < darks.Length; di++)
                {
                    bool dark = darks[di];
                    string tag = (dark ? "dark-" : "light-") + langs[li];
                    Theme theme = Theme.FromMode(dark);

                    SaveFormSnapshot(new MainForm(theme, new FileStore(emptyStorePath)),
                        Path.Combine(outDir, tag + "-first.png"));
                    SaveFormSnapshot(new MainForm(theme, instStore),
                        Path.Combine(outDir, tag + "-installed.png"));
                    MainForm doneForm = new MainForm(theme, instStore);
                    doneForm.ShowCompletedPreview(MainForm.DefaultInstallDir(), DeliveryMetadata.AppVersion);
                    SaveFormSnapshot(doneForm, Path.Combine(outDir, tag + "-done.png"));
                }
            }

            if (File.Exists(emptyStorePath)) File.Delete(emptyStorePath);
            if (File.Exists(instStorePath)) File.Delete(instStorePath);
            L.Detect();
            return 0;
        }

        private static void SaveFormSnapshot(Form form, string pngPath)
        {
            using (form)
            {
                form.ShowInTaskbar = false;
                form.StartPosition = FormStartPosition.Manual;
                form.Location = new Point(-32000, -32000);
                form.Show();
                form.Refresh();
                Application.DoEvents();
                using (Bitmap bmp = new Bitmap(form.ClientSize.Width, form.ClientSize.Height, PixelFormat.Format32bppArgb))
                {
                    using (Graphics g = Graphics.FromImage(bmp))
                    {
                        g.Clear(form.BackColor);
                    }
                    for (int i = form.Controls.Count - 1; i >= 0; i--)
                    {
                        Control c = form.Controls[i];
                        if (c.Visible && c.Width > 0 && c.Height > 0)
                        {
                            c.DrawToBitmap(bmp, c.Bounds);
                        }
                    }
                    bmp.Save(pngPath, ImageFormat.Png);
                }
                form.Close();
            }
        }

        // ---------------- comprehensive isolated self-test ----------------
        // Exercises T1..T6 strictly inside <root> with FileStore + isolated shortcut dirs.
        // Never touches HKCU, real shortcuts, network, or the VPN client executable.
        private static int SelfTestCommand(string root)
        {
            int failures = 0;
            _selftestResults = new List<string>();
            try
            {
                root = Path.GetFullPath(root);
                Directory.CreateDirectory(root);
                IList<PayloadFile> manifest = EmbeddedPayload.ReadManifest();
                string expectedClientHash = ManifestHash(manifest, InstallEngine.ClientExeName);

                // === T1: fresh install (Start ON / Desktop OFF), version metadata, local uninstaller ===
                string store1Path = Path.Combine(root, "t1_store.ini");
                string installDir = Path.Combine(root, "install");
                string startDir = Path.Combine(root, "startmenu");
                string deskDir = Path.Combine(root, "desktop");
                Directory.CreateDirectory(startDir);
                Directory.CreateDirectory(deskDir);
                IInstallStore store = new FileStore(store1Path);
                MockClientController idleClient = new MockClientController();

                InstallOptions o1 = new InstallOptions();
                o1.InstallDir = installDir;
                o1.CreateStartMenu = true;
                o1.CreateDesktop = false;
                o1.StartMenuDir = startDir;
                o1.DesktopDir = deskDir;
                o1.ClientController = idleClient;
                o1.ConfirmForeignFiles = delegate(int n) { return true; };
                o1.ConfirmCloseClient = delegate() { return true; };

                InstallOutcome r1 = InstallEngine.Install(store, o1);
                failures += Check("T1 install success", r1.Success, r1.Error);
                failures += Check("T1 payload file count == 5", r1.FilesInstalled == 5, "got " + r1.FilesInstalled);
                foreach (PayloadFile pf in manifest)
                {
                    string p = Path.Combine(installDir, pf.RelativePath.Replace('/', '\\'));
                    failures += Check("T1 hash " + pf.RelativePath,
                        File.Exists(p) && string.Equals(PayloadExtractor.Sha256OfFile(p), pf.Sha256, StringComparison.OrdinalIgnoreCase),
                        File.Exists(p) ? "hash mismatch" : "missing");
                }
                string uninstExe = Path.Combine(installDir, InstallEngine.UninstallerExeName);
                failures += Check("T1 local uninstall.exe installed", File.Exists(uninstExe), "missing");
                failures += Check("T1 DisplayVersion matches delivery (" + DeliveryMetadata.AppVersion + ")",
                    store.Get("DisplayVersion") == DeliveryMetadata.AppVersion, "got " + store.Get("DisplayVersion"));
                failures += Check("T1 UninstallString points to installed uninstall.exe (not downloaded Setup)",
                    string.Equals((store.Get("UninstallString") ?? "").Trim('"'), uninstExe, StringComparison.OrdinalIgnoreCase),
                    store.Get("UninstallString"));
                failures += Check("T1 record InstallId present", !string.IsNullOrEmpty(store.Get("InstallId")), "empty");
                failures += Check("T1 record InstallLocation matches",
                    (store.Get("InstallLocation") ?? "").TrimEnd('\\') == Path.GetFullPath(installDir),
                    store.Get("InstallLocation"));
                failures += Check("T1 start shortcut created (1)", CountLnk(startDir) == 1, "got " + CountLnk(startDir));
                failures += Check("T1 desktop shortcut NOT created (0)", CountLnk(deskDir) == 0, "got " + CountLnk(deskDir));
                string startLnk = Path.Combine(startDir, "Fjord VPN.lnk");
                failures += Check("T1 start shortcut resolves to fjord-vpn.exe",
                    string.Equals(ShortcutMaker.ReadTargetPath(startLnk), Path.Combine(installDir, InstallEngine.ClientExeName), StringComparison.OrdinalIgnoreCase),
                    ShortcutMaker.ReadTargetPath(startLnk));
                failures += Check("T1 uninstall.exe NOT flagged as foreign file",
                    InstallEngine.ForeignFiles(installDir).Count == 0,
                    "foreign count=" + InstallEngine.ForeignFiles(installDir).Count);
                failures += Check("T1 no backup/staging leftovers", NoLeftovers(installDir), "leftovers found");
                string installId1 = store.Get("InstallId");

                // === T2: foreign file kept, corrupted file repaired, InstallId stable ===
                File.WriteAllText(Path.Combine(installDir, "foreign.txt"), "keep me");
                failures += Check("T2 foreign.txt detected (count == 1)",
                    InstallEngine.ForeignFiles(installDir).Count == 1, "unexpected count");
                string clientPath = Path.Combine(installDir, InstallEngine.ClientExeName);
                File.WriteAllBytes(clientPath, new byte[] { 1, 2, 3 });

                InstallOptions o2 = new InstallOptions();
                o2.InstallDir = installDir;
                o2.ClientController = idleClient;
                o2.ConfirmForeignFiles = delegate(int n) { return true; };
                o2.ConfirmCloseClient = delegate() { return true; };
                InstallOutcome r2 = InstallEngine.Install(store, o2);
                failures += Check("T2 repair success", r2.Success, r2.Error);
                failures += Check("T2 corrupted client restored",
                    string.Equals(PayloadExtractor.Sha256OfFile(clientPath), expectedClientHash, StringComparison.OrdinalIgnoreCase),
                    "hash mismatch");
                failures += Check("T2 foreign file kept",
                    File.Exists(Path.Combine(installDir, "foreign.txt"))
                    && File.ReadAllText(Path.Combine(installDir, "foreign.txt")) == "keep me", "lost");
                failures += Check("T2 InstallId stable", store.Get("InstallId") == installId1, "changed");
                failures += Check("T2 repair created NO extra shortcuts",
                    CountLnk(startDir) == 1 && CountLnk(deskDir) == 0,
                    "start=" + CountLnk(startDir) + " desk=" + CountLnk(deskDir));

                // === T3: Start Menu & Desktop shortcut moves, renames, deletions, checkboxes OFF, and Version A -> Version B update ===
                // T3a: move Start Menu .lnk -> update -> untouched, not recreated
                string movedStart = Path.Combine(root, "moved_from_start.lnk");
                File.Move(startLnk, movedStart);
                string movedStartShaBefore = PayloadExtractor.Sha256OfFile(movedStart);
                InstallOutcome r3a = InstallEngine.Install(store, o2);
                failures += Check("T3a moved Start shortcut update success", r3a.Success, r3a.Error);
                failures += Check("T3a Start shortcut NOT recreated", CountLnk(startDir) == 0, "got " + CountLnk(startDir));
                failures += Check("T3a Desktop still empty", CountLnk(deskDir) == 0, "got " + CountLnk(deskDir));
                failures += Check("T3a moved Start shortcut bytes untouched",
                    File.Exists(movedStart) && PayloadExtractor.Sha256OfFile(movedStart) == movedStartShaBefore, "modified");

                // T3b: Desktop shortcut created on Version A (0.5.0-rc.1), moved & renamed to arbitrary folder,
                // then updated to distinguishable Version B (0.5.0-rc.2) -> moved .lnk resolves to updated Version B binary!
                string dirB = Path.Combine(root, "install_ver_ab");
                string startB = Path.Combine(root, "start_b");
                string deskB = Path.Combine(root, "desk_b");
                string customFolder = Path.Combine(root, "arbitrary_user_folder");
                Directory.CreateDirectory(startB);
                Directory.CreateDirectory(deskB);
                Directory.CreateDirectory(customFolder);
                IInstallStore storeB = new FileStore(Path.Combine(root, "t3b_store.ini"));

                InstallOptions oVerA = new InstallOptions();
                oVerA.InstallDir = dirB;
                oVerA.DisplayVersionOverride = "0.5.0-rc.1";
                oVerA.CreateStartMenu = false;
                oVerA.CreateDesktop = true; // Desktop shortcut enabled!
                oVerA.StartMenuDir = startB;
                oVerA.DesktopDir = deskB;
                oVerA.ClientController = idleClient;
                InstallOutcome rVerA = InstallEngine.Install(storeB, oVerA);
                failures += Check("T3b Version A (0.5.0-rc.1) install with Desktop=ON", rVerA.Success, rVerA.Error);
                failures += Check("T3b Start==0, Desktop==1",
                    CountLnk(startB) == 0 && CountLnk(deskB) == 1,
                    "start=" + CountLnk(startB) + " desk=" + CountLnk(deskB));
                string idVerA = storeB.Get("InstallId");

                // Simulate Version A distinct binary bytes at <dirB>\fjord-vpn.exe
                string clientPathB = Path.Combine(dirB, InstallEngine.ClientExeName);
                byte[] versionABytes = Encoding.ASCII.GetBytes("FJORD-VPN-MOCK-BINARY-VERSION-0.5.0-rc.1");
                File.WriteAllBytes(clientPathB, versionABytes);
                string versionASha = PayloadExtractor.Sha256OfFile(clientPathB);

                // User moves & renames Desktop shortcut into an arbitrary folder
                string origDeskLnk = Path.Combine(deskB, "Fjord VPN.lnk");
                string movedDeskLnk = Path.Combine(customFolder, "My Custom Fjord.lnk");
                File.Move(origDeskLnk, movedDeskLnk);
                DateTime fixedLnkTime = new DateTime(2025, 6, 15, 12, 0, 0, DateTimeKind.Utc);
                File.SetLastWriteTimeUtc(movedDeskLnk, fixedLnkTime);
                string movedDeskLnkSha = PayloadExtractor.Sha256OfFile(movedDeskLnk);

                // Now run Setup update to Version B (0.5.0-rc.2)
                InstallOptions oVerB = new InstallOptions();
                oVerB.InstallDir = dirB;
                oVerB.DesktopDir = deskB;
                oVerB.StartMenuDir = startB;
                oVerB.ClientController = idleClient;
                InstallOutcome rVerB = InstallEngine.Install(storeB, oVerB);
                failures += Check("T3b update A -> B success", rVerB.Success, rVerB.Error);
                failures += Check("T3b DisplayVersion upgraded 0.5.0-rc.1 -> " + DeliveryMetadata.AppVersion,
                    storeB.Get("DisplayVersion") == DeliveryMetadata.AppVersion, "got " + storeB.Get("DisplayVersion"));
                failures += Check("T3b InstallId preserved across A -> B",
                    storeB.Get("InstallId") == idVerA, "changed");
                failures += Check("T3b NO duplicate shortcut on Desktop or Start Menu",
                    CountLnk(deskB) == 0 && CountLnk(startB) == 0,
                    "desk=" + CountLnk(deskB) + " start=" + CountLnk(startB));
                failures += Check("T3b moved/renamed Desktop .lnk untouched (timestamp & SHA-256)",
                    File.Exists(movedDeskLnk)
                    && File.GetLastWriteTimeUtc(movedDeskLnk) == fixedLnkTime
                    && PayloadExtractor.Sha256OfFile(movedDeskLnk) == movedDeskLnkSha,
                    "shortcut modified");
                string resolvedTarget = ShortcutMaker.ReadTargetPath(movedDeskLnk);
                failures += Check("T3b moved Desktop .lnk resolves to updated Version B executable",
                    !string.IsNullOrEmpty(resolvedTarget)
                    && File.Exists(resolvedTarget)
                    && PayloadExtractor.Sha256OfFile(resolvedTarget) != versionASha
                    && string.Equals(PayloadExtractor.Sha256OfFile(resolvedTarget), expectedClientHash, StringComparison.OrdinalIgnoreCase),
                    "target did not update to Version B");

                // T3c: keep deleted shortcuts absent until explicitly selected.
                File.Delete(movedDeskLnk);
                InstallOutcome r3c1 = InstallEngine.Install(storeB, oVerB);
                failures += Check("T3c unchecked repair leaves deleted shortcut absent",
                    r3c1.Success && CountLnk(deskB) == 0 && CountLnk(startB) == 0 && CountLnk(customFolder) == 0,
                    "shortcut recreated");
                oVerB.CreateDesktop = true;
                InstallOutcome r3c2 = InstallEngine.Install(storeB, oVerB);
                failures += Check("T3c checked repair restores only Desktop",
                    r3c2.Success && CountLnk(deskB) == 1 && CountLnk(startB) == 0
                    && string.Equals(ShortcutMaker.ReadTargetPath(origDeskLnk), clientPathB, StringComparison.OrdinalIgnoreCase),
                    "missing or incorrect Desktop shortcut");
                File.SetLastWriteTimeUtc(origDeskLnk, fixedLnkTime);
                oVerB.CreateStartMenu = true;
                InstallOutcome r3c3 = InstallEngine.Install(storeB, oVerB);
                failures += Check("T3c checked repair adds Start and preserves existing Desktop",
                    r3c3.Success && CountLnk(startB) == 1 && CountLnk(deskB) == 1
                    && File.GetLastWriteTimeUtc(origDeskLnk) == fixedLnkTime
                    && string.Equals(ShortcutMaker.ReadTargetPath(Path.Combine(startB, "Fjord VPN.lnk")), clientPathB, StringComparison.OrdinalIgnoreCase),
                    "missing Start or modified Desktop shortcut");
                File.Delete(origDeskLnk);
                ShortcutResult other = ShortcutMaker.Create(origDeskLnk, Path.Combine(dirB, InstallEngine.UninstallerExeName), dirB);
                string otherHash = PayloadExtractor.Sha256OfFile(origDeskLnk);
                InstallOutcome conflict = InstallEngine.Install(storeB, oVerB);
                failures += Check("T3c conflicting shortcut stays intact and produces a warning",
                    other.Created && conflict.Success && conflict.Shortcuts.Count == 1
                    && !conflict.Shortcuts[0].Created && !string.IsNullOrEmpty(conflict.Shortcuts[0].Error)
                    && PayloadExtractor.Sha256OfFile(origDeskLnk) == otherHash, "conflict not handled");

                // T3d: fresh install with BOTH checkboxes OFF -> zero shortcuts
                string dirNoLnk = Path.Combine(root, "install_nolnk");
                string startNoLnk = Path.Combine(root, "start_nolnk");
                string deskNoLnk = Path.Combine(root, "desk_nolnk");
                Directory.CreateDirectory(startNoLnk);
                Directory.CreateDirectory(deskNoLnk);
                IInstallStore storeNoLnk = new FileStore(Path.Combine(root, "t3d_store.ini"));
                InstallOptions oNoLnk = new InstallOptions();
                oNoLnk.InstallDir = dirNoLnk;
                oNoLnk.CreateStartMenu = false;
                oNoLnk.CreateDesktop = false;
                oNoLnk.StartMenuDir = startNoLnk;
                oNoLnk.DesktopDir = deskNoLnk;
                oNoLnk.ClientController = idleClient;
                InstallOutcome rNoLnk = InstallEngine.Install(storeNoLnk, oNoLnk);
                failures += Check("T3d both checkboxes OFF -> 0 shortcuts",
                    rNoLnk.Success && CountLnk(startNoLnk) == 0 && CountLnk(deskNoLnk) == 0,
                    "shortcuts created");

                // === T4: cancellation / invalid path leaves zero directories + file-lock rollback ===
                string cancelTarget = Path.Combine(root, "never_created_parent", "FjordCancel");
                string existingForeignDir = Path.Combine(root, "foreign_cancel_dir");
                Directory.CreateDirectory(existingForeignDir);
                File.WriteAllText(Path.Combine(existingForeignDir, "note.txt"), "data");

                string probedDir;
                string probeErr;
                bool canWriteCancel = InstallEngine.CanWriteDirectory(cancelTarget, out probedDir, out probeErr);
                failures += Check("T4a CanWriteDirectory succeeds without creating folder",
                    canWriteCancel && !Directory.Exists(Path.Combine(root, "never_created_parent")),
                    "side-effect directory created!");

                InstallOptions oCancel = new InstallOptions();
                oCancel.InstallDir = existingForeignDir;
                oCancel.ClientController = idleClient;
                oCancel.ConfirmForeignFiles = delegate(int n) { return false; }; // user clicks No!
                IInstallStore cancelStore = new FileStore(Path.Combine(root, "cancel_store.ini"));
                InstallOutcome rCancel = InstallEngine.Install(cancelStore, oCancel);
                failures += Check("T4b user declines foreign files -> cleanly canceled, no record",
                    !rCancel.Success && rCancel.Canceled && !cancelStore.HasRecord(), "not canceled");

                // Simulated running client: user declines close + elevated TUN refuses close (zero side-effect dirs!)
                string neverDir1 = Path.Combine(root, "never_running_decline", "Fjord");
                MockClientController activeDecline = new MockClientController();
                activeDecline.SimulatedRunning = true;
                InstallOptions oRunDecline = new InstallOptions();
                oRunDecline.InstallDir = neverDir1;
                oRunDecline.ClientController = activeDecline;
                oRunDecline.ConfirmCloseClient = delegate() { return false; };
                InstallOutcome rRunDecline = InstallEngine.Install(cancelStore, oRunDecline);
                failures += Check("T4b2 running client declined -> canceled, zero folders created",
                    !rRunDecline.Success && rRunDecline.Canceled && !Directory.Exists(Path.Combine(root, "never_running_decline")),
                    "folder created or not canceled");

                string neverDir2 = Path.Combine(root, "never_elevated_tun", "Fjord");
                MockClientController elevatedRefuse = new MockClientController();
                elevatedRefuse.SimulatedRunning = true;
                elevatedRefuse.AllowClose = false;
                InstallOptions oElev = new InstallOptions();
                oElev.InstallDir = neverDir2;
                oElev.ClientController = elevatedRefuse;
                oElev.ConfirmCloseClient = delegate() { return true; };
                InstallOutcome rElev = InstallEngine.Install(cancelStore, oElev);
                failures += Check("T4b3 elevated uncloseable client -> clean error, zero folders created",
                    !rElev.Success && !Directory.Exists(Path.Combine(root, "never_elevated_tun")),
                    "folder created or succeeded");

                // File-lock rollback check
                string clash = Path.Combine(installDir, "cores", "clash-rs.exe");
                byte[] garbage = new byte[] { 9, 9, 9 };
                File.WriteAllBytes(clash, garbage);
                using (FileStream lockFs = new FileStream(clientPath, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    InstallOutcome r4 = InstallEngine.Install(store, o2);
                    failures += Check("T4c locked fjord-vpn.exe -> install FAILS", !r4.Success, "unexpected success");
                    failures += Check("T4c rollback performed", r4.RolledBack, "no rollback");
                    byte[] after = File.ReadAllBytes(clash);
                    failures += Check("T4c replaced file rolled back to pre-install state",
                        after.Length == 3 && after[0] == 9 && after[1] == 9 && after[2] == 9, "not rolled back");
                    failures += Check("T4c no leftovers after rollback", NoLeftovers(installDir), "leftovers");
                }
                InstallOutcome r4Retry = InstallEngine.Install(store, o2);
                failures += Check("T4d repair after unlock succeeds", r4Retry.Success, r4Retry.Error);
                failures += Check("T4d all hashes good after retry", AllHashesGood(installDir, manifest), "hash mismatch");

                // === T5: uninstall via Engine AND standalone installed uninstall.exe (after Setup is unavailable) ===
                InstallOutcome r5 = InstallEngine.Uninstall(store, installDir, idleClient);
                failures += Check("T5a engine uninstall success", r5.Success, r5.Error);
                bool payloadGone = true;
                foreach (PayloadFile pf in manifest)
                {
                    if (File.Exists(Path.Combine(installDir, pf.RelativePath.Replace('/', '\\')))) payloadGone = false;
                }
                if (File.Exists(Path.Combine(installDir, InstallEngine.UninstallerExeName))) payloadGone = false;
                failures += Check("T5a payload + uninstall.exe removed", payloadGone, "some remain");
                failures += Check("T5a foreign file kept", File.Exists(Path.Combine(installDir, "foreign.txt")), "removed");
                failures += Check("T5a record removed", !store.HasRecord(), "record remains");
                failures += Check("T5a moved shortcut untouched by uninstall", File.Exists(movedStart), "removed");

                // T5b: run standalone <dirNoLnk>\uninstall.exe process directly (with --self-delete!)
                string standaloneUninst = Path.Combine(dirNoLnk, InstallEngine.UninstallerExeName);
                string storeNoLnkPath = Path.Combine(root, "t3d_store.ini");
                ProcessStartInfo upsi = new ProcessStartInfo();
                upsi.FileName = standaloneUninst;
                upsi.Arguments = "--selftest-isolated \"" + storeNoLnkPath + "\" \"" + dirNoLnk + "\" --self-delete";
                upsi.UseShellExecute = false;
                upsi.CreateNoWindow = true;
                using (Process up = Process.Start(upsi))
                {
                    up.WaitForExit(10000);
                    failures += Check("T5b standalone uninstall.exe exit 0", up.ExitCode == 0, "exit " + up.ExitCode);
                }
                // Wait briefly for post-exit cmd.exe self-cleanup of uninstall.exe + empty dirNoLnk
                for (int w = 0; w < 30 && Directory.Exists(dirNoLnk); w++)
                {
                    Thread.Sleep(150);
                }
                failures += Check("T5b standalone uninstall.exe removed record", !File.Exists(storeNoLnkPath), "store remains");
                failures += Check("T5b standalone uninstall.exe self-deleted & cleaned empty folder",
                    !Directory.Exists(dirNoLnk), "dirNoLnk still exists");

                // === T6: Cyrillic + spaces path full install & standalone uninstall.exe --self-delete ===
                string cyrDir = Path.Combine(root, "Мои программы", "Fjord VPN Тест");
                string cyrStart = Path.Combine(root, "Меню Пуск");
                string cyrStorePath = Path.Combine(root, "t6_store.ini");
                IInstallStore cyrStore = new FileStore(cyrStorePath);
                InstallOptions oCyr = new InstallOptions();
                oCyr.InstallDir = cyrDir;
                oCyr.CreateStartMenu = true;
                oCyr.CreateDesktop = false;
                oCyr.StartMenuDir = cyrStart;
                oCyr.DesktopDir = deskDir;
                oCyr.ClientController = idleClient;
                InstallOutcome rCyr = InstallEngine.Install(cyrStore, oCyr);
                failures += Check("T6 Cyrillic+spaces install success", rCyr.Success, rCyr.Error);
                failures += Check("T6 Cyrillic+spaces all hashes valid", AllHashesGood(cyrDir, manifest), "hash mismatch");

                string cyrUninst = Path.Combine(cyrDir, InstallEngine.UninstallerExeName);
                ProcessStartInfo cyrPsi = new ProcessStartInfo();
                cyrPsi.FileName = cyrUninst;
                cyrPsi.Arguments = "--selftest-isolated \"" + cyrStorePath + "\" \"" + cyrDir + "\" --self-delete";
                cyrPsi.UseShellExecute = false;
                cyrPsi.CreateNoWindow = true;
                using (Process cp = Process.Start(cyrPsi))
                {
                    cp.WaitForExit(10000);
                    failures += Check("T6 Cyrillic+spaces standalone uninstall.exe exit 0", cp.ExitCode == 0, "exit " + cp.ExitCode);
                }
                for (int w = 0; w < 35 && Directory.Exists(cyrDir); w++)
                {
                    Thread.Sleep(150);
                }
                failures += Check("T6 Cyrillic+spaces standalone uninstall self-deleted & cleaned empty dir",
                    !File.Exists(cyrStorePath) && !Directory.Exists(cyrDir), "Cyrillic dir or store still exists");

                string summary = failures == 0
                    ? "SELFTEST OK: all " + _selftestResults.Count + " checks passed"
                    : "SELFTEST FAIL: " + failures + " check(s) failed";
                _selftestResults.Add(summary);
                WriteSelfTestResult(root, _selftestResults);
                Console.WriteLine(summary);
                return failures == 0 ? 0 : 1;
            }
            catch (Exception ex)
            {
                string msg = "SELFTEST ERROR: " + ex.Message;
                _selftestResults.Add(msg);
                WriteSelfTestResult(root, _selftestResults);
                Console.Error.WriteLine(msg);
                return 1;
            }
        }

        private static List<string> _selftestResults = new List<string>();

        private static void WriteSelfTestResult(string root, List<string> lines)
        {
            try
            {
                Directory.CreateDirectory(root);
                File.WriteAllText(Path.Combine(root, "result.txt"),
                    string.Join("\r\n", lines.ToArray()) + "\r\n", new UTF8Encoding(false));
            }
            catch (Exception) { }
        }

        private static int Check(string name, bool ok, string detail)
        {
            string line = ok
                ? "PASS " + name
                : "FAIL " + name + (string.IsNullOrEmpty(detail) ? "" : " — " + detail);
            _selftestResults.Add(line);
            Console.WriteLine(line);
            return ok ? 0 : 1;
        }

        private static int CountLnk(string dir)
        {
            if (!Directory.Exists(dir)) return 0;
            return Directory.GetFiles(dir, "*.lnk", SearchOption.AllDirectories).Length;
        }

        private static bool NoLeftovers(string installDir)
        {
            if (!Directory.Exists(installDir)) return true;
            foreach (string f in Directory.GetFiles(installDir, ".fjord-*", SearchOption.AllDirectories))
            {
                if (f.IndexOf(".fjord-write-probe-", StringComparison.OrdinalIgnoreCase) >= 0) continue;
                return false;
            }
            foreach (string d in Directory.GetDirectories(installDir, ".fjord-*", SearchOption.AllDirectories))
            {
                return false;
            }
            return true;
        }

        private static string ManifestHash(IList<PayloadFile> manifest, string rel)
        {
            for (int i = 0; i < manifest.Count; i++)
            {
                if (string.Equals(manifest[i].RelativePath, rel, StringComparison.OrdinalIgnoreCase))
                {
                    return manifest[i].Sha256;
                }
            }
            return null;
        }

        private static bool AllHashesGood(string installDir, IList<PayloadFile> manifest)
        {
            for (int i = 0; i < manifest.Count; i++)
            {
                string p = Path.Combine(installDir, manifest[i].RelativePath.Replace('/', '\\'));
                if (!File.Exists(p)) return false;
                if (!string.Equals(PayloadExtractor.Sha256OfFile(p), manifest[i].Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            return true;
        }
    }
}
