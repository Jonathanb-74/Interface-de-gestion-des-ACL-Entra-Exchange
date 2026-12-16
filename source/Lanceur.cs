// Lanceur de Gestion-AccesBoites.exe.
// L'exe embarque Gestion-AccesBoites.ps1 et app.ico : il les dépose dans %LOCALAPPDATA%\GestionAccesBoites,
// lance Windows PowerShell avec la console masquée, et affiche un écran de démarrage jusqu'à l'ouverture de l'appli.
// La console est masquée et non absente : le module Exchange s'en sert comme fenêtre parente pour la connexion Microsoft.
// Compilé par Creer-Exe.ps1 avec le compilateur C# fourni avec Windows (.NET Framework 4).
using System;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

[assembly: AssemblyTitle("Accès des applications aux boîtes aux lettres")]
[assembly: AssemblyDescription("Gestion des Application Access Policies d'Exchange Online")]
[assembly: AssemblyProduct("Accès des applications aux boîtes aux lettres")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]

static class Lanceur
{
    internal const string AppName = "Accès des applications aux boîtes aux lettres";
    const string ScriptName = "Gestion-AccesBoites.ps1";
    const string IconName = "app.ico";

    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int processId);

    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);

        string dir, script, icon;
        try
        {
            dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "GestionAccesBoites");
            Directory.CreateDirectory(dir);
            script = Extract(ScriptName, Path.Combine(dir, ScriptName));
            icon = Extract(IconName, Path.Combine(dir, IconName));
        }
        catch (Exception ex)
        {
            Fail("Impossible de préparer l'application dans votre dossier local.\n\n" + ex.Message);
            return 1;
        }

        string powershell = PowerShellPath();
        if (!File.Exists(powershell))
        {
            Fail("Windows PowerShell 5.1 est introuvable sur ce poste.\n\nChemin attendu : " + powershell);
            return 1;
        }

        var arguments = new StringBuilder("-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File ");
        arguments.Append(Quote(script));
        arguments.Append(" -LauncherPath ").Append(Quote(Application.ExecutablePath));
        foreach (string arg in args) arguments.Append(' ').Append(Quote(arg));

        Process child;
        try
        {
            var start = new ProcessStartInfo(powershell, arguments.ToString());
            start.UseShellExecute = true;                    // seul mode où WindowStyle est respecté dès la création
            start.WindowStyle = ProcessWindowStyle.Hidden;  // console créée masquée : pas de flash, pas d'onglet Terminal
            start.WorkingDirectory = dir;
            child = Process.Start(start);
        }
        catch (Exception ex)
        {
            Fail("Impossible de lancer Windows PowerShell.\n\n" + ex.Message);
            return 1;
        }
        if (child == null) return 0;
        AllowSetForegroundWindow(child.Id);

        var splash = new Splash(child, icon);
        Application.Run(splash);

        if (splash.ExitedWithoutWindow)
        {
            Fail("L'application s'est fermée au démarrage sans rien afficher (code " + splash.ExitCode + ").\n\n" +
                 "Une stratégie de groupe empêche peut-être l'exécution de scripts PowerShell sur ce poste. " +
                 "Pour voir le message d'erreur, ouvrez Windows PowerShell et lancez :\n\n" +
                 "powershell -NoProfile -STA -ExecutionPolicy Bypass -File \"" + script + "\"");
            return 1;
        }
        return 0;
    }

    static string PowerShellPath()
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        // Un processus 32 bits sur Windows 64 bits doit passer par Sysnative pour obtenir le PowerShell 64 bits.
        string system = (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem) ? "Sysnative" : "System32";
        return Path.Combine(windows, system, @"WindowsPowerShell\v1.0\powershell.exe");
    }

    // Écrit la ressource seulement si le fichier diffère : un second lancement ne réécrit rien.
    static string Extract(string resource, string path)
    {
        byte[] data;
        using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource))
        {
            if (stream == null) throw new InvalidOperationException("Ressource manquante dans l'exe : " + resource);
            using (var memory = new MemoryStream())
            {
                stream.CopyTo(memory);
                data = memory.ToArray();
            }
        }
        if (!File.Exists(path) || !SameBytes(File.ReadAllBytes(path), data)) File.WriteAllBytes(path, data);
        return path;
    }

    static bool SameBytes(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    // Règles de découpage de la ligne de commande Windows (CommandLineToArgvW).
    static string Quote(string arg)
    {
        if (arg.Length > 0 && arg.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return arg;
        var sb = new StringBuilder("\"");
        int backslashes = 0;
        foreach (char c in arg)
        {
            if (c == '\\') { backslashes++; continue; }
            if (c == '"') { sb.Append('\\', backslashes * 2 + 1); sb.Append('"'); }
            else { sb.Append('\\', backslashes); sb.Append(c); }
            backslashes = 0;
        }
        sb.Append('\\', backslashes * 2);
        sb.Append('"');
        return sb.ToString();
    }

    internal static void Fail(string message)
    {
        MessageBox.Show(message, AppName, MessageBoxButtons.OK, MessageBoxIcon.Error);
    }
}

// Écran de démarrage : PowerShell met quelques secondes à ouvrir la fenêtre, on montre que ça démarre.
sealed class Splash : Form
{
    static readonly Color Ink = Color.FromArgb(0x1F, 0x2A, 0x37);
    static readonly Color Muted = Color.FromArgb(0x5A, 0x65, 0x73);
    static readonly Color Line = Color.FromArgb(0xB8, 0xC0, 0xCA);
    static readonly Color Accent = Color.FromArgb(0x0E, 0x6B, 0x6B);

    readonly Process child;
    readonly Timer timer;
    readonly DateTime started = DateTime.UtcNow;
    readonly float scale = 1f;
    Icon icon;
    int frame;
    bool windowSeen;

    public bool ExitedWithoutWindow { get; private set; }
    public int ExitCode { get; private set; }

    public Splash(Process child, string iconPath)
    {
        this.child = child;
        Text = Lanceur.AppName;
        FormBorderStyle = FormBorderStyle.None;
        StartPosition = FormStartPosition.CenterScreen;
        ShowInTaskbar = false;
        BackColor = Color.White;
        DoubleBuffered = true;
        using (Graphics g = CreateGraphics()) scale = g.DpiX / 96f;
        ClientSize = new Size(S(456), S(108));
        try { icon = new Icon(iconPath, S(32), S(32)); } catch { icon = null; }
        timer = new Timer();
        timer.Interval = 30;
        timer.Tick += OnTick;
    }

    int S(float value) { return (int)Math.Round(value * scale); }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        timer.Start();
    }

    void OnTick(object sender, EventArgs e)
    {
        frame++;
        Invalidate();
        if (frame % 5 != 0) return;   // la barre est animée toutes les 30 ms, le processus vérifié toutes les 150 ms
        try
        {
            if (child.HasExited)
            {
                ExitCode = child.ExitCode;
                ExitedWithoutWindow = !windowSeen && ExitCode != 0;
                Close();
                return;
            }
            child.Refresh();
            if (child.MainWindowHandle != IntPtr.Zero) { windowSeen = true; Close(); return; }
        }
        catch { Close(); return; }
        if ((DateTime.UtcNow - started).TotalSeconds > 90) Close();
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        Graphics g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        int w = ClientSize.Width, h = ClientSize.Height;

        if (icon != null) g.DrawIcon(icon, new Rectangle(S(24), S(30), S(32), S(32)));
        using (var title = new Font("Segoe UI Semibold", 11f))
            TextRenderer.DrawText(g, Lanceur.AppName, title, new Point(S(70), S(28)), Ink, TextFormatFlags.NoPadding);
        using (var body = new Font("Segoe UI", 9f))
            TextRenderer.DrawText(g, "Démarrage…", body, new Point(S(70), S(52)), Muted, TextFormatFlags.NoPadding);

        // Barre d'activité : un segment qui glisse le long du bord bas.
        int barHeight = S(3), segment = S(110), travel = w + segment;
        int x = (frame * S(7)) % travel - segment;
        g.SetClip(new Rectangle(1, 1, w - 2, h - 2));
        using (var brush = new SolidBrush(Accent)) g.FillRectangle(brush, x, h - 1 - barHeight, segment, barHeight);
        g.ResetClip();

        using (var pen = new Pen(Line)) g.DrawRectangle(pen, 0, 0, w - 1, h - 1);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            timer.Dispose();
            if (icon != null) { icon.Dispose(); icon = null; }
        }
        base.Dispose(disposing);
    }
}
