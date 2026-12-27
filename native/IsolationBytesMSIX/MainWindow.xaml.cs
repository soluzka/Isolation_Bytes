using System;
using System.IO;
using System.Windows;
using System.Diagnostics;
using Microsoft.Web.WebView2.Core;

namespace IsolationBytes;

public partial class MainWindow : Window
{
    private const string DefaultUrl = "https://isolation-bytes.com/";

    public MainWindow()
    {
        InitializeComponent();
        Loaded += MainWindow_Loaded;
    }

    private void StartEmbeddedAntivirusServer()
    {
        try
        {
            // Find the antivirus_server.exe relative to the MSIX install location
            var installDir = AppDomain.CurrentDomain.BaseDirectory;
            var serverExe = Path.Combine(installDir, "antivirus_server", "antivirus_server.exe");

            if (File.Exists(serverExe))
            {
                // Start the embedded antivirus server in the background
                var psi = new ProcessStartInfo
                {
                    FileName = serverExe,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    WorkingDirectory = Path.GetDirectoryName(serverExe) ?? installDir
                };
                Process.Start(psi);
            }
        }
        catch
        {
            // Server start failed — the cloud server at isolation-bytes.com still works
        }
    }

    private void StartNetworkAgent()
    {
        try
        {
            var installDir = AppDomain.CurrentDomain.BaseDirectory;

            // Look for IsolationBytesAgent.exe bundled in the MSIX
            var agentExe = Path.Combine(installDir, "IsolationBytesAgent.exe");
            if (!File.Exists(agentExe))
            {
                // Fallback: check LocalAppData\IsolationBytes (downloaded by launcher)
                agentExe = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "IsolationBytes", "IsolationBytesAgent.exe");
            }
            if (!File.Exists(agentExe))
                return;

            // Copy agent to LocalAppData if running from MSIX (WindowsApps is
            // read-only and sandboxed — the agent can't elevate from there)
            var localAgent = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "IsolationBytes", "IsolationBytesAgent.exe");
            try
            {
                if (!File.Exists(localAgent) ||
                    File.GetLastWriteTime(agentExe) > File.GetLastWriteTime(localAgent))
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(localAgent)!);
                    File.Copy(agentExe, localAgent, overwrite: true);
                }
                agentExe = localAgent;
            }
            catch { /* use original path */ }

            // Start the agent EXE elevated (admin) so it can block/quarantine
            // files system-wide.  UseShellExecute=true + Verb="runas" triggers
            // a UAC prompt — the user clicks Yes once and the agent runs as
            // admin with --auto-start registering a scheduled task for future
            // boots (no more UAC prompts after the first time).
            var psi = new ProcessStartInfo
            {
                FileName = agentExe,
                Arguments = "--server https://isolation-bytes.com --key=af5caf8d3d8080f8a8686f72dfa52eb92dad9ef95ebfdcd6f6494cf99ed6b909 --elevated --auto-start",
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
                WorkingDirectory = Path.GetDirectoryName(agentExe) ?? installDir
            };
            Process.Start(psi);
        }
        catch
        {
            // Agent start failed (e.g. user declined UAC) — the MSIX app
            // still works without the agent, just no block/quarantine.
        }
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        // Start the embedded antivirus server (local scanning engine)
        StartEmbeddedAntivirusServer();

        // Start the network monitoring agent (reports to cloud dashboard)
        StartNetworkAgent();

        try
        {
            await WebView.EnsureCoreWebView2Async();
            WebView.CoreWebView2.Settings.IsScriptEnabled = true;
            WebView.CoreWebView2.Settings.AreDevToolsEnabled = false;
            WebView.CoreWebView2.Settings.AreDefaultContextMenusEnabled = false;
            WebView.CoreWebView2.Settings.IsStatusBarEnabled = false;

            // Persist cookies/session
            var userDataFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "IsolationBytes", "WebView2");
            Directory.CreateDirectory(userDataFolder);

            var url = Environment.GetEnvironmentVariable("ISOLATION_BYTES_URL") ?? DefaultUrl;
            WebView.CoreWebView2.Navigate(url);
        }
        catch (Exception ex)
        {
            // WebView2 runtime not installed — show download link
            WebView.NavigateToString(
                $"<html><body style='font-family:Segoe UI;background:#0b1321;color:#e0e1dd;" +
                $"display:flex;flex-direction:column;align-items:center;justify-content:center;height:100vh;margin:0'>" +
                $"<h2 style='color:#90e0ef'>WebView2 Runtime Required</h2>" +
                $"<p>Please install the Microsoft Edge WebView2 Runtime:</p>" +
                $"<a href='https://developer.microsoft.com/microsoft-edge/webview2/' " +
                $"style='color:#00b4d8;font-size:1.2rem'>Download WebView2 Runtime</a>" +
                $"<p style='color:#778da9;margin-top:2rem'>{ex.Message}</p>" +
                $"</body></html>");
        }
    }

    private void WebView_NavigationStarting(object sender, CoreWebView2NavigationStartingEventArgs e)
    {
        // Block navigation to external sites — only allow isolation-bytes.com and localhost
        if (e.Uri != null)
        {
            var uri = new Uri(e.Uri);
            if (!uri.Host.EndsWith("isolation-bytes.com", StringComparison.OrdinalIgnoreCase) &&
                !uri.Host.EndsWith("localhost", StringComparison.OrdinalIgnoreCase) &&
                !uri.Host.EndsWith("127.0.0.1", StringComparison.OrdinalIgnoreCase))
            {
                // Open external links in the default browser
                e.Cancel = true;
                try
                {
                    Process.Start(new ProcessStartInfo
                    {
                        FileName = e.Uri,
                        UseShellExecute = true
                    });
                }
                catch { }
            }
        }
    }
}
