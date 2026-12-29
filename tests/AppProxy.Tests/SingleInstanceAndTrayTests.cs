using System.IO;
using System.IO.Pipes;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using Xunit;

namespace AppProxy.Tests;

public class SingleInstanceAndTrayTests
{
    [Fact]
    public async Task SingleInstanceGuard_BlocksDuplicate_SignalsPrimary_AndReleasesOnDispose()
    {
        string key = $"AppProxy_Test_Single_{Guid.NewGuid():N}";
        var activated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using (var primary = new SingleInstanceGuard(key))
        {
            Assert.True(primary.IsPrimaryInstance);
            primary.ActivationRequested += () => activated.TrySetResult();

            using (var secondary = new SingleInstanceGuard(key))
            {
                Assert.False(secondary.IsPrimaryInstance);
                bool signaled = secondary.SignalPrimaryInstance(timeoutMs: 2000);
                Assert.True(signaled);
            }

            await activated.Task.WaitAsync(TimeSpan.FromSeconds(3));
        }

        // After primary disposes, a new instance can acquire primary ownership cleanly.
        using var replacement = new SingleInstanceGuard(key);
        Assert.True(replacement.IsPrimaryInstance);
    }

    [Fact]
    public async Task SingleInstanceGuard_StalledClientDoesNotBlockSubsequentActivation()
    {
        string key = $"AppProxy_Test_Stalled_{Guid.NewGuid():N}";
        string pipeName = $"{key}_Activate";
        var activated = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        using var primary = new SingleInstanceGuard(key, activationReadTimeout: TimeSpan.FromMilliseconds(200));
        Assert.True(primary.IsPrimaryInstance);
        primary.ActivationRequested += () => activated.TrySetResult();

        using var stalledClient = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.CurrentUserOnly);
        await stalledClient.ConnectAsync(2000);

        // Hold the silent connection open longer than the read timeout.
        await Task.Delay(350);

        using var secondary = new SingleInstanceGuard(key);
        Assert.False(secondary.IsPrimaryInstance);
        Assert.True(secondary.SignalPrimaryInstance(timeoutMs: 2000));

        await activated.Task.WaitAsync(TimeSpan.FromSeconds(3));
    }

    [Fact]
    public Task MainWindow_BuildTrayContextMenu_IncludesStatusQuickLaunchSharedProxyAndExit() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Tray_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var cfgService = new ConfigService(cfgPath);
                cfgService.Save(new AppConfig());
                using var vm = new MainViewModel(cfgService);

                var regularApp = new AppProfile { Name = "MyTool", ExePath = @"C:\Tools\MyTool.exe", IsPinned = true };
                var browserApp = new AppProfile
                {
                    Name = "Chrome",
                    ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    LegacyProfileMigrated = true
                };
                browserApp.BrowserAccounts.Add(new BrowserAccountProfile { Name = "Work", ProfileFolderName = "Work" });
                vm.Apps.Add(regularApp);
                vm.Apps.Add(browserApp);

                ContextMenu menu = MainWindow.BuildTrayContextMenu(vm);
                var items = menu.Items.OfType<MenuItem>().ToList();
                Assert.True(items.Count >= 5);

                // Status summary item is disabled.
                Assert.False(items[0].IsEnabled);
                Assert.Contains("AppProxy", items[0].Header?.ToString());

                // Show Main Window item.
                Assert.Contains(items, m => m.Header?.ToString() is "显示主窗口" or "Show Main Window");

                // Quick Launch contains regular app and browser account submenu.
                MenuItem quickLaunch = Assert.Single(items, m => m.Header?.ToString() is "快速启动" or "Quick Launch");
                var quickApps = quickLaunch.Items.OfType<MenuItem>().ToList();
                Assert.Contains(quickApps, m => Equals(m.Header, "MyTool"));
                MenuItem chromeItem = Assert.Single(quickApps, m => Equals(m.Header, "Chrome"));
                Assert.Single(chromeItem.Items.OfType<MenuItem>(), m => Equals(m.Header, "Work"));

                // Shared proxy toggle and exit item exist.
                Assert.Contains(items, m => (m.Header?.ToString() ?? string.Empty).Contains("共享代理") || (m.Header?.ToString() ?? string.Empty).Contains("Shared Proxy"));
                Assert.Contains(items, m => m.Header?.ToString() is "退出 AppProxy" or "Exit AppProxy");
            }
            finally
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });
}
