using System.IO;
using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using AppProxy.UI.Views.Pages;
using Xunit;

namespace AppProxy.Tests;

public class UiUxOptimizationsTests
{
    [Fact]
    public void ConnectionRecord_ComputedDisplayHelpers_FormatProperly()
    {
        var rec = new ConnectionRecord
        {
            ProcessName = "chrome.exe",
            Pid = 4321,
            TargetDisplay = "example.com:443",
            FakeIp = "198.18.0.12",
            LatencyMs = 42
        };
        Assert.Equal("chrome.exe (4321)", rec.ProcessWithPid);
        Assert.Equal("example.com:443\nFake-IP: 198.18.0.12", rec.TargetTooltip);
        Assert.Equal("42 ms", rec.LatencyDisplay);

        var bare = new ConnectionRecord { ProcessName = "curl.exe", TargetDisplay = "1.1.1.1:443" };
        Assert.Equal("curl.exe", bare.ProcessWithPid);
        Assert.Equal("1.1.1.1:443", bare.TargetTooltip);
        Assert.Equal("-", bare.LatencyDisplay);
    }

    [Fact]
    public void MainWindow_ClampWindowBounds_KeepsOffScreenOrOversizedWindowsVisible()
    {
        var clamped = MainWindow.ClampWindowBounds(
            savedLeft: 9999,
            savedTop: -500,
            savedWidth: 2600,
            savedHeight: 1600,
            minWidth: 980,
            minHeight: 640,
            virtualLeft: 0,
            virtualTop: 0,
            virtualWidth: 1920,
            virtualHeight: 1080);

        Assert.Equal(1920, clamped.Width);
        Assert.Equal(1080, clamped.Height);
        Assert.Equal(0, clamped.Left);
        Assert.Equal(0, clamped.Top);

        var small = MainWindow.ClampWindowBounds(
            savedLeft: 100,
            savedTop: 50,
            savedWidth: 400,
            savedHeight: 300,
            minWidth: 980,
            minHeight: 640,
            virtualLeft: 0,
            virtualTop: 0,
            virtualWidth: 1920,
            virtualHeight: 1080);

        Assert.Equal(980, small.Width);
        Assert.Equal(640, small.Height);
        Assert.Equal(100, small.Left);
        Assert.Equal(50, small.Top);
    }

    [Fact]
    public void StatusSeverity_InfersSemanticLevelFromMessage()
    {
        Assert.Equal("Error", MainViewModel.InferStatusSeverity("导出代理节点失败: error"));
        Assert.Equal("Warning", MainViewModel.InferStatusSeverity("已取消测速"));
        Assert.Equal("Success", MainViewModel.InferStatusSeverity("已复制出口 IP: 1.2.3.4"));
        Assert.Equal("Info", MainViewModel.InferStatusSeverity("Ready"));
    }

    [Fact]
    public Task Dialogs_AreResizable_AndFit1080pAt150PercentDpi() =>
        WpfTestHost.RunAsync(() =>
        {
            var appDlg = new AppEditDialog(null, []);
            try
            {
                Assert.Equal(ResizeMode.CanResize, appDlg.ResizeMode);
                Assert.True(appDlg.Height <= 680);
            }
            finally { appDlg.Close(); }

            var ownerApp = new AppProfile { Name = "Chrome", ExePath = @"C:\chrome.exe" };
            var accDlg = new BrowserAccountEditDialog(ownerApp, null, []);
            try
            {
                Assert.Equal(ResizeMode.CanResize, accDlg.ResizeMode);
                Assert.True(accDlg.Height <= 680);
            }
            finally { accDlg.Close(); }
        });

    [Fact]
    public Task ViewModel_PersistsProxiesOverviewWindowBoundsLanguageToggleAndMonitorStates() =>
        WpfTestHost.RunAsync(() =>
        {
            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_UiUx_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");
            try
            {
                var cfg = new ConfigService(cfgPath);
                using var vm = new MainViewModel(cfg);
                vm.Proxies.Add(new ProxyProfile { Name = "P1", Host = "127.0.0.1", Port = 1080 });
                Assert.True(vm.ShowProxiesOverviewStrip);

                vm.ToggleProxiesOverviewCommand.Execute(null);
                Assert.False(vm.ShowProxiesOverviewStrip);
                Assert.True(cfg.Load().IsProxiesOverviewCollapsed);

                vm.SaveWindowBounds(1400, 900, 120, 80, isMaximized: true);
                var reloaded = cfg.Load();
                Assert.Equal(1400, reloaded.WindowWidth);
                Assert.Equal(900, reloaded.WindowHeight);
                Assert.True(reloaded.IsWindowMaximized);

                // Quick language toggle
                vm.AppLanguage = AppLocalization.LanguageZhCn;
                vm.ToggleLanguageCommand.Execute(null);
                Assert.True(AppLocalization.IsEnglish);
                vm.ToggleLanguageCommand.Execute(null);
                Assert.False(AppLocalization.IsEnglish);

                // Monitor pause & filter empty states & context menus
                vm.ToggleMonitorPausedCommand.Execute(null);
                Assert.True(vm.IsMonitorPaused);
                vm.ToggleMonitorPausedCommand.Execute(null);
                Assert.False(vm.IsMonitorPaused);

                var conn = new ConnectionRecord { ProcessName = "app.exe", TargetDisplay = "a.com:443", FakeIp = "198.18.0.2", ErrorMessage = "boom" };
                vm.Connections.Add(conn);
                vm.ConnectionSearchText = "does-not-match";
                Assert.True(vm.ShowConnectionsFilterEmptyState);

                var monitorView = new MonitorPageView { DataContext = vm };
                var connMenu = new ContextMenu();
                monitorView.PopulateConnectionMenu(connMenu, vm, conn);
                Assert.Contains(connMenu.Items.OfType<MenuItem>(), m => Equals(m.Header, "复制目标地址"));
                Assert.Contains(connMenu.Items.OfType<MenuItem>(), m => Equals(m.Header, "复制 Fake-IP"));
                Assert.Contains(connMenu.Items.OfType<MenuItem>(), m => Equals(m.Header, "复制错误信息"));
                Assert.Contains(connMenu.Items.OfType<MenuItem>(), m => Equals(m.Header, "按进程过滤: app.exe"));

                var ev = new ProcessEventRecord { ProcessName = "app.exe", Message = "injected" };
                var evMenu = new ContextMenu();
                monitorView.PopulateEventMenu(evMenu, vm, ev);
                Assert.Contains(evMenu.Items.OfType<MenuItem>(), m => Equals(m.Header, "复制事件详情"));
            }
            finally
            {
                AppProxy.UI.Services.UiLocalizationManager.ApplyLanguage(AppLocalization.LanguageZhCn);
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });
}
