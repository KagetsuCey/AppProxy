using System.IO;
using System.Reflection;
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

        var timedOut = new ConnectionRecord { Status = "Connecting" };
        timedOut.UpdateState("Error", error: "Connection timed out");
        Assert.Equal("Error", timedOut.RawStatus);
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
                TestProcessHelper.DeleteDirSafe(tempDir);
            }
        });

    [Fact]
    public Task MainViewModel_IdleFlushTimerTick_IsSafeAndPreservesUpdates() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            MethodInfo? tick = typeof(MainViewModel).GetMethod(
                "OnFlushTimerTick",
                BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(tick);

            // Idle ticks must return early without error.
            tick!.Invoke(vm, [null, EventArgs.Empty]);
            Assert.Empty(vm.Connections);
            Assert.Empty(vm.ProcessEvents);

            // Enqueued connection upsert is drained and synced to UI cleanly.
            vm.EnqueueConnectionUpsert(new BridgeConnectionDto
            {
                BridgePid = 1234,
                Id = 1,
                ProcessName = "app.exe",
                TargetDisplay = "example.com:443",
                Status = "Active",
                BytesUp = 512,
                BytesDown = 1024
            });
            tick.Invoke(vm, [null, EventArgs.Empty]);
            Assert.Single(vm.Connections);
            Assert.Equal("Active", vm.Connections[0].Status);
            Assert.Equal(512, vm.Connections[0].BytesUp);
            Assert.Equal(1024, vm.Connections[0].BytesDown);

            // Update existing connection in place.
            vm.EnqueueConnectionUpsert(new BridgeConnectionDto
            {
                BridgePid = 1234,
                Id = 1,
                ProcessName = "app.exe",
                TargetDisplay = "example.com:443",
                Status = "Closed",
                BytesUp = 2048,
                BytesDown = 4096
            });
            tick.Invoke(vm, [null, EventArgs.Empty]);
            Assert.Single(vm.Connections);
            Assert.Equal("Closed", vm.Connections[0].Status);
            Assert.Equal(2048, vm.Connections[0].BytesUp);
            Assert.Equal(4096, vm.Connections[0].BytesDown);

            // Paused tick trims nothing small and stays safe.
            vm.IsMonitorPaused = true;
            tick.Invoke(vm, [null, EventArgs.Empty]);
            Assert.Single(vm.Connections);
        }, startBridgeDiscovery: false, prefix: "AppProxy_Part3Test_");

    [Fact]
    public Task MainViewModel_PausedTrimPreservesBridgeDisconnect_AndClearConnectionsUpdatesTotal() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            MethodInfo? tick = typeof(MainViewModel).GetMethod(
                "OnFlushTimerTick",
                BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(tick);

            vm.EnqueueConnectionUpsert(new BridgeConnectionDto
            {
                BridgePid = 777,
                Id = 1,
                ProcessName = "test.exe",
                TargetDisplay = "example.com:443",
                Status = "Active"
            });
            tick!.Invoke(vm, [null, EventArgs.Empty]);
            Assert.Single(vm.Connections);
            Assert.Equal("Active", vm.Connections[0].RawStatus);

            // Pause, enqueue disconnect, flood > 4000 ops, trim via tick, then unpause.
            vm.IsMonitorPaused = true;
            vm.EnqueueBridgeDisconnect(777);
            for (int i = 2; i <= 4050; i++)
            {
                vm.EnqueueConnectionUpsert(new BridgeConnectionDto
                {
                    BridgePid = 999,
                    Id = 2,
                    ProcessName = "flood.exe",
                    TargetDisplay = "example.com:80",
                    Status = "Closed"
                });
            }
            tick.Invoke(vm, [null, EventArgs.Empty]);

            vm.IsMonitorPaused = false;
            while (vm.ProcessPendingConnectionOpsBatch(128) > 0) { }
            Assert.Equal("Closed", vm.Connections.First(c => c.BridgePid == 777 && c.Id == 1).RawStatus);

            bool totalNotified = false;
            vm.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(MainViewModel.ConnectionsTotalDisplayText)) totalNotified = true;
            };
            vm.ClearConnectionsCommand.Execute(null);
            Assert.Empty(vm.Connections);
            Assert.True(totalNotified);
        }, startBridgeDiscovery: false, prefix: "AppProxy_R2Med_");

    [Fact]
    public Task SettingsPageView_SharedProxyPortBox_IsUnobstructedTextBoxWithRangeClamping() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            var view = new SettingsPageView { DataContext = vm };
            var portBox = view.FindName("SharedProxyPortBox") as Wpf.Ui.Controls.TextBox;
            Assert.NotNull(portBox);
            Assert.False(portBox!.ClearButtonEnabled);
            Assert.Equal(5, portBox.MaxLength);

            var parentGrid = portBox.Parent as Grid;
            Assert.NotNull(parentGrid);
            int col = Grid.GetColumn(portBox);
            Assert.True(parentGrid!.ColumnDefinitions[col].Width.Value >= 110);

            MethodInfo? lostFocus = typeof(SettingsPageView).GetMethod(
                "OnSharedProxyPortLostFocus",
                BindingFlags.NonPublic | BindingFlags.Instance);
            Assert.NotNull(lostFocus);

            // Below minimum clamps to 1024
            portBox.Text = "80";
            lostFocus!.Invoke(view, [portBox, new RoutedEventArgs()]);
            Assert.Equal(1024, vm.SharedProxyPort);
            Assert.Equal("1024", portBox.Text);

            // Above maximum clamps to 65535
            portBox.Text = "99999";
            lostFocus.Invoke(view, [portBox, new RoutedEventArgs()]);
            Assert.Equal(65535, vm.SharedProxyPort);
            Assert.Equal("65535", portBox.Text);

            // Invalid input restores previous valid port
            portBox.Text = "abc";
            lostFocus.Invoke(view, [portBox, new RoutedEventArgs()]);
            Assert.Equal(65535, vm.SharedProxyPort);
            Assert.Equal("65535", portBox.Text);
        }, seedEmptyConfig: true, prefix: "AppProxy_SharedPortUi_");

    [Fact]
    public Task ProxySubscriptionsDialog_FetchProxyCombo_UsesSearchableProxyStyle() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            var dlg = new ProxySubscriptionsDialog(vm);
            try
            {
                var combo = dlg.FindName("FetchProxyCombo") as ComboBox;
                Assert.NotNull(combo);
                var expected = Application.Current.FindResource("SearchableProxyComboBoxStyle") as Style;
                Assert.NotNull(expected);
                Assert.Same(expected, combo!.Style);
            }
            finally
            {
                dlg.Close();
            }
        }, seedEmptyConfig: true, prefix: "AppProxy_SubPickerUi_");

    [Fact]
    public Task Dialogs_RenderCleanlyWithUpdatedLayouts() =>
        WpfTestHost.RunAsync(() =>
        {
            var proxyDlg = new ProxyEditDialog(null);
            try
            {
                var portBox = proxyDlg.FindName("PortBox") as Wpf.Ui.Controls.TextBox;
                Assert.NotNull(portBox);
                Assert.False(portBox!.ClearButtonEnabled);
                Assert.Equal(5, portBox.MaxLength);

                var timeoutBox = proxyDlg.FindName("FailoverTimeoutBox") as Wpf.Ui.Controls.TextBox;
                Assert.NotNull(timeoutBox);
                Assert.False(timeoutBox!.ClearButtonEnabled);
                Assert.Equal(2, timeoutBox.MaxLength);
            }
            finally { proxyDlg.Close(); }

            var importDlg = new ProxyBatchImportDialog([]);
            try
            {
                Assert.NotNull(importDlg.FindName("SkipDuplicatesCheckBox"));
                Assert.NotNull(importDlg.FindName("AutoGroupImportedCheckBox"));
            }
            finally { importDlg.Close(); }

            var exportDlg = new ProxyBatchExportDialog([]);
            try
            {
                Assert.NotNull(exportDlg.FindName("EncryptCredentialsCheck"));
            }
            finally { exportDlg.Close(); }

            var groupDlg = new ProxyGroupInputDialog("Group", "Enter group name");
            try
            {
                Assert.NotNull(groupDlg.Icon);
            }
            finally { groupDlg.Close(); }
        });

    [Fact]
    public Task SharedProxyPortBox_ClampsInvalidInputOnLostFocusWithoutPrematureBindingError() =>
        WpfTestHost.WithViewModelAsync((vm, _) =>
        {
            var settingsView = new SettingsPageView();
            Window win = WpfTestHost.CreateHiddenWindow(vm, settingsView);
            try
            {
                win.Show();
                WpfTestHost.UpdateLayout(win);
                vm.SharedProxyPort = 10808;
                var portBox = settingsView.FindName("SharedProxyPortBox") as Wpf.Ui.Controls.TextBox;
                Assert.NotNull(portBox);

                portBox!.Text = "80";
                portBox.RaiseEvent(new RoutedEventArgs(UIElement.LostFocusEvent));
                Assert.Equal(1024, vm.SharedProxyPort);
                Assert.Equal("1024", portBox.Text);
                Assert.NotEqual("Error", vm.SharedProxyState);
            }
            finally
            {
                win.Close();
            }
        }, seedEmptyConfig: true, prefix: "AppProxy_PortClamp_");
}
