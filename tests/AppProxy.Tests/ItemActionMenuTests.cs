using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Xunit;
using Button = Wpf.Ui.Controls.Button;

namespace AppProxy.Tests;

public class ItemActionMenuTests
{
    [Fact]
    public Task AppsPage_ConsolidatesActionsIntoDropdownAndContextMenu() =>
        WithViewModel((vm, _) =>
        {
            var regular = new AppProfile { Name = "Editor", ExePath = "editor.exe" };
            var browser = new AppProfile
            {
                Name = "Chrome",
                ExePath = "chrome.exe",
                LegacyProfileMigrated = true,
                IsolateProfileDir = true,
                ProfileRootFolderName = $"ItemActionMenuTests_{Guid.NewGuid():N}",
                BrowserAccounts = [new BrowserAccountProfile { Name = "Work" }]
            };
            browser.IsBrowserAccountsExpanded = true;
            vm.Apps.Add(regular);
            vm.Apps.Add(browser);

            WithBindingTraceGuard(() =>
            {
                var view = new AppsPageView();
                var window = CreateHiddenWindow(vm, view);
                try
                {
                    window.Show();
                    var list = Assert.IsType<ItemsControl>(view.FindName("AppsListControl"));

                    foreach (string mode in new[] { "Card", "Compact" })
                    {
                        vm.SetAppsViewModeCommand.Execute(mode);
                        string buttonName = mode == "Card" ? "CardAppActionsButton" : "CompactAppActionsButton";

                        foreach (double width in new[] { 700d, 960d })
                        {
                            window.Width = width;
                            UpdateLayout(window);

                            var appButtons = Descendants(list).OfType<Button>()
                                .Where(b => b.Name == buttonName && b.IsVisible).ToArray();
                            Assert.Equal(2, appButtons.Length);
                            Assert.All(appButtons, b => Assert.Null(b.ContextMenu));

                            var accountButton = Assert.Single(Descendants(list).OfType<Button>(),
                                b => b.Name == "BrowserAccountActionsButton" && b.IsVisible);
                            Assert.Null(accountButton.ContextMenu);

                            // Standalone edit/delete/shortcut icon buttons are removed from item rows.
                            Assert.DoesNotContain(Descendants(list).OfType<Button>(),
                                b => b.IsVisible && b.ToolTip is string tip &&
                                     (tip is "编辑应用配置" or "删除应用" or "创建桌面快捷方式" or "编辑账户" or "删除账户"));

                            // Item cards and nested browser account rows carry ContextMenu.
                            Assert.Equal(3, Descendants(list).OfType<Border>().Count(b => b.ContextMenu is not null && b.IsVisible));
                        }
                    }

                    // Menu contents for regular app
                    var regularMenu = new ContextMenu();
                    view.PopulateAppActionsMenu(regularMenu, vm, regular);
                    Assert.Equal(
                        ["启动代理", "创建桌面快捷方式", "置顶到列表顶部", "编辑应用配置", "删除应用"],
                        GetHeaders(regularMenu));

                    regular.IsPinned = true;
                    view.PopulateAppActionsMenu(regularMenu, vm, regular);
                    Assert.Contains("取消置顶", GetHeaders(regularMenu));

                    // Menu contents for browser app
                    var browserMenu = new ContextMenu();
                    view.PopulateAppActionsMenu(browserMenu, vm, browser);
                    Assert.Equal(
                        ["添加账户", "收起账户列表", "置顶到列表顶部", "编辑应用配置", "删除应用"],
                        GetHeaders(browserMenu));

                    browser.IsBrowserAccountsExpanded = false;
                    view.PopulateAppActionsMenu(browserMenu, vm, browser);
                    Assert.Contains("展开账户列表", GetHeaders(browserMenu));

                    // Menu contents for nested browser account
                    var accountMenu = new ContextMenu();
                    view.PopulateBrowserAccountActionsMenu(accountMenu, vm, browser.BrowserAccounts[0]);
                    Assert.Equal(
                        ["启动该账户", "创建桌面快捷方式", "打开数据目录", "编辑账户", "删除账户"],
                        GetHeaders(accountMenu));
                }
                finally
                {
                    window.Close();
                }
            });
        });

    [Fact]
    public Task ActionMenuHelper_IsolatesNestedContextMenuOwnersSafely() =>
        WpfTestHost.RunAsync(() =>
        {
            var outer = new Border { ContextMenu = new ContextMenu() };
            var inner = new Border { ContextMenu = new ContextMenu() };
            var text = new TextBlock();
            var run = new Run("Work");
            text.Inlines.Add(run);
            inner.Child = text;
            outer.Child = inner;

            Assert.True(ActionMenuHelper.IsNearestContextMenuOwner(outer, outer));
            Assert.True(ActionMenuHelper.IsNearestContextMenuOwner(inner, text));
            Assert.True(ActionMenuHelper.IsNearestContextMenuOwner(inner, run));
            Assert.False(ActionMenuHelper.IsNearestContextMenuOwner(outer, inner));
            Assert.False(ActionMenuHelper.IsNearestContextMenuOwner(outer, text));
            Assert.False(ActionMenuHelper.IsNearestContextMenuOwner(outer, run));
        });

    [Fact]
    public Task ProxiesPage_ConsolidatesActionsIntoDropdownAndContextMenu() =>
        WithViewModel((vm, _) =>
        {
            var proxy = new ProxyProfile
            {
                Name = "Tokyo Relay",
                Host = "jp.example.com",
                Port = 1080,
                GroupName = "Japan"
            };
            var other = new ProxyProfile
            {
                Name = "SG Relay",
                Host = "sg.example.com",
                Port = 1080,
                GroupName = "Singapore"
            };
            vm.Proxies.Add(proxy);
            vm.Proxies.Add(other);

            WithBindingTraceGuard(() =>
            {
                var view = new ProxiesPageView();
                var window = CreateHiddenWindow(vm, view);
                try
                {
                    window.Show();
                    var list = Assert.IsType<ItemsControl>(view.FindName("ProxiesListControl"));

                    foreach (string mode in new[] { "Card", "Compact" })
                    {
                        vm.SetProxiesViewModeCommand.Execute(mode);
                        string buttonName = mode == "Card" ? "CardProxyActionsButton" : "CompactProxyActionsButton";

                        foreach (double width in new[] { 700d, 960d })
                        {
                            window.Width = width;
                            UpdateLayout(window);

                            var proxyButtons = Descendants(list).OfType<Button>()
                                .Where(b => b.Name == buttonName && b.IsVisible).ToArray();
                            Assert.Equal(2, proxyButtons.Length);
                            Assert.All(proxyButtons, b => Assert.Null(b.ContextMenu));

                            Assert.Equal(2, Descendants(list).OfType<Border>().Count(b => b.ContextMenu is not null && b.IsVisible));

                            // Standalone per-row icon/action buttons are consolidated.
                            Assert.DoesNotContain(Descendants(list).OfType<Button>(),
                                b => b.IsVisible && (Equals(b.Content, "测速") || Equals(b.Content, "UDP") ||
                                     b.ToolTip is "编辑代理节点" or "删除代理节点" or "克隆代理节点" or "复制节点链接 (URI)"));
                        }
                    }

                    // Menu contents without ExitIp
                    var menu = new ContextMenu();
                    view.PopulateProxyActionsMenu(menu, vm, proxy);
                    Assert.Equal(
                        ["测试延迟", "检测 UDP / XUDP", "检测落地出口 IP", "复制节点链接 (URI)", "移动到分组", "克隆代理节点", "编辑代理节点", "删除代理节点"],
                        GetHeaders(menu));

                    MenuItem moveToGroup = menu.Items.OfType<MenuItem>().Single(i => Equals(i.Header, "移动到分组"));
                    var groupHeaders = moveToGroup.Items.OfType<MenuItem>()
                        .Select(i => i.Header is TextBlock tb ? tb.Text : i.Header?.ToString())
                        .ToArray();
                    Assert.Contains("Japan", groupHeaders);
                    Assert.Contains("Singapore", groupHeaders);
                    Assert.Contains("新建分组...", groupHeaders);
                    Assert.Contains("移出分组（未分组）", groupHeaders);

                    MenuItem currentGroupItem = moveToGroup.Items.OfType<MenuItem>()
                        .Single(i => i.Header is TextBlock { Text: "Japan" });
                    Assert.True(currentGroupItem.IsChecked);

                    // Dynamic ExitIp copy entry appears when ExitIp is available.
                    proxy.ExitIp = "203.0.113.10";
                    view.PopulateProxyActionsMenu(menu, vm, proxy);
                    Assert.Contains("复制出口 IP", GetHeaders(menu));
                }
                finally
                {
                    window.Close();
                }
            });
        });

    [Fact]
    public Task ContextMenuOpening_SuppressesEmptyPopupWhenDataContextIsMissing() =>
        WpfTestHost.RunAsync(() =>
        {
            ConstructorInfo argsCtor = typeof(ContextMenuEventArgs).GetConstructor(
                BindingFlags.NonPublic | BindingFlags.Instance,
                binder: null,
                types: [typeof(object), typeof(bool)],
                modifiers: null)!;

            ContextMenuEventArgs CreateOpeningArgs(object source) =>
                (ContextMenuEventArgs)argsCtor.Invoke([source, true]);

            var appsView = new AppsPageView();
            var proxiesView = new ProxiesPageView();
            var border = new Border { ContextMenu = new ContextMenu() };

            foreach ((object view, string handlerName) in new (object, string)[]
            {
                (appsView, "OnAppItemContextMenuOpening"),
                (appsView, "OnBrowserAccountContextMenuOpening"),
                (proxiesView, "OnProxyItemContextMenuOpening")
            })
            {
                MethodInfo handler = view.GetType().GetMethod(handlerName, BindingFlags.NonPublic | BindingFlags.Instance)!;
                ContextMenuEventArgs args = CreateOpeningArgs(border);
                handler.Invoke(view, [border, args]);
                Assert.True(args.Handled, $"{handlerName} should suppress empty context menu when DataContext is missing.");
            }
        });

    private static string[] GetHeaders(ItemsControl menu) =>
        menu.Items.OfType<MenuItem>().Select(i => i.Header?.ToString() ?? string.Empty).ToArray();

    private static Window CreateHiddenWindow(MainViewModel vm, FrameworkElement view) =>
        new()
        {
            DataContext = vm,
            Content = view,
            Width = 960,
            Height = 800,
            ShowActivated = false,
            ShowInTaskbar = false,
            Opacity = 0
        };

    private static void UpdateLayout(Window window)
    {
        window.UpdateLayout();
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
        window.UpdateLayout();
    }

    private static void WithBindingTraceGuard(Action action)
    {
        TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
        SourceLevels previousLevel = bindingTrace.Switch.Level;
        using var traceOutput = new StringWriter();
        using var listener = new TextWriterTraceListener(traceOutput);
        bindingTrace.Switch.Level = SourceLevels.Error;
        bindingTrace.Listeners.Add(listener);
        try
        {
            action();
            listener.Flush();
            Assert.Empty(traceOutput.ToString());
        }
        finally
        {
            bindingTrace.Listeners.Remove(listener);
            bindingTrace.Switch.Level = previousLevel;
        }
    }

    private static Task WithViewModel(Action<MainViewModel, ConfigService> action) =>
        WpfTestHost.RunAsync(() =>
        {
            DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyItemActionMenuTests_");
            try
            {
                var service = new ConfigService(Path.Combine(directory.FullName, "config.json"));
                service.Save(new AppConfig());
                using var vm = new MainViewModel(service);
                action(vm, service);
            }
            finally
            {
                directory.Delete(recursive: true);
            }
        });

    private static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (DependencyObject descendant in Descendants(child))
            {
                yield return descendant;
            }
        }
    }
}
