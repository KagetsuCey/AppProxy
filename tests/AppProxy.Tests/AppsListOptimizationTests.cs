using System.IO;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views.Pages;
using Wpf.Ui.Appearance;
using Wpf.Ui.Markup;
using Xunit;

namespace AppProxy.Tests;

[CollectionDefinition(nameof(AppsListXamlCollection), DisableParallelization = true)]
public class AppsListXamlCollection
{
}

[Collection(nameof(AppsListXamlCollection))]
public class AppsListOptimizationTests
{
    [Fact]
    public void AppProfile_PreservesPanelVisibilityAndClonesListState()
    {
        var browser = Browser("Chrome");
        Assert.False(browser.IsPinned);
        Assert.True(browser.IsBrowserAccountsExpanded);
        Assert.False(browser.CanToggleBrowserAccounts);
        browser.IsBrowserAccountsExpanded = false;
        Assert.True(browser.ShowBrowserAccountsPanel);
        Assert.True(browser.ShowExpandedBrowserAccountsList);

        browser.BrowserAccounts.Add(new BrowserAccountProfile { Name = "Work" });
        Assert.True(browser.CanToggleBrowserAccounts);
        Assert.True(browser.ShowBrowserAccountsPanel);
        Assert.False(browser.ShowExpandedBrowserAccountsList);
        browser.IsBrowserAccountsExpanded = true;
        Assert.True(browser.ShowExpandedBrowserAccountsList);
        browser.IsBrowserAccountsExpanded = false;
        browser.IsPinned = true;

        AppProfile clone = browser.Clone();
        Assert.True(clone.IsPinned);
        Assert.False(clone.IsBrowserAccountsExpanded);
        Assert.Contains(browser.BrowserAccountCountDisplay, browser.CompactPolicyTooltip);

        var regular = new AppProfile
        {
            ExePath = "editor.exe",
            BoundProxyName = "Work proxy",
            RemoteDns = false,
            IgnoreSystemProxy = false,
            BlockPublicUdp = true,
            MaxInstances = 3,
            Arguments = "--work"
        };
        Assert.False(regular.ShowBrowserAccountsPanel);
        Assert.False(regular.ShowExpandedBrowserAccountsList);
        Assert.Equal(
            "editor.exe\nWork proxy\n本地 DNS · 绕过局域网 · 跟随系统代理 · 阻断公网UDP · 上限 3 实例 · 启动参数",
            regular.CompactPolicyTooltip);
        regular.BrowserAccounts.Add(new BrowserAccountProfile { Name = "Work" });
        Assert.True(regular.ShowBrowserAccountsPanel);
    }

    [Fact]
    public void ConfigService_RoundTripsListSettingsAndDefaultsLegacyJson()
    {
        WithConfig(service =>
        {
            service.Save(new AppConfig
            {
                AppsViewMode = "Compact",
                AppsSortMode = "Type",
                IsAppsOverviewCollapsed = true,
                Apps = [new AppProfile { Name = "Editor", IsPinned = true }]
            });
            AppConfig loaded = service.Load();
            Assert.Equal("Compact", loaded.AppsViewMode);
            Assert.Equal("Type", loaded.AppsSortMode);
            Assert.True(loaded.IsAppsOverviewCollapsed);
            Assert.True(Assert.Single(loaded.Apps).IsPinned);

            File.WriteAllText(service.ConfigPath, """{"Apps":[{"Name":"Legacy","ExePath":"editor.exe"}]}""");
            AppConfig legacy = service.Load();
            Assert.Equal("Card", legacy.AppsViewMode);
            Assert.Equal("Default", legacy.AppsSortMode);
            Assert.False(legacy.IsAppsOverviewCollapsed);
            AppProfile legacyApp = Assert.Single(legacy.Apps);
            Assert.Equal("Legacy", legacyApp.Name);
            Assert.False(legacyApp.IsPinned);
        });
    }

    [Theory]
    [InlineData("Default", "Zulu pinned|Echo pinned|Delta|Charlie|Alpha|Bravo")]
    [InlineData("Name", "Echo pinned|Zulu pinned|Alpha|Bravo|Charlie|Delta")]
    [InlineData("Type", "Echo pinned|Zulu pinned|Bravo|Charlie|Alpha|Delta")]
    public void AppProfileComparer_SortsPinnedFirstThenByMode(string mode, string expected)
    {
        AppProfile[] apps =
        [
            new() { Name = "Delta" },
            Browser("Charlie"),
            new() { Name = "Zulu pinned", IsPinned = true },
            new() { Name = "Alpha" },
            Browser("Bravo"),
            new() { Name = "Echo pinned", IsPinned = true }
        ];
        var originalOrder = apps.Select((app, index) => (app, index))
            .ToDictionary(item => item.app, item => item.index);

        Array.Sort((Array)apps, new AppProfileComparer(mode, originalOrder));

        Assert.Equal(expected.Split('|'), apps.Select(app => app.Name));
    }

    [Fact]
    public Task MainViewModel_FiltersAppsAndSearchesAccountNamesAndNotes()
    {
        var proxy = new ProxyProfile { Name = "Work proxy" };
        var chrome = Browser("Chrome", 1);
        chrome.BrowserAccounts[0].Name = "Research";
        chrome.BrowserAccounts[0].Notes = "Quarterly reports";
        chrome.BrowserAccounts[0].ProxyProfileId = proxy.Id;
        return WithViewModel(new AppConfig
        {
            Proxies = [proxy],
            Apps = [chrome, new AppProfile { Name = "Editor", IsPinned = true, DetectedArch = "x86" }, Browser("Edge")]
        }, (vm, _) =>
        {
            AssertVisible(vm, "Editor", "Chrome", "Edge");
            vm.AppBindingFilter = "Pinned";
            AssertVisible(vm, "Editor");
            vm.AppBindingFilter = "Browser";
            AssertVisible(vm, "Chrome", "Edge");
            vm.AppBindingFilter = "Proxied";
            AssertVisible(vm, "Chrome");
            vm.AppBindingFilter = "Direct";
            AssertVisible(vm, "Editor", "Edge");
            vm.AppBindingFilter = "All";
            AssertVisible(vm, "Editor", "Chrome", "Edge");

            vm.AppArchFilter = "x86";
            AssertVisible(vm, "Editor");
            vm.AppArchFilter = "All";
            vm.AppSearchText = "edge";
            AssertVisible(vm, "Edge");
            vm.AppSearchText = "research";
            AssertVisible(vm, "Chrome");
            vm.AppSearchText = "quarterly";
            AssertVisible(vm, "Chrome");
            vm.AppSearchText = "no match";
            AssertVisible(vm);
        });
    }

    [Fact]
    public Task MainViewModel_CommandsUpdateAndPersistListPreferences() =>
        WithViewModel(new AppConfig { Apps = [new() { Name = "Editor" }, new() { Name = "Terminal" }] },
            (vm, service) =>
            {
                AssertVisible(vm, "Editor", "Terminal");
                vm.TogglePinAppCommand.Execute(vm.Apps[1]);
                AssertVisible(vm, "Terminal", "Editor");
                Assert.True(service.Load().Apps.Single(app => app.Name == "Terminal").IsPinned);

                Assert.False(vm.IsCompactAppsView);
                vm.SetAppsViewModeCommand.Execute("Compact");
                Assert.True(vm.IsCompactAppsView);
                Assert.Equal("Compact", service.Load().AppsViewMode);

                Assert.True(vm.ShowAppsOverviewStrip);
                vm.ToggleAppsOverviewCommand.Execute(null);
                Assert.False(vm.ShowAppsOverviewStrip);
                Assert.True(service.Load().IsAppsOverviewCollapsed);
            });

    [Theory]
    [InlineData(3, 3, false)]
    [InlineData(8, 2, false)]
    [InlineData(7, 2, true)]
    public Task MainViewModel_InitializesAndTogglesAccountExpansion(int appCount, int accountCount, bool expanded)
    {
        var config = new AppConfig { Apps = [Browser("Chrome", accountCount), Browser("Firefox", 1), Browser("Edge")] };
        for (int i = config.Apps.Count; i < appCount; i++)
        {
            config.Apps.Add(new AppProfile { Name = $"App {i}" });
        }

        return WithViewModel(config, (vm, _) =>
        {
            Assert.True(vm.Apps[2].ShowExpandedBrowserAccountsList);
            Assert.Equal(expanded, vm.Apps[0].ShowExpandedBrowserAccountsList);
            Assert.Equal(appCount < 8, vm.Apps[1].ShowExpandedBrowserAccountsList);
            Assert.Equal(expanded, vm.AreAllBrowserAccountsExpanded);

            if (expanded) vm.ToggleAllBrowserAccountsCommand.Execute(null);
            vm.ToggleAllBrowserAccountsCommand.Execute(null);
            Assert.True(vm.AreAllBrowserAccountsExpanded);
            Assert.All(vm.Apps.Where(app => app.HasBrowserAccounts), app => Assert.True(app.ShowExpandedBrowserAccountsList));

            vm.ToggleAllBrowserAccountsCommand.Execute(null);
            Assert.False(vm.AreAllBrowserAccountsExpanded);
            Assert.All(vm.Apps.Where(app => app.HasBrowserAccounts), app => Assert.False(app.ShowExpandedBrowserAccountsList));
            Assert.True(vm.Apps[2].ShowExpandedBrowserAccountsList);
        });
    }

    [Fact]
    public Task MainViewModel_WithoutAccountsNeverReportsAllAccountsExpanded() =>
        WithViewModel(new AppConfig { Apps = [Browser("Edge")] }, (vm, _) =>
        {
            Assert.False(vm.HasAnyBrowserWithAccounts);
            Assert.False(vm.AreAllBrowserAccountsExpanded);
            vm.ToggleAllBrowserAccountsCommand.Execute(null);
            Assert.False(vm.AreAllBrowserAccountsExpanded);
            Assert.True(Assert.Single(vm.Apps).ShowExpandedBrowserAccountsList);
        });

    [Fact]
    public Task AppsPageView_LoadsAndTogglesCompactAndOverviewWithoutXamlErrors() =>
        WithViewModel(new AppConfig { Apps = [Browser("Chrome", 1), Browser("Edge")] }, (vm, _) =>
        {
            var application = new Application();
            try
            {
                var styles = new ResourceDictionary
                {
                    Source = new Uri("pack://application:,,,/AppProxy.UI;component/Themes/AppStyles.xaml")
                };
                // StaticResource references can resolve during InitializeComponent.
                application.Resources.MergedDictionaries.Add(new ThemesDictionary { Theme = ApplicationTheme.Dark });
                application.Resources.MergedDictionaries.Add(new ControlsDictionary());
                application.Resources.MergedDictionaries.Add(styles);
                var view = new AppsPageView();
                view.Resources.MergedDictionaries.Add(styles);
                view.DataContext = vm;

                var list = Assert.IsType<ItemsControl>(view.FindName("AppsListControl"));
                Assert.True(VirtualizingPanel.GetIsVirtualizing(list));
                Assert.Equal(VirtualizationMode.Standard, VirtualizingPanel.GetVirtualizationMode(list));
                Assert.Equal(ScrollUnit.Pixel, VirtualizingPanel.GetScrollUnit(list));

                var size = new Size(700, 600);
                void Layout()
                {
                    view.Measure(size);
                    view.Arrange(new Rect(size));
                    view.UpdateLayout();
                }

                Layout();
                var cardTemplate = view.Resources["CardAppItemTemplate"];
                Assert.Same(cardTemplate, list.ItemTemplate);
                vm.SetAppsViewModeCommand.Execute("Compact");
                Layout();
                Assert.Same(view.Resources["CompactAppItemTemplate"], list.ItemTemplate);

                vm.ToggleAppsOverviewCommand.Execute(null);
                vm.ToggleAllBrowserAccountsCommand.Execute(null);
                Layout();
                Assert.False(vm.ShowAppsOverviewStrip);
                Assert.False(vm.AreAllBrowserAccountsExpanded);
                vm.ToggleAppsOverviewCommand.Execute(null);
                vm.ToggleAllBrowserAccountsCommand.Execute(null);
                Layout();
                Assert.True(vm.ShowAppsOverviewStrip);
                Assert.True(vm.AreAllBrowserAccountsExpanded);

                vm.SetAppsViewModeCommand.Execute("Card");
                Layout();
                Assert.Same(cardTemplate, list.ItemTemplate);
            }
            finally
            {
                application.Shutdown();
                application.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
            }
        });

    private static AppProfile Browser(string name, int accountCount = 0) => new()
    {
        Name = name,
        ExePath = "chrome.exe",
        LegacyProfileMigrated = true,
        IsolateProfileDir = true,
        ProfileRootFolderName = $"AppsListTests_{Guid.NewGuid():N}",
        BrowserAccounts = [.. Enumerable.Range(1, accountCount)
            .Select(i => new BrowserAccountProfile { Name = $"Account {i}" })]
    };

    private static void AssertVisible(MainViewModel vm, params string[] names) =>
        Assert.Equal(names, vm.FilteredApps.Cast<AppProfile>().Select(app => app.Name));

    private static void WithConfig(Action<ConfigService> action)
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory("AppProxyAppsListTests_");
        try
        {
            action(new ConfigService(Path.Combine(directory.FullName, "config.json")));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static Task WithViewModel(AppConfig config, Action<MainViewModel, ConfigService> action) =>
        RunOnSta(() => WithConfig(service =>
        {
            service.Save(config);
            var vm = new MainViewModel(service);
            try { action(vm, service); }
            finally { vm.Dispose(); }
        }));

    private static Task RunOnSta(Action action)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            try { action(); completion.SetResult(); }
            catch (Exception exception) { completion.SetException(exception); }
        }) { IsBackground = true };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return completion.Task;
    }
}
