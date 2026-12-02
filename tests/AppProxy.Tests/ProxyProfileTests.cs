using System.Collections.Specialized;
using System.IO;
using System.Windows.Controls;
using System.Windows.Data;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using Xunit;

namespace AppProxy.Tests;

public class ProxyProfileTests
{
    [Fact]
    public void LatencyDisplay_NotifiesAndUpdates_WhenIsTestingCompletes()
    {
        var profile = new ProxyProfile
        {
            Name = "JP",
            Protocol = ProxyProtocol.Https,
            Host = "jp.exfantasy.com",
            Port = 9999
        };

        var changedProperties = new List<string?>();
        profile.PropertyChanged += (_, e) => changedProperties.Add(e.PropertyName);

        profile.IsTesting = true;
        profile.LastLatencyMs = null;
        profile.LastTestStatus = "Testing...";
        Assert.Equal("Testing...", profile.LatencyDisplay);

        profile.LastLatencyMs = 84;
        profile.LastTestStatus = "OK";
        Assert.Equal("Testing...", profile.LatencyDisplay);

        changedProperties.Clear();
        profile.IsTesting = false;

        Assert.Contains(nameof(ProxyProfile.LatencyDisplay), changedProperties);
        Assert.Equal("84 ms", profile.LatencyDisplay);
    }

    [Fact]
    public void CreateDuplicate_GeneratesNewIdCopiesFieldsAndResetsTestState()
    {
        var source = new ProxyProfile
        {
            Name = "HK Node",
            Protocol = ProxyProtocol.Socks5,
            Host = "hk.example.com",
            Port = 10808,
            Username = "alice",
            Password = "secret",
            LastLatencyMs = 45,
            LastTestStatus = "OK",
            IsTesting = true
        };

        ProxyProfile duplicate = source.CreateDuplicate(new[] { source.Name });

        Assert.NotEqual(source.Id, duplicate.Id);
        Assert.Equal("HK Node (副本)", duplicate.Name);
        Assert.Equal(source.Protocol, duplicate.Protocol);
        Assert.Equal(source.Host, duplicate.Host);
        Assert.Equal(source.Port, duplicate.Port);
        Assert.Equal(source.Username, duplicate.Username);
        Assert.Equal(source.Password, duplicate.Password);
        Assert.Null(duplicate.LastLatencyMs);
        Assert.Equal("Untested", duplicate.LastTestStatus);
        Assert.False(duplicate.IsTesting);

        // Mutating the duplicate must not affect the source profile
        duplicate.Port = 10809;
        duplicate.Name = "HK Node 2";
        Assert.Equal(10808, source.Port);
        Assert.Equal("HK Node", source.Name);
    }

    [Fact]
    public void BuildDuplicateName_AvoidsCollisionsAndDoesNotStackCopySuffixes()
    {
        Assert.Equal("JP (副本)", ProxyProfile.BuildDuplicateName("JP", new[] { "JP" }));
        Assert.Equal("JP (副本 2)", ProxyProfile.BuildDuplicateName("JP", new[] { "JP", "JP (副本)" }));
        Assert.Equal("JP (副本 3)", ProxyProfile.BuildDuplicateName("JP (副本)", new[] { "JP", "JP (副本)", "JP (副本 2)" }));
        Assert.Equal("JP (副本 2)", ProxyProfile.BuildDuplicateName("JP (副本 5)", new[] { "JP", "jp (副本)" }));
        Assert.Equal("Proxy (副本)", ProxyProfile.BuildDuplicateName("   "));
    }

    [Fact]
    public async Task MainViewModel_CloneProxyDraftAndInsert_InsertsAfterSourceWithoutAffectingBindings()
    {
        string configPath = AppPaths.GetConfigFilePath();
        string? originalConfig = File.Exists(configPath) ? File.ReadAllText(configPath) : null;

        Exception? threadEx = null;
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var staThread = new Thread(() =>
        {
            try
            {
                using var vm = new MainViewModel();
                vm.Proxies.Clear();
                vm.Apps.Clear();

                var p1 = new ProxyProfile { Name = "NodeA", Protocol = ProxyProtocol.Socks5, Host = "1.2.3.4", Port = 1080, Username = "u", Password = "p" };
                var p2 = new ProxyProfile { Name = "NodeB", Protocol = ProxyProtocol.Http, Host = "5.6.7.8", Port = 8080 };
                vm.Proxies.Add(p1);
                vm.Proxies.Add(p2);

                var app = new AppProfile { Name = "TestApp", ExePath = @"C:\test.exe", ProxyProfileId = p1.Id };
                vm.SyncAppBoundProxyName(app);
                vm.Apps.Add(app);

                ProxyProfile draft = vm.CreateClonedProxyDraft(p1);
                Assert.NotEqual(p1.Id, draft.Id);
                Assert.Equal("NodeA (副本)", draft.Name);

                vm.AddOrUpdateProxy(draft, insertAfterIndex: 0);

                Assert.Equal(3, vm.Proxies.Count);
                Assert.Equal(p1.Id, vm.Proxies[0].Id);
                Assert.Equal(draft.Id, vm.Proxies[1].Id);
                Assert.Equal(p2.Id, vm.Proxies[2].Id);
                Assert.Equal(p1.Id, app.ProxyProfileId);
                Assert.Equal("NodeA", app.BoundProxyName);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
            finally
            {
                tcs.TrySetResult();
            }
        });

        try
        {
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.Start();
            await tcs.Task.WaitAsync(TimeSpan.FromSeconds(15));
            staThread.Join(3000);
            if (threadEx is not null) throw threadEx;
        }
        finally
        {
            try
            {
                if (originalConfig is not null)
                {
                    File.WriteAllText(configPath, originalConfig);
                }
                else if (File.Exists(configPath))
                {
                    File.Delete(configPath);
                }
            }
            catch
            {
            }
        }
    }

    [Fact]
    public async Task MainViewModel_RefreshProxyChoices_PreservesComboBoxSelectionAcrossCrudOperations()
    {
        string configPath = AppPaths.GetConfigFilePath();
        string? originalConfig = File.Exists(configPath) ? File.ReadAllText(configPath) : null;

        Exception? threadEx = null;
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var staThread = new Thread(() =>
        {
            try
            {
                using var vm = new MainViewModel();
                vm.Proxies.Clear();
                vm.Apps.Clear();

                var p1 = new ProxyProfile { Name = "NodeA", Protocol = ProxyProtocol.Socks5, Host = "1.2.3.4", Port = 1080 };
                var p2 = new ProxyProfile { Name = "NodeB", Protocol = ProxyProtocol.Http, Host = "5.6.7.8", Port = 8080 };
                vm.AddOrUpdateProxy(p1);
                vm.AddOrUpdateProxy(p2);

                var app = new AppProfile
                {
                    Name = "MyTool",
                    ExePath = @"C:\Apps\MyTool.exe",
                    ProxyProfileId = p1.Id
                };
                var browserApp = new AppProfile
                {
                    Name = "Chrome",
                    ExePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    LegacyProfileMigrated = true
                };
                var account = new BrowserAccountProfile
                {
                    Name = "Work",
                    ProfileFolderName = "Work",
                    ProxyProfileId = p1.Id
                };
                browserApp.BrowserAccounts.Add(account);
                vm.SyncAppBoundProxyName(app);
                vm.SyncAppBoundProxyName(browserApp);
                vm.Apps.Add(app);
                vm.Apps.Add(browserApp);

                var appCombo = new ComboBox
                {
                    DisplayMemberPath = "DisplayName",
                    SelectedValuePath = "Id"
                };
                BindingOperations.SetBinding(appCombo, ItemsControl.ItemsSourceProperty, new Binding(nameof(MainViewModel.ProxyChoices))
                {
                    Source = vm
                });
                BindingOperations.SetBinding(appCombo, System.Windows.Controls.Primitives.Selector.SelectedValueProperty, new Binding(nameof(AppProfile.ProxySelectionId))
                {
                    Source = app,
                    Mode = BindingMode.TwoWay
                });

                var accountCombo = new ComboBox
                {
                    DisplayMemberPath = "DisplayName",
                    SelectedValuePath = "Id"
                };
                BindingOperations.SetBinding(accountCombo, ItemsControl.ItemsSourceProperty, new Binding(nameof(MainViewModel.ProxyChoices))
                {
                    Source = vm
                });
                BindingOperations.SetBinding(accountCombo, System.Windows.Controls.Primitives.Selector.SelectedValueProperty, new Binding(nameof(BrowserAccountProfile.ProxySelectionId))
                {
                    Source = account,
                    Mode = BindingMode.TwoWay
                });

                var actions = new List<NotifyCollectionChangedAction>();
                vm.ProxyChoices.CollectionChanged += (_, e) => actions.Add(e.Action);

                Assert.Equal(p1.Id, appCombo.SelectedValue);
                Assert.Equal(p1.Id, accountCombo.SelectedValue);
                ProxyChoiceItem? initialChoiceRef = appCombo.SelectedItem as ProxyChoiceItem;
                Assert.NotNull(initialChoiceRef);

                // 1. Add a new proxy node
                var p3 = new ProxyProfile { Name = "NodeC", Protocol = ProxyProtocol.Socks5, Host = "9.9.9.9", Port = 1080 };
                vm.AddOrUpdateProxy(p3);
                Assert.Equal(p1.Id, appCombo.SelectedValue);
                Assert.Equal(p1.Id, accountCombo.SelectedValue);
                Assert.Same(initialChoiceRef, appCombo.SelectedItem);

                // 2. Rename the bound proxy node in place
                var p1Edited = new ProxyProfile
                {
                    Id = p1.Id,
                    Name = "NodeA-Renamed",
                    Protocol = ProxyProtocol.Socks5,
                    Host = "1.2.3.4",
                    Port = 1080
                };
                vm.AddOrUpdateProxy(p1Edited);
                Assert.Equal(p1.Id, appCombo.SelectedValue);
                Assert.Equal(p1.Id, accountCombo.SelectedValue);
                Assert.Same(initialChoiceRef, appCombo.SelectedItem);
                Assert.Equal("NodeA-Renamed", initialChoiceRef!.DisplayName);
                Assert.Equal("NodeA-Renamed", app.BoundProxyName);
                Assert.Equal("NodeA-Renamed", account.BoundProxyName);

                // 3. Batch import multiple proxies
                var batch = new[]
                {
                    new ProxyProfile { Name = "Batch1", Protocol = ProxyProtocol.Http, Host = "10.0.0.1", Port = 8080 },
                    new ProxyProfile { Name = "Batch2", Protocol = ProxyProtocol.Http, Host = "10.0.0.2", Port = 8080 }
                };
                var (added, _) = vm.ImportProxies(batch, skipDuplicates: true);
                Assert.Equal(2, added);
                Assert.Equal(p1.Id, appCombo.SelectedValue);
                Assert.Equal(p1.Id, accountCombo.SelectedValue);
                Assert.Same(initialChoiceRef, appCombo.SelectedItem);

                // 4. Delete an unrelated proxy
                vm.DeleteProxyCommand.Execute(p2);
                Assert.Equal(p1.Id, appCombo.SelectedValue);
                Assert.Equal(p1.Id, accountCombo.SelectedValue);
                Assert.Same(initialChoiceRef, appCombo.SelectedItem);

                // 5. Never emitted Reset (Clear) on ProxyChoices during any CRUD operation
                Assert.DoesNotContain(NotifyCollectionChangedAction.Reset, actions);

                // 6. Delete the bound proxy -> cleanly falls back to Direct (Guid.Empty)
                p1Edited.IsSelected = true;
                int deleted = vm.DeleteSelectedProxies();
                Assert.Equal(1, deleted);
                Assert.Null(app.ProxyProfileId);
                Assert.Null(account.ProxyProfileId);
                Assert.Equal(Guid.Empty, appCombo.SelectedValue);
                Assert.Equal(Guid.Empty, accountCombo.SelectedValue);
                Assert.DoesNotContain(NotifyCollectionChangedAction.Reset, actions);
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
            finally
            {
                tcs.TrySetResult();
            }
        });

        try
        {
            staThread.SetApartmentState(ApartmentState.STA);
            staThread.Start();
            await tcs.Task.WaitAsync(TimeSpan.FromSeconds(15));
            staThread.Join(3000);
            if (threadEx is not null) throw threadEx;
        }
        finally
        {
            try
            {
                if (originalConfig is not null)
                {
                    File.WriteAllText(configPath, originalConfig);
                }
                else if (File.Exists(configPath))
                {
                    File.Delete(configPath);
                }
            }
            catch
            {
            }
        }
    }
}
