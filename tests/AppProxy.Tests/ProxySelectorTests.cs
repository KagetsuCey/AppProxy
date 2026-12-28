using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using AppProxy.UI.Views;
using Xunit;

namespace AppProxy.Tests;

public class ProxySelectorTests
{
    [Fact]
    public void BuildGroupChips_HidesBarWhenNoNamedGroups_AndBuildsSortedCountsWhenGrouped()
    {
        var ungroupedOnly = new List<ProxyChoiceItem>
        {
            ProxyChoiceItem.CreateDirect("Direct"),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "A", Host = "1.1.1.1", Port = 1080 }),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "B", Host = "2.2.2.2", Port = 1080 })
        };
        Assert.Empty(ProxySelectorHelper.BuildGroupChips(ungroupedOnly));

        var mixed = new List<ProxyChoiceItem>
        {
            ProxyChoiceItem.CreateDirect("Direct"),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "US-1", GroupName = "USA", Host = "1.1.1.1", Port = 443 }),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "JP-1", GroupName = "Japan", Host = "2.2.2.2", Port = 443 }),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "JP-2", GroupName = "Japan", Host = "3.3.3.3", Port = 443 }),
            ProxyChoiceItem.CreateForProxy(new ProxyProfile { Name = "Local", GroupName = "", Host = "127.0.0.1", Port = 1080 })
        };

        List<ProxyPickerGroupChip> chips = ProxySelectorHelper.BuildGroupChips(mixed);
        Assert.Equal(4, chips.Count);
        Assert.Equal(ProxySelectorHelper.GroupKeyAll, chips[0].Key);
        Assert.Equal(4, chips[0].Count);
        Assert.True(chips[0].IsSelected);

        Assert.Equal(ProxySelectorHelper.MakeGroupKey("Japan"), chips[1].Key);
        Assert.Equal(2, chips[1].Count);
        Assert.Equal(ProxySelectorHelper.MakeGroupKey("USA"), chips[2].Key);
        Assert.Equal(1, chips[2].Count);
        Assert.Equal(ProxySelectorHelper.GroupKeyUngrouped, chips[3].Key);
        Assert.Equal(1, chips[3].Count);
    }

    [Fact]
    public void FilterAndSortChoices_SupportsMultiTokenSearchGroupFilteringAndLatencySort()
    {
        var direct = ProxyChoiceItem.CreateDirect("Direct");
        var slowJp = ProxyChoiceItem.CreateForProxy(new ProxyProfile
        {
            Name = "Tokyo-Backup",
            GroupName = "Japan",
            Protocol = ProxyProtocol.Vless,
            Host = "jp2.example.com",
            Port = 443,
            ExitCountryCode = "JP",
            ExitLocation = "Tokyo",
            LastLatencyMs = 240,
            Vless = new VlessSettings { Uuid = Guid.NewGuid().ToString(), Security = "reality" }
        });
        var fastJp = ProxyChoiceItem.CreateForProxy(new ProxyProfile
        {
            Name = "Tokyo-Edge",
            GroupName = "Japan",
            Protocol = ProxyProtocol.Socks5,
            Host = "jp1.example.com",
            Port = 1080,
            LastLatencyMs = 45
        });
        var untestedUs = ProxyChoiceItem.CreateForProxy(new ProxyProfile
        {
            Name = "LA-New",
            GroupName = "USA",
            Protocol = ProxyProtocol.Trojan,
            Host = "us.example.com",
            Port = 443,
            LastTestStatus = "Untested"
        });
        var failedUngrouped = ProxyChoiceItem.CreateForProxy(new ProxyProfile
        {
            Name = "Dead-Node",
            Protocol = ProxyProtocol.Http,
            Host = "9.9.9.9",
            Port = 8080,
            LastTestStatus = "Timeout"
        });

        List<ProxyChoiceItem> all = [direct, slowJp, untestedUs, failedUngrouped, fastJp];

        // Multi-token search across group + protocol + security + region
        var realityJp = ProxySelectorHelper.FilterAndSortChoices(all, "tokyo reality jp2", ProxySelectorHelper.GroupKeyAll, sortByLatency: false);
        Assert.Single(realityJp);
        Assert.Same(slowJp, realityJp[0]);

        // Direct keyword search
        var directHit = ProxySelectorHelper.FilterAndSortChoices(all, "direct", ProxySelectorHelper.GroupKeyAll, sortByLatency: false);
        Assert.Single(directHit);
        Assert.Same(direct, directHit[0]);

        // Group filtering excludes Direct
        var jpOnly = ProxySelectorHelper.FilterAndSortChoices(all, "", ProxySelectorHelper.MakeGroupKey("japan"), sortByLatency: false);
        Assert.Equal([slowJp, fastJp], jpOnly);

        var ungroupedOnly = ProxySelectorHelper.FilterAndSortChoices(all, "", ProxySelectorHelper.GroupKeyUngrouped, sortByLatency: false);
        Assert.Equal([failedUngrouped], ungroupedOnly);

        // Latency sort: Direct pinned first -> tested ascending -> untested -> failed
        var sorted = ProxySelectorHelper.FilterAndSortChoices(all, "", ProxySelectorHelper.GroupKeyAll, sortByLatency: true);
        Assert.Equal([direct, fastJp, slowJp, untestedUs, failedUngrouped], sorted);
    }

    [Fact]
    public Task SearchableProxyComboBox_FiltersSortsRefreshesAndCommitsWithoutMutatingSelectionOrBindingErrors() =>
        WpfTestHost.RunAsync(() =>
        {
            var proxies = new List<ProxyProfile>(125);
            for (int i = 0; i < 125; i++)
            {
                string group = (i % 3) switch
                {
                    0 => "Japan",
                    1 => "USA",
                    _ => string.Empty
                };
                proxies.Add(new ProxyProfile
                {
                    Name = $"Node-{i:D3}",
                    GroupName = group,
                    Protocol = i % 2 == 0 ? ProxyProtocol.Socks5 : ProxyProtocol.Http,
                    Host = $"198.51.100.{(i % 200) + 1}",
                    Port = 1000 + i,
                    LastLatencyMs = i % 5 == 0 ? null : 300 - i
                });
            }

            TraceSource bindingTrace = PresentationTraceSources.DataBindingSource;
            SourceLevels previousLevel = bindingTrace.Switch.Level;
            using var traceOutput = new StringWriter();
            using var listener = new TextWriterTraceListener(traceOutput);
            bindingTrace.Switch.Level = SourceLevels.Error;
            bindingTrace.Listeners.Add(listener);

            string tempDir = Path.Combine(Path.GetTempPath(), $"AppProxy_Picker_{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            string cfgPath = Path.Combine(tempDir, "config.json");

            try
            {
                var initialTarget = proxies[10];
                var existingApp = new AppProfile
                {
                    Name = "TestApp",
                    ExePath = @"C:\TestApp.exe",
                    ProxyProfileId = initialTarget.Id
                };

                var dialog = new AppEditDialog(existingApp, proxies)
                {
                    WindowStartupLocation = WindowStartupLocation.Manual,
                    Left = -20000,
                    Top = -20000,
                    ShowInTaskbar = false,
                    ShowActivated = false
                };
                try
                {
                    dialog.Show();
                    dialog.UpdateLayout();
                    var combo = Assert.IsType<ComboBox>(dialog.FindName("ProxyCombo"));
                    combo.ApplyTemplate();

                    int selectionChangedCount = 0;
                    combo.SelectionChanged += (_, _) => selectionChangedCount++;

                    Assert.Equal(initialTarget.Id, combo.SelectedValue);

                    // Open dropdown with 125 proxies
                    combo.IsDropDownOpen = true;
                    var searchBox = Assert.IsType<Wpf.Ui.Controls.TextBox>(combo.Template.FindName("PART_SearchBox", combo));
                    var listBox = Assert.IsType<ListBox>(combo.Template.FindName("PART_ProxyList", combo));
                    var sortBtn = Assert.IsType<ToggleButton>(combo.Template.FindName("PART_SortLatencyBtn", combo));
                    var groupItems = Assert.IsType<ItemsControl>(combo.Template.FindName("PART_GroupItems", combo));

                    Assert.Equal(126, listBox.Items.Count);
                    Assert.Equal(4, groupItems.Items.Count); // All, Japan, USA, Ungrouped

                    // Search must NOT mutate SelectedValue or fire SelectionChanged
                    searchBox.Text = "Node-042";
                    Assert.Single(listBox.Items);
                    Assert.Equal(initialTarget.Id, combo.SelectedValue);
                    Assert.Equal(0, selectionChangedCount);

                    // Clear search and toggle latency sort
                    searchBox.Text = string.Empty;
                    sortBtn.IsChecked = true;
                    sortBtn.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent));
                    var firstProxyAfterSort = listBox.Items.Cast<ProxyChoiceItem>().Skip(1).First();
                    Assert.Equal(176, firstProxyAfterSort.LastLatencyMs); // i=124 -> 300 - 124 = 176
                    Assert.Equal(initialTarget.Id, combo.SelectedValue);
                    Assert.Equal(0, selectionChangedCount);

                    // Commit a chosen node -> must update SelectedValue, fire SelectionChanged, close popup
                    var targetItem = listBox.Items.Cast<ProxyChoiceItem>().First(i => i.Id == proxies[42].Id);
                    ProxySelectorHelper.CommitChoice(combo, targetItem);
                    Assert.Equal(proxies[42].Id, combo.SelectedValue);
                    Assert.Equal(1, selectionChangedCount);
                    Assert.False(combo.IsDropDownOpen);

                    // Update latency dynamically and reopen -> metadata must refresh
                    proxies[42].LastLatencyMs = 17;
                    combo.IsDropDownOpen = true;
                    var refreshed = listBox.Items.Cast<ProxyChoiceItem>().First(i => i.Id == proxies[42].Id);
                    Assert.Equal("17 ms", refreshed.LatencyDisplay);
                    Assert.Equal("Good", refreshed.LatencyLevel);
                    combo.IsDropDownOpen = false;
                }
                finally
                {
                    dialog.Close();
                }

                // Verify standalone ComboBox bound to MainViewModel.ProxyChoices
                var cfgService = new ConfigService(cfgPath);
                cfgService.Save(new AppConfig());
                using var vm = new MainViewModel(cfgService);
                vm.Proxies.Add(proxies[0]);
                vm.Proxies.Add(proxies[1]);
                var boundCombo = new ComboBox
                {
                    Style = (Style)Application.Current.FindResource("SearchableProxyComboBoxStyle"),
                    DisplayMemberPath = "DisplayName",
                    SelectedValuePath = "Id"
                };
                BindingOperations.SetBinding(boundCombo, ItemsControl.ItemsSourceProperty, new Binding(nameof(MainViewModel.ProxyChoices))
                {
                    Source = vm
                });
                var hostWindow = new Window
                {
                    Width = 600,
                    Height = 400,
                    WindowStartupLocation = WindowStartupLocation.Manual,
                    Left = -20000,
                    Top = -20000,
                    ShowInTaskbar = false,
                    ShowActivated = false,
                    Content = boundCombo
                };
                try
                {
                    hostWindow.Show();
                    hostWindow.UpdateLayout();
                    boundCombo.SelectedValue = proxies[1].Id;
                    boundCombo.IsDropDownOpen = true;
                    var boundList = Assert.IsType<ListBox>(boundCombo.Template.FindName("PART_ProxyList", boundCombo));
                    Assert.Equal(3, boundList.Items.Count);
                    Assert.Equal(proxies[1].Id, (boundList.SelectedItem as ProxyChoiceItem)?.Id);
                    boundCombo.IsDropDownOpen = false;
                }
                finally
                {
                    hostWindow.Close();
                }

                listener.Flush();
                Assert.Empty(traceOutput.ToString());
            }
            finally
            {
                bindingTrace.Listeners.Remove(listener);
                bindingTrace.Switch.Level = previousLevel;
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        });
}
