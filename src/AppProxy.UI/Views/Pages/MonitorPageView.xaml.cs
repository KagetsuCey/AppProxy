using System.Windows;
using System.Windows.Controls;
using AppProxy.Core.Models;
using AppProxy.Core.Services;
using AppProxy.UI.Services;
using AppProxy.UI.ViewModels;
using SymbolRegular = Wpf.Ui.Controls.SymbolRegular;

namespace AppProxy.UI.Views.Pages;

public partial class MonitorPageView : UserControl
{
    public MonitorPageView()
    {
        InitializeComponent();
    }

    private MainViewModel? ViewModel => DataContext as MainViewModel ?? (Application.Current is App ? App.ViewModel : null);

    internal void FocusSearchBox()
    {
        MonitorSearchBox?.Focus();
        MonitorSearchBox?.SelectAll();
    }

    internal void PopulateConnectionMenu(ContextMenu menu, MainViewModel vm, ConnectionRecord conn)
    {
        menu.Items.Clear();
        ActionMenuHelper.AddAction(menu, AppLocalization.T("复制目标地址", "Copy Target"), SymbolRegular.Copy24,
            () => CopyToStatus(vm, conn.TargetDisplay, "目标地址", "target"));
        if (!string.IsNullOrWhiteSpace(conn.FakeIp))
        {
            ActionMenuHelper.AddAction(menu, AppLocalization.T("复制 Fake-IP", "Copy Fake-IP"), SymbolRegular.Copy24,
                () => CopyToStatus(vm, conn.FakeIp, "Fake-IP", "Fake-IP"));
        }
        if (!string.IsNullOrWhiteSpace(conn.ErrorMessage))
        {
            ActionMenuHelper.AddAction(menu, AppLocalization.T("复制错误信息", "Copy Error"), SymbolRegular.Copy24,
                () => CopyToStatus(vm, conn.ErrorMessage, "错误信息", "error"));
        }
        if (!string.IsNullOrWhiteSpace(conn.ProcessName))
        {
            menu.Items.Add(new Separator());
            ActionMenuHelper.AddAction(menu, AppLocalization.T($"按进程过滤: {conn.ProcessName}", $"Filter by: {conn.ProcessName}"), SymbolRegular.Filter24,
                () => vm.ConnectionSearchText = conn.ProcessName);
        }
    }

    internal void PopulateEventMenu(ContextMenu menu, MainViewModel vm, ProcessEventRecord ev)
    {
        menu.Items.Clear();
        if (!string.IsNullOrWhiteSpace(ev.Message))
        {
            ActionMenuHelper.AddAction(menu, AppLocalization.T("复制事件详情", "Copy Details"), SymbolRegular.Copy24,
                () => CopyToStatus(vm, ev.Message, "事件详情", "details"));
        }
        if (!string.IsNullOrWhiteSpace(ev.ProcessName))
        {
            menu.Items.Add(new Separator());
            ActionMenuHelper.AddAction(menu, AppLocalization.T($"按进程过滤: {ev.ProcessName}", $"Filter by: {ev.ProcessName}"), SymbolRegular.Filter24,
                () => vm.ConnectionSearchText = ev.ProcessName);
        }
    }

    private void OnConnectionContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (ViewModel is not { } vm || ConnectionsGrid.SelectedItem is not ConnectionRecord conn)
        {
            e.Handled = true;
            return;
        }
        ContextMenu menu = ConnectionsGrid.ContextMenu ??= new ContextMenu();
        PopulateConnectionMenu(menu, vm, conn);
    }

    private void OnEventContextMenuOpening(object sender, ContextMenuEventArgs e)
    {
        if (ViewModel is not { } vm || EventsGrid.SelectedItem is not ProcessEventRecord ev)
        {
            e.Handled = true;
            return;
        }
        ContextMenu menu = EventsGrid.ContextMenu ??= new ContextMenu();
        PopulateEventMenu(menu, vm, ev);
    }

    private void OnActiveBridgesKpiClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (ViewModel is { } vm)
        {
            vm.OpenActiveBridgesTabCommand.Execute(null);
        }
    }

    private async void OnActiveBridgeProxyChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!IsLoaded || ViewModel is not { } vm || vm.IsRefreshingProxyChoices) return;
        if (sender is not ComboBox combo || !combo.IsLoaded) return;
        if (e.RemovedItems.Count == 0 && !combo.IsDropDownOpen && !combo.IsKeyboardFocusWithin) return;
        if (combo.DataContext is ActiveBridgeItem item && !item.IsSyncingSelection && !item.IsSwitching)
        {
            if (combo.SelectedValue is not Guid selectedId)
            {
                return;
            }
            await vm.SwitchActiveBridgeProxyAsync(item, selectedId);
        }
    }

    private static void CopyToStatus(MainViewModel vm, string text, string labelZh, string labelEn)
    {
        vm.StatusMessage = ClipboardHelper.TrySetText(text, out string? error)
            ? AppLocalization.T($"已复制{labelZh}", $"Copied {labelEn}")
            : AppLocalization.T($"复制{labelZh}失败: {error}", $"Failed to copy {labelEn}: {error}");
    }
}
