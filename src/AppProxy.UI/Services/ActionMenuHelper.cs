using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Media3D;
using SymbolIcon = Wpf.Ui.Controls.SymbolIcon;
using SymbolRegular = Wpf.Ui.Controls.SymbolRegular;

namespace AppProxy.UI.Services;

internal static class ActionMenuHelper
{
    public static MenuItem CreateMenuItem(object header, SymbolRegular icon, bool isDanger = false)
    {
        var symbolIcon = new SymbolIcon { Symbol = icon };
        var item = new MenuItem
        {
            Header = header,
            Icon = symbolIcon
        };

        if (isDanger)
        {
            item.SetResourceReference(Control.ForegroundProperty, "SemanticErrorBrush");
            symbolIcon.SetResourceReference(Control.ForegroundProperty, "SemanticErrorBrush");
        }

        return item;
    }

    public static MenuItem AddAction(
        ItemsControl container,
        object header,
        SymbolRegular icon,
        Action onClick,
        bool isEnabled = true,
        bool isDanger = false)
    {
        MenuItem item = CreateMenuItem(header, icon, isDanger);
        item.IsEnabled = isEnabled;
        item.Click += (_, _) => onClick();
        container.Items.Add(item);
        return item;
    }

    public static MenuItem AddCommand(
        ItemsControl container,
        object header,
        SymbolRegular icon,
        ICommand command,
        object? parameter = null,
        bool isEnabled = true,
        bool isDanger = false)
    {
        MenuItem item = CreateMenuItem(header, icon, isDanger);
        item.Command = command;
        item.CommandParameter = parameter;
        item.IsEnabled = isEnabled;
        container.Items.Add(item);
        return item;
    }

    public static void OpenDropDownMenu(FrameworkElement anchor, ContextMenu menu)
    {
        menu.PlacementTarget = anchor;
        menu.Placement = PlacementMode.Bottom;
        menu.VerticalOffset = 2;
        menu.DataContext = anchor.DataContext;
        menu.IsOpen = true;
    }

    public static bool IsNearestContextMenuOwner(FrameworkElement owner, object? originalSource)
    {
        if (originalSource is not DependencyObject current)
        {
            return true;
        }

        while (current is not null && !ReferenceEquals(current, owner))
        {
            if (current is FrameworkElement fe && fe.ContextMenu is not null)
            {
                return false;
            }

            current = current is Visual or Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }

        return true;
    }
}
