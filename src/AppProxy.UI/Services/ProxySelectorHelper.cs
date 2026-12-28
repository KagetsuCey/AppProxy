using System.Collections;
using System.Collections.ObjectModel;
using System.Runtime.CompilerServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using AppProxy.Core.Services;
using AppProxy.UI.ViewModels;
using CommunityToolkit.Mvvm.ComponentModel;

namespace AppProxy.UI.Services;

public sealed partial class ProxyPickerGroupChip : ObservableObject
{
    public string Key { get; }
    public string Label { get; }
    public int Count { get; }

    [ObservableProperty]
    private bool _isSelected;

    public string DisplayText => $"{Label} ({Count})";

    public ProxyPickerGroupChip(string key, string label, int count, bool isSelected = false)
    {
        Key = key;
        Label = label;
        Count = count;
        _isSelected = isSelected;
    }
}

public static class ProxySelectorHelper
{
    public const string GroupKeyAll = "__ALL__";
    public const string GroupKeyUngrouped = "__UNGROUPED__";

    public static string MakeGroupKey(string groupName) => $"group:{groupName.Trim()}";

    public static readonly DependencyProperty IsSearchableProperty =
        DependencyProperty.RegisterAttached(
            "IsSearchable",
            typeof(bool),
            typeof(ProxySelectorHelper),
            new PropertyMetadata(false, OnIsSearchableChanged));

    public static bool GetIsSearchable(DependencyObject element) =>
        (bool)element.GetValue(IsSearchableProperty);

    public static void SetIsSearchable(DependencyObject element, bool value) =>
        element.SetValue(IsSearchableProperty, value);

    private static readonly ConditionalWeakTable<ComboBox, PickerState> States = new();

    private sealed class PickerState
    {
        public bool TemplateWired;
        public Border? PopupBorder;
        public TextBox? SearchBox;
        public ToggleButton? SortLatencyBtn;
        public FrameworkElement? GroupScroll;
        public ItemsControl? GroupItems;
        public ListBox? ProxyList;
        public FrameworkElement? EmptyState;
        public Button? ResetFilterBtn;
        public TextBlock? CountText;
        public Button? SelectDirectBtn;

        public string SelectedGroupKey = GroupKeyAll;
        public bool SortByLatency;
        public bool IsUpdatingUi;
        public List<ProxyChoiceItem> AllChoices = [];
        public ObservableCollection<ProxyPickerGroupChip> GroupChips { get; } = [];
    }

    public static List<ProxyPickerGroupChip> BuildGroupChips(IEnumerable<ProxyChoiceItem> allChoices)
    {
        var groupCounts = new Dictionary<string, (string Display, int Count)>(StringComparer.OrdinalIgnoreCase);
        int ungroupedCount = 0;
        int totalProxies = 0;

        foreach (ProxyChoiceItem choice in allChoices)
        {
            if (choice.IsDirect) continue;
            totalProxies++;

            if (!choice.HasGroupName)
            {
                ungroupedCount++;
                continue;
            }

            string trimmed = choice.GroupName.Trim();
            if (groupCounts.TryGetValue(trimmed, out var existing))
            {
                groupCounts[trimmed] = (existing.Display, existing.Count + 1);
            }
            else
            {
                groupCounts[trimmed] = (trimmed, 1);
            }
        }

        if (groupCounts.Count == 0)
        {
            return [];
        }

        var chips = new List<ProxyPickerGroupChip>(groupCounts.Count + 2)
        {
            new(GroupKeyAll, AppLocalization.T("全部", "All"), totalProxies, isSelected: true)
        };

        foreach (var entry in groupCounts.Values.OrderBy(v => v.Display, StringComparer.CurrentCultureIgnoreCase))
        {
            chips.Add(new ProxyPickerGroupChip(MakeGroupKey(entry.Display), entry.Display, entry.Count));
        }

        if (ungroupedCount > 0)
        {
            chips.Add(new ProxyPickerGroupChip(
                GroupKeyUngrouped,
                AppLocalization.T("未分组", "Ungrouped"),
                ungroupedCount));
        }

        return chips;
    }

    public static List<ProxyChoiceItem> FilterAndSortChoices(
        IEnumerable<ProxyChoiceItem> allChoices,
        string? searchText,
        string? groupFilterKey,
        bool sortByLatency)
    {
        string effectiveGroup = string.IsNullOrEmpty(groupFilterKey) ? GroupKeyAll : groupFilterKey;
        string[] tokens = string.IsNullOrWhiteSpace(searchText)
            ? []
            : searchText.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);

        var filtered = new List<(ProxyChoiceItem Item, int OriginalIndex)>();
        int idx = 0;
        foreach (ProxyChoiceItem item in allChoices)
        {
            int originalIndex = idx++;

            if (!MatchesGroup(item, effectiveGroup))
            {
                continue;
            }

            if (tokens.Length > 0 && !MatchesTokens(item, tokens))
            {
                continue;
            }

            filtered.Add((item, originalIndex));
        }

        if (!sortByLatency)
        {
            var result = new List<ProxyChoiceItem>(filtered.Count);
            foreach (var entry in filtered)
            {
                result.Add(entry.Item);
            }
            return result;
        }

        filtered.Sort((a, b) =>
        {
            int rankA = GetLatencySortRank(a.Item);
            int rankB = GetLatencySortRank(b.Item);
            int rankCmp = rankA.CompareTo(rankB);
            if (rankCmp != 0) return rankCmp;

            if (rankA == 1)
            {
                int msCmp = a.Item.LastLatencyMs!.Value.CompareTo(b.Item.LastLatencyMs!.Value);
                if (msCmp != 0) return msCmp;
            }

            return a.OriginalIndex.CompareTo(b.OriginalIndex);
        });

        var sorted = new List<ProxyChoiceItem>(filtered.Count);
        foreach (var entry in filtered)
        {
            sorted.Add(entry.Item);
        }
        return sorted;
    }

    private static bool MatchesGroup(ProxyChoiceItem item, string groupKey)
    {
        if (string.Equals(groupKey, GroupKeyAll, StringComparison.Ordinal))
        {
            return true;
        }

        if (item.IsDirect)
        {
            return false;
        }

        if (string.Equals(groupKey, GroupKeyUngrouped, StringComparison.Ordinal))
        {
            return !item.HasGroupName;
        }

        if (groupKey.StartsWith("group:", StringComparison.Ordinal))
        {
            string targetGroup = groupKey["group:".Length..];
            return item.HasGroupName && string.Equals(item.GroupName.Trim(), targetGroup, StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    private static bool MatchesTokens(ProxyChoiceItem item, string[] tokens)
    {
        string haystack = item.SearchText;
        foreach (string token in tokens)
        {
            if (!haystack.Contains(token, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    private static int GetLatencySortRank(ProxyChoiceItem item)
    {
        if (item.IsDirect) return 0;
        if (item.LastLatencyMs.HasValue) return 1;
        return string.Equals(item.LatencyLevel, "Bad", StringComparison.OrdinalIgnoreCase) ? 3 : 2;
    }

    public static void CommitChoice(ComboBox combo, ProxyChoiceItem item)
    {
        ArgumentNullException.ThrowIfNull(combo);
        ArgumentNullException.ThrowIfNull(item);

        // Set SelectedItem while IsDropDownOpen is still true so AppsPageView's
        // OnQuickProxyChanged / OnBrowserAccountProxyChanged guards reliably pass.
        combo.SelectedItem = item;
        combo.IsDropDownOpen = false;
    }

    private static void OnIsSearchableChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ComboBox combo) return;

        if ((bool)e.OldValue)
        {
            combo.DropDownOpened -= OnDropDownOpened;
            combo.DropDownClosed -= OnDropDownClosed;
            combo.Unloaded -= OnComboUnloaded;
        }

        if ((bool)e.NewValue)
        {
            combo.DropDownOpened += OnDropDownOpened;
            combo.DropDownClosed += OnDropDownClosed;
            combo.Unloaded += OnComboUnloaded;
        }
    }

    private static void OnComboUnloaded(object sender, RoutedEventArgs e)
    {
        if (sender is ComboBox combo && States.TryGetValue(combo, out PickerState? state) && state.ProxyList is not null)
        {
            state.ProxyList.ItemsSource = null;
        }
    }

    private static void OnDropDownOpened(object? sender, EventArgs e)
    {
        if (sender is not ComboBox combo) return;
        PickerState state = States.GetOrCreateValue(combo);
        EnsureTemplatePartsWired(combo, state);
        if (state.ProxyList is null) return;

        if (state.PopupBorder is not null)
        {
            double targetWidth = Math.Clamp(Math.Max(360, combo.ActualWidth), 360, 520);
            state.PopupBorder.Width = targetWidth;
        }

        state.AllChoices = ReadChoices(combo);
        foreach (ProxyChoiceItem item in state.AllChoices)
        {
            item.RefreshFromProxy();
        }

        state.IsUpdatingUi = true;
        try
        {
            state.SelectedGroupKey = GroupKeyAll;
            if (state.SearchBox is not null)
            {
                state.SearchBox.Text = string.Empty;
            }
            if (state.SortLatencyBtn is not null)
            {
                state.SortLatencyBtn.IsChecked = state.SortByLatency;
            }
        }
        finally
        {
            state.IsUpdatingUi = false;
        }

        RebuildGroupChips(state);
        ApplyFilter(combo, state);

        if (combo.SelectedItem is ProxyChoiceItem selected && state.ProxyList.Items.Contains(selected))
        {
            state.ProxyList.SelectedItem = selected;
            state.ProxyList.ScrollIntoView(selected);
        }
        else if (state.ProxyList.Items.Count > 0)
        {
            state.ProxyList.SelectedIndex = 0;
        }

        if (state.SearchBox is { } searchBox)
        {
            _ = combo.Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
            {
                if (combo.IsDropDownOpen)
                {
                    searchBox.Focus();
                    Keyboard.Focus(searchBox);
                }
            });
        }
    }

    private static void OnDropDownClosed(object? sender, EventArgs e)
    {
        if (sender is not ComboBox combo) return;
        if (!States.TryGetValue(combo, out PickerState? state)) return;
        if (state.ProxyList is not null)
        {
            state.ProxyList.ItemsSource = null;
        }
    }

    private static List<ProxyChoiceItem> ReadChoices(ComboBox combo)
    {
        var list = new List<ProxyChoiceItem>();
        IEnumerable source = combo.ItemsSource ?? combo.Items;
        foreach (object? obj in source)
        {
            if (obj is ProxyChoiceItem choice)
            {
                list.Add(choice);
            }
        }
        return list;
    }

    private static void EnsureTemplatePartsWired(ComboBox combo, PickerState state)
    {
        if (state.TemplateWired) return;
        combo.ApplyTemplate();
        ControlTemplate? template = combo.Template;
        if (template is null) return;

        state.PopupBorder = template.FindName("PART_PopupBorder", combo) as Border;
        state.SearchBox = template.FindName("PART_SearchBox", combo) as TextBox;
        state.SortLatencyBtn = template.FindName("PART_SortLatencyBtn", combo) as ToggleButton;
        state.GroupScroll = template.FindName("PART_GroupScroll", combo) as FrameworkElement;
        state.GroupItems = template.FindName("PART_GroupItems", combo) as ItemsControl;
        state.ProxyList = template.FindName("PART_ProxyList", combo) as ListBox;
        state.EmptyState = template.FindName("PART_EmptyState", combo) as FrameworkElement;
        state.ResetFilterBtn = template.FindName("PART_ResetFilterBtn", combo) as Button;
        state.CountText = template.FindName("PART_CountText", combo) as TextBlock;
        state.SelectDirectBtn = template.FindName("PART_SelectDirectBtn", combo) as Button;

        if (state.SearchBox is not null)
        {
            state.SearchBox.TextChanged += (_, _) =>
            {
                if (!state.IsUpdatingUi)
                {
                    ApplyFilter(combo, state);
                }
            };
            state.SearchBox.PreviewKeyDown += (_, args) => HandlePopupKeyDown(combo, state, args);
        }

        if (state.SortLatencyBtn is not null)
        {
            state.SortLatencyBtn.Click += (_, _) =>
            {
                state.SortByLatency = state.SortLatencyBtn.IsChecked == true;
                ApplyFilter(combo, state);
                RefocusSearchBox(state);
            };
        }

        if (state.GroupItems is not null)
        {
            state.GroupItems.ItemsSource = state.GroupChips;
            state.GroupItems.AddHandler(ButtonBase.ClickEvent, new RoutedEventHandler((_, args) =>
            {
                if (args.OriginalSource is FrameworkElement { DataContext: ProxyPickerGroupChip chip })
                {
                    state.SelectedGroupKey = chip.Key;
                    foreach (ProxyPickerGroupChip c in state.GroupChips)
                    {
                        c.IsSelected = ReferenceEquals(c, chip);
                    }
                    ApplyFilter(combo, state);
                    RefocusSearchBox(state);
                    args.Handled = true;
                }
            }));
        }

        if (state.ResetFilterBtn is not null)
        {
            state.ResetFilterBtn.Click += (_, _) =>
            {
                ResetFilters(combo, state);
                RefocusSearchBox(state);
            };
        }

        if (state.SelectDirectBtn is not null)
        {
            state.SelectDirectBtn.Click += (_, _) =>
            {
                ProxyChoiceItem? direct = state.AllChoices.FirstOrDefault(c => c.IsDirect);
                if (direct is not null)
                {
                    CommitChoice(combo, direct);
                }
            };
        }

        if (state.ProxyList is not null)
        {
            // Prevent ListBox.SelectionChanged from bubbling up to the outer ComboBox
            // while opening, searching, filtering, or sorting inside the popup.
            state.ProxyList.SelectionChanged += (_, args) => args.Handled = true;
            state.ProxyList.PreviewMouseLeftButtonUp += (_, args) =>
            {
                if (args.OriginalSource is not DependencyObject source) return;
                if (FindAncestor<ScrollBar>(source) is not null) return;
                ListBoxItem? row = FindAncestor<ListBoxItem>(source);
                if (row?.DataContext is ProxyChoiceItem item)
                {
                    CommitChoice(combo, item);
                    args.Handled = true;
                }
            };
            state.ProxyList.PreviewKeyDown += (_, args) => HandlePopupKeyDown(combo, state, args);
        }

        state.TemplateWired = true;
    }

    private static void RebuildGroupChips(PickerState state)
    {
        state.GroupChips.Clear();
        List<ProxyPickerGroupChip> chips = BuildGroupChips(state.AllChoices);
        foreach (ProxyPickerGroupChip chip in chips)
        {
            chip.IsSelected = string.Equals(chip.Key, state.SelectedGroupKey, StringComparison.Ordinal);
            state.GroupChips.Add(chip);
        }

        if (state.GroupScroll is not null)
        {
            state.GroupScroll.Visibility = chips.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        }
    }

    private static void ResetFilters(ComboBox combo, PickerState state)
    {
        state.IsUpdatingUi = true;
        try
        {
            state.SelectedGroupKey = GroupKeyAll;
            if (state.SearchBox is not null)
            {
                state.SearchBox.Text = string.Empty;
            }
            foreach (ProxyPickerGroupChip chip in state.GroupChips)
            {
                chip.IsSelected = string.Equals(chip.Key, GroupKeyAll, StringComparison.Ordinal);
            }
        }
        finally
        {
            state.IsUpdatingUi = false;
        }

        ApplyFilter(combo, state);
    }

    private static void ApplyFilter(ComboBox combo, PickerState state)
    {
        if (state.ProxyList is null) return;

        string? searchText = state.SearchBox?.Text;
        List<ProxyChoiceItem> filtered = FilterAndSortChoices(
            state.AllChoices,
            searchText,
            state.SelectedGroupKey,
            state.SortByLatency);

        state.ProxyList.ItemsSource = filtered;

        bool hasItems = filtered.Count > 0;
        if (state.EmptyState is not null)
        {
            state.EmptyState.Visibility = hasItems ? Visibility.Collapsed : Visibility.Visible;
        }
        state.ProxyList.Visibility = hasItems ? Visibility.Visible : Visibility.Collapsed;

        if (hasItems)
        {
            if (combo.SelectedItem is ProxyChoiceItem current && filtered.Contains(current))
            {
                state.ProxyList.SelectedItem = current;
            }
            else
            {
                state.ProxyList.SelectedIndex = 0;
            }
        }

        if (state.CountText is not null)
        {
            int totalProxies = state.AllChoices.Count(c => !c.IsDirect);
            int visibleProxies = filtered.Count(c => !c.IsDirect);
            bool isFiltered = !string.IsNullOrWhiteSpace(searchText) ||
                              !string.Equals(state.SelectedGroupKey, GroupKeyAll, StringComparison.Ordinal);
            state.CountText.Text = isFiltered
                ? AppLocalization.T($"{visibleProxies} / {totalProxies} 个节点", $"{visibleProxies} / {totalProxies} nodes")
                : AppLocalization.T($"共 {totalProxies} 个节点", $"{totalProxies} nodes");
        }

        if (state.SelectDirectBtn is not null)
        {
            bool hasDirect = state.AllChoices.Any(c => c.IsDirect);
            bool isDirectSelected = combo.SelectedItem is ProxyChoiceItem sel && sel.IsDirect;
            state.SelectDirectBtn.Visibility = hasDirect && !isDirectSelected
                ? Visibility.Visible
                : Visibility.Collapsed;
        }
    }

    private static void HandlePopupKeyDown(ComboBox combo, PickerState state, KeyEventArgs e)
    {
        ListBox? list = state.ProxyList;
        switch (e.Key)
        {
            case Key.Down:
                MoveSelection(list, +1);
                e.Handled = true;
                break;
            case Key.Up:
                MoveSelection(list, -1);
                e.Handled = true;
                break;
            case Key.PageDown:
                MoveSelection(list, +6);
                e.Handled = true;
                break;
            case Key.PageUp:
                MoveSelection(list, -6);
                e.Handled = true;
                break;
            case Key.Enter:
                if (list is not null)
                {
                    ProxyChoiceItem? target = list.SelectedItem as ProxyChoiceItem
                        ?? (list.Items.Count > 0 ? list.Items[0] as ProxyChoiceItem : null);
                    if (target is not null)
                    {
                        CommitChoice(combo, target);
                    }
                }
                e.Handled = true;
                break;
            case Key.Escape:
                if (state.SearchBox is not null && !string.IsNullOrEmpty(state.SearchBox.Text))
                {
                    state.SearchBox.Text = string.Empty;
                }
                else
                {
                    combo.IsDropDownOpen = false;
                }
                e.Handled = true;
                break;
        }
    }

    private static void MoveSelection(ListBox? list, int delta)
    {
        if (list is null || list.Items.Count == 0) return;

        int current = list.SelectedIndex;
        int next = current < 0
            ? (delta >= 0 ? 0 : list.Items.Count - 1)
            : Math.Clamp(current + delta, 0, list.Items.Count - 1);

        list.SelectedIndex = next;
        list.ScrollIntoView(list.Items[next]);
    }

    private static void RefocusSearchBox(PickerState state)
    {
        if (state.SearchBox is { } searchBox)
        {
            searchBox.Focus();
            Keyboard.Focus(searchBox);
        }
    }

    private static T? FindAncestor<T>(DependencyObject? current) where T : DependencyObject
    {
        while (current is not null)
        {
            if (current is T match) return match;
            current = current is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(current)
                : LogicalTreeHelper.GetParent(current);
        }
        return null;
    }
}
