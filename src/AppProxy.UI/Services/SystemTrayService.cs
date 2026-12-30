using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Windows.Resources;

namespace AppProxy.UI.Services;

public sealed class SystemTrayService : IDisposable
{
    private const uint NIM_ADD = 0x00000000;
    private const uint NIM_MODIFY = 0x00000001;
    private const uint NIM_DELETE = 0x00000002;
    private const uint NIM_SETVERSION = 0x00000004;

    private const uint NIF_MESSAGE = 0x00000001;
    private const uint NIF_ICON = 0x00000002;
    private const uint NIF_TIP = 0x00000004;

    private const uint NOTIFYICON_VERSION_4 = 4;
    private const int WM_TRAYICON = 0x8000 + 0x101;
    private const int WM_LBUTTONUP = 0x0202;
    private const int WM_LBUTTONDBLCLK = 0x0203;
    private const int WM_RBUTTONUP = 0x0205;
    private const int WM_CONTEXTMENU = 0x007B;
    private const int NIN_SELECT = 0x0400;
    private const int NIN_KEYSELECT = 0x0401;

    private static readonly IntPtr IDI_APPLICATION = new(32512);
    private const uint WM_NULL = 0x0000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NOTIFYICONDATAW
    {
        public uint cbSize;
        public IntPtr hWnd;
        public uint uID;
        public uint uFlags;
        public uint uCallbackMessage;
        public IntPtr hIcon;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)]
        public string szTip;
        public uint dwState;
        public uint dwStateMask;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string szInfo;
        public uint uTimeoutOrVersion;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string szInfoTitle;
        public uint dwInfoFlags;
        public Guid guidItem;
        public IntPtr hBalloonIcon;
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Shell_NotifyIconW(uint dwMessage, ref NOTIFYICONDATAW lpData);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconExW(string lpszFile, int nIconIndex, IntPtr[]? phiconLarge, IntPtr[]? phiconSmall, uint nIcons);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr CreateIconFromResourceEx(
        IntPtr presbits,
        uint dwResSize,
        [MarshalAs(UnmanagedType.Bool)] bool fIcon,
        uint dwVer,
        int cxDesired,
        int cyDesired,
        uint flags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadIconW(IntPtr hInstance, IntPtr lpIconName);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern uint RegisterWindowMessageW(string lpString);

    private readonly uint _taskbarCreatedMsg;
    private readonly HwndSource _hwndSource;
    private readonly IntPtr _iconHandle;
    private readonly bool _ownsIcon;
    private string _currentTooltip = "AppProxy";
    private ContextMenu? _activeMenu;
    private bool _useVersion4;
    private int _disposed;

    public bool IsIconVisible { get; private set; }
    public Func<ContextMenu>? BuildContextMenu { get; set; }
    public event Action? RestoreRequested;
    public event Action? ExitRequested;

    public SystemTrayService()
    {
        _taskbarCreatedMsg = RegisterWindowMessageW("TaskbarCreated");
        (_iconHandle, _ownsIcon) = LoadTrayIcon();

        var parameters = new HwndSourceParameters("AppProxyTrayMessageWindow")
        {
            Width = 0,
            Height = 0,
            WindowStyle = 0
        };
        _hwndSource = new HwndSource(parameters);
        _hwndSource.AddHook(WndProc);
    }

    public void ShowIcon(string initialTooltip)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _currentTooltip = ClampTooltip(initialTooltip);
        NOTIFYICONDATAW data = CreateIconData(NIF_MESSAGE | NIF_ICON | NIF_TIP, _currentTooltip);
        if (Shell_NotifyIconW(NIM_ADD, ref data))
        {
            data.uTimeoutOrVersion = NOTIFYICON_VERSION_4;
            _useVersion4 = Shell_NotifyIconW(NIM_SETVERSION, ref data);
            IsIconVisible = true;
        }
        else
        {
            _useVersion4 = false;
            IsIconVisible = false;
        }
    }

    public void UpdateTooltip(string tooltip)
    {
        _currentTooltip = ClampTooltip(tooltip);
        if (!IsIconVisible || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        NOTIFYICONDATAW data = CreateIconData(NIF_TIP, _currentTooltip);
        Shell_NotifyIconW(NIM_MODIFY, ref data);
    }

    public void RequestExit() => ExitRequested?.Invoke();

    private NOTIFYICONDATAW CreateIconData(uint flags, string tooltip) => new()
    {
        cbSize = (uint)Marshal.SizeOf<NOTIFYICONDATAW>(),
        hWnd = _hwndSource.Handle,
        uID = 1,
        uFlags = flags,
        uCallbackMessage = WM_TRAYICON,
        hIcon = _iconHandle,
        szTip = tooltip,
        szInfo = string.Empty,
        szInfoTitle = string.Empty
    };

    private IntPtr WndProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (_taskbarCreatedMsg != 0 && (uint)msg == _taskbarCreatedMsg && IsIconVisible)
        {
            ShowIcon(_currentTooltip);
            handled = true;
            return IntPtr.Zero;
        }

        if (msg == WM_TRAYICON)
        {
            int eventCode = (int)(lParam.ToInt64() & 0xFFFF);
            if (_useVersion4)
            {
                switch (eventCode)
                {
                    case NIN_SELECT:
                    case NIN_KEYSELECT:
                    case WM_LBUTTONDBLCLK:
                        RestoreRequested?.Invoke();
                        handled = true;
                        break;
                    case WM_CONTEXTMENU:
                        ShowContextMenu();
                        handled = true;
                        break;
                }
            }
            else
            {
                switch (eventCode)
                {
                    case WM_LBUTTONUP:
                    case WM_LBUTTONDBLCLK:
                        RestoreRequested?.Invoke();
                        handled = true;
                        break;
                    case WM_RBUTTONUP:
                    case WM_CONTEXTMENU:
                        ShowContextMenu();
                        handled = true;
                        break;
                }
            }
        }

        return IntPtr.Zero;
    }

    private void ShowContextMenu()
    {
        if (BuildContextMenu is null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        try
        {
            if (_activeMenu is not null)
            {
                _activeMenu.IsOpen = false;
                _activeMenu = null;
            }

            ContextMenu menu = BuildContextMenu();
            _activeMenu = menu;
            menu.StaysOpen = false;
            menu.Placement = PlacementMode.MousePoint;
            menu.Closed += (_, _) =>
            {
                if (ReferenceEquals(_activeMenu, menu))
                {
                    _activeMenu = null;
                }
            };

            SetForegroundWindow(_hwndSource.Handle);
            menu.IsOpen = true;
            PostMessageW(_hwndSource.Handle, WM_NULL, IntPtr.Zero, IntPtr.Zero);
        }
        catch
        {
        }
    }

    private static string ClampTooltip(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return "AppProxy";
        }

        string trimmed = text.Trim();
        return trimmed.Length > 127 ? trimmed[..127] : trimmed;
    }

    private static (IntPtr Handle, bool OwnsHandle) LoadTrayIcon()
    {
        try
        {
            string? exePath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
            {
                IntPtr[] small = new IntPtr[1];
                uint extracted = ExtractIconExW(exePath, 0, null, small, 1);
                if (extracted > 0 && small[0] != IntPtr.Zero)
                {
                    return (small[0], true);
                }
            }
        }
        catch
        {
        }

        try
        {
            var uri = new Uri("pack://application:,,,/AppProxy.UI;component/Assets/AppProxy.ico", UriKind.Absolute);
            StreamResourceInfo? resource = Application.GetResourceStream(uri);
            if (resource?.Stream is not null)
            {
                using Stream s = resource.Stream;
                using var ms = new MemoryStream();
                s.CopyTo(ms);
                IntPtr hIcon = CreateIconFromIcoBytes(ms.ToArray(), targetSize: 16);
                if (hIcon != IntPtr.Zero)
                {
                    return (hIcon, true);
                }
            }
        }
        catch
        {
        }

        return (LoadIconW(IntPtr.Zero, IDI_APPLICATION), false);
    }

    private static IntPtr CreateIconFromIcoBytes(byte[] icoBytes, int targetSize)
    {
        if (icoBytes.Length < 6) return IntPtr.Zero;
        ReadOnlySpan<byte> span = icoBytes;
        ushort reserved = BinaryPrimitives.ReadUInt16LittleEndian(span[..2]);
        ushort type = BinaryPrimitives.ReadUInt16LittleEndian(span[2..4]);
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(span[4..6]);
        if (reserved != 0 || type != 1 || count == 0) return IntPtr.Zero;

        int bestOffset = -1;
        int bestLength = 0;
        int bestScore = int.MaxValue;
        int bestBpp = -1;

        for (int i = 0; i < count; i++)
        {
            int entryPos = 6 + (i * 16);
            if (entryPos + 16 > span.Length) break;

            int width = span[entryPos] == 0 ? 256 : span[entryPos];
            ushort bpp = BinaryPrimitives.ReadUInt16LittleEndian(span[(entryPos + 6)..(entryPos + 8)]);
            uint bytesInRes = BinaryPrimitives.ReadUInt32LittleEndian(span[(entryPos + 8)..(entryPos + 12)]);
            uint imageOffset = BinaryPrimitives.ReadUInt32LittleEndian(span[(entryPos + 12)..(entryPos + 16)]);

            if (bytesInRes == 0 || imageOffset > (uint)span.Length || bytesInRes > (uint)span.Length - imageOffset)
            {
                continue;
            }

            int score = Math.Abs(width - targetSize);
            if (score < bestScore || (score == bestScore && bpp > bestBpp))
            {
                bestScore = score;
                bestBpp = bpp;
                bestOffset = (int)imageOffset;
                bestLength = (int)bytesInRes;
            }
        }

        if (bestOffset < 0 || bestLength <= 0) return IntPtr.Zero;

        GCHandle pin = GCHandle.Alloc(icoBytes, GCHandleType.Pinned);
        try
        {
            IntPtr ptr = IntPtr.Add(pin.AddrOfPinnedObject(), bestOffset);
            return CreateIconFromResourceEx(
                ptr,
                (uint)bestLength,
                fIcon: true,
                dwVer: 0x00030000,
                cxDesired: targetSize,
                cyDesired: targetSize,
                flags: 0);
        }
        finally
        {
            pin.Free();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            if (_activeMenu is not null)
            {
                _activeMenu.IsOpen = false;
                _activeMenu = null;
            }
        }
        catch
        {
        }

        if (IsIconVisible)
        {
            try
            {
                NOTIFYICONDATAW data = CreateIconData(0, string.Empty);
                Shell_NotifyIconW(NIM_DELETE, ref data);
            }
            catch
            {
            }
            IsIconVisible = false;
        }

        try
        {
            _hwndSource.RemoveHook(WndProc);
            _hwndSource.Dispose();
        }
        catch
        {
        }

        if (_ownsIcon && _iconHandle != IntPtr.Zero)
        {
            try { DestroyIcon(_iconHandle); } catch { }
        }
    }
}
